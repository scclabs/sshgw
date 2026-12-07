/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

type routeDepKind uint8

const (
	depKindNamespace routeDepKind = iota + 1
	depKindService
	depKindSecret
	depKindConfigMap
	depKindGrantNamespace
	depKindAccessPolicyNamespace
)

type depState struct {
	rv           string
	missing      bool
	externalName bool
}

type routeDep struct {
	kind  routeDepKind
	key   types.NamespacedName
	state depState
}

type cachedRouteEntry struct {
	routeRV          string
	routeGeneration  int64
	expired          bool
	policyNextExpiry time.Time
	admitted         bool
	gwRoute          sshgateway.Route
	deps             []routeDep
	scanGen          uint64
}

type cachedShard struct {
	hash [sha256.Size]byte
	data []byte
}

type gatewayCachedState struct {
	mu          sync.Mutex
	listenerSig string
	routes      map[types.NamespacedName]cachedRouteEntry
	scanGen     uint64
	lastPlan    gatewayPlanResult
	hasLastPlan bool

	shardCount int
	shards     []cachedShard
}

// GatewayStateCache caches per-gateway resolved route state and hash-partitioned
// marshaled Lua route shards across reconciles so single-route updates avoid
// re-resolving unchanged routes and re-marshaling unaffected config shards.
type GatewayStateCache struct {
	mu       sync.Mutex
	gateways map[string]*gatewayCachedState
}

// NewGatewayStateCache returns an empty GatewayStateCache safe for concurrent use.
func NewGatewayStateCache() *GatewayStateCache {
	return &GatewayStateCache{
		gateways: make(map[string]*gatewayCachedState),
	}
}

func (c *GatewayStateCache) getOrCreateGateway(gwName string) *gatewayCachedState {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.gateways[gwName]
	if !ok {
		st = &gatewayCachedState{
			routes: make(map[types.NamespacedName]cachedRouteEntry),
		}
		c.gateways[gwName] = st
	}
	return st
}

// InvalidateGateway drops all cached route plans and marshaled config shards
// for gwName (e.g. on gateway deletion or class handoff).
func (c *GatewayStateCache) InvalidateGateway(gwName string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.gateways, gwName)
	c.mu.Unlock()
}

// MarshalShardsCached hash-partitions plan.LuaRoutes into a power-of-two number
// of compact Lua router shards ("routes-00.dat" .. "routes-31.dat"),
// re-marshaling only buckets whose content hash changed since the previous
// reconcile. It applies 2x shrink hysteresis so minor fluctuations near a shard
// boundary do not oscillate shard counts.
func (c *GatewayStateCache) MarshalShardsCached(
	gwName string,
	plan sshgateway.Plan,
	maxShardBytes int,
) ([]sshgateway.ConfigShard, error) {
	if maxShardBytes <= 0 {
		maxShardBytes = sshgateway.DefaultMaxShardBytes
	}
	if c == nil {
		return sshgateway.MarshalLuaSharded(plan, maxShardBytes)
	}

	gwState := c.getOrCreateGateway(gwName)
	gwState.mu.Lock()
	defer gwState.mu.Unlock()

	hasher := sha256.New()
	scratch := make([]byte, 1024)
	opts := sshgateway.LuaShardOptions{
		GatewayAllowedCIDRs: plan.GatewayAllowedCIDRs,
		GatewayDeniedCIDRs:  plan.GatewayDeniedCIDRs,
		GatewayRateLimit:    plan.GatewayRateLimit,
	}
	entries := plan.LuaRoutes
	if len(entries) == 0 {
		return marshalEmptyLuaShardCached(gwState, opts, maxShardBytes, hasher, scratch)
	}

	totalEst := estimateLuaRoutesBytes(entries, opts)
	shardCount := chooseInitialShardCount(gwState.shardCount, totalEst, maxShardBytes)

	for {
		nextCached, out, overflow, err := marshalPartitionedLuaShards(
			plan, opts, shardCount, maxShardBytes, gwState.shardCount, gwState.shards, hasher, scratch,
		)
		if err != nil {
			return nil, err
		}
		if !overflow {
			gwState.shardCount = shardCount
			gwState.shards = nextCached
			return out, nil
		}
		if shardCount >= sshgateway.MaxConfigShards {
			return nil, fmt.Errorf(
				"%w: lua route config exceeds %d-byte shard limit at maximum %d shards",
				sshgateway.ErrConfigTooLarge, maxShardBytes, sshgateway.MaxConfigShards,
			)
		}
		shardCount *= 2
	}
}

func marshalEmptyLuaShardCached(
	gwState *gatewayCachedState,
	opts sshgateway.LuaShardOptions,
	maxShardBytes int,
	hasher hash.Hash,
	scratch []byte,
) ([]sshgateway.ConfigShard, error) {
	dig := hashLuaShard(hasher, scratch, 0, 1, opts, nil)
	if gwState.shardCount == 1 && len(gwState.shards) == 1 &&
		gwState.shards[0].hash == dig && len(gwState.shards[0].data) <= maxShardBytes {
		return []sshgateway.ConfigShard{{
			Index:    0,
			FileName: sshgateway.RouteShardFileName(0),
			Data:     gwState.shards[0].data,
		}}, nil
	}
	data, err := sshgateway.MarshalLuaShardWithOptions(0, 1, opts, nil)
	if err != nil {
		return nil, err
	}
	if len(data) > maxShardBytes {
		return nil, fmt.Errorf("%w: empty lua shard (%d bytes) exceeds %d-byte limit",
			sshgateway.ErrConfigTooLarge, len(data), maxShardBytes)
	}
	gwState.shardCount = 1
	gwState.shards = []cachedShard{{hash: dig, data: data}}
	return []sshgateway.ConfigShard{{
		Index:    0,
		FileName: sshgateway.RouteShardFileName(0),
		Data:     data,
	}}, nil
}

func chooseInitialShardCount(prevCount, totalEst, maxShardBytes int) int {
	minNeeded := 1
	for minNeeded < sshgateway.MaxConfigShards && totalEst > minNeeded*maxShardBytes {
		minNeeded *= 2
	}
	if prevCount < 1 || prevCount > sshgateway.MaxConfigShards || prevCount&(prevCount-1) != 0 {
		return minNeeded
	}
	shardCount := max(prevCount, minNeeded)
	// Shrink only when total estimated payload drops below 25% of current shard
	// capacity (<50% of half the shards), avoiding shard-count thrashing.
	for shardCount > minNeeded && shardCount > 1 && totalEst*4 < shardCount*maxShardBytes {
		shardCount /= 2
	}
	return shardCount
}

func marshalPartitionedLuaShards(
	plan sshgateway.Plan,
	opts sshgateway.LuaShardOptions,
	shardCount, maxShardBytes, prevCount int,
	prevShards []cachedShard,
	hasher hash.Hash,
	scratch []byte,
) ([]cachedShard, []sshgateway.ConfigShard, bool, error) {
	entries := plan.LuaRoutes
	buckets := make([][]sshgateway.LuaRouteEntry, shardCount)
	perBucketCap := max(len(entries)/shardCount+4, 4)
	for i := range buckets {
		buckets[i] = make([]sshgateway.LuaRouteEntry, 0, perBucketCap)
	}
	for i := range entries {
		idx := sshgateway.ShardIndexForKey(sshgateway.LuaShardKey(entries[i]), shardCount)
		buckets[idx] = append(buckets[idx], entries[i])
	}

	reusePrev := prevCount == shardCount && len(prevShards) == shardCount
	nextCached := make([]cachedShard, shardCount)
	out := make([]sshgateway.ConfigShard, shardCount)

	for i := range shardCount {
		var shardOpts sshgateway.LuaShardOptions
		if i == 0 {
			shardOpts = opts
		}
		dig := hashLuaShard(hasher, scratch, i, shardCount, shardOpts, buckets[i])
		if reusePrev && prevShards[i].hash == dig && len(prevShards[i].data) <= maxShardBytes {
			nextCached[i] = prevShards[i]
			out[i] = sshgateway.ConfigShard{
				Index:    i,
				FileName: sshgateway.RouteShardFileName(i),
				Data:     prevShards[i].data,
			}
			continue
		}
		data, err := sshgateway.MarshalLuaShardWithOptions(i, shardCount, shardOpts, buckets[i])
		if err != nil {
			return nil, nil, false, err
		}
		if len(data) > maxShardBytes {
			return nil, nil, true, nil
		}
		nextCached[i] = cachedShard{hash: dig, data: data}
		out[i] = sshgateway.ConfigShard{
			Index:    i,
			FileName: sshgateway.RouteShardFileName(i),
			Data:     data,
		}
	}
	return nextCached, out, false, nil
}

func estimateLuaRoutesBytes(entries []sshgateway.LuaRouteEntry, opts sshgateway.LuaShardOptions) int {
	total := 128
	for _, c := range opts.GatewayAllowedCIDRs {
		total += len(c) + 1
	}
	for _, c := range opts.GatewayDeniedCIDRs {
		total += len(c) + 1
	}
	if opts.GatewayRateLimit != nil && opts.GatewayRateLimit.MaxConnections > 0 {
		total += 32
		for _, c := range opts.GatewayRateLimit.IgnoreCIDRs {
			total += len(c) + 5
		}
	}
	seenKeys := make(map[string]struct{}, min(len(entries), 128))
	seenHosts := make(map[string]struct{}, min(len(entries), 128))
	seenPolicies := make(map[string]struct{}, 16)
	for i := range entries {
		e := &entries[i]
		total += 28 + len(e.Backend) + len(e.BackendUser)
		for _, u := range e.Usernames {
			total += len(u) + 1
		}
		for _, c := range e.AllowedCIDRs {
			total += len(c) + 1
		}
		for _, c := range e.DeniedCIDRs {
			total += len(c) + 1
		}
		for j := range e.AccessPolicies {
			total += 4
			pk := gatewayAccessPolicyKey(e.AccessPolicies[j])
			if _, ok := seenPolicies[pk]; !ok {
				seenPolicies[pk] = struct{}{}
				total += 12 + len(pk)
			}
		}
		if len(e.WireKeysHex) > 0 {
			first := e.WireKeysHex[0]
			if _, ok := seenKeys[first]; !ok {
				seenKeys[first] = struct{}{}
				for _, k := range e.WireKeysHex {
					total += len(k) + 1
				}
				total += 12
			}
		}
		if _, ok := seenHosts[e.KnownHostsLine]; !ok {
			seenHosts[e.KnownHostsLine] = struct{}{}
			total += 12 + len(e.KnownHostsLine)
		}
	}
	return total
}

func hashLuaShard(
	hasher hash.Hash,
	scratch []byte,
	shardIndex, shardCount int,
	opts sshgateway.LuaShardOptions,
	entries []sshgateway.LuaRouteEntry,
) [sha256.Size]byte {
	hasher.Reset()
	writeHashUint64(hasher, scratch, uint64(shardIndex))
	writeHashUint64(hasher, scratch, uint64(shardCount))
	writeHashStringSlice(hasher, scratch, opts.GatewayAllowedCIDRs)
	writeHashStringSlice(hasher, scratch, opts.GatewayDeniedCIDRs)
	if opts.GatewayRateLimit != nil && opts.GatewayRateLimit.MaxConnections > 0 {
		writeHashUint64(hasher, scratch, 1)
		writeHashUint64(hasher, scratch, uint64(opts.GatewayRateLimit.MaxConnections))
		writeHashUint64(hasher, scratch, uint64(opts.GatewayRateLimit.WindowSeconds))
		writeHashUint64(hasher, scratch, uint64(opts.GatewayRateLimit.MaxTrackedIPs))
		writeHashStringSlice(hasher, scratch, opts.GatewayRateLimit.IgnoreCIDRs)
	} else {
		writeHashUint64(hasher, scratch, 0)
	}
	writeHashUint64(hasher, scratch, uint64(len(entries)))
	for i := range entries {
		e := &entries[i]
		writeHashStringSlice(hasher, scratch, e.Usernames)
		writeHashString(hasher, scratch, e.Backend)
		writeHashString(hasher, scratch, e.BackendUser)
		writeHashStringSlice(hasher, scratch, e.WireKeysHex)
		writeHashString(hasher, scratch, e.KnownHostsLine)
		writeHashStringSlice(hasher, scratch, e.AllowedCIDRs)
		writeHashStringSlice(hasher, scratch, e.DeniedCIDRs)
		writeHashUint64(hasher, scratch, uint64(len(e.AccessPolicies)))
		for j := range e.AccessPolicies {
			p := &e.AccessPolicies[j]
			if p.AllowListMode {
				writeHashUint64(hasher, scratch, 1)
			} else {
				writeHashUint64(hasher, scratch, 0)
			}
			writeHashStringSlice(hasher, scratch, p.AllowedCIDRs)
			writeHashStringSlice(hasher, scratch, p.DeniedCIDRs)
		}
	}
	var out [sha256.Size]byte
	hasher.Sum(out[:0])
	return out
}

func writeHashUint64(hasher hash.Hash, scratch []byte, v uint64) {
	binary.LittleEndian.PutUint64(scratch[:8], v)
	_, _ = hasher.Write(scratch[:8])
}

func writeHashString(hasher hash.Hash, scratch []byte, s string) {
	writeHashUint64(hasher, scratch, uint64(len(s)))
	for len(s) > 0 {
		n := copy(scratch, s)
		_, _ = hasher.Write(scratch[:n])
		s = s[n:]
	}
}

func writeHashStringSlice(hasher hash.Hash, scratch []byte, items []string) {
	writeHashUint64(hasher, scratch, uint64(len(items)))
	for _, s := range items {
		writeHashString(hasher, scratch, s)
	}
}

func isNamespaceWatched(gatewayNamespace, watchNamespace, ns string) bool {
	return watchNamespace == "" || ns == watchNamespace || ns == gatewayNamespace
}

func listenerSignature(gatewayNamespace string, listener v1.SSHListener) string {
	var b strings.Builder
	b.Grow(64)
	b.WriteString(gatewayNamespace)
	b.WriteByte('|')
	b.WriteString(listener.Name)
	b.WriteByte('|')
	if listener.AllowedRoutes != nil && listener.AllowedRoutes.Namespaces != nil {
		ns := listener.AllowedRoutes.Namespaces
		b.WriteString(string(ns.From))
		if ns.Selector != nil {
			b.WriteByte('|')
			b.WriteString(metav1.FormatLabelSelector(ns.Selector))
		}
	}
	return b.String()
}

// depLookupCache deduplicates cluster Get/List dependency checks within a
// single gateway planning pass and avoids heap allocations via reusable scratch
// objects.
type depLookupCache struct {
	namespaces     map[string]depState
	services       map[types.NamespacedName]depState
	secrets        map[types.NamespacedName]depState
	configMaps     map[types.NamespacedName]depState
	grants         map[string]depState
	accessPolicies map[string]depState

	scratchNS  corev1.Namespace
	scratchSvc corev1.Service
	scratchSec corev1.Secret
	scratchCM  corev1.ConfigMap
}

func newDepLookupCache(routeHint int) *depLookupCache {
	capHint := min(max(routeHint, 16), 256)
	return &depLookupCache{
		namespaces:     make(map[string]depState, 16),
		services:       make(map[types.NamespacedName]depState, capHint),
		secrets:        make(map[types.NamespacedName]depState, capHint),
		configMaps:     make(map[types.NamespacedName]depState, 16),
		grants:         make(map[string]depState, 8),
		accessPolicies: make(map[string]depState, 8),
	}
}

func (d *depLookupCache) checkDepsUnchanged(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	deps []routeDep,
	grantCache map[string][]v1.SSHReferenceGrant,
	policyCache map[string][]v1.SSHAccessPolicy,
) (bool, error) {
	for i := range deps {
		dep := deps[i]
		var (
			cur depState
			err error
		)
		switch dep.kind {
		case depKindNamespace:
			if watchNamespace != "" {
				return false, nil
			}
			cur, err = d.namespaceState(ctx, c, dep.key.Name)
		case depKindService:
			if !isNamespaceWatched(gatewayNamespace, watchNamespace, dep.key.Namespace) {
				return false, nil
			}
			cur, err = d.serviceState(ctx, c, dep.key)
		case depKindSecret:
			if !isNamespaceWatched(gatewayNamespace, watchNamespace, dep.key.Namespace) {
				return false, nil
			}
			cur, err = d.secretState(ctx, c, dep.key)
		case depKindConfigMap:
			if !isNamespaceWatched(gatewayNamespace, watchNamespace, dep.key.Namespace) {
				return false, nil
			}
			cur, err = d.configMapState(ctx, c, dep.key)
		case depKindGrantNamespace:
			cur, err = d.grantNamespaceState(ctx, c, gatewayNamespace, watchNamespace, dep.key.Namespace, grantCache)
		case depKindAccessPolicyNamespace:
			cur, err = d.accessPolicyNamespaceState(ctx, c, gatewayNamespace, watchNamespace, dep.key.Namespace, policyCache)
		default:
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if (!cur.missing && cur.rv == "") || cur != dep.state {
			return false, nil
		}
	}
	return true, nil
}

func (d *depLookupCache) namespaceState(ctx context.Context, c client.Reader, name string) (depState, error) {
	if st, ok := d.namespaces[name]; ok {
		return st, nil
	}
	d.scratchNS = corev1.Namespace{}
	if err := c.Get(ctx, types.NamespacedName{Name: name}, &d.scratchNS); err != nil {
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			d.namespaces[name] = st
			return st, nil
		}
		return depState{}, err
	}
	st := depState{rv: d.scratchNS.ResourceVersion}
	d.namespaces[name] = st
	return st, nil
}

func (d *depLookupCache) serviceState(ctx context.Context, c client.Reader, key types.NamespacedName) (depState, error) {
	if st, ok := d.services[key]; ok {
		return st, nil
	}
	d.scratchSvc = corev1.Service{}
	if err := c.Get(ctx, key, &d.scratchSvc); err != nil {
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			d.services[key] = st
			return st, nil
		}
		return depState{}, err
	}
	st := depState{
		rv:           d.scratchSvc.ResourceVersion,
		externalName: d.scratchSvc.Spec.Type == corev1.ServiceTypeExternalName,
	}
	d.services[key] = st
	return st, nil
}

func (d *depLookupCache) secretState(ctx context.Context, c client.Reader, key types.NamespacedName) (depState, error) {
	if st, ok := d.secrets[key]; ok {
		return st, nil
	}
	d.scratchSec = corev1.Secret{}
	if err := c.Get(ctx, key, &d.scratchSec); err != nil {
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			d.secrets[key] = st
			return st, nil
		}
		return depState{}, err
	}
	st := depState{rv: d.scratchSec.ResourceVersion}
	d.secrets[key] = st
	return st, nil
}

func (d *depLookupCache) configMapState(ctx context.Context, c client.Reader, key types.NamespacedName) (depState, error) {
	if st, ok := d.configMaps[key]; ok {
		return st, nil
	}
	d.scratchCM = corev1.ConfigMap{}
	if err := c.Get(ctx, key, &d.scratchCM); err != nil {
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			d.configMaps[key] = st
			return st, nil
		}
		return depState{}, err
	}
	st := depState{rv: d.scratchCM.ResourceVersion}
	d.configMaps[key] = st
	return st, nil
}

func (d *depLookupCache) grantNamespaceState(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace, ns string,
	grantCache map[string][]v1.SSHReferenceGrant,
) (depState, error) {
	if !isNamespaceWatched(gatewayNamespace, watchNamespace, ns) {
		return depState{missing: true}, nil
	}
	if st, ok := d.grants[ns]; ok {
		return st, nil
	}
	grants, ok := grantCache[ns]
	if !ok {
		list := &v1.SSHReferenceGrantList{}
		if err := c.List(ctx, list, client.InNamespace(ns)); err != nil {
			return depState{}, err
		}
		grants = list.Items
		if grantCache != nil {
			grantCache[ns] = grants
		}
	}
	st := computeGrantNamespaceState(grants)
	d.grants[ns] = st
	return st, nil
}

func computeGrantNamespaceState(grants []v1.SSHReferenceGrant) depState {
	if len(grants) == 0 {
		return depState{missing: true}
	}
	entries := make([]string, 0, len(grants))
	for i := range grants {
		g := &grants[i]
		if g.ResourceVersion == "" {
			// Empty ResourceVersion (e.g. unit-test fake objects) cannot be cached safely.
			return depState{}
		}
		del := "0"
		if !g.DeletionTimestamp.IsZero() {
			del = "1"
		}
		entries = append(entries, g.Name+"\x00"+g.ResourceVersion+"\x00"+del)
	}
	slices.Sort(entries)
	h := sha256.New()
	for _, e := range entries {
		_, _ = h.Write([]byte(e))
		_, _ = h.Write([]byte{'\n'})
	}
	return depState{rv: hex.EncodeToString(h.Sum(nil))}
}

func gatewayAccessPolicyKey(p sshgateway.AccessPolicy) string {
	var b strings.Builder
	if p.AllowListMode {
		b.WriteByte('A')
	} else {
		b.WriteByte('D')
	}
	b.WriteByte('\x00')
	for i, c := range p.AllowedCIDRs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	b.WriteByte('\x00')
	for i, c := range p.DeniedCIDRs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	return b.String()
}

func (d *depLookupCache) accessPolicyNamespaceState(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace, ns string,
	policyCache map[string][]v1.SSHAccessPolicy,
) (depState, error) {
	if !isNamespaceWatched(gatewayNamespace, watchNamespace, ns) {
		return depState{missing: true}, nil
	}
	if st, ok := d.accessPolicies[ns]; ok {
		return st, nil
	}
	policies, ok := policyCache[ns]
	if !ok {
		list := &v1.SSHAccessPolicyList{}
		if err := c.List(ctx, list, client.InNamespace(ns)); err != nil {
			return depState{}, err
		}
		policies = list.Items
		slices.SortFunc(policies, func(a, b v1.SSHAccessPolicy) int {
			return strings.Compare(a.Name, b.Name)
		})
		if policyCache != nil {
			policyCache[ns] = policies
		}
	}
	st := computeAccessPolicyNamespaceState(policies)
	d.accessPolicies[ns] = st
	return st, nil
}

func computeAccessPolicyNamespaceState(policies []v1.SSHAccessPolicy) depState {
	if len(policies) == 0 {
		return depState{missing: true}
	}
	entries := make([]string, 0, len(policies))
	for i := range policies {
		p := &policies[i]
		if p.ResourceVersion == "" {
			return depState{}
		}
		del := "0"
		if !p.DeletionTimestamp.IsZero() {
			del = "1"
		}
		entries = append(entries, p.Name+"\x00"+p.ResourceVersion+"\x00"+del)
	}
	slices.Sort(entries)
	h := sha256.New()
	for _, e := range entries {
		_, _ = h.Write([]byte(e))
		_, _ = h.Write([]byte{'\n'})
	}
	return depState{rv: hex.EncodeToString(h.Sum(nil))}
}

// routeDepRecorder collects unique dependencies touched while resolving one route.
type routeDepRecorder struct {
	deps        []routeDep
	uncacheable bool
}

func (r *routeDepRecorder) add(kind routeDepKind, key types.NamespacedName, st depState) {
	if r == nil {
		return
	}
	if !st.missing && st.rv == "" {
		r.uncacheable = true
		return
	}
	for i := range r.deps {
		if r.deps[i].kind == kind && r.deps[i].key == key {
			r.deps[i].state = st
			return
		}
	}
	r.deps = append(r.deps, routeDep{kind: kind, key: key, state: st})
}
