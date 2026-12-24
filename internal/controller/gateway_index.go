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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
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
	depKindCount
)

const (
	allDepKindsMask       uint8 = (1 << depKindCount) - 1
	routeEventsBufferSize       = 1024
)

type depState struct {
	rv           string
	clusterIP    string
	missing      bool
	externalName bool
	noSelector   bool
	protected    bool
}

type routeDep struct {
	kind  routeDepKind
	key   types.NamespacedName
	state depState
}

type cachedRouteEntry struct {
	routeUID         types.UID
	routeGeneration  int64
	routeRV          string
	autoWake         bool
	expired          bool
	policyNextExpiry time.Time
	admitted         bool
	gwRoute          sshgateway.Route
	deps             []routeDep
	scanGen          uint64
	// buildVersion uniquely identifies gwRoute's content for the incremental
	// sshgateway.Builder (never reused within a gatewayCachedState).
	buildVersion uint64
}

// cachedShard retains only compact metadata (~170 bytes per shard) and NEVER
// retains raw shard byte payloads across reconciles, saving up to 24 MiB/gateway
// at 32 shards while preserving O(1) incremental change detection.
type cachedShard struct {
	inputHash  [sha256.Size]byte
	configHash string
	dataDigest string
	sizeBytes  int
	routeCount int
	gen        uint64
}

// plannedShard represents one sharded route-table ConfigMap entry (compressed
// SSHGWBIN v1 envelope stored in BinaryData["routes-XX.dat"]). On a shard cache
// hit, Data is nil and Materialize lazily encodes the shard only when the
// cluster ConfigMap is missing or drifted.
type plannedShard struct {
	Index      int
	FileName   string
	ConfigHash string
	DataDigest string
	SizeBytes  int
	RouteCount int
	Data       []byte
	ExtraData  map[string]string
	shardCount int
	gen        uint64
	opts       sshgateway.ShardOptions
	entries    []sshgateway.RouteEntry
	// allEntries, when non-nil, holds the complete immutable plan route table
	// from which entries is lazily filtered for clean shards whose bucket was
	// never built.
	allEntries []sshgateway.RouteEntry
}

func (p *plannedShard) Materialize() ([]byte, error) {
	if p.Data != nil {
		return p.Data, nil
	}
	if p.allEntries != nil {
		p.entries = shardBucket(p.allEntries, p.Index, p.shardCount)
		p.allEntries = nil
	}
	data, err := encodeBinaryShardEnvelope(p.Index, p.shardCount, p.gen, p.opts, p.entries)
	if err != nil {
		return nil, err
	}
	p.Data = data
	return data, nil
}

func encodeBinaryShardEnvelope(
	shardIdx, shardCount int,
	gen uint64,
	opts sshgateway.ShardOptions,
	entries []sshgateway.RouteEntry,
) ([]byte, error) {
	bin, err := sshgateway.MarshalBinaryShard(shardIdx, shardCount, gen, opts, entries)
	if err != nil {
		return nil, err
	}
	return sshgateway.CompressShardEnvelope(bin), nil
}

type desiredSpecCacheKey struct {
	uid        types.UID
	generation int64
}

type desiredDeployCacheKey struct {
	uid                  types.UID
	generation           int64
	image                string
	hostKeySecret        string
	hostKeyHash          string
	extraHostKeyDataKey  string
	snapshotURL          string
	snapshotVerifyPubKey string
}

type desiredNetPolCacheKey struct {
	uid          types.UID
	generation   int64
	backendNSKey string
	snapshotURL  string
}

type gatewayCachedState struct {
	mu            sync.Mutex
	listenerSig   string
	routes        map[types.NamespacedName]*cachedRouteEntry
	scanGen       uint64
	lastPlan      gatewayPlanResult
	hasLastPlan   bool
	hasLastEpochs bool
	lastEpochs    [depKindCount]uint64

	shardCount        int
	shards            []cachedShard
	shardsClean       bool
	appliedShardCount int
	// shardsBuilder/shardsRev record the incremental Builder revision that
	// shards describe (zero when unknown) and shardsOptsDigest the shard-0
	// gateway options they were hashed with, so only shards touched since can
	// be re-hashed.
	shardsBuilder    *sshgateway.Builder
	shardsRev        uint64
	shardsOptsDigest [sha256.Size]byte
	// deltaGen monotonically versions encoded SSHGWBIN v1 shards.
	deltaGen uint64

	// builder incrementally maintains the gateway plan across reconciles;
	// nextBuildVersion allocates cachedRouteEntry.buildVersion values.
	builder          *sshgateway.Builder
	nextBuildVersion uint64
	// backendNSCounts reference-counts the backend namespaces of routes
	// accepted by builder's last incremental Commit (nil when invalid) and
	// backendNS lists its keys in sorted order.
	backendNSCounts map[string]int
	backendNS       []string

	configTooLarge map[types.NamespacedName]sshgateway.Problem

	svcKey           desiredSpecCacheKey
	cachedSvc        *corev1.Service
	metricsSvcKey    desiredSpecCacheKey
	cachedMetricsSvc *corev1.Service
	pdbKey           desiredSpecCacheKey
	cachedPDB        *policyv1.PodDisruptionBudget
	deployKey        desiredDeployCacheKey
	cachedDeploy     *appsv1.Deployment
	netPolKey        desiredNetPolCacheKey
	cachedNetPol     *networkingv1.NetworkPolicy
}

// GatewayStateCache caches per-gateway resolved route state, zero-retention
// shard metadata, desired gateway resource snapshots, and watch-driven
// dependency epochs across reconciles so single-route updates avoid
// re-resolving unchanged routes, re-checking untouched dependencies, and
// re-marshaling unaffected config shards.
type GatewayStateCache struct {
	mu                 sync.Mutex
	gateways           map[string]*gatewayCachedState
	watchEpochsEnabled atomic.Bool
	depEpochs          [depKindCount]atomic.Uint64
	routeEvents        chan event.GenericEvent
	routeEventsMu      sync.Mutex
	routeDirty         map[types.NamespacedName]struct{}
	routeDraining      bool
	closeOnce          sync.Once
	closeCh            chan struct{}
}

// NewGatewayStateCache returns an empty GatewayStateCache safe for concurrent use.
func NewGatewayStateCache() *GatewayStateCache {
	return &GatewayStateCache{
		gateways:    make(map[string]*gatewayCachedState),
		routeEvents: make(chan event.GenericEvent, routeEventsBufferSize),
		routeDirty:  make(map[types.NamespacedName]struct{}),
		closeCh:     make(chan struct{}),
	}
}

// Close stops any background route-event drain goroutine cleanly on shutdown.
func (c *GatewayStateCache) Close() {
	if c == nil || c.closeCh == nil {
		return
	}
	c.closeOnce.Do(func() {
		close(c.closeCh)
	})
}

// EnableWatchEpochs enables watch-driven dependency epoch filtering so
// planSSHGatewayWithCache skips per-route dependency lookups for resource kinds
// whose watches have not fired since the previous gateway reconcile.
func (c *GatewayStateCache) EnableWatchEpochs() {
	if c != nil {
		c.watchEpochsEnabled.Store(true)
	}
}

// BumpEpoch advances the monotonic change counter for dep kind. Callers MUST
// invoke BumpEpoch in watch handlers before enqueuing gateway reconciles.
func (c *GatewayStateCache) BumpEpoch(kind routeDepKind) {
	if c == nil || kind == 0 || kind >= depKindCount {
		return
	}
	c.depEpochs[kind].Add(1)
}

func (c *GatewayStateCache) snapshotEpochs() [depKindCount]uint64 {
	var snap [depKindCount]uint64
	for k := routeDepKind(1); k < depKindCount; k++ {
		snap[k] = c.depEpochs[k].Load()
	}
	return snap
}

func depChangedMask(watchEnabled, hasLast bool, snap, last [depKindCount]uint64) uint8 {
	if !watchEnabled || !hasLast {
		return allDepKindsMask
	}
	var mask uint8
	for k := routeDepKind(1); k < depKindCount; k++ {
		if snap[k] != last[k] {
			mask |= 1 << k
		}
	}
	return mask
}

func (c *GatewayStateCache) getOrCreateGateway(gwName string) *gatewayCachedState {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.gateways[gwName]
	if !ok {
		st = &gatewayCachedState{
			routes: make(map[types.NamespacedName]*cachedRouteEntry),
		}
		c.gateways[gwName] = st
	}
	return st
}

func (c *GatewayStateCache) getGateway(gwName string) *gatewayCachedState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gateways[gwName]
}

// InvalidateGateway drops all cached route plans, shard metadata, desired
// resource snapshots, and ConfigTooLarge status for gwName (e.g. on gateway
// deletion, rejection, or class handoff).
func (c *GatewayStateCache) InvalidateGateway(gwName string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	st := c.gateways[gwName]
	delete(c.gateways, gwName)
	c.mu.Unlock()

	if st == nil {
		return
	}
	st.mu.Lock()
	var cleared []types.NamespacedName
	if len(st.configTooLarge) > 0 {
		cleared = make([]types.NamespacedName, 0, len(st.configTooLarge))
		for k := range st.configTooLarge {
			cleared = append(cleared, k)
		}
		st.configTooLarge = nil
	}
	st.mu.Unlock()
	c.emitRouteEvents(cleared)
}

// MarkShardsDirty forces the next reconcileConfigShards pass for gwName to
// scan gateway ConfigMaps for orphan shard cleanup.
func (c *GatewayStateCache) MarkShardsDirty(gwName string) {
	if c == nil || gwName == "" {
		return
	}
	st := c.getGateway(gwName)
	if st == nil {
		return
	}
	st.mu.Lock()
	st.shardsClean = false
	st.mu.Unlock()
}

// MarkShardsApplied records that gwName's orphan shard ConfigMaps were verified
// clean at shardCount shards.
func (c *GatewayStateCache) MarkShardsApplied(gwName string, shardCount int) {
	if c == nil || gwName == "" {
		return
	}
	st := c.getOrCreateGateway(gwName)
	st.mu.Lock()
	st.shardsClean = true
	st.appliedShardCount = shardCount
	st.mu.Unlock()
}

// CanSkipOrphanShardList reports whether gwName's shard ConfigMaps are known
// clean and shardCount matches the last verified cleanup count.
func (c *GatewayStateCache) CanSkipOrphanShardList(gwName string, shardCount int) bool {
	if c == nil || gwName == "" {
		return false
	}
	st := c.getGateway(gwName)
	if st == nil {
		return false
	}
	st.mu.Lock()
	ok := st.shardsClean && shardCount == st.appliedShardCount
	st.mu.Unlock()
	return ok
}

// RouteEvents returns the channel notified whenever a route enters or leaves
// gateway-level ConfigTooLarge rejection so SSHRouteReconciler syncs status.
func (c *GatewayStateCache) RouteEvents() <-chan event.GenericEvent {
	if c == nil {
		return nil
	}
	return c.routeEvents
}

// ConfigTooLargeProblem returns any active gateway-level MaxTotalConfigBytes
// overflow problem recorded for routeKey on gwName.
func (c *GatewayStateCache) ConfigTooLargeProblem(gwName string, routeKey types.NamespacedName) (sshgateway.Problem, bool) {
	if c == nil {
		return sshgateway.Problem{}, false
	}
	st := c.getGateway(gwName)
	if st == nil {
		return sshgateway.Problem{}, false
	}
	st.mu.Lock()
	p, ok := st.configTooLarge[routeKey]
	st.mu.Unlock()
	return p, ok
}

// SetConfigTooLarge updates the set of routes rejected for ConfigTooLarge on
// gwName and notifies SSHRouteReconciler for routes whose state changed.
func (c *GatewayStateCache) SetConfigTooLarge(gwName string, problems map[string]sshgateway.Problem) {
	if c == nil {
		return
	}
	st := c.getOrCreateGateway(gwName)
	st.mu.Lock()
	changed := updateConfigTooLargeLocked(st, problems)
	st.mu.Unlock()
	c.emitRouteEvents(changed)
}

func updateConfigTooLargeLocked(
	st *gatewayCachedState,
	problems map[string]sshgateway.Problem,
) []types.NamespacedName {
	var next map[types.NamespacedName]sshgateway.Problem
	for k, p := range problems {
		if p.Reason != sshgateway.ReasonConfigTooLarge {
			continue
		}
		ns, name, ok := strings.Cut(k, "/")
		if !ok || ns == "" || name == "" {
			continue
		}
		if next == nil {
			next = make(map[types.NamespacedName]sshgateway.Problem)
		}
		next[types.NamespacedName{Namespace: ns, Name: name}] = p
	}
	prev := st.configTooLarge
	if len(prev) == 0 && len(next) == 0 {
		return nil
	}
	var changed []types.NamespacedName
	for k, p := range next {
		if old, ok := prev[k]; !ok || old != p {
			changed = append(changed, k)
		}
	}
	for k := range prev {
		if _, ok := next[k]; !ok {
			changed = append(changed, k)
		}
	}
	st.configTooLarge = next
	return changed
}

func (c *GatewayStateCache) emitRouteEvents(keys []types.NamespacedName) {
	if c == nil || c.routeEvents == nil || len(keys) == 0 {
		return
	}
	c.routeEventsMu.Lock()
	if c.routeDirty == nil {
		c.routeDirty = make(map[types.NamespacedName]struct{}, len(keys))
	}
	for _, k := range keys {
		c.routeDirty[k] = struct{}{}
	}
	// Pump synchronously while the buffered channel has capacity so callers and
	// tests see events immediately without waiting on goroutine scheduling.
	for k := range c.routeDirty {
		ev := event.GenericEvent{
			Object: &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: k.Namespace,
					Name:      k.Name,
				},
			},
		}
		select {
		case c.routeEvents <- ev:
			delete(c.routeDirty, k)
		default:
			goto overflow
		}
	}
	c.routeEventsMu.Unlock()
	return

overflow:
	if !c.routeDraining {
		c.routeDraining = true
		go c.drainRouteEvents()
	}
	c.routeEventsMu.Unlock()
}

func (c *GatewayStateCache) drainRouteEvents() {
	for {
		c.routeEventsMu.Lock()
		var (
			next types.NamespacedName
			ok   bool
		)
		for k := range c.routeDirty {
			next = k
			delete(c.routeDirty, k)
			ok = true
			break
		}
		if !ok {
			c.routeDraining = false
			c.routeEventsMu.Unlock()
			return
		}
		c.routeEventsMu.Unlock()

		ev := event.GenericEvent{
			Object: &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: next.Namespace,
					Name:      next.Name,
				},
			},
		}
		if c.closeCh != nil {
			select {
			case <-c.closeCh:
				c.routeEventsMu.Lock()
				c.routeDraining = false
				c.routeEventsMu.Unlock()
				return
			case c.routeEvents <- ev:
			}
		} else {
			c.routeEvents <- ev
		}
	}
}

// desiredService returns a read-only cached desired Service for gw when
// gw.Generation > 0, avoiding redundant Spec JSON hashing on route-only
// reconciles. Callers MUST DeepCopy before mutating or applying.
func (c *GatewayStateCache) desiredService(
	gw *v1.SSHGateway,
	build func() *corev1.Service,
) *corev1.Service {
	if c == nil || gw.Generation == 0 {
		return build()
	}
	key := desiredSpecCacheKey{uid: gw.UID, generation: gw.Generation}
	st := c.getOrCreateGateway(gw.Name)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cachedSvc != nil && st.svcKey == key {
		return st.cachedSvc
	}
	obj := build()
	st.svcKey = key
	st.cachedSvc = obj
	return obj
}

func (c *GatewayStateCache) desiredMetricsService(
	gw *v1.SSHGateway,
	build func() *corev1.Service,
) *corev1.Service {
	if c == nil || gw.Generation == 0 {
		return build()
	}
	key := desiredSpecCacheKey{uid: gw.UID, generation: gw.Generation}
	st := c.getOrCreateGateway(gw.Name)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cachedMetricsSvc != nil && st.metricsSvcKey == key {
		return st.cachedMetricsSvc
	}
	obj := build()
	st.metricsSvcKey = key
	st.cachedMetricsSvc = obj
	return obj
}

func (c *GatewayStateCache) desiredPDB(
	gw *v1.SSHGateway,
	build func() *policyv1.PodDisruptionBudget,
) *policyv1.PodDisruptionBudget {
	if c == nil || gw.Generation == 0 {
		return build()
	}
	key := desiredSpecCacheKey{uid: gw.UID, generation: gw.Generation}
	st := c.getOrCreateGateway(gw.Name)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cachedPDB != nil && st.pdbKey == key {
		return st.cachedPDB
	}
	obj := build()
	st.pdbKey = key
	st.cachedPDB = obj
	return obj
}

func (c *GatewayStateCache) desiredDeployment(
	gw *v1.SSHGateway,
	image, hostKeySecret, hostKeyHash, extraHostKeyDataKey, snapshotURL, snapshotVerifyPubKey string,
	build func() *appsv1.Deployment,
) *appsv1.Deployment {
	if c == nil || gw.Generation == 0 {
		return build()
	}
	key := desiredDeployCacheKey{
		uid:                  gw.UID,
		generation:           gw.Generation,
		image:                image,
		hostKeySecret:        hostKeySecret,
		hostKeyHash:          hostKeyHash,
		extraHostKeyDataKey:  extraHostKeyDataKey,
		snapshotURL:          snapshotURL,
		snapshotVerifyPubKey: snapshotVerifyPubKey,
	}
	st := c.getOrCreateGateway(gw.Name)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cachedDeploy != nil && st.deployKey == key {
		return st.cachedDeploy
	}
	obj := build()
	st.deployKey = key
	st.cachedDeploy = obj
	return obj
}

func (c *GatewayStateCache) desiredNetworkPolicy(
	gw *v1.SSHGateway,
	backendNamespaces []string,
	snapshotURL string,
	build func() *networkingv1.NetworkPolicy,
) *networkingv1.NetworkPolicy {
	if c == nil || gw.Generation == 0 {
		return build()
	}
	key := desiredNetPolCacheKey{
		uid:          gw.UID,
		generation:   gw.Generation,
		backendNSKey: strings.Join(backendNamespaces, "\x00"),
		snapshotURL:  snapshotURL,
	}
	st := c.getOrCreateGateway(gw.Name)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cachedNetPol != nil && st.netPolKey == key {
		return st.cachedNetPol
	}
	obj := build()
	st.netPolKey = key
	st.cachedNetPol = obj
	return obj
}

// planShardsHinted hash-partitions plan.Routes into compressed SSHGWBIN v1
// shards ("routes-00.dat" .. "routes-31.dat"), re-encoding only buckets whose
// content changed since the previous reconcile and retaining only compact shard
// metadata (zero raw payload bytes) in memory. When hint proves plan.Routes is
// the unmodified output of gwState's incremental Builder, the size estimate is
// read from the Builder's counters and only dirty shards are re-bucketed and
// re-encoded via DeltaBuilder.
func (c *GatewayStateCache) planShardsHinted(
	gwName string,
	plan sshgateway.Plan,
	hint shardPlanHint,
	maxShardBytes int,
) ([]plannedShard, error) {
	if maxShardBytes <= 0 {
		maxShardBytes = sshgateway.DefaultMaxShardBytes
	}
	if c == nil {
		return planShardsUncached(plan, maxShardBytes)
	}

	gwState := c.getOrCreateGateway(gwName)
	gwState.mu.Lock()
	defer gwState.mu.Unlock()

	hasher := sha256.New()
	opts := sshgateway.ShardOptions{
		GatewayAllowedCIDRs: plan.GatewayAllowedCIDRs,
		GatewayDeniedCIDRs:  plan.GatewayDeniedCIDRs,
		GatewayRateLimit:    plan.GatewayRateLimit,
	}
	entries := plan.Routes
	// Until proven otherwise, the cached shards describe no Builder revision.
	prevBuilder, prevRev, prevOptsDigest := gwState.shardsBuilder, gwState.shardsRev, gwState.shardsOptsDigest
	gwState.shardsBuilder, gwState.shardsRev = nil, 0
	if len(entries) == 0 {
		gwState.deltaGen++
		return planEmptyShardCached(gwState, opts, maxShardBytes, hasher, gwState.deltaGen)
	}

	incremental := hint.valid(gwState, entries)
	dirty := sshgateway.AllShardsChanged
	var totalEst int
	var optsDigest [sha256.Size]byte
	if incremental {
		totalEst = hint.builder.EstimateRouteEntriesBytes(opts)
		optsDigest = hashShardOptions(hasher, opts)
		if prevBuilder == hint.builder {
			dirty = hint.builder.ChangedShardMaskSince(prevRev)
		}
		if optsDigest != prevOptsDigest {
			dirty |= 1 // Gateway options are only serialized into shard 0.
		}
	} else {
		totalEst = sshgateway.EstimateRouteEntriesBytes(entries, opts)
	}
	shardCount := chooseInitialShardCount(gwState.shardCount, totalEst, maxShardBytes)

	for {
		gen := gwState.deltaGen + 1
		nextCached, out, overflow, err := planPartitionedShards(
			entries, opts, shardCount, maxShardBytes, gwState.shardCount, gwState.shards, hasher, dirty, gen,
		)
		if err != nil {
			return nil, err
		}
		if !overflow {
			gwState.deltaGen = gen
			gwState.shardCount = shardCount
			gwState.shards = nextCached
			if incremental {
				gwState.shardsBuilder = hint.builder
				gwState.shardsRev = hint.rev
				gwState.shardsOptsDigest = optsDigest
			}
			return out, nil
		}
		if shardCount >= sshgateway.MaxConfigShards {
			return nil, fmt.Errorf(
				"%w: route config exceeds %d-byte shard limit at maximum %d shards",
				sshgateway.ErrConfigTooLarge, maxShardBytes, sshgateway.MaxConfigShards,
			)
		}
		shardCount *= 2
	}
}

func planShardsUncached(plan sshgateway.Plan, maxShardBytes int) ([]plannedShard, error) {
	if maxShardBytes <= 0 {
		maxShardBytes = sshgateway.DefaultMaxShardBytes
	}
	opts := sshgateway.ShardOptions{
		GatewayAllowedCIDRs: plan.GatewayAllowedCIDRs,
		GatewayDeniedCIDRs:  plan.GatewayDeniedCIDRs,
		GatewayRateLimit:    plan.GatewayRateLimit,
	}
	totalEst := sshgateway.EstimateRouteEntriesBytes(plan.Routes, opts)
	shardCount := chooseInitialShardCount(0, totalEst, maxShardBytes)
	for {
		db := sshgateway.NewDeltaBuilder(shardCount)
		db.SetGatewayPolicy(sshgateway.AccessPolicy{
			AllowedCIDRs: opts.GatewayAllowedCIDRs,
			DeniedCIDRs:  opts.GatewayDeniedCIDRs,
		}, opts.GatewayRateLimit)
		counts := make([]int, shardCount)
		for i := range plan.Routes {
			idx, _ := db.UpsertRoute(plan.Routes[i])
			counts[idx]++
		}
		out := make([]plannedShard, shardCount)
		overflow := false
		for i := range shardCount {
			data, err := db.EncodeShardEnvelope(i, 1)
			if err != nil {
				return nil, err
			}
			if len(data) > maxShardBytes {
				overflow = true
				break
			}
			fileName := sshgateway.RouteShardFileName(i)
			out[i] = plannedShard{
				Index:      i,
				FileName:   fileName,
				ConfigHash: hashSingleConfigMapEntry(fileName, data),
				DataDigest: configMapDataDigestBytes(data),
				SizeBytes:  len(data),
				RouteCount: counts[i],
				Data:       data,
				shardCount: shardCount,
				gen:        1,
			}
		}
		if !overflow {
			return out, nil
		}
		if shardCount >= sshgateway.MaxConfigShards {
			return nil, fmt.Errorf(
				"%w: route config exceeds %d-byte shard limit at maximum %d shards",
				sshgateway.ErrConfigTooLarge, maxShardBytes, sshgateway.MaxConfigShards,
			)
		}
		shardCount *= 2
	}
}

func planEmptyShardCached(
	gwState *gatewayCachedState,
	opts sshgateway.ShardOptions,
	maxShardBytes int,
	hasher hash.Hash,
	gen uint64,
) ([]plannedShard, error) {
	fileName := sshgateway.RouteShardFileName(0)
	dig := hashShard(hasher, 0, 1, opts, nil)
	if gwState.shardCount == 1 && len(gwState.shards) == 1 &&
		gwState.shards[0].inputHash == dig && gwState.shards[0].sizeBytes <= maxShardBytes {
		prev := gwState.shards[0]
		return []plannedShard{{
			Index:      0,
			FileName:   fileName,
			ConfigHash: prev.configHash,
			DataDigest: prev.dataDigest,
			SizeBytes:  prev.sizeBytes,
			RouteCount: 0,
			shardCount: 1,
			gen:        prev.gen,
			opts:       opts,
		}}, nil
	}
	data, err := encodeBinaryShardEnvelope(0, 1, gen, opts, nil)
	if err != nil {
		return nil, err
	}
	if len(data) > maxShardBytes {
		return nil, fmt.Errorf("%w: empty shard (%d bytes) exceeds %d-byte limit",
			sshgateway.ErrConfigTooLarge, len(data), maxShardBytes)
	}
	meta := cachedShard{
		inputHash:  dig,
		configHash: hashSingleConfigMapEntry(fileName, data),
		dataDigest: configMapDataDigestBytes(data),
		sizeBytes:  len(data),
		routeCount: 0,
		gen:        gen,
	}
	gwState.shardCount = 1
	gwState.shards = []cachedShard{meta}
	return []plannedShard{{
		Index:      0,
		FileName:   fileName,
		ConfigHash: meta.configHash,
		DataDigest: meta.dataDigest,
		SizeBytes:  meta.sizeBytes,
		RouteCount: 0,
		Data:       data,
		shardCount: 1,
		gen:        gen,
		opts:       opts,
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

// valid reports whether h proves entries is the unmodified Routes of the
// latest Commit of gwState's current Builder. Callers must hold gwState.mu.
func (h shardPlanHint) valid(gwState *gatewayCachedState, entries []sshgateway.RouteEntry) bool {
	if h.builder == nil || h.rev == 0 || h.builder != gwState.builder || h.builder.Rev() != h.rev {
		return false
	}
	cur := h.builder.Routes()
	return len(cur) == len(entries) && len(cur) > 0 && &cur[0] == &entries[0]
}

// shardDirtyMask folds a ShardIndexForKey(key, MaxConfigShards) bitmask onto
// shardCount shards (shardCount divides MaxConfigShards).
func shardDirtyMask(changed uint32, shardCount int) uint32 {
	if changed == sshgateway.AllShardsChanged {
		return changed
	}
	var out uint32
	for j := range sshgateway.MaxConfigShards {
		if changed&(1<<j) != 0 {
			out |= 1 << (j % shardCount)
		}
	}
	return out
}

func shardBucket(entries []sshgateway.RouteEntry, index, shardCount int) []sshgateway.RouteEntry {
	var out []sshgateway.RouteEntry
	for i := range entries {
		if sshgateway.ShardIndexForKey(sshgateway.ShardKey(entries[i]), shardCount) == index {
			out = append(out, entries[i])
		}
	}
	return out
}

// planPartitionedShards plans shardCount shards. Shards outside changed (a
// MaxConfigShards-wide dirty mask) whose previous metadata is reusable are
// returned without bucketing or hashing; all others are hashed and, when
// their input hash changed, re-marshaled.
func planPartitionedShards(
	entries []sshgateway.RouteEntry,
	opts sshgateway.ShardOptions,
	shardCount, maxShardBytes, prevCount int,
	prevShards []cachedShard,
	hasher hash.Hash,
	changed uint32,
	gen uint64,
) ([]cachedShard, []plannedShard, bool, error) {
	reusePrev := prevCount == shardCount && len(prevShards) == shardCount
	need := sshgateway.AllShardsChanged
	if reusePrev {
		need = shardDirtyMask(changed, shardCount)
		for i := range shardCount {
			if prevShards[i].sizeBytes > maxShardBytes {
				need |= 1 << i
			}
		}
	}

	buckets := make([][]sshgateway.RouteEntry, shardCount)
	perBucketCap := max(len(entries)/shardCount+4, 4)
	for i := range buckets {
		if need&(1<<i) != 0 {
			buckets[i] = make([]sshgateway.RouteEntry, 0, perBucketCap)
		}
	}
	for i := range entries {
		idx := sshgateway.ShardIndexForKey(sshgateway.ShardKey(entries[i]), shardCount)
		if need&(1<<idx) != 0 {
			buckets[idx] = append(buckets[idx], entries[i])
		}
	}

	nextCached := make([]cachedShard, shardCount)
	out := make([]plannedShard, shardCount)

	for i := range shardCount {
		var shardOpts sshgateway.ShardOptions
		if i == 0 {
			shardOpts = opts
		}
		fileName := sshgateway.RouteShardFileName(i)
		if need&(1<<i) == 0 {
			prev := prevShards[i]
			nextCached[i] = prev
			out[i] = plannedShard{
				Index:      i,
				FileName:   fileName,
				ConfigHash: prev.configHash,
				DataDigest: prev.dataDigest,
				SizeBytes:  prev.sizeBytes,
				RouteCount: prev.routeCount,
				shardCount: shardCount,
				gen:        prev.gen,
				opts:       shardOpts,
				allEntries: entries,
			}
			continue
		}
		dig := hashShard(hasher, i, shardCount, shardOpts, buckets[i])
		if reusePrev && prevShards[i].inputHash == dig && prevShards[i].sizeBytes <= maxShardBytes {
			prev := prevShards[i]
			nextCached[i] = prev
			out[i] = plannedShard{
				Index:      i,
				FileName:   fileName,
				ConfigHash: prev.configHash,
				DataDigest: prev.dataDigest,
				SizeBytes:  prev.sizeBytes,
				RouteCount: prev.routeCount,
				shardCount: shardCount,
				gen:        prev.gen,
				opts:       shardOpts,
				entries:    buckets[i],
			}
			continue
		}
		data, err := encodeBinaryShardEnvelope(i, shardCount, gen, shardOpts, buckets[i])
		if err != nil {
			return nil, nil, false, err
		}
		if len(data) > maxShardBytes {
			return nil, nil, true, nil
		}
		meta := cachedShard{
			inputHash:  dig,
			configHash: hashSingleConfigMapEntry(fileName, data),
			dataDigest: configMapDataDigestBytes(data),
			sizeBytes:  len(data),
			routeCount: len(buckets[i]),
			gen:        gen,
		}
		nextCached[i] = meta
		out[i] = plannedShard{
			Index:      i,
			FileName:   fileName,
			ConfigHash: meta.configHash,
			DataDigest: meta.dataDigest,
			SizeBytes:  meta.sizeBytes,
			RouteCount: meta.routeCount,
			Data:       data,
			shardCount: shardCount,
			gen:        gen,
			opts:       shardOpts,
			entries:    buckets[i],
		}
	}
	return nextCached, out, false, nil
}

// hashSingleConfigMapEntry computes the identical SHA-256 hex digest as
// hashConfigMapData(map[string]string{key: string(val)}) without copying val
// to a string or allocating a map.
func hashSingleConfigMapEntry(key string, val []byte) string {
	h := sha256.New()
	var zero [1]byte
	if len(key) > 0 {
		_, _ = h.Write(unsafe.Slice(unsafe.StringData(key), len(key)))
	}
	_, _ = h.Write(zero[:])
	_, _ = h.Write(val)
	_, _ = h.Write(zero[:])
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:])
}

func hashShard(
	hasher hash.Hash,
	shardIndex, shardCount int,
	opts sshgateway.ShardOptions,
	entries []sshgateway.RouteEntry,
) [sha256.Size]byte {
	var numBuf [8]byte
	hasher.Reset()
	writeHashUint64(hasher, &numBuf, uint64(shardIndex))
	writeHashUint64(hasher, &numBuf, uint64(shardCount))
	writeHashShardOptions(hasher, &numBuf, opts)
	writeHashUint64(hasher, &numBuf, uint64(len(entries)))
	for i := range entries {
		e := &entries[i]
		writeHashStringSlice(hasher, &numBuf, e.Usernames)
		writeHashString(hasher, &numBuf, e.Backend)
		writeHashString(hasher, &numBuf, e.BackendUser)
		writeHashUint64(hasher, &numBuf, uint64(e.ExpiresAtUnix))
		if e.ResolvedClusterIP {
			writeHashUint64(hasher, &numBuf, 1)
		} else {
			writeHashUint64(hasher, &numBuf, 0)
		}
		if e.RequireHardwareKey {
			writeHashUint64(hasher, &numBuf, 1)
		} else {
			writeHashUint64(hasher, &numBuf, 0)
		}
		writeHashUint64(hasher, &numBuf, uint64(e.Forwarding.Bits()))
		writeHashString(hasher, &numBuf, e.WakeTarget)
		writeHashStringSlice(hasher, &numBuf, e.WireKeysB64)
		writeHashString(hasher, &numBuf, e.HostKeyLine)
		writeHashStringSlice(hasher, &numBuf, e.AllowedCIDRs)
		writeHashStringSlice(hasher, &numBuf, e.DeniedCIDRs)
		writeHashUint64(hasher, &numBuf, uint64(len(e.AccessPolicies)))
		for j := range e.AccessPolicies {
			p := &e.AccessPolicies[j]
			if p.AllowListMode {
				writeHashUint64(hasher, &numBuf, 1)
			} else {
				writeHashUint64(hasher, &numBuf, 0)
			}
			writeHashStringSlice(hasher, &numBuf, p.AllowedCIDRs)
			writeHashStringSlice(hasher, &numBuf, p.DeniedCIDRs)
		}
	}
	var out [sha256.Size]byte
	hasher.Sum(out[:0])
	return out
}

// hashShardOptions digests the gateway options serialized into shard 0.
func hashShardOptions(hasher hash.Hash, opts sshgateway.ShardOptions) [sha256.Size]byte {
	var numBuf [8]byte
	hasher.Reset()
	writeHashShardOptions(hasher, &numBuf, opts)
	var out [sha256.Size]byte
	hasher.Sum(out[:0])
	return out
}

func writeHashShardOptions(hasher hash.Hash, numBuf *[8]byte, opts sshgateway.ShardOptions) {
	writeHashStringSlice(hasher, numBuf, opts.GatewayAllowedCIDRs)
	writeHashStringSlice(hasher, numBuf, opts.GatewayDeniedCIDRs)
	if opts.GatewayRateLimit != nil && opts.GatewayRateLimit.MaxConnections > 0 {
		writeHashUint64(hasher, numBuf, 1)
		writeHashUint64(hasher, numBuf, uint64(opts.GatewayRateLimit.MaxConnections))
		writeHashUint64(hasher, numBuf, uint64(opts.GatewayRateLimit.WindowSeconds))
		writeHashUint64(hasher, numBuf, uint64(opts.GatewayRateLimit.MaxTrackedIPs))
		writeHashStringSlice(hasher, numBuf, opts.GatewayRateLimit.IgnoreCIDRs)
	} else {
		writeHashUint64(hasher, numBuf, 0)
	}
}

func writeHashUint64(hasher hash.Hash, buf *[8]byte, v uint64) {
	binary.LittleEndian.PutUint64(buf[:], v)
	_, _ = hasher.Write(buf[:])
}

func writeHashString(hasher hash.Hash, buf *[8]byte, s string) {
	writeHashUint64(hasher, buf, uint64(len(s)))
	if len(s) > 0 {
		_, _ = hasher.Write(unsafe.Slice(unsafe.StringData(s), len(s)))
	}
}

func writeHashStringSlice(hasher hash.Hash, buf *[8]byte, items []string) {
	writeHashUint64(hasher, buf, uint64(len(items)))
	for _, s := range items {
		writeHashString(hasher, buf, s)
	}
}

func routeCacheable(route *v1.SSHRoute) bool {
	return route.Generation > 0 || route.ResourceVersion != ""
}

func routeAutoWakeEnabled(route *v1.SSHRoute) bool {
	if route == nil || len(route.Annotations) == 0 {
		return false
	}
	return route.Annotations[naming.AnnotationDevboxAutoWake] == "true" ||
		route.Annotations[naming.AnnotationAutoWake] == "true"
}

func routeCacheEntryMatches(entry *cachedRouteEntry, route *v1.SSHRoute) bool {
	if entry.routeUID != route.UID || entry.autoWake != routeAutoWakeEnabled(route) {
		return false
	}
	if route.Generation > 0 {
		return entry.routeGeneration == route.Generation
	}
	return entry.routeGeneration == 0 && entry.routeRV != "" && entry.routeRV == route.ResourceVersion
}

func isNamespaceWatched(gatewayNamespace, watchNamespace, ns string) bool {
	return watchNamespace == "" || ns == watchNamespace || ns == gatewayNamespace
}

func gatewayPlanSignature(
	gatewayNamespace string,
	listener v1.SSHListener,
	maxUsernamesPerNS int,
	requireHardwareKey bool,
	forwarding sshgateway.ForwardingPolicy,
) string {
	return listenerSignature(gatewayNamespace, listener) +
		"|" + strconv.Itoa(maxUsernamesPerNS) +
		"|" + strconv.FormatBool(requireHardwareKey) +
		"|" + strconv.Itoa(int(forwarding.Bits()))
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
	changedMask uint8,
	grantCache map[string][]v1.SSHReferenceGrant,
	policyCache map[string][]v1.SSHAccessPolicy,
) (bool, error) {
	if changedMask == 0 || len(deps) == 0 {
		return true, nil
	}
	for i := range deps {
		dep := deps[i]
		if changedMask&(1<<dep.kind) == 0 {
			continue
		}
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
		clusterIP:    d.scratchSvc.Spec.ClusterIP,
		externalName: d.scratchSvc.Spec.Type == corev1.ServiceTypeExternalName,
		noSelector:   len(d.scratchSvc.Spec.Selector) == 0,
		protected:    isProtectedBackendService(&d.scratchSvc),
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
		entries = append(entries, formatNamespaceObjectVersion(
			g.Name, g.UID, g.ResourceVersion, !g.DeletionTimestamp.IsZero(),
		))
	}
	return hashNamespaceObjectVersions(entries)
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
		var ver string
		switch {
		case p.Generation > 0:
			// Key on Generation when available so status-only patches by
			// SSHAccessPolicyReconciler never bust the gateway route cache.
			ver = "g:" + strconv.FormatInt(p.Generation, 10)
		case p.ResourceVersion != "":
			ver = "r:" + p.ResourceVersion
		default:
			return depState{}
		}
		entries = append(entries, formatNamespaceObjectVersion(
			p.Name, p.UID, ver, !p.DeletionTimestamp.IsZero(),
		))
	}
	return hashNamespaceObjectVersions(entries)
}

func formatNamespaceObjectVersion(name string, uid types.UID, ver string, deleting bool) string {
	del := "0"
	if deleting {
		del = "1"
	}
	return name + "\x00" + string(uid) + "\x00" + ver + "\x00" + del
}

func hashNamespaceObjectVersions(entries []string) depState {
	slices.Sort(entries)
	h := sha256.New()
	var nl [1]byte
	nl[0] = '\n'
	for _, e := range entries {
		if len(e) > 0 {
			_, _ = h.Write(unsafe.Slice(unsafe.StringData(e), len(e)))
		}
		_, _ = h.Write(nl[:])
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return depState{rv: hex.EncodeToString(sum[:])}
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
