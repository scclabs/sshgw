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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unsafe"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	lastAppliedAnnotation  = "kubectl.kubernetes.io/last-applied-configuration"
	sshgwNamePrefix        = "sshgw-"
	pemBeginMarker         = "BEGIN "
	privateKeyPEMMarker    = "PRIVATE KEY"
	maxCachedAuthKeysBytes = 256 * 1024
	// invalidCachedAuthKeysSentinel replaces oversized or private-key values on
	// explicitly labeled authorizedKeysFrom ConfigMaps/Secrets so routes report
	// InvalidAuthorizedKeys rather than AuthorizedKeysSourceNotFound without
	// caching private key material or oversized blobs in controller memory.
	invalidCachedAuthKeysSentinel = "invalid-authorized-keys-exceeds-limit-or-private-key"
	// invalidCachedHostKeySentinel replaces oversized or corrupt host-key values
	// on non-gateway *-hostkey Secrets so routes fail closed with HostKeyNotFound
	// without caching private keys or oversized blobs in informer memory.
	invalidCachedHostKeySentinel = "invalid-host-key"
	configMapDigestPrefix        = "sha256:"
	configMapDigestLen           = len(configMapDigestPrefix) + 64
	boolTrueString               = "true"
)

var (
	pemBeginBytes      = []byte(pemBeginMarker)
	privateKeyPEMBytes = []byte(privateKeyPEMMarker)

	sshPublicKeyTokenStrings = [...]string{
		"ssh-ed25519 ",
		"ssh-ed25519\t",
		"ssh-rsa ",
		"ssh-rsa\t",
		"ecdsa-sha2-",
		"sk-ssh-",
		"sk-ecdsa-",
	}

	sshPublicKeyTokenBytes = func() [][]byte {
		out := make([][]byte, len(sshPublicKeyTokenStrings))
		for i, s := range sshPublicKeyTokenStrings {
			out[i] = []byte(s)
		}
		return out
	}()
)

// configMapDataDigest returns "sha256:<64-char-lowercase-hex>" for raw without
// copying raw into a temporary byte slice.
func configMapDataDigest(raw string) string {
	if len(raw) == 0 {
		return configMapDataDigestBytes(nil)
	}
	return configMapDataDigestBytes(unsafe.Slice(unsafe.StringData(raw), len(raw)))
}

// configMapDataDigestBytes returns "sha256:<64-char-lowercase-hex>" for raw.
func configMapDataDigestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	var buf [configMapDigestLen]byte
	copy(buf[:len(configMapDigestPrefix)], configMapDigestPrefix)
	hex.Encode(buf[len(configMapDigestPrefix):], sum[:])
	return string(buf[:])
}

func isConfigMapDataDigest(v string) bool {
	if len(v) != configMapDigestLen || !strings.HasPrefix(v, configMapDigestPrefix) {
		return false
	}
	for i := len(configMapDigestPrefix); i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// configMapDataMatchesDigest compares a ConfigMap data entry (either a cached
// "sha256:<hex>" digest or an uncached raw payload) against a precomputed
// "sha256:<hex>" digest without allocating or materializing desired bytes.
func configMapDataMatchesDigest(existingVal, desiredDigest string) bool {
	if isConfigMapDataDigest(existingVal) {
		return existingVal == desiredDigest
	}
	return configMapDataDigest(existingVal) == desiredDigest
}

// configMapDataMatches compares a ConfigMap data entry from cache (which may
// have been hashed to "sha256:<hex>" by transformConfigMap) or an uncached/fake
// client (raw payload) against desiredRaw.
func configMapDataMatches(existingVal, desiredRaw string) bool {
	if existingVal == desiredRaw {
		return true
	}
	if isConfigMapDataDigest(existingVal) {
		return existingVal == configMapDataDigest(desiredRaw)
	}
	return false
}

func cacheNamespaceSet(namespaces ...string) map[string]cache.Config {
	var set map[string]cache.Config
	for _, ns := range namespaces {
		if ns == "" {
			continue
		}
		if set == nil {
			set = make(map[string]cache.Config, len(namespaces))
		}
		set[ns] = cache.Config{}
	}
	return set
}

// CacheOptions builds a memory-minimal informer cache configuration.
// It scopes Deployment, PodDisruptionBudget, and NetworkPolicy watches to
// gatewayNamespace, hashes gateway ConfigMap shard payloads in-transform to
// 71-byte SHA-256 digests, filters Secrets server-side to Opaque, strips
// ManagedFields and large annotations, and enables UnsafeDisableDeepCopy on
// cached read-only objects. When watchNamespace is non-empty, all namespaced
// watches are scoped to watchNamespace (plus gatewayNamespace) and
// cluster-scoped Namespace/SSHGatewayClass watches are omitted.
func CacheOptions(gatewayNamespace, watchNamespace string) cache.Options {
	gwNS := cacheNamespaceSet(gatewayNamespace)
	var watchNS map[string]cache.Config
	if watchNamespace != "" {
		watchNS = cacheNamespaceSet(watchNamespace, gatewayNamespace)
	}

	byObject := map[client.Object]cache.ByObject{
		&appsv1.Deployment{}: {
			Namespaces:            gwNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
		&policyv1.PodDisruptionBudget{}: {
			Namespaces:            gwNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
		&networkingv1.NetworkPolicy{}: {
			Namespaces:            gwNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
		&corev1.ConfigMap{}: {
			Namespaces:            watchNS,
			Transform:             transformConfigMap(gatewayNamespace),
			UnsafeDisableDeepCopy: new(true),
		},
		&corev1.Service{}: {
			Namespaces:            watchNS,
			Transform:             transformService(gatewayNamespace),
			UnsafeDisableDeepCopy: new(true),
		},
		&corev1.Secret{}: {
			Namespaces:            watchNS,
			Field:                 fields.OneTermEqualSelector("type", string(corev1.SecretTypeOpaque)),
			Transform:             transformSecret(gatewayNamespace),
			UnsafeDisableDeepCopy: new(true),
		},
		&v1.SSHRoute{}: {
			Namespaces:            watchNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
		&v1.SSHGateway{}: {
			Namespaces:            watchNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
		&v1.SSHReferenceGrant{}: {
			Namespaces:            watchNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
		&v1.SSHAccessPolicy{}: {
			Namespaces:            watchNS,
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		},
	}

	if watchNamespace == "" {
		byObject[&corev1.Namespace{}] = cache.ByObject{
			Transform:             transformNamespace,
			UnsafeDisableDeepCopy: new(true),
		}
		byObject[&v1.SSHGatewayClass{}] = cache.ByObject{
			Transform:             stripCommonMeta,
			UnsafeDisableDeepCopy: new(true),
		}
	}

	return cache.Options{
		DefaultTransform: stripCommonMeta,
		ByObject:         byObject,
	}
}

func stripMeta(obj metav1.Object, dropAllAnnotations bool) {
	obj.SetManagedFields(nil)
	if dropAllAnnotations {
		obj.SetAnnotations(nil)
		return
	}
	ann := obj.GetAnnotations()
	if len(ann) == 0 {
		return
	}
	if _, ok := ann[lastAppliedAnnotation]; ok {
		delete(ann, lastAppliedAnnotation)
		if len(ann) == 0 {
			obj.SetAnnotations(nil)
		}
	}
}

func stripCommonMeta(obj any) (any, error) {
	if m, ok := obj.(metav1.Object); ok {
		stripMeta(m, false)
	}
	return obj, nil
}

func transformNamespace(obj any) (any, error) {
	ns, ok := obj.(*corev1.Namespace)
	if !ok {
		return obj, nil
	}
	stripMeta(ns, true)
	ns.Finalizers = nil
	ns.Spec = corev1.NamespaceSpec{}
	ns.Status = corev1.NamespaceStatus{}
	return ns, nil
}

func transformConfigMap(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok {
			return obj, nil
		}
		cm.BinaryData = nil
		inGWNS := gatewayNamespace != "" && cm.Namespace == gatewayNamespace
		isGWCM := inGWNS &&
			strings.HasPrefix(cm.Name, sshgwNamePrefix) &&
			cm.Labels[naming.LabelManagedBy] == naming.ManagedBy &&
			cm.Labels[naming.LabelSSHGateway] != ""
		stripMeta(cm, !isGWCM)
		if isGWCM {
			if len(cm.Data) > 0 {
				hashed := make(map[string]string, len(cm.Data))
				for k, v := range cm.Data {
					if isConfigMapDataDigest(v) {
						hashed[k] = v
					} else {
						hashed[k] = configMapDataDigest(v)
					}
				}
				cm.Data = hashed
			}
			return cm, nil
		}
		cm.Finalizers = nil
		labeled := hasAuthorizedKeysLabel(cm.Labels)
		if !inGWNS {
			cm.OwnerReferences = nil
			cm.Labels = keepAuthorizedKeysLabel(cm.Labels, labeled)
		}
		cm.Data = filterConfigMapKeys(cm.Data, labeled)
		return cm, nil
	}
}

func transformService(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		svc, ok := obj.(*corev1.Service)
		if !ok {
			return obj, nil
		}
		inGWNS := gatewayNamespace != "" && svc.Namespace == gatewayNamespace
		stripMeta(svc, !inGWNS)
		svc.Finalizers = nil
		if inGWNS {
			svc.Spec = corev1.ServiceSpec{
				Type:                     svc.Spec.Type,
				ClusterIP:                svc.Spec.ClusterIP,
				Selector:                 svc.Spec.Selector,
				ExternalTrafficPolicy:    svc.Spec.ExternalTrafficPolicy,
				Ports:                    svc.Spec.Ports,
				LoadBalancerSourceRanges: svc.Spec.LoadBalancerSourceRanges,
				LoadBalancerClass:        svc.Spec.LoadBalancerClass,
				LoadBalancerIP:           svc.Spec.LoadBalancerIP,
				IPFamilyPolicy:           svc.Spec.IPFamilyPolicy,
				IPFamilies:               svc.Spec.IPFamilies,
			}
			svc.Status = corev1.ServiceStatus{
				LoadBalancer: svc.Status.LoadBalancer,
			}
		} else {
			svc.Labels = nil
			svc.OwnerReferences = nil
			svc.Spec = corev1.ServiceSpec{
				Type: svc.Spec.Type,
			}
			svc.Status = corev1.ServiceStatus{}
		}
		return svc, nil
	}
}

func transformSecret(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		sec, ok := obj.(*corev1.Secret)
		if !ok {
			return obj, nil
		}
		sec.StringData = nil
		inGWNS := gatewayNamespace != "" && sec.Namespace == gatewayNamespace
		if inGWNS {
			// Preserve Finalizers, Annotations (minus last-applied), and all Data keys
			// on Secrets in the gateway namespace (sshgw-identity, hostkeys, extra hostkeys).
			stripMeta(sec, false)
			return sec, nil
		}
		stripMeta(sec, true)
		sec.Finalizers = nil
		sec.OwnerReferences = nil
		isHostKey := strings.HasSuffix(sec.Name, hostKeySecretSuffix)
		labeled := hasAuthorizedKeysLabel(sec.Labels)
		sec.Labels = keepAuthorizedKeysLabel(sec.Labels, labeled)
		sec.Data = filterSecretKeys(sec.Data, isHostKey, labeled)
		return sec, nil
	}
}

func keepAuthorizedKeysLabel(lbls map[string]string, labeled bool) map[string]string {
	if !labeled {
		return nil
	}
	if len(lbls) == 1 {
		return lbls
	}
	return map[string]string{naming.LabelAuthorizedKeys: boolTrueString}
}

func hasAuthorizedKeysLabel(lbls map[string]string) bool {
	return lbls[naming.LabelAuthorizedKeys] == boolTrueString
}

func filterConfigMapKeys(data map[string]string, labeled bool) map[string]string {
	if len(data) == 0 {
		return nil
	}
	var keep map[string]string
	for k, v := range data {
		if len(v) > maxCachedAuthKeysBytes || hasPrivateKeyPEMString(v) {
			if labeled || k == sshgateway.DefaultAuthorizedKeysDataKey {
				if keep == nil {
					keep = make(map[string]string, 2)
				}
				keep[k] = invalidCachedAuthKeysSentinel
			}
			continue
		}
		if labeled || k == sshgateway.DefaultAuthorizedKeysDataKey || hasSSHPublicKeyToken(v) {
			if keep == nil {
				keep = make(map[string]string, 2)
			}
			keep[k] = v
		}
	}
	return keep
}

func filterSecretKeys(data map[string][]byte, isHostKey, labeled bool) map[string][]byte {
	if len(data) == 0 {
		return nil
	}
	var keep map[string][]byte
	for k, v := range data {
		if isHostKey && k == sshgateway.SSHHostKeyKey {
			if keep == nil {
				keep = make(map[string][]byte, 2)
			}
			keep[k] = compactCachedHostKey(v)
			continue
		}
		if len(v) > maxCachedAuthKeysBytes || hasPrivateKeyPEMBytes(v) {
			if labeled {
				if keep == nil {
					keep = make(map[string][]byte, 2)
				}
				keep[k] = []byte(invalidCachedAuthKeysSentinel)
			}
			continue
		}
		if labeled || k == sshgateway.DefaultAuthorizedKeysDataKey || hasSSHPublicKeyTokenBytes(v) {
			if keep == nil {
				keep = make(map[string][]byte, 2)
			}
			keep[k] = v
		}
	}
	return keep
}

// compactCachedHostKey bounds memory retained for backend <service>-hostkey
// Secrets and strips private key material by extracting only the canonical
// OpenSSH public key line (~70 bytes) when a PEM private key is stored.
func compactCachedHostKey(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > sshgateway.MaxPrivateKeyPEMBytes {
		return []byte(invalidCachedHostKeySentinel)
	}
	if hasPrivateKeyPEMBytes(raw) {
		pub, err := sshgateway.PublicKeyOf(raw)
		if err != nil {
			return []byte(invalidCachedHostKeySentinel)
		}
		return []byte(sshgateway.AuthorizedKeyLine(pub))
	}
	if len(raw) > sshgateway.MaxAuthorizedKeyLineBytes {
		return []byte(invalidCachedHostKeySentinel)
	}
	return raw
}

func hasPrivateKeyPEMString(s string) bool {
	return strings.Contains(s, pemBeginMarker) && strings.Contains(s, privateKeyPEMMarker)
}

func hasPrivateKeyPEMBytes(b []byte) bool {
	return bytes.Contains(b, pemBeginBytes) && bytes.Contains(b, privateKeyPEMBytes)
}

func hasSSHPublicKeyToken(s string) bool {
	for _, tok := range sshPublicKeyTokenStrings {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

func hasSSHPublicKeyTokenBytes(b []byte) bool {
	for _, tok := range sshPublicKeyTokenBytes {
		if bytes.Contains(b, tok) {
			return true
		}
	}
	return false
}
