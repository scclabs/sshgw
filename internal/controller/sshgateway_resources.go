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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

// sshPortName names the SSH port of sshd and of the sshpiper Service.
const sshPortName = "ssh"

// sshPort is the port of the sshd behind a backend Service when the backend
// names none.
const sshPort = 22

// metricsPortName names the Prometheus metrics port exposed internally.
const metricsPortName = "metrics"

// sshpiper plugin binaries shipped in the "full" image (kept off PATH).
const (
	sshpiperLuaPluginPath       = "/sshpiperd/plugins/lua"
	sshpiperMetricsPluginPath   = "/sshpiperd/plugins/metrics"
	sshpiperFailToBanPluginPath = "/sshpiperd/plugins/failtoban"
)

const (
	// sshpiperServerKeyDir is where the gateway's host keys are mounted.
	sshpiperServerKeyDir = "/etc/sshpiper"
	// sshpiperExtraHostKeyFile is the projected filename of an extra host key.
	sshpiperExtraHostKeyFile = "ssh_host_extra_key"
	sshHostECDSAKey          = "ssh_host_ecdsa_key"
	sshHostRSAKey            = "ssh_host_rsa_key"
	// sshpiperConfigDir is where the Lua router script and sharded route tables are mounted.
	sshpiperConfigDir = "/etc/sshgateway/config"
	// sshpiperIdentityDir is where the platform identity key is mounted. The
	// gateway logs in to backends with it.
	sshpiperIdentityDir = "/etc/sshgateway/identity"
	// sshpiperTmpDir is a small memory-backed scratch directory for read-only rootfs.
	sshpiperTmpDir = "/tmp"
	// sshpiperRecordingsDir is where optional audit screen recordings are stored.
	sshpiperRecordingsDir = "/var/log/sshpiper/recordings"
	// sshpiperUID runs sshpiper without root. The mounted files are
	// group-readable through the fsGroup, so this user can read them.
	sshpiperUID int64 = 65532

	sshpiperServerKeyVolume  = "server-key"
	sshpiperConfigVolume     = "config"
	sshpiperIdentityVolume   = "identity"
	sshpiperTmpVolume        = "tmp"
	sshpiperRecordingsVolume = "recordings"

	// sshpiperIdentityFile is the file of the platform identity key in sshpiperIdentityDir.
	sshpiperIdentityFile = sshgateway.SSHIdentityPrivateKeyKey

	defaultSSHListenerPort               int32 = 2222
	defaultMetricsPort                   int32 = 9000
	defaultFailToBanMaxFailures          int32 = 5
	defaultFailToBanDuration                   = 60 * time.Minute
	defaultRateLimitMaxConnections       int32 = 20
	maxRateLimitMaxConnections           int32 = 10000
	defaultRateLimitWindow                     = time.Minute
	minRateLimitWindow                         = time.Second
	maxRateLimitWindow                         = time.Hour
	minRateLimitMaxTrackedIPs            int32 = 64
	maxRateLimitMaxTrackedIPs            int32 = 65536
	defaultTerminationGracePeriodSeconds int64 = 300
	minLoginGraceTime                          = time.Second
	maxLoginGraceTime                          = 10 * time.Minute
	maxProxyReadHeaderTimeout                  = 30 * time.Second
	defaultAuditEmptyDirSize                   = "256Mi"
	minNodePort                          int32 = 30000
	maxNodePort                          int32 = 32767
	maxExplicitEgressNamespacePeers            = 64

	ignoreIPFlag               = "--ignore-ip"
	loopbackIPv4CIDR           = "127.0.0.1/32"
	loopbackIPv6CIDR           = "::1/128"
	labelNamespaceMetadataName = "kubernetes.io/metadata.name"
	eventActionReconcile       = "Reconcile"
)

var (
	sshpiperRouterLuaScript = sshgateway.RouterLuaScript(
		sshpiperConfigDir,
		sshpiperIdentityDir+"/"+sshpiperIdentityFile,
	)
	extraHostKeyDataKeys = [...]string{sshHostECDSAKey, sshHostRSAKey, sshgateway.SSHHostKeyKey}
)

type validatedGatewayConfig struct {
	listener            v1.SSHListener
	sourceRanges        []string
	allowedCIDRs        []string
	deniedCIDRs         []string
	rateLimit           *sshgateway.RateLimit
	proxyAllowedAddrs   []string
	failToBanIgnores    []string
	extraHostKeyPub     ssh.PublicKey
	extraHostKeyDataKey string
}

func (r *SSHGatewayReconciler) validateGatewaySpec(
	ctx context.Context,
	gw *v1.SSHGateway,
) (validatedGatewayConfig, string, string, error) {
	if gw.Namespace != r.GatewayNamespace {
		return validatedGatewayConfig{}, v1.SSHReasonNotGatewayNamespace,
			msgGatewayNamespaceOnly, nil
	}
	if !isValidGatewayName(gw.Name) {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid,
			"SSHGateway metadata.name must be a DNS label of at most 49 characters", nil
	}
	if len(gw.Spec.Listeners) == 0 {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid, "the SSHGateway has no listener", nil
	}
	listener := gw.Spec.Listeners[0]
	if listener.Port == 0 {
		listener.Port = defaultSSHListenerPort
	}
	if listener.Port < 1 || listener.Port > 65535 {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid, "listener port must be between 1 and 65535", nil
	}
	if r.WatchNamespace != "" &&
		listener.AllowedRoutes != nil &&
		listener.AllowedRoutes.Namespaces != nil &&
		listener.AllowedRoutes.Namespaces.From == v1.RouteNamespacesSelector {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid,
			"allowedRoutes.namespaces.from=Selector is not supported when --watch-namespace is set", nil
	}
	if _, err := validateAllowedRoutes(listener); err != nil {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid, err.Error(), nil
	}
	if strings.TrimSpace(gw.Spec.ExternalHost) != "" && normalizeExternalHost(gw.Spec.ExternalHost, listener.Port) == "" {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid, "invalid externalHost", nil
	}
	if reason, msg := validateGatewayServiceSpec(gw); reason != "" {
		return validatedGatewayConfig{}, reason, msg, nil
	}
	sourceRanges, err := sshgateway.ParseCIDRList(gw.Spec.LoadBalancerSourceRanges)
	if err != nil {
		return validatedGatewayConfig{}, v1.SSHReasonInvalidCIDR,
			fmt.Sprintf("invalid loadBalancerSourceRanges: %s", err), nil
	}
	allowedCIDRs, err := sshgateway.ParseCIDRList(gw.Spec.AllowedCIDRs)
	if err != nil {
		return validatedGatewayConfig{}, v1.SSHReasonInvalidCIDR,
			fmt.Sprintf("invalid allowedCIDRs: %s", err), nil
	}
	deniedCIDRs, err := sshgateway.ParseCIDRList(gw.Spec.DeniedCIDRs)
	if err != nil {
		return validatedGatewayConfig{}, v1.SSHReasonInvalidCIDR,
			fmt.Sprintf("invalid deniedCIDRs: %s", err), nil
	}

	proxyAddrs, ftbIgnores, rateLimit, reason, msg := validateGatewayOptions(gw, listener)
	if reason != "" {
		return validatedGatewayConfig{}, reason, msg, nil
	}

	extraPub, extraKeyName, reason, msg, err := r.validateExtraHostKey(ctx, gw)
	if err != nil || reason != "" {
		return validatedGatewayConfig{}, reason, msg, err
	}

	return validatedGatewayConfig{
		listener:            listener,
		sourceRanges:        sourceRanges,
		allowedCIDRs:        allowedCIDRs,
		deniedCIDRs:         deniedCIDRs,
		rateLimit:           rateLimit,
		proxyAllowedAddrs:   proxyAddrs,
		failToBanIgnores:    ftbIgnores,
		extraHostKeyPub:     extraPub,
		extraHostKeyDataKey: extraKeyName,
	}, "", "", nil
}

func validateGatewayServiceSpec(gw *v1.SSHGateway) (string, string) {
	svcType := gw.Spec.ServiceType
	if svcType == "" {
		svcType = corev1.ServiceTypeLoadBalancer
	}
	if len(gw.Spec.LoadBalancerSourceRanges) > 0 && svcType != corev1.ServiceTypeLoadBalancer {
		return v1.SSHReasonInvalid, "loadBalancerSourceRanges is only allowed when serviceType is LoadBalancer"
	}
	if (gw.Spec.LoadBalancerClass != nil || gw.Spec.LoadBalancerIP != "") && svcType != corev1.ServiceTypeLoadBalancer {
		return v1.SSHReasonInvalid, "loadBalancerClass and loadBalancerIP are only allowed when serviceType is LoadBalancer"
	}
	if gw.Spec.LoadBalancerClass != nil && strings.TrimSpace(*gw.Spec.LoadBalancerClass) == "" {
		return v1.SSHReasonInvalid, "loadBalancerClass must not be empty"
	}
	if gw.Spec.LoadBalancerIP != "" {
		if addr, err := netip.ParseAddr(gw.Spec.LoadBalancerIP); err != nil || addr.Zone() != "" {
			return v1.SSHReasonInvalid, "loadBalancerIP must be a valid IPv4 or IPv6 address"
		}
	}
	if gw.Spec.NodePort != nil {
		if svcType == corev1.ServiceTypeClusterIP {
			return v1.SSHReasonInvalid, "nodePort is not allowed when serviceType is ClusterIP"
		}
		if *gw.Spec.NodePort < minNodePort || *gw.Spec.NodePort > maxNodePort {
			return v1.SSHReasonInvalid, "nodePort must be between 30000 and 32767"
		}
	}
	if gw.Spec.ExternalTrafficPolicy != "" && svcType == corev1.ServiceTypeClusterIP {
		return v1.SSHReasonInvalid, "externalTrafficPolicy is not allowed when serviceType is ClusterIP"
	}
	return validateGatewayIPFamilies(gw)
}

func validateGatewayIPFamilies(gw *v1.SSHGateway) (string, string) {
	if len(gw.Spec.IPFamilies) > 2 {
		return v1.SSHReasonInvalid, "ipFamilies may contain at most 2 entries"
	}
	for _, fam := range gw.Spec.IPFamilies {
		if fam != corev1.IPv4Protocol && fam != corev1.IPv6Protocol {
			return v1.SSHReasonInvalid, "ipFamilies entries must be IPv4 or IPv6"
		}
	}
	if len(gw.Spec.IPFamilies) == 2 {
		if gw.Spec.IPFamilies[0] == gw.Spec.IPFamilies[1] {
			return v1.SSHReasonInvalid, "ipFamilies entries must be unique"
		}
		if gw.Spec.IPFamilyPolicy == nil || *gw.Spec.IPFamilyPolicy == corev1.IPFamilyPolicySingleStack {
			return v1.SSHReasonInvalid,
				"ipFamilyPolicy must be PreferDualStack or RequireDualStack when two ipFamilies are specified"
		}
	}
	return "", ""
}

func validateGatewayOptions(gw *v1.SSHGateway, listener v1.SSHListener) ([]string, []string, *sshgateway.RateLimit, string, string) {
	if gw.Spec.LoginGraceTime != nil {
		d := gw.Spec.LoginGraceTime.Duration
		if d < minLoginGraceTime || d > maxLoginGraceTime {
			return nil, nil, nil, v1.SSHReasonInvalid, "loginGraceTime must be between 1s and 10m"
		}
	}
	if strings.ContainsRune(gw.Spec.BannerText, '\x00') {
		return nil, nil, nil, v1.SSHReasonInvalid, "bannerText must not contain NUL bytes"
	}
	proxyAddrs, reason, msg := validateProxyProtocol(gw.Spec.ProxyProtocol)
	if reason != "" {
		return nil, nil, nil, reason, msg
	}
	ftbIgnores, reason, msg := validateFailToBan(gw.Spec.FailToBan)
	if reason != "" {
		return nil, nil, nil, reason, msg
	}
	rateLimit, reason, msg := validateRateLimit(gw.Spec.RateLimit)
	if reason != "" {
		return nil, nil, nil, reason, msg
	}
	if metricsEnabled(gw) && metricsPort(gw) == listener.Port {
		return nil, nil, nil, v1.SSHReasonInvalid, "metrics.port must not equal the listener port"
	}
	if reason, msg := validateAuditAndPDB(gw); reason != "" {
		return nil, nil, nil, reason, msg
	}
	return proxyAddrs, ftbIgnores, rateLimit, "", ""
}

func validateRateLimit(rl *v1.SSHGatewayRateLimitSpec) (*sshgateway.RateLimit, string, string) {
	if rl == nil || !rl.Enabled {
		return nil, "", ""
	}
	maxConn := rl.MaxConnections
	if maxConn == 0 {
		maxConn = defaultRateLimitMaxConnections
	}
	if maxConn < 1 || maxConn > maxRateLimitMaxConnections {
		return nil, v1.SSHReasonInvalid, "rateLimit.maxConnections must be between 1 and 10000"
	}
	win := defaultRateLimitWindow
	if rl.Window != nil {
		win = rl.Window.Duration
	}
	if win < minRateLimitWindow || win > maxRateLimitWindow || win%time.Second != 0 {
		return nil, v1.SSHReasonInvalid, "rateLimit.window must be a whole number of seconds between 1s and 1h"
	}
	maxIPs := rl.MaxTrackedIPs
	if maxIPs == 0 {
		maxIPs = sshgateway.DefaultRateLimitMaxTrackedIPs
	}
	if maxIPs < minRateLimitMaxTrackedIPs || maxIPs > maxRateLimitMaxTrackedIPs {
		return nil, v1.SSHReasonInvalid, "rateLimit.maxTrackedIPs must be between 64 and 65536"
	}
	ignores, err := sshgateway.ParseIPOrCIDRToCIDRList(rl.IgnoreIPs)
	if err != nil {
		return nil, v1.SSHReasonInvalidCIDR, fmt.Sprintf("invalid rateLimit.ignoreIPs: %s", err)
	}
	return &sshgateway.RateLimit{
		MaxConnections: int(maxConn),
		WindowSeconds:  int(win / time.Second),
		MaxTrackedIPs:  int(maxIPs),
		IgnoreCIDRs:    ignores,
	}, "", ""
}

func validateProxyProtocol(pp *v1.SSHGatewayProxyProtocolSpec) ([]string, string, string) {
	if pp == nil || !pp.Enabled {
		return nil, "", ""
	}
	if len(pp.AllowedAddresses) == 0 {
		return nil, v1.SSHReasonInvalid, "proxyProtocol.allowedAddresses must be non-empty when proxyProtocol is enabled"
	}
	addrs, err := sshgateway.ParseIPOrCIDRList(pp.AllowedAddresses)
	if err != nil {
		return nil, v1.SSHReasonInvalidCIDR, fmt.Sprintf("invalid proxyProtocol.allowedAddresses: %s", err)
	}
	if pp.ReadHeaderTimeout != nil {
		d := pp.ReadHeaderTimeout.Duration
		if d <= 0 || d > maxProxyReadHeaderTimeout {
			return nil, v1.SSHReasonInvalid, "proxyProtocol.readHeaderTimeout must be greater than 0 and at most 30s"
		}
	}
	return addrs, "", ""
}

func validateFailToBan(ftb *v1.SSHGatewayFailToBanSpec) ([]string, string, string) {
	if ftb == nil || !ftb.Enabled {
		return nil, "", ""
	}
	if ftb.BanDuration != nil && ftb.BanDuration.Duration <= 0 {
		return nil, v1.SSHReasonInvalid, "failToBan.banDuration must be positive"
	}
	ignores, err := sshgateway.ParseIPOrCIDRList(ftb.IgnoreIPs)
	if err != nil {
		return nil, v1.SSHReasonInvalidCIDR, fmt.Sprintf("invalid failToBan.ignoreIPs: %s", err)
	}
	return ignores, "", ""
}

func validateAuditAndPDB(gw *v1.SSHGateway) (string, string) {
	if auditEnabled(gw) {
		hasPVC := gw.Spec.Audit.PersistentVolumeClaimName != ""
		if hasPVC == gw.Spec.Audit.EmptyDir {
			return v1.SSHReasonInvalid, "when audit is enabled, specify exactly one of persistentVolumeClaimName or emptyDir"
		}
		if gw.Spec.Audit.EmptyDirSizeLimit != nil && gw.Spec.Audit.EmptyDirSizeLimit.Sign() <= 0 {
			return v1.SSHReasonInvalid, "audit.emptyDirSizeLimit must be positive"
		}
	}
	if gw.Spec.PodDisruptionBudget != nil &&
		gw.Spec.PodDisruptionBudget.MinAvailable != nil &&
		gw.Spec.PodDisruptionBudget.MaxUnavailable != nil {
		return v1.SSHReasonInvalid, "podDisruptionBudget.minAvailable and maxUnavailable are mutually exclusive"
	}
	return "", ""
}

func (r *SSHGatewayReconciler) validateExtraHostKey(
	ctx context.Context,
	gw *v1.SSHGateway,
) (ssh.PublicKey, string, string, string, error) {
	secretName := gw.Spec.ExtraHostKeySecretName
	if secretName == "" {
		return nil, "", "", "", nil
	}
	if secretName == naming.SSHIdentitySecretName {
		return nil, "", v1.SSHReasonInvalid, "extraHostKeySecretName must not reference the platform identity Secret", nil
	}
	if secretName == naming.SSHHostKeySecret(naming.SSHGatewayName(gw.Name)) {
		return nil, "", v1.SSHReasonInvalid, "extraHostKeySecretName must not reference the gateway primary host key Secret", nil
	}
	sec, found, err := r.fetchGatewaySecret(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: secretName})
	if err != nil {
		return nil, "", "", "", err
	}
	if !found {
		return nil, "", v1.SSHReasonInvalid, fmt.Sprintf("extraHostKeySecretName Secret %q not found", secretName), nil
	}
	if sec.Type != "" && sec.Type != corev1.SecretTypeOpaque {
		return nil, "", v1.SSHReasonInvalid,
			fmt.Sprintf("extraHostKeySecretName Secret %q must have type Opaque (got %q)", secretName, sec.Type), nil
	}
	var foundKey string
	for _, k := range extraHostKeyDataKeys {
		if len(sec.Data[k]) > 0 {
			foundKey = k
			break
		}
	}
	if foundKey == "" {
		return nil, "", v1.SSHReasonInvalid,
			fmt.Sprintf("extraHostKeySecretName Secret %q must contain %q, %q, or %q",
				secretName, sshHostECDSAKey, sshHostRSAKey, sshgateway.SSHHostKeyKey), nil
	}
	pub, err := sshgateway.PublicKeyOf(sec.Data[foundKey])
	if err != nil {
		return nil, "", v1.SSHReasonInvalid,
			fmt.Sprintf("extraHostKeySecretName Secret %q has invalid private key under %q: %s",
				secretName, foundKey, err), nil
	}
	if pub.Type() == ssh.KeyAlgoED25519 {
		return nil, "", v1.SSHReasonInvalid,
			fmt.Sprintf("extraHostKeySecretName Secret %q must use a different key algorithm (e.g. ECDSA or RSA) than the primary %s host key",
				secretName, ssh.KeyAlgoED25519), nil
	}
	return pub, foundKey, "", "", nil
}

func gatewayReplicas(gw *v1.SSHGateway) int32 {
	if gw.Spec.Replicas != nil && *gw.Spec.Replicas > 0 {
		return *gw.Spec.Replicas
	}
	return 1
}

func metricsEnabled(gw *v1.SSHGateway) bool {
	return gw.Spec.Metrics != nil && gw.Spec.Metrics.Enabled
}

func metricsPort(gw *v1.SSHGateway) int32 {
	if gw.Spec.Metrics != nil && gw.Spec.Metrics.Port > 0 {
		return gw.Spec.Metrics.Port
	}
	return defaultMetricsPort
}

func failToBanEnabled(gw *v1.SSHGateway) bool {
	return gw.Spec.FailToBan != nil && gw.Spec.FailToBan.Enabled
}

func rateLimitEnabled(gw *v1.SSHGateway) bool {
	return gw.Spec.RateLimit != nil && gw.Spec.RateLimit.Enabled
}

func auditEnabled(gw *v1.SSHGateway) bool {
	return gw.Spec.Audit != nil && gw.Spec.Audit.Enabled
}

func auditUsesPVC(gw *v1.SSHGateway) bool {
	return auditEnabled(gw) && gw.Spec.Audit.PersistentVolumeClaimName != ""
}

func auditFormat(gw *v1.SSHGateway) string {
	if gw.Spec.Audit != nil && gw.Spec.Audit.Format != "" {
		return string(gw.Spec.Audit.Format)
	}
	return string(v1.SSHScreenRecordingFormatAsciicast)
}

func auditUsernameAsSubdir(gw *v1.SSHGateway) bool {
	if gw.Spec.Audit != nil && gw.Spec.Audit.UsernameAsSubdir != nil {
		return *gw.Spec.Audit.UsernameAsSubdir
	}
	return true
}

// shouldCreatePDB returns whether a PodDisruptionBudget should exist for gw.
// When spec.podDisruptionBudget is explicitly set, its Enabled flag governs;
// when omitted, a default minAvailable=1 PDB is created only when replicas > 1
// so single-replica gateways never block voluntary node drains.
func shouldCreatePDB(gw *v1.SSHGateway) bool {
	if gw.Spec.PodDisruptionBudget != nil {
		return gw.Spec.PodDisruptionBudget.Enabled
	}
	return gatewayReplicas(gw) > 1
}

func networkPolicyEnabled(gw *v1.SSHGateway) bool {
	return gw.Spec.NetworkPolicy != nil && gw.Spec.NetworkPolicy.Enabled
}

func gatewayLogLevel(gw *v1.SSHGateway) string {
	if gw.Spec.LogLevel != "" {
		return string(gw.Spec.LogLevel)
	}
	return string(v1.SSHLogLevelInfo)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func stampSpecHash(objMeta *metav1.ObjectMeta, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	if objMeta.Annotations == nil {
		objMeta.Annotations = make(map[string]string, 1)
	}
	objMeta.Annotations[naming.AnnotationSpecHash] = sha256Hex(data)
}

func hashConfigMapData(data map[string]string) string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(data[k]))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (r *SSHGatewayReconciler) reconcileService(
	ctx context.Context,
	gw *v1.SSHGateway,
	desired *corev1.Service,
) (*corev1.Service, error) {
	key := client.ObjectKeyFromObject(desired)
	existing := &corev1.Service{}
	err := r.Get(ctx, key, existing)
	if err == nil && serviceMatches(gw, existing, desired) {
		return existing, nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	if err := controllerutil.SetControllerReference(gw, desired, r.Scheme); err != nil {
		return nil, err
	}
	if err := apply(ctx, r.Client, desired); err != nil {
		return nil, err
	}
	return desired, nil
}

func (r *SSHGatewayReconciler) reconcileMetricsService(ctx context.Context, gw *v1.SSHGateway) error {
	name := naming.SSHGatewayMetricsServiceName(gw.Name)
	if !metricsEnabled(gw) {
		return deleteOwnedIfExists(ctx, r.Client, gw, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
		})
	}
	desired := sshpiperMetricsService(gw, name)
	_, err := r.reconcileService(ctx, gw, desired)
	return err
}

func (r *SSHGatewayReconciler) reconcileConfigShards(
	ctx context.Context,
	gw *v1.SSHGateway,
	shards []sshgateway.ConfigShard,
) error {
	keep := make(map[string]struct{}, len(shards))
	// Upsert non-zero shards before shard 0 so scaling up creates new shard
	// ConfigMaps before shard 0 shrinks, while scaling down updates shard 0
	// before stale shards are deleted below.
	for _, shard := range shards {
		if shard.Index == 0 {
			continue
		}
		cm := sshpiperConfigShardMap(gw, shard)
		keep[cm.Name] = struct{}{}
		if err := r.reconcileConfigMap(ctx, gw, cm); err != nil {
			return err
		}
	}
	for _, shard := range shards {
		if shard.Index != 0 {
			continue
		}
		cm := sshpiperConfigShardMap(gw, shard)
		keep[cm.Name] = struct{}{}
		if err := r.reconcileConfigMap(ctx, gw, cm); err != nil {
			return err
		}
	}

	list := &corev1.ConfigMapList{}
	if err := r.List(ctx, list,
		client.InNamespace(gw.Namespace),
		client.MatchingLabels(sshpiperLabels(gw)),
	); err != nil {
		return err
	}
	for i := range list.Items {
		cm := &list.Items[i]
		if !metav1.IsControlledBy(cm, gw) {
			continue
		}
		if _, ok := keep[cm.Name]; ok {
			continue
		}
		if err := client.IgnoreNotFound(r.Delete(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: cm.Namespace, Name: cm.Name},
		})); err != nil {
			return err
		}
	}
	return nil
}

func (r *SSHGatewayReconciler) reconcileConfigMap(
	ctx context.Context,
	gw *v1.SSHGateway,
	desired *corev1.ConfigMap,
) error {
	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if err == nil && configMapMatches(gw, existing, desired) {
		return nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err == nil &&
		!metav1.IsControlledBy(existing, gw) &&
		(metav1.GetControllerOf(existing) != nil || existing.Labels[naming.LabelManagedBy] != naming.ManagedBy) {
		return fmt.Errorf("ConfigMap %q in namespace %q is not owned by SSHGateway %q",
			desired.Name, desired.Namespace, gw.Name)
	}
	if err := controllerutil.SetControllerReference(gw, desired, r.Scheme); err != nil {
		return err
	}
	var current *corev1.ConfigMap
	if err == nil {
		current = existing
	}
	return upsertConfigMap(ctx, r.Client, current, desired)
}

func configMapMatches(gw *v1.SSHGateway, existing, desired *corev1.ConfigMap) bool {
	if !metav1.IsControlledBy(existing, gw) ||
		!maps.Equal(existing.Labels, desired.Labels) ||
		existing.Annotations[naming.AnnotationConfigHash] != desired.Annotations[naming.AnnotationConfigHash] ||
		len(existing.Data) != len(desired.Data) {
		return false
	}
	for k, want := range desired.Data {
		got, ok := existing.Data[k]
		if !ok || !configMapDataMatches(got, want) {
			return false
		}
	}
	return true
}

func (r *SSHGatewayReconciler) reconcileDeployment(
	ctx context.Context,
	gw *v1.SSHGateway,
	desired *appsv1.Deployment,
) (*appsv1.Deployment, error) {
	key := client.ObjectKeyFromObject(desired)
	existing := &appsv1.Deployment{}
	err := r.Get(ctx, key, existing)
	if err == nil && deploymentMatches(gw, existing, desired) {
		return existing, nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	if err := controllerutil.SetControllerReference(gw, desired, r.Scheme); err != nil {
		return nil, err
	}
	if err := apply(ctx, r.Client, desired); err != nil {
		return nil, err
	}
	return desired, nil
}

func (r *SSHGatewayReconciler) reconcilePDB(ctx context.Context, gw *v1.SSHGateway, name string) error {
	if !shouldCreatePDB(gw) {
		return deleteOwnedIfExists(ctx, r.Client, gw, &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
		})
	}
	key := types.NamespacedName{Namespace: gw.Namespace, Name: name}
	existing := &policyv1.PodDisruptionBudget{}
	err := r.Get(ctx, key, existing)
	desired := sshpiperPDB(gw, name)
	if err == nil && pdbMatches(gw, existing, desired) {
		return nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err := controllerutil.SetControllerReference(gw, desired, r.Scheme); err != nil {
		return err
	}
	return apply(ctx, r.Client, desired)
}

func (r *SSHGatewayReconciler) reconcileNetworkPolicy(
	ctx context.Context,
	gw *v1.SSHGateway,
	name string,
	listener v1.SSHListener,
	backendNamespaces []string,
) error {
	if !networkPolicyEnabled(gw) {
		return deleteOwnedIfExists(ctx, r.Client, gw, &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
		})
	}
	key := types.NamespacedName{Namespace: gw.Namespace, Name: name}
	existing := &networkingv1.NetworkPolicy{}
	err := r.Get(ctx, key, existing)
	desired := sshpiperNetworkPolicy(gw, name, listener, backendNamespaces)
	if err == nil && networkPolicyMatches(gw, existing, desired) {
		return nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err := controllerutil.SetControllerReference(gw, desired, r.Scheme); err != nil {
		return err
	}
	return apply(ctx, r.Client, desired)
}

func serviceMatches(gw *v1.SSHGateway, existing, desired *corev1.Service) bool {
	if !metav1.IsControlledBy(existing, gw) ||
		!maps.Equal(existing.Labels, desired.Labels) ||
		!serviceAnnotationsMatch(existing.Annotations, desired.Annotations) {
		return false
	}
	// Verify key spec fields directly in addition to AnnotationSpecHash so
	// out-of-band Service.Spec tampering always self-heals.
	if existing.Spec.Type != desired.Spec.Type ||
		!maps.Equal(existing.Spec.Selector, desired.Spec.Selector) ||
		existing.Spec.ExternalTrafficPolicy != desired.Spec.ExternalTrafficPolicy ||
		!slices.Equal(existing.Spec.LoadBalancerSourceRanges, desired.Spec.LoadBalancerSourceRanges) ||
		!ptrEqual(existing.Spec.LoadBalancerClass, desired.Spec.LoadBalancerClass) ||
		existing.Spec.LoadBalancerIP != desired.Spec.LoadBalancerIP {
		return false
	}
	if desired.Spec.IPFamilyPolicy != nil && !ptrEqual(existing.Spec.IPFamilyPolicy, desired.Spec.IPFamilyPolicy) {
		return false
	}
	if len(desired.Spec.IPFamilies) > 0 && !slices.Equal(existing.Spec.IPFamilies, desired.Spec.IPFamilies) {
		return false
	}
	return servicePortsMatch(existing.Spec.Ports, desired.Spec.Ports)
}

func serviceAnnotationsMatch(existing, desired map[string]string) bool {
	if existing[naming.AnnotationSpecHash] != desired[naming.AnnotationSpecHash] ||
		existing[naming.AnnotationManagedServiceAnnotations] != desired[naming.AnnotationManagedServiceAnnotations] {
		return false
	}
	for k, v := range desired {
		if val, ok := existing[k]; !ok || val != v {
			return false
		}
	}
	return true
}

func servicePortsMatch(existing, desired []corev1.ServicePort) bool {
	if len(existing) != len(desired) {
		return false
	}
	for i := range desired {
		ep, dp := existing[i], desired[i]
		if ep.Name != dp.Name ||
			ep.Port != dp.Port ||
			ep.TargetPort != dp.TargetPort ||
			ep.Protocol != dp.Protocol {
			return false
		}
		if dp.NodePort != 0 && ep.NodePort != dp.NodePort {
			return false
		}
	}
	return true
}

func ptrEqual[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func deploymentMatches(gw *v1.SSHGateway, existing, desired *appsv1.Deployment) bool {
	if !metav1.IsControlledBy(existing, gw) ||
		!maps.Equal(existing.Labels, desired.Labels) ||
		existing.Annotations[naming.AnnotationSpecHash] != desired.Annotations[naming.AnnotationSpecHash] ||
		!ptrEqual(existing.Spec.Replicas, desired.Spec.Replicas) ||
		existing.Spec.Strategy.Type != desired.Spec.Strategy.Type ||
		!maps.Equal(existing.Spec.Template.Labels, desired.Spec.Template.Labels) ||
		!podTemplateAnnotationsMatch(existing.Spec.Template.Annotations, desired.Spec.Template.Annotations) ||
		!equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
		return false
	}
	return podSecurityInvariantsMatch(&existing.Spec.Template.Spec, &desired.Spec.Template.Spec)
}

// podTemplateAnnotationsMatch verifies all managed PodTemplate annotations while
// ignoring foreign kubectl annotations (such as kubectl.kubernetes.io/restartedAt)
// so rollout restarts do not permanently bypass the Deployment fast-path.
func podTemplateAnnotationsMatch(existing, desired map[string]string) bool {
	for k, v := range desired {
		if val, ok := existing[k]; !ok || val != v {
			return false
		}
	}
	for k := range existing {
		if strings.HasPrefix(k, "kubectl.kubernetes.io/") {
			continue
		}
		if _, ok := desired[k]; !ok {
			return false
		}
	}
	return true
}

// podSecurityInvariantsMatch checks non-negotiable pod/container hardening
// invariants so direct out-of-band Deployment tampering self-heals even when
// AnnotationSpecHash was left untouched.
func podSecurityInvariantsMatch(existing, desired *corev1.PodSpec) bool {
	if existing.HostNetwork || existing.HostPID || existing.HostIPC ||
		existing.ServiceAccountName != "" ||
		existing.AutomountServiceAccountToken == nil || *existing.AutomountServiceAccountToken ||
		existing.EnableServiceLinks == nil || *existing.EnableServiceLinks ||
		len(existing.InitContainers) != 0 || len(existing.EphemeralContainers) != 0 ||
		!equality.Semantic.DeepEqual(existing.SecurityContext, desired.SecurityContext) ||
		!equality.Semantic.DeepEqual(existing.Volumes, desired.Volumes) ||
		len(existing.Containers) != 1 || len(desired.Containers) != 1 {
		return false
	}
	return containerSecurityInvariantsMatch(&existing.Containers[0], &desired.Containers[0])
}

func containerSecurityInvariantsMatch(existing, desired *corev1.Container) bool {
	return existing.Name == desired.Name &&
		existing.Image == desired.Image &&
		len(existing.Command) == 0 &&
		slices.Equal(existing.Args, desired.Args) &&
		len(existing.EnvFrom) == 0 &&
		equality.Semantic.DeepEqual(existing.Env, desired.Env) &&
		equality.Semantic.DeepEqual(existing.SecurityContext, desired.SecurityContext) &&
		equality.Semantic.DeepEqual(existing.VolumeMounts, desired.VolumeMounts)
}

func pdbMatches(gw *v1.SSHGateway, existing, desired *policyv1.PodDisruptionBudget) bool {
	return metav1.IsControlledBy(existing, gw) &&
		maps.Equal(existing.Labels, desired.Labels) &&
		existing.Annotations[naming.AnnotationSpecHash] == desired.Annotations[naming.AnnotationSpecHash] &&
		equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) &&
		equality.Semantic.DeepEqual(existing.Spec.MinAvailable, desired.Spec.MinAvailable) &&
		equality.Semantic.DeepEqual(existing.Spec.MaxUnavailable, desired.Spec.MaxUnavailable)
}

func networkPolicyMatches(gw *v1.SSHGateway, existing, desired *networkingv1.NetworkPolicy) bool {
	return metav1.IsControlledBy(existing, gw) &&
		maps.Equal(existing.Labels, desired.Labels) &&
		existing.Annotations[naming.AnnotationSpecHash] == desired.Annotations[naming.AnnotationSpecHash] &&
		equality.Semantic.DeepEqual(existing.Spec, desired.Spec)
}

func sshpiperMeta(gw *v1.SSHGateway, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Namespace: gw.Namespace,
		Name:      name,
		Labels:    sshpiperLabels(gw),
	}
}

// sshpiperLabels select the sshpiper pods of gw.
func sshpiperLabels(gw *v1.SSHGateway) map[string]string {
	return map[string]string{
		naming.LabelManagedBy:  naming.ManagedBy,
		naming.LabelComponent:  naming.ComponentSSHGateway,
		naming.LabelSSHGateway: gw.Name,
	}
}

func sshpiperService(gw *v1.SSHGateway, name string, port int32, sourceRanges []string) *corev1.Service {
	objMeta := sshpiperMeta(gw, name)
	if len(gw.Spec.ServiceAnnotations) > 0 {
		ann := maps.Clone(gw.Spec.ServiceAnnotations)
		delete(ann, naming.AnnotationManagedServiceAnnotations)
		delete(ann, naming.AnnotationSpecHash)
		if len(ann) > 0 {
			keys := make([]string, 0, len(ann))
			for k := range ann {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			ann[naming.AnnotationManagedServiceAnnotations] = strings.Join(keys, ",")
			objMeta.Annotations = ann
		}
	}
	svcType := gw.Spec.ServiceType
	if svcType == "" {
		svcType = corev1.ServiceTypeLoadBalancer
	}
	svcPort := corev1.ServicePort{
		Name:       sshPortName,
		Port:       port,
		TargetPort: intstr.FromInt32(port),
		Protocol:   corev1.ProtocolTCP,
	}
	if (svcType == corev1.ServiceTypeLoadBalancer || svcType == corev1.ServiceTypeNodePort) && gw.Spec.NodePort != nil {
		svcPort.NodePort = *gw.Spec.NodePort
	}
	spec := corev1.ServiceSpec{
		Type:     svcType,
		Selector: sshpiperLabels(gw),
		Ports:    []corev1.ServicePort{svcPort},
	}
	if svcType == corev1.ServiceTypeLoadBalancer || svcType == corev1.ServiceTypeNodePort {
		policy := gw.Spec.ExternalTrafficPolicy
		if policy == "" {
			policy = corev1.ServiceExternalTrafficPolicyLocal
		}
		spec.ExternalTrafficPolicy = policy
	}
	if svcType == corev1.ServiceTypeLoadBalancer {
		if len(sourceRanges) > 0 {
			spec.LoadBalancerSourceRanges = sourceRanges
		}
		if gw.Spec.LoadBalancerClass != nil {
			spec.LoadBalancerClass = new(*gw.Spec.LoadBalancerClass)
		}
		if gw.Spec.LoadBalancerIP != "" {
			spec.LoadBalancerIP = gw.Spec.LoadBalancerIP
		}
	}
	if gw.Spec.IPFamilyPolicy != nil {
		spec.IPFamilyPolicy = new(*gw.Spec.IPFamilyPolicy)
	}
	if len(gw.Spec.IPFamilies) > 0 {
		spec.IPFamilies = slices.Clone(gw.Spec.IPFamilies)
	}
	stampSpecHash(&objMeta, struct {
		Labels      map[string]string
		Annotations map[string]string
		Spec        corev1.ServiceSpec
	}{objMeta.Labels, objMeta.Annotations, spec})
	return &corev1.Service{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

func sshpiperMetricsService(gw *v1.SSHGateway, name string) *corev1.Service {
	mPort := metricsPort(gw)
	objMeta := metav1.ObjectMeta{
		Namespace: gw.Namespace,
		Name:      name,
		Labels: map[string]string{
			naming.LabelManagedBy:  naming.ManagedBy,
			naming.LabelComponent:  naming.ComponentSSHGatewayMetrics,
			naming.LabelSSHGateway: gw.Name,
		},
	}
	spec := corev1.ServiceSpec{
		Type:     corev1.ServiceTypeClusterIP,
		Selector: sshpiperLabels(gw),
		Ports: []corev1.ServicePort{{
			Name:       metricsPortName,
			Port:       mPort,
			TargetPort: intstr.FromInt32(mPort),
			Protocol:   corev1.ProtocolTCP,
		}},
	}
	stampSpecHash(&objMeta, struct {
		Labels map[string]string
		Spec   corev1.ServiceSpec
	}{objMeta.Labels, spec})
	return &corev1.Service{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

// sshpiperConfigShardMap holds one shard of the sshpiper Lua routing table of gw.
// Shard 0 also carries the pure-publickey router.lua plugin script.
func sshpiperConfigShardMap(gw *v1.SSHGateway, shard sshgateway.ConfigShard) *corev1.ConfigMap {
	lbls := sshpiperLabels(gw)
	lbls[naming.LabelConfigShard] = strconv.Itoa(shard.Index)
	fileName := shard.FileName
	if fileName == "" {
		fileName = sshgateway.RouteShardFileName(shard.Index)
	}
	data := map[string]string{fileName: string(shard.Data)}
	if shard.Index == 0 {
		data[sshgateway.RouterScriptFileName] = sshpiperRouterLuaScript
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: gw.Namespace,
			Name:      naming.SSHGatewayConfigShardName(gw.Name, shard.Index),
			Labels:    lbls,
			Annotations: map[string]string{
				naming.AnnotationConfigHash: hashConfigMapData(data),
			},
		},
		Data: data,
	}
}

func sshpiperResources(gw *v1.SSHGateway) corev1.ResourceRequirements {
	if gw.Spec.Resources != nil {
		return *gw.Spec.Resources.DeepCopy()
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("10m"),
			corev1.ResourceMemory: resource.MustParse("32Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
	}
}

func sshpiperDeploymentStrategy(gw *v1.SSHGateway, replicas int32) appsv1.DeploymentStrategy {
	if replicas > 1 {
		return appsv1.DeploymentStrategy{
			Type: appsv1.RollingUpdateDeploymentStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxUnavailable: new(intstr.FromInt32(0)),
				MaxSurge:       new(intstr.FromInt32(1)),
			},
		}
	}
	if auditUsesPVC(gw) {
		return appsv1.DeploymentStrategy{
			Type: appsv1.RecreateDeploymentStrategyType,
		}
	}
	return appsv1.DeploymentStrategy{
		Type: appsv1.RollingUpdateDeploymentStrategyType,
		RollingUpdate: &appsv1.RollingUpdateDeployment{
			MaxUnavailable: new(intstr.FromString("25%")),
			MaxSurge:       new(intstr.FromString("25%")),
		},
	}
}

// sshpiperDeployment runs sshpiper with the pure-publickey Lua router plugin
// first (chained with optional metrics and failtoban plugins). It runs
// unprivileged, without forwarding, and has no API access: it reads only its
// mounted files. Pre-projected optional shard slots keep the PodTemplate
// invariant across shard count changes so scaling shards never restarts pods.
func sshpiperDeployment(
	gw *v1.SSHGateway,
	name, image string,
	cfg validatedGatewayConfig,
	hostKeySecret, hostKeyHash string,
) *appsv1.Deployment {
	selectorLabels := sshpiperLabels(gw)
	podLabels := make(map[string]string, len(selectorLabels)+len(gw.Spec.PodLabels))
	maps.Copy(podLabels, gw.Spec.PodLabels)
	maps.Copy(podLabels, selectorLabels)

	podAnnotations := sshpiperPodAnnotations(gw, hostKeyHash)
	replicas := gatewayReplicas(gw)
	gracePeriod := defaultTerminationGracePeriodSeconds
	if gw.Spec.TerminationGracePeriodSeconds != nil {
		gracePeriod = *gw.Spec.TerminationGracePeriodSeconds
	}

	port := cfg.listener.Port
	tcpAction := &corev1.TCPSocketAction{Port: intstr.FromInt32(port)}
	ports := []corev1.ContainerPort{{Name: sshPortName, ContainerPort: port, Protocol: corev1.ProtocolTCP}}
	if metricsEnabled(gw) {
		ports = append(ports, corev1.ContainerPort{
			Name:          metricsPortName,
			ContainerPort: metricsPort(gw),
			Protocol:      corev1.ProtocolTCP,
		})
	}

	var env []corev1.EnvVar
	if failToBanEnabled(gw) || rateLimitEnabled(gw) {
		env = []corev1.EnvVar{{
			Name: "HOST_IP",
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{
					APIVersion: "v1",
					FieldPath:  "status.hostIP",
				},
			},
		}}
	}

	var affinity *corev1.Affinity
	if gw.Spec.Affinity != nil {
		affinity = gw.Spec.Affinity.DeepCopy()
	}

	objMeta := sshpiperMeta(gw, name)
	spec := appsv1.DeploymentSpec{
		Replicas: new(replicas),
		Strategy: sshpiperDeploymentStrategy(gw, replicas),
		Selector: &metav1.LabelSelector{MatchLabels: selectorLabels},
		Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{
				Labels:      podLabels,
				Annotations: podAnnotations,
			},
			Spec: corev1.PodSpec{
				AutomountServiceAccountToken:  new(false),
				EnableServiceLinks:            new(false),
				TerminationGracePeriodSeconds: new(gracePeriod),
				ImagePullSecrets:              slices.Clone(gw.Spec.ImagePullSecrets),
				NodeSelector:                  maps.Clone(gw.Spec.NodeSelector),
				Tolerations:                   cloneTolerations(gw.Spec.Tolerations),
				Affinity:                      affinity,
				TopologySpreadConstraints:     cloneTopologySpreadConstraints(gw.Spec.TopologySpreadConstraints),
				PriorityClassName:             gw.Spec.PriorityClassName,
				SecurityContext: &corev1.PodSecurityContext{
					RunAsNonRoot: new(true),
					RunAsUser:    new(sshpiperUID),
					RunAsGroup:   new(sshpiperUID),
					FSGroup:      new(sshpiperUID),
					SeccompProfile: &corev1.SeccompProfile{
						Type: corev1.SeccompProfileTypeRuntimeDefault,
					},
				},
				Containers: []corev1.Container{{
					Name:      "sshpiper",
					Image:     image,
					Args:      sshpiperArgs(gw, cfg),
					Env:       env,
					Ports:     ports,
					Resources: sshpiperResources(gw),
					ReadinessProbe: &corev1.Probe{
						ProbeHandler:        corev1.ProbeHandler{TCPSocket: tcpAction},
						InitialDelaySeconds: 2,
						TimeoutSeconds:      2,
						PeriodSeconds:       5,
						SuccessThreshold:    1,
						FailureThreshold:    3,
					},
					LivenessProbe: &corev1.Probe{
						ProbeHandler:        corev1.ProbeHandler{TCPSocket: tcpAction.DeepCopy()},
						InitialDelaySeconds: 10,
						TimeoutSeconds:      2,
						PeriodSeconds:       15,
						SuccessThreshold:    1,
						FailureThreshold:    3,
					},
					VolumeMounts: sshpiperVolumeMounts(gw),
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: new(false),
						ReadOnlyRootFilesystem:   new(true),
						Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					},
				}},
				Volumes: sshpiperVolumes(gw, hostKeySecret, cfg.extraHostKeyDataKey),
			},
		},
	}
	stampSpecHash(&objMeta, struct {
		Labels map[string]string
		Spec   appsv1.DeploymentSpec
	}{objMeta.Labels, spec})
	return &appsv1.Deployment{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

func sshpiperPodAnnotations(gw *v1.SSHGateway, hostKeyHash string) map[string]string {
	var out map[string]string
	if metricsEnabled(gw) {
		out = map[string]string{
			"prometheus.io/scrape": "true",
			"prometheus.io/port":   strconv.Itoa(int(metricsPort(gw))),
			"prometheus.io/path":   "/metrics",
		}
	}
	if len(gw.Spec.PodAnnotations) > 0 {
		if out == nil {
			out = make(map[string]string, len(gw.Spec.PodAnnotations)+1)
		}
		maps.Copy(out, gw.Spec.PodAnnotations)
	}
	if hostKeyHash != "" {
		if out == nil {
			out = make(map[string]string, 1)
		}
		out[naming.AnnotationHostKeyHash] = hostKeyHash
	}
	return out
}

func sshpiperArgs(gw *v1.SSHGateway, cfg validatedGatewayConfig) []string {
	serverKeyArg := sshpiperServerKeyDir + "/" + sshgateway.SSHHostKeyKey
	if gw.Spec.ExtraHostKeySecretName != "" {
		serverKeyArg = sshpiperServerKeyDir + "/ssh_host_*"
	}
	args := []string{
		"--port", strconv.Itoa(int(cfg.listener.Port)),
		"--server-key", serverKeyArg,
		"--disable-local-forwarding",
		"--disable-remote-forwarding",
		"--log-level", gatewayLogLevel(gw),
	}
	if gw.Spec.LoginGraceTime != nil {
		args = append(args, "--login-grace-time", gw.Spec.LoginGraceTime.Duration.String())
	}
	if gw.Spec.BannerText != "" {
		// Escape '$' so Kubernetes container arg expansion never interpolates env vars.
		args = append(args, "--banner-text", strings.ReplaceAll(gw.Spec.BannerText, "$", "$$"))
	}
	if gw.Spec.ProxyProtocol != nil && gw.Spec.ProxyProtocol.Enabled {
		for _, addr := range cfg.proxyAllowedAddrs {
			args = append(args, "--allowed-proxy-addresses", addr)
		}
		if gw.Spec.ProxyProtocol.ReadHeaderTimeout != nil {
			args = append(args, "--proxy-read-header-timeout", gw.Spec.ProxyProtocol.ReadHeaderTimeout.Duration.String())
		}
	}
	if auditEnabled(gw) {
		args = append(args,
			"--screen-recording-dir", sshpiperRecordingsDir,
			"--screen-recording-format", auditFormat(gw),
		)
		if auditUsernameAsSubdir(gw) {
			args = append(args, "--username-as-recorddir")
		}
	}
	// Plugin 1: pure-publickey Lua router MUST be first so NextAuthMethods only
	// offers publickey and enforces gateway/per-route CIDR ACLs and wire-key
	// matching in memory across pre-projected shard files.
	args = append(args,
		sshpiperLuaPluginPath,
		"--script", sshpiperConfigDir+"/"+sshgateway.RouterScriptFileName,
	)
	if metricsEnabled(gw) {
		args = append(args,
			"--", sshpiperMetricsPluginPath,
			"--port", strconv.Itoa(int(metricsPort(gw))),
		)
		if gw.Spec.Metrics.CollectPipeCreateErrors {
			args = append(args, "--collect-pipe-create-errors")
		}
		if gw.Spec.Metrics.CollectUpstreamAuthFailures {
			args = append(args, "--collect-upstream-auth-failures")
		}
	}
	if failToBanEnabled(gw) {
		args = appendFailToBanArgs(args, gw.Spec.FailToBan, cfg.failToBanIgnores)
	}
	return args
}

func appendFailToBanArgs(args []string, ftb *v1.SSHGatewayFailToBanSpec, ignoreIPs []string) []string {
	maxFailures := ftb.MaxFailures
	if maxFailures <= 0 {
		maxFailures = defaultFailToBanMaxFailures
	}
	banDur := defaultFailToBanDuration
	if ftb.BanDuration != nil {
		banDur = ftb.BanDuration.Duration
	}
	args = append(args,
		"--", sshpiperFailToBanPluginPath,
		"--max-failures", strconv.Itoa(int(maxFailures)),
		"--ban-duration", banDur.String(),
	)
	if ftb.LogOnly {
		args = append(args, "--log-only")
	}
	args = append(args,
		ignoreIPFlag, loopbackIPv4CIDR,
		ignoreIPFlag, loopbackIPv6CIDR,
		ignoreIPFlag, "$(HOST_IP)",
	)
	for _, ip := range ignoreIPs {
		if ip == loopbackIPv4CIDR || ip == "127.0.0.1" || ip == loopbackIPv6CIDR || ip == "::1" {
			continue
		}
		args = append(args, ignoreIPFlag, ip)
	}
	return args
}

func sshpiperVolumeMounts(gw *v1.SSHGateway) []corev1.VolumeMount {
	mounts := []corev1.VolumeMount{
		{Name: sshpiperServerKeyVolume, MountPath: sshpiperServerKeyDir, ReadOnly: true},
		{Name: sshpiperConfigVolume, MountPath: sshpiperConfigDir, ReadOnly: true},
		{Name: sshpiperIdentityVolume, MountPath: sshpiperIdentityDir, ReadOnly: true},
		{Name: sshpiperTmpVolume, MountPath: sshpiperTmpDir},
	}
	if auditEnabled(gw) {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      sshpiperRecordingsVolume,
			MountPath: sshpiperRecordingsDir,
		})
	}
	return mounts
}

func sshpiperVolumes(gw *v1.SSHGateway, hostKeySecret, extraHostKeyDataKey string) []corev1.Volume {
	tmpLimit := resource.MustParse("16Mi")
	vols := []corev1.Volume{
		sshpiperHostKeyVolume(gw, hostKeySecret, extraHostKeyDataKey),
		sshpiperConfigVolumeSpec(gw),
		{
			Name: sshpiperIdentityVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  naming.SSHIdentitySecretName,
				DefaultMode: new(int32(0o440)),
				Items: []corev1.KeyToPath{{
					Key:  sshgateway.SSHIdentityPrivateKeyKey,
					Path: sshpiperIdentityFile,
				}},
			}},
		},
		{
			Name: sshpiperTmpVolume,
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
				Medium:    corev1.StorageMediumMemory,
				SizeLimit: &tmpLimit,
			}},
		},
	}
	if auditEnabled(gw) {
		vols = append(vols, sshpiperRecordingsVolumeSpec(gw))
	}
	return vols
}

func sshpiperHostKeyVolume(gw *v1.SSHGateway, hostKeySecret, extraHostKeyDataKey string) corev1.Volume {
	if gw.Spec.ExtraHostKeySecretName == "" {
		return corev1.Volume{
			Name: sshpiperServerKeyVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  hostKeySecret,
				DefaultMode: new(int32(0o440)),
			}},
		}
	}
	extraKey := extraHostKeyDataKey
	if extraKey == "" {
		extraKey = sshgateway.SSHHostKeyKey
	}
	return corev1.Volume{
		Name: sshpiperServerKeyVolume,
		VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: new(int32(0o440)),
			Sources: []corev1.VolumeProjection{
				{
					Secret: &corev1.SecretProjection{
						LocalObjectReference: corev1.LocalObjectReference{Name: hostKeySecret},
						Items: []corev1.KeyToPath{{
							Key:  sshgateway.SSHHostKeyKey,
							Path: sshgateway.SSHHostKeyKey,
						}},
					},
				},
				{
					Secret: &corev1.SecretProjection{
						LocalObjectReference: corev1.LocalObjectReference{Name: gw.Spec.ExtraHostKeySecretName},
						Items: []corev1.KeyToPath{{
							Key:  extraKey,
							Path: sshpiperExtraHostKeyFile,
						}},
					},
				},
			},
		}},
	}
}

// sshpiperConfigVolumeSpec pre-projects shard 0 (required: router.lua,
// routes-00.dat) plus optional shard slots 1..MaxConfigShards-1 (routes-NN.dat)
// so scaling shard count up or down never mutates the Deployment pod template.
func sshpiperConfigVolumeSpec(gw *v1.SSHGateway) corev1.Volume {
	shard0File := sshgateway.RouteShardFileName(0)
	sources := make([]corev1.VolumeProjection, 0, sshgateway.MaxConfigShards)
	sources = append(sources, corev1.VolumeProjection{
		ConfigMap: &corev1.ConfigMapProjection{
			LocalObjectReference: corev1.LocalObjectReference{
				Name: naming.SSHGatewayConfigShardName(gw.Name, 0),
			},
			Items: []corev1.KeyToPath{
				{Key: sshgateway.RouterScriptFileName, Path: sshgateway.RouterScriptFileName},
				{Key: shard0File, Path: shard0File},
			},
		},
	})
	for i := 1; i < sshgateway.MaxConfigShards; i++ {
		fileName := sshgateway.RouteShardFileName(i)
		sources = append(sources, corev1.VolumeProjection{
			ConfigMap: &corev1.ConfigMapProjection{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: naming.SSHGatewayConfigShardName(gw.Name, i),
				},
				Optional: new(true),
				Items: []corev1.KeyToPath{{
					Key:  fileName,
					Path: fileName,
				}},
			},
		})
	}
	return corev1.Volume{
		Name: sshpiperConfigVolume,
		VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: new(int32(0o440)),
			Sources:     sources,
		}},
	}
}

func sshpiperRecordingsVolumeSpec(gw *v1.SSHGateway) corev1.Volume {
	if auditUsesPVC(gw) {
		return corev1.Volume{
			Name: sshpiperRecordingsVolume,
			VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
				ClaimName: gw.Spec.Audit.PersistentVolumeClaimName,
			}},
		}
	}
	limit := resource.MustParse(defaultAuditEmptyDirSize)
	if gw.Spec.Audit != nil && gw.Spec.Audit.EmptyDirSizeLimit != nil {
		limit = gw.Spec.Audit.EmptyDirSizeLimit.DeepCopy()
	}
	return corev1.Volume{
		Name: sshpiperRecordingsVolume,
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			SizeLimit: &limit,
		}},
	}
}

func sshpiperPDB(gw *v1.SSHGateway, name string) *policyv1.PodDisruptionBudget {
	spec := policyv1.PodDisruptionBudgetSpec{
		Selector: &metav1.LabelSelector{MatchLabels: sshpiperLabels(gw)},
	}
	if pdb := gw.Spec.PodDisruptionBudget; pdb != nil && pdb.MinAvailable != nil {
		spec.MinAvailable = new(*pdb.MinAvailable)
	} else if pdb != nil && pdb.MaxUnavailable != nil {
		spec.MaxUnavailable = new(*pdb.MaxUnavailable)
	} else {
		spec.MinAvailable = new(intstr.FromInt32(1))
	}
	objMeta := sshpiperMeta(gw, name)
	stampSpecHash(&objMeta, struct {
		Labels map[string]string
		Spec   policyv1.PodDisruptionBudgetSpec
	}{objMeta.Labels, spec})
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

func sshpiperNetworkPolicy(
	gw *v1.SSHGateway,
	name string,
	listener v1.SSHListener,
	backendNamespaces []string,
) *networkingv1.NetworkPolicy {
	np := gw.Spec.NetworkPolicy
	ingress := []networkingv1.NetworkPolicyIngressRule{{
		From: cloneNetworkPolicyPeers(np.IngressFrom),
		Ports: []networkingv1.NetworkPolicyPort{{
			Protocol: new(corev1.ProtocolTCP),
			Port:     new(intstr.FromInt32(listener.Port)),
		}},
	}}
	if metricsEnabled(gw) {
		metricsFrom := cloneNetworkPolicyPeers(np.MetricsIngressFrom)
		if len(metricsFrom) == 0 {
			metricsFrom = []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{labelNamespaceMetadataName: gw.Namespace},
				},
			}}
		}
		ingress = append(ingress, networkingv1.NetworkPolicyIngressRule{
			From: metricsFrom,
			Ports: []networkingv1.NetworkPolicyPort{{
				Protocol: new(corev1.ProtocolTCP),
				Port:     new(intstr.FromInt32(metricsPort(gw))),
			}},
		})
	}

	// Omit To on DNS egress so both CoreDNS pods and NodeLocal DNSCache
	// (which Cilium classifies as reserved:host) remain reachable.
	dnsPort := intstr.FromInt32(53)
	corednsPort := intstr.FromInt32(5353)
	egress := []networkingv1.NetworkPolicyEgressRule{{
		Ports: []networkingv1.NetworkPolicyPort{
			{Protocol: new(corev1.ProtocolUDP), Port: new(dnsPort)},
			{Protocol: new(corev1.ProtocolTCP), Port: new(dnsPort)},
			{Protocol: new(corev1.ProtocolUDP), Port: new(corednsPort)},
			{Protocol: new(corev1.ProtocolTCP), Port: new(corednsPort)},
		},
	}}

	if len(np.EgressTo) > 0 {
		egress = append(egress, networkingv1.NetworkPolicyEgressRule{
			To: cloneNetworkPolicyPeers(np.EgressTo),
		})
	} else if backendRule, ok := defaultBackendEgressRule(backendNamespaces); ok {
		egress = append(egress, backendRule)
	}

	objMeta := sshpiperMeta(gw, name)
	spec := networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: sshpiperLabels(gw)},
		PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress,
			networkingv1.PolicyTypeEgress,
		},
		Ingress: ingress,
		Egress:  egress,
	}
	stampSpecHash(&objMeta, struct {
		Labels map[string]string
		Spec   networkingv1.NetworkPolicySpec
	}{objMeta.Labels, spec})
	return &networkingv1.NetworkPolicy{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

// defaultBackendEgressRule restricts default egress strictly to planned backend
// namespaces (never wildcarding all namespaces) and omits Ports so post-DNAT
// CNIs (Cilium/Calico) permit backend Pods whose targetPort differs from Service.Port.
func defaultBackendEgressRule(
	backendNamespaces []string,
) (networkingv1.NetworkPolicyEgressRule, bool) {
	var cleanNS []string
	for _, ns := range backendNamespaces {
		if ns != "" && !slices.Contains(cleanNS, ns) {
			cleanNS = append(cleanNS, ns)
		}
	}
	if len(cleanNS) == 0 {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	slices.Sort(cleanNS)

	var peers []networkingv1.NetworkPolicyPeer
	if len(cleanNS) > maxExplicitEgressNamespacePeers {
		peers = []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      labelNamespaceMetadataName,
					Operator: metav1.LabelSelectorOpIn,
					Values:   cleanNS,
				}},
			},
		}}
	} else {
		peers = make([]networkingv1.NetworkPolicyPeer, 0, len(cleanNS))
		for _, ns := range cleanNS {
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{labelNamespaceMetadataName: ns},
				},
			})
		}
	}

	return networkingv1.NetworkPolicyEgressRule{
		To: peers,
	}, true
}

func cloneTolerations(in []corev1.Toleration) []corev1.Toleration {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.Toleration, len(in))
	for i, t := range in {
		if t.Operator == "" {
			t.Operator = corev1.TolerationOpEqual
		}
		out[i] = t
	}
	return out
}

func cloneTopologySpreadConstraints(in []corev1.TopologySpreadConstraint) []corev1.TopologySpreadConstraint {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.TopologySpreadConstraint, len(in))
	for i := range in {
		out[i] = *in[i].DeepCopy()
	}
	return out
}

func cloneNetworkPolicyPeers(in []networkingv1.NetworkPolicyPeer) []networkingv1.NetworkPolicyPeer {
	if len(in) == 0 {
		return nil
	}
	out := make([]networkingv1.NetworkPolicyPeer, len(in))
	for i := range in {
		out[i] = *in[i].DeepCopy()
	}
	return out
}
