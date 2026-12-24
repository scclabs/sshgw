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
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

// sshPortName names the SSH port of sshd and of the gateway Service.
const sshPortName = "ssh"

// sshPort is the port of the sshd behind a backend Service when the backend
// names none.
const sshPort = 22

// metricsPortName names the Prometheus metrics port exposed internally.
const metricsPortName = "metrics"

// probePortName names the dedicated HTTP health/readiness probe port.
const probePortName = "probe"

const (
	// proxyContainerName is the container name of the native sshgw proxy engine.
	proxyContainerName = "sshgw-proxy"
	// proxyHostKeyDir is where the gateway's host keys are mounted.
	proxyHostKeyDir = "/etc/sshgw/hostkeys"
	// proxyExtraHostKeyFile is the projected filename of an extra host key.
	proxyExtraHostKeyFile = "ssh_host_extra_key"
	sshHostKeyGeneric     = "ssh_host_key"
	sshHostECDSAKey       = "ssh_host_ecdsa_key"
	sshHostRSAKey         = "ssh_host_rsa_key"
	// proxyConfigDir is where sharded route tables ("routes-NN.dat") are mounted.
	proxyConfigDir = "/etc/sshgw/config"
	// proxyIdentityDir is where the platform identity key is mounted. The
	// gateway logs in to backends with it.
	proxyIdentityDir = "/etc/sshgw/identity"
	// proxyTmpDir is a small memory-backed scratch directory for read-only rootfs.
	proxyTmpDir = "/tmp"
	// proxyRecordingsDir is where optional audit screen recordings are stored.
	proxyRecordingsDir = "/var/log/sshgw/recordings"
	// proxySnapshotCacheDir is a writable EmptyDir mount for Hyperscale signed snapshots.
	proxySnapshotCacheDir = "/var/cache/sshgw/snapshot"
	// proxyAutoWakeTokenDir is where the optional auto-wake Bearer token Secret is projected.
	proxyAutoWakeTokenDir  = "/etc/sshgw/autowake"
	proxyAutoWakeTokenFile = "token"
	// proxyUID runs the sshgw proxy without root. The mounted files are
	// group-readable through the fsGroup, so this user can read them.
	proxyUID int64 = 65532

	proxyServerKeyVolume     = "server-key"
	proxyConfigVolume        = "config"
	proxyIdentityVolume      = "identity"
	proxyTmpVolume           = "tmp"
	proxyRecordingsVolume    = "recordings"
	proxySnapshotCacheVolume = "snapshot-cache"
	proxyAutoWakeVolume      = "auto-wake-token"

	defaultSnapshotCacheEmptyDirSize = "512Mi"

	// proxyIdentityFile is the file of the platform identity key in proxyIdentityDir.
	proxyIdentityFile = sshgateway.SSHIdentityPrivateKeyKey

	defaultSSHListenerPort               int32 = 2222
	defaultMetricsPort                   int32 = 9000
	defaultProbePort                     int32 = 18081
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
	defaultProxyMaxConnections                 = 4096
	defaultProxyMaxUnauthConnections           = 512
	defaultProxyMaxUnauthPerIP                 = 32
	maxProxyConnections                        = 262144
	maxProxySessionsPerConn                    = 256
	maxProxyForwardsPerConn                    = 256
	maxProxyReverseForwardsPerConn             = 64
	maxUpstreamMuxSessions                     = 64
	minUpstreamMuxIdleTimeout                  = time.Second
	maxUpstreamMuxIdleTimeout                  = time.Hour
	maxLoginGraceTime                          = 10 * time.Minute
	minIdleTimeout                             = 10 * time.Second
	maxIdleTimeout                             = 24 * time.Hour
	minMaxSessionDuration                      = time.Minute
	maxMaxSessionDuration                      = 168 * time.Hour
	maxConcurrentSessionsPerUserLimit          = 4096
	minUpstreamDialTimeout                     = time.Second
	maxUpstreamDialTimeout                     = 60 * time.Second
	minAutoWakeTimeout                         = time.Second
	maxAutoWakeTimeout                         = 300 * time.Second
	maxFailToBanMaxFailures              int32 = 1000
	maxProxyReadHeaderTimeout                  = 30 * time.Second
	defaultAuditEmptyDirSize                   = "256Mi"
	minNodePort                          int32 = 30000
	maxNodePort                          int32 = 32767
	maxExplicitEgressNamespacePeers            = 64

	labelNamespaceMetadataName = "kubernetes.io/metadata.name"
	eventActionReconcile       = "Reconcile"
	extraHostKeyNotFoundMsg    = "extraHostKeySecretName Secret not found or not authorized for this SSHGateway"
	prefixSSHGW                = "sshgw.scclabs.dev/"
	prefixKubectl              = "kubectl.kubernetes.io/"
	prefixKubernetes           = "kubernetes.io/"
	prefixK8s                  = "k8s.io/"
	schemeHTTP                 = "http"
	schemeHTTPS                = "https"
	kubeAPIServiceName         = "kubernetes"
)

var (
	extraHostKeyDataKeys = [...]string{sshHostECDSAKey, sshHostRSAKey, sshHostKeyGeneric}

	disallowedPodLabelPrefixes = [...]string{
		"app.kubernetes.io/",
		prefixSSHGW,
		prefixKubernetes,
		prefixK8s,
	}
	disallowedPodAnnotationPrefixes = [...]string{
		prefixSSHGW,
		prefixKubectl,
		prefixKubernetes,
		prefixK8s,
		"container.apparmor.security.beta.kubernetes.io/",
		"seccomp.security.alpha.kubernetes.io/",
	}
	disallowedServiceAnnotationPrefixes = [...]string{
		prefixSSHGW,
		prefixKubectl,
		prefixKubernetes,
		prefixK8s,
	}
)

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func isDisallowedPodLabel(k string) bool {
	return k == "control-plane" || hasAnyPrefix(k, disallowedPodLabelPrefixes[:])
}

func isDisallowedPodAnnotation(k string) bool {
	return hasAnyPrefix(k, disallowedPodAnnotationPrefixes[:])
}

func isDisallowedServiceAnnotation(k string) bool {
	return hasAnyPrefix(k, disallowedServiceAnnotationPrefixes[:])
}

func validateDisallowedMetaKeys(field string, m map[string]string, disallow func(string) bool) (string, string) {
	if len(m) == 0 {
		return "", ""
	}
	var badKey string
	for k := range m {
		if disallow(k) && (badKey == "" || k < badKey) {
			badKey = k
		}
	}
	if badKey != "" {
		return v1.SSHReasonInvalid, fmt.Sprintf("%s key %q is reserved or disallowed", field, badKey)
	}
	return "", ""
}

type validatedGatewayConfig struct {
	listener             v1.SSHListener
	sourceRanges         []string
	allowedCIDRs         []string
	deniedCIDRs          []string
	rateLimit            *sshgateway.RateLimit
	proxyAllowedAddrs    []string
	failToBanIgnores     []string
	extraHostKeyPub      ssh.PublicKey
	extraHostKeyDataKey  string
	snapshotURL          string
	snapshotVerifyPubKey string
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
	if gw.Spec.MaxUsernamesPerNamespace != nil && *gw.Spec.MaxUsernamesPerNamespace < 1 {
		return validatedGatewayConfig{}, v1.SSHReasonInvalid, "maxUsernamesPerNamespace must be at least 1", nil
	}
	if reason, msg := validateDisallowedMetaKeys("podLabels", gw.Spec.PodLabels, isDisallowedPodLabel); reason != "" {
		return validatedGatewayConfig{}, reason, msg, nil
	}
	if reason, msg := validateDisallowedMetaKeys("podAnnotations", gw.Spec.PodAnnotations, isDisallowedPodAnnotation); reason != "" {
		return validatedGatewayConfig{}, reason, msg, nil
	}
	if reason, msg := validateDisallowedMetaKeys("serviceAnnotations", gw.Spec.ServiceAnnotations, isDisallowedServiceAnnotation); reason != "" {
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
	if reason, msg, err := r.validateAutoWake(ctx, gw); err != nil || reason != "" {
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

func validateGatewaySessionLimits(gw *v1.SSHGateway) (string, string) {
	if gw.Spec.MaxSessionDuration != nil {
		d := gw.Spec.MaxSessionDuration.Duration
		if d < minMaxSessionDuration || d > maxMaxSessionDuration {
			return v1.SSHReasonInvalid, "maxSessionDuration must be between 1m and 168h"
		}
	}
	if gw.Spec.MaxConcurrentSessionsPerUser != nil {
		n := *gw.Spec.MaxConcurrentSessionsPerUser
		if n < 1 || n > maxConcurrentSessionsPerUserLimit {
			return v1.SSHReasonInvalid, "maxConcurrentSessionsPerUser must be between 1 and 4096"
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
	if gw.Spec.IdleTimeout != nil {
		d := gw.Spec.IdleTimeout.Duration
		if d < minIdleTimeout || d > maxIdleTimeout {
			return nil, nil, nil, v1.SSHReasonInvalid, "idleTimeout must be between 10s and 24h"
		}
	}
	if reason, msg := validateGatewaySessionLimits(gw); reason != "" {
		return nil, nil, nil, reason, msg
	}
	if gw.Spec.UpstreamDialTimeout != nil {
		d := gw.Spec.UpstreamDialTimeout.Duration
		if d < minUpstreamDialTimeout || d > maxUpstreamDialTimeout {
			return nil, nil, nil, v1.SSHReasonInvalid, "upstreamDialTimeout must be between 1s and 60s"
		}
	}
	if gw.Spec.ScaleProfile != "" &&
		gw.Spec.ScaleProfile != v1.SSHScaleProfileStandard &&
		gw.Spec.ScaleProfile != v1.SSHScaleProfileHyperscale {
		return nil, nil, nil, v1.SSHReasonInvalid, "scaleProfile must be Standard or Hyperscale"
	}
	if gw.Spec.Partition != nil {
		if gw.Spec.Partition.Count < 1 {
			return nil, nil, nil, v1.SSHReasonInvalid, "partition.count must be at least 1"
		}
		if gw.Spec.Partition.Index < 0 || gw.Spec.Partition.Index >= gw.Spec.Partition.Count {
			return nil, nil, nil, v1.SSHReasonInvalid, "partition.index must be in [0, partition.count)"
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
	if reason, msg := validateConnectionLimits(gw); reason != "" {
		return nil, nil, nil, reason, msg
	}
	if reason, msg := validateGatewayForwarding(gw.Spec.Forwarding); reason != "" {
		return nil, nil, nil, reason, msg
	}
	return proxyAddrs, ftbIgnores, rateLimit, "", ""
}

func validateForwardingMode(field string, mode v1.SSHPortForwardingMode) (string, string) {
	switch mode {
	case "", v1.SSHPortForwardingDisabled, v1.SSHPortForwardingLoopbackOnly:
		return "", ""
	default:
		return v1.SSHReasonInvalid, fmt.Sprintf("%s must be Disabled or LoopbackOnly", field)
	}
}

func validateGatewayForwarding(fwd *v1.SSHForwardingSpec) (string, string) {
	if fwd == nil {
		return "", ""
	}
	if reason, msg := validateForwardingMode("forwarding.local", fwd.Local); reason != "" {
		return reason, msg
	}
	return validateForwardingMode("forwarding.remote", fwd.Remote)
}

// validateConnectionLimits mirrors the CRD bounds so objects admitted without
// CEL (or by older API servers) still fail closed instead of crash-looping the proxy.
func validateConnectionLimits(gw *v1.SSHGateway) (string, string) {
	if cl := gw.Spec.ConnectionLimits; cl != nil {
		maxConns := effectiveLimit(cl.MaxConnections, defaultProxyMaxConnections)
		maxUnauth := effectiveLimit(cl.MaxUnauthConnections, min(defaultProxyMaxUnauthConnections, maxConns))
		maxPerIP := effectiveLimit(cl.MaxUnauthPerIP, min(defaultProxyMaxUnauthPerIP, maxUnauth))
		switch {
		case cl.MaxConnections < 0 || cl.MaxConnections > maxProxyConnections:
			return v1.SSHReasonInvalid, "connectionLimits.maxConnections must be between 1 and 262144"
		case cl.MaxUnauthConnections < 0 || maxUnauth > maxConns:
			return v1.SSHReasonInvalid, "connectionLimits.maxUnauthConnections must be between 1 and maxConnections"
		case cl.MaxUnauthPerIP < 0 || maxPerIP > maxUnauth:
			return v1.SSHReasonInvalid, "connectionLimits.maxUnauthPerIP must be between 1 and maxUnauthConnections"
		case cl.MaxSessionsPerConnection < 0 || cl.MaxSessionsPerConnection > maxProxySessionsPerConn:
			return v1.SSHReasonInvalid, "connectionLimits.maxSessionsPerConnection must be between 1 and 256"
		case cl.MaxForwardsPerConnection < 0 || cl.MaxForwardsPerConnection > maxProxyForwardsPerConn:
			return v1.SSHReasonInvalid, "connectionLimits.maxForwardsPerConnection must be between 1 and 256"
		case cl.MaxReverseForwardsPerConnection < 0 || cl.MaxReverseForwardsPerConnection > maxProxyReverseForwardsPerConn:
			return v1.SSHReasonInvalid, "connectionLimits.maxReverseForwardsPerConnection must be between 1 and 64"
		}
	}
	if um := gw.Spec.UpstreamMultiplexing; um != nil {
		if um.MaxSessionsPerConnection < 0 || um.MaxSessionsPerConnection > maxUpstreamMuxSessions {
			return v1.SSHReasonInvalid, "upstreamMultiplexing.maxSessionsPerConnection must be between 1 and 64"
		}
		if um.IdleTimeout != nil {
			d := um.IdleTimeout.Duration
			if d < minUpstreamMuxIdleTimeout || d > maxUpstreamMuxIdleTimeout {
				return v1.SSHReasonInvalid, "upstreamMultiplexing.idleTimeout must be between 1s and 1h"
			}
		}
	}
	return "", ""
}

func effectiveLimit(v, def int32) int32 {
	if v > 0 {
		return v
	}
	return def
}

func appendConnectionLimitArgs(args []string, gw *v1.SSHGateway) []string {
	if cl := gw.Spec.ConnectionLimits; cl != nil {
		for _, f := range [...]struct {
			flag string
			val  int32
		}{
			{"--max-connections", cl.MaxConnections},
			{"--max-unauth-connections", cl.MaxUnauthConnections},
			{"--max-unauth-per-ip", cl.MaxUnauthPerIP},
			{"--max-sessions-per-connection", cl.MaxSessionsPerConnection},
			{"--max-forwards-per-connection", cl.MaxForwardsPerConnection},
			{"--max-reverse-forwards-per-connection", cl.MaxReverseForwardsPerConnection},
		} {
			if f.val > 0 {
				args = append(args, f.flag, strconv.Itoa(int(f.val)))
			}
		}
	}
	if um := gw.Spec.UpstreamMultiplexing; um != nil && um.Enabled {
		args = append(args, "--upstream-mux")
		if um.MaxSessionsPerConnection > 0 {
			args = append(args, "--upstream-mux-max-sessions", strconv.Itoa(int(um.MaxSessionsPerConnection)))
		}
		if um.IdleTimeout != nil {
			args = append(args, "--upstream-mux-idle-timeout", um.IdleTimeout.Duration.String())
		}
	}
	return args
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
	for _, entry := range addrs {
		if !strings.Contains(entry, "/") {
			continue
		}
		if pfx, parseErr := netip.ParsePrefix(entry); parseErr == nil && pfx.Bits() == 0 {
			return nil, v1.SSHReasonInvalidCIDR,
				fmt.Sprintf("invalid proxyProtocol.allowedAddresses: wildcard prefix %q is not allowed", entry)
		}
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
	if ftb.MaxFailures < 0 || ftb.MaxFailures > maxFailToBanMaxFailures {
		return nil, v1.SSHReasonInvalid, "failToBan.maxFailures must be between 1 and 1000"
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

func (r *SSHGatewayReconciler) validateAutoWake(ctx context.Context, gw *v1.SSHGateway) (string, string, error) {
	aw := gw.Spec.AutoWake
	if aw == nil {
		return "", "", nil
	}
	if aw.Timeout != nil {
		d := aw.Timeout.Duration
		if d < minAutoWakeTimeout || d > maxAutoWakeTimeout {
			return v1.SSHReasonInvalid, "autoWake.timeout must be between 1s and 300s", nil
		}
	}
	if !aw.Enabled {
		return "", "", nil
	}
	rawURL := strings.TrimSpace(aw.URL)
	if rawURL == "" {
		return v1.SSHReasonInvalid, "autoWake.url must be non-empty when autoWake is enabled", nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return v1.SSHReasonInvalid, "autoWake.url must be a valid http or https base URL without userinfo, query, or fragment", nil
	}
	if rawPort := u.Port(); rawPort != "" {
		if p, pErr := strconv.Atoi(rawPort); pErr != nil || p < 1 || p > 65535 {
			return v1.SSHReasonInvalid, "autoWake.url port must be between 1 and 65535", nil
		}
	}
	if reason, msg := validateAutoWakeTargetHost(u.Hostname()); reason != "" {
		return reason, msg, nil
	}
	return r.validateAutoWakeSecret(ctx, gw, aw)
}

func (r *SSHGatewayReconciler) validateAutoWakeSecret(
	ctx context.Context,
	gw *v1.SSHGateway,
	aw *v1.SSHGatewayAutoWakeSpec,
) (string, string, error) {
	secName := strings.TrimSpace(aw.AuthTokenSecretName)
	if secName == "" {
		return "", "", nil
	}
	if isProtectedGatewaySecretName(secName) {
		return v1.SSHReasonInvalid, "autoWake.authTokenSecretName must not reference a protected gateway Secret", nil
	}
	if r == nil || (r.Client == nil && r.APIReader == nil) {
		return "", "", nil
	}
	secKey := strings.TrimSpace(aw.AuthTokenSecretKey)
	if secKey == "" {
		secKey = proxyAutoWakeTokenFile
	}
	sec, found, fetchErr := r.fetchGatewaySecret(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: secName})
	if fetchErr != nil {
		return "", "", fetchErr
	}
	const notFoundOrForbiddenMsg = "autoWake.authTokenSecretName Secret not found or not authorized for this SSHGateway"
	if !found {
		return v1.SSHReasonInvalid, notFoundOrForbiddenMsg, nil
	}
	if sec.Type != "" && sec.Type != corev1.SecretTypeOpaque {
		return v1.SSHReasonInvalid, notFoundOrForbiddenMsg, nil
	}
	if sec.Labels[naming.LabelManagedBy] == naming.ManagedBy {
		return v1.SSHReasonInvalid, notFoundOrForbiddenMsg, nil
	}
	if ctrlRef := metav1.GetControllerOf(sec); ctrlRef != nil &&
		(ctrlRef.Kind != kindSSHGateway || ctrlRef.UID != gw.UID) {
		return v1.SSHReasonInvalid, notFoundOrForbiddenMsg, nil
	}
	if ownerGW := sec.Labels[naming.LabelSSHGateway]; ownerGW != "" && ownerGW != gw.Name {
		return v1.SSHReasonInvalid, notFoundOrForbiddenMsg, nil
	}
	rawTok := sec.Data[secKey]
	if len(rawTok) == 0 {
		return v1.SSHReasonInvalid, fmt.Sprintf("autoWake.authTokenSecretName Secret %q is missing non-empty key %q", secName, secKey), nil
	}
	if hasPrivateKeyPEMBytes(rawTok) {
		return v1.SSHReasonInvalid, "autoWake.authTokenSecretName must not contain a private key", nil
	}
	if strings.ContainsAny(strings.TrimSpace(string(rawTok)), "\r\n") {
		return v1.SSHReasonInvalid, "autoWake.authTokenSecretName token must be single-line", nil
	}
	return "", "", nil
}

func validateAutoWakeTargetHost(host string) (string, string) {
	lower := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if lower == "localhost" || lower == kubeAPIServiceName || strings.HasPrefix(lower, "kubernetes.default") {
		return v1.SSHReasonInvalid, fmt.Sprintf("autoWake.url host %q is forbidden", host)
	}
	ip, err := netip.ParseAddr(lower)
	if err != nil {
		return "", ""
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip == netip.MustParseAddr("100.100.100.200") || ip == netip.MustParseAddr("fd00:ec2::254") {
		return v1.SSHReasonInvalid, fmt.Sprintf("autoWake.url IP %q is forbidden", host)
	}
	if k8sHost := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")); k8sHost != "" {
		if k8sIP, kErr := netip.ParseAddr(k8sHost); kErr == nil && k8sIP.Unmap() == ip {
			return v1.SSHReasonInvalid, fmt.Sprintf("autoWake.url IP %q is forbidden", host)
		}
	}
	return "", ""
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
		if gw.Spec.Audit.MaxSessionSize != nil {
			if gw.Spec.Audit.MaxSessionSize.Sign() <= 0 {
				return v1.SSHReasonInvalid, "audit.maxSessionSize must be positive"
			}
			if maxBytes, ok := gw.Spec.Audit.MaxSessionSize.AsInt64(); !ok || maxBytes <= 0 {
				return v1.SSHReasonInvalid, "audit.maxSessionSize exceeds maximum supported int64 byte size"
			}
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
	if strings.HasPrefix(secretName, sshgwNamePrefix) && strings.HasSuffix(secretName, hostKeySecretSuffix) {
		return nil, "", v1.SSHReasonInvalid,
			"extraHostKeySecretName must not reference another SSHGateway primary host key Secret", nil
	}
	sec, found, err := r.fetchGatewaySecret(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: secretName})
	if err != nil {
		return nil, "", "", "", err
	}
	if !found {
		return nil, "", v1.SSHReasonInvalid, extraHostKeyNotFoundMsg, nil
	}
	if ctrlRef := metav1.GetControllerOf(sec); ctrlRef != nil &&
		ctrlRef.Kind == kindSSHGateway && ctrlRef.UID != gw.UID {
		return nil, "", v1.SSHReasonInvalid, extraHostKeyNotFoundMsg, nil
	}
	if ownerGW := sec.Labels[naming.LabelSSHGateway]; ownerGW != "" && ownerGW != gw.Name {
		return nil, "", v1.SSHReasonInvalid, extraHostKeyNotFoundMsg, nil
	}
	if sec.Type != "" && sec.Type != corev1.SecretTypeOpaque {
		return nil, "", v1.SSHReasonInvalid, extraHostKeyNotFoundMsg, nil
	}
	if !hasHostKeyLabel(sec.Labels) {
		return nil, "", v1.SSHReasonInvalid, extraHostKeyNotFoundMsg, nil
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
				secretName, sshHostECDSAKey, sshHostRSAKey, sshHostKeyGeneric), nil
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

// proxyProbePort selects the dedicated HTTP /healthz & /readyz port, shifting
// away from listenerPort and metricsPort so ports never collide.
func proxyProbePort(gw *v1.SSHGateway, listenerPort int32) int32 {
	p := defaultProbePort
	for p == listenerPort || (metricsEnabled(gw) && p == metricsPort(gw)) {
		p++
	}
	return p
}

func failToBanEnabled(gw *v1.SSHGateway) bool {
	return gw.Spec.FailToBan != nil && gw.Spec.FailToBan.Enabled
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

// checkResourceOwnership prevents an SSHGateway from hijacking or overwriting
// an existing resource owned by another controller/SSHGateway or an unmanaged
// pre-existing resource (e.g. a naming collision between gateway "a" and "a-metrics").
func checkResourceOwnership(gw *v1.SSHGateway, existing client.Object, kind string) error {
	if metav1.IsControlledBy(existing, gw) {
		return nil
	}
	if metav1.GetControllerOf(existing) != nil {
		return fmt.Errorf("%s %q in namespace %q is owned by another controller",
			kind, existing.GetName(), existing.GetNamespace())
	}
	if existing.GetLabels()[naming.LabelManagedBy] != naming.ManagedBy {
		return fmt.Errorf("%s %q in namespace %q is not owned by SSHGateway %q",
			kind, existing.GetName(), existing.GetNamespace(), gw.Name)
	}
	if ownerGW := existing.GetLabels()[naming.LabelSSHGateway]; ownerGW != "" && ownerGW != gw.Name {
		return fmt.Errorf("%s %q in namespace %q belongs to another SSHGateway %q",
			kind, existing.GetName(), existing.GetNamespace(), ownerGW)
	}
	return nil
}

// prepareServiceTypeTransition clears server-defaulted LoadBalancer/NodePort
// fields (such as allocated nodePort, healthCheckNodePort, and
// allocateLoadBalancerNodePorts owned by kube-apiserver) via JSON Merge Patch
// before Server-Side Apply so transitions to ClusterIP, NodePort, or
// ExternalTrafficPolicy=Cluster succeed cleanly.
func prepareServiceTypeTransition(
	ctx context.Context,
	c client.Client,
	existing, desired *corev1.Service,
) error {
	const (
		fieldExternalTrafficPolicy = "externalTrafficPolicy"
		fieldHealthCheckNodePort   = "healthCheckNodePort"
	)
	var specPatch map[string]any
	switch {
	case existing.Spec.Type != corev1.ServiceTypeClusterIP && desired.Spec.Type == corev1.ServiceTypeClusterIP:
		specPatch = map[string]any{
			"type":                          corev1.ServiceTypeClusterIP,
			fieldExternalTrafficPolicy:      nil,
			fieldHealthCheckNodePort:        nil,
			"allocateLoadBalancerNodePorts": nil,
			"loadBalancerSourceRanges":      nil,
			"loadBalancerClass":             nil,
			"loadBalancerIP":                nil,
			"ports":                         desired.Spec.Ports,
		}
	case existing.Spec.Type == corev1.ServiceTypeLoadBalancer && desired.Spec.Type == corev1.ServiceTypeNodePort:
		specPatch = map[string]any{
			"type":                          corev1.ServiceTypeNodePort,
			fieldExternalTrafficPolicy:      desired.Spec.ExternalTrafficPolicy,
			fieldHealthCheckNodePort:        nil,
			"allocateLoadBalancerNodePorts": nil,
			"loadBalancerSourceRanges":      nil,
			"loadBalancerClass":             nil,
			"loadBalancerIP":                nil,
		}
	case existing.Spec.Type == corev1.ServiceTypeLoadBalancer &&
		desired.Spec.Type == corev1.ServiceTypeLoadBalancer &&
		existing.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal &&
		desired.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyCluster:
		specPatch = map[string]any{
			fieldExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyCluster,
			fieldHealthCheckNodePort:   nil,
		}
	default:
		return nil
	}
	data, err := json.Marshal(map[string]any{"spec": specPatch})
	if err != nil {
		return err
	}
	target := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: existing.Namespace,
			Name:      existing.Name,
		},
	}
	return c.Patch(ctx, target, client.RawPatch(types.MergePatchType, data))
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
	if err == nil {
		if ownErr := checkResourceOwnership(gw, existing, kindService); ownErr != nil {
			return nil, ownErr
		}
	}
	desiredCopy := desired.DeepCopy()
	if err := controllerutil.SetControllerReference(gw, desiredCopy, r.Scheme); err != nil {
		return nil, err
	}
	if err == nil {
		if transErr := prepareServiceTypeTransition(ctx, r.Client, existing, desiredCopy); transErr != nil {
			return nil, transErr
		}
	}
	if err := apply(ctx, r.Client, desiredCopy); err != nil {
		return nil, err
	}
	return desiredCopy, nil
}

func (r *SSHGatewayReconciler) reconcileMetricsService(ctx context.Context, gw *v1.SSHGateway) error {
	name := naming.SSHGatewayMetricsServiceName(gw.Name)
	if !metricsEnabled(gw) {
		return deleteOwnedIfExists(ctx, r.Client, gw, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
		})
	}
	desired := r.StateCache.desiredMetricsService(gw, func() *corev1.Service {
		return proxyMetricsService(gw, name)
	})
	_, err := r.reconcileService(ctx, gw, desired)
	return err
}

func (r *SSHGatewayReconciler) reconcilePlannedConfigShards(
	ctx context.Context,
	gw *v1.SSHGateway,
	shards []plannedShard,
) error {
	keep := make(map[string]struct{}, len(shards))
	// Upsert non-zero shards before shard 0 so scaling up creates new shard
	// ConfigMaps before shard 0 shrinks, while scaling down updates shard 0
	// before stale shards are deleted below.
	for i := range shards {
		if shards[i].Index == 0 {
			continue
		}
		cmName := naming.SSHGatewayConfigShardName(gw.Name, shards[i].Index)
		keep[cmName] = struct{}{}
		if err := r.reconcilePlannedConfigShard(ctx, gw, cmName, &shards[i]); err != nil {
			return err
		}
	}
	for i := range shards {
		if shards[i].Index != 0 {
			continue
		}
		cmName := naming.SSHGatewayConfigShardName(gw.Name, shards[i].Index)
		keep[cmName] = struct{}{}
		if err := r.reconcilePlannedConfigShard(ctx, gw, cmName, &shards[i]); err != nil {
			return err
		}
	}

	if r.StateCache != nil && r.StateCache.CanSkipOrphanShardList(gw.Name, len(shards)) {
		return nil
	}

	list := &corev1.ConfigMapList{}
	if err := r.List(ctx, list,
		client.InNamespace(gw.Namespace),
		client.MatchingLabels(proxyLabels(gw)),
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
	if r.StateCache != nil {
		r.StateCache.MarkShardsApplied(gw.Name, len(shards))
	}
	return nil
}

func (r *SSHGatewayReconciler) reconcilePlannedConfigShard(
	ctx context.Context,
	gw *v1.SSHGateway,
	cmName string,
	shard *plannedShard,
) error {
	key := types.NamespacedName{Namespace: gw.Namespace, Name: cmName}
	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, key, existing)
	exists := err == nil
	if exists && plannedConfigMapMatches(gw, existing, shard) {
		return nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if exists {
		if ownErr := checkResourceOwnership(gw, existing, kindConfigMap); ownErr != nil {
			return ownErr
		}
	}
	data, err := shard.Materialize()
	if err != nil {
		return err
	}
	desired := proxyPlannedConfigShardMap(gw, cmName, shard, data)
	if err := controllerutil.SetControllerReference(gw, desired, r.Scheme); err != nil {
		return err
	}
	var current *corev1.ConfigMap
	if exists {
		current = existing
	} else if r.StateCache != nil {
		// Mark dirty before creating a new shard so partial-failure scale-ups
		// cannot skip orphan cleanup on a subsequent reconcile.
		r.StateCache.MarkShardsDirty(gw.Name)
	}
	return upsertConfigMap(ctx, r.Client, current, desired)
}

func plannedConfigMapMatches(gw *v1.SSHGateway, existing *corev1.ConfigMap, shard *plannedShard) bool {
	if !metav1.IsControlledBy(existing, gw) ||
		len(existing.Labels) != 4 ||
		existing.Labels[naming.LabelManagedBy] != naming.ManagedBy ||
		existing.Labels[naming.LabelComponent] != naming.ComponentSSHGateway ||
		existing.Labels[naming.LabelSSHGateway] != gw.Name ||
		existing.Labels[naming.LabelConfigShard] != strconv.Itoa(shard.Index) ||
		existing.Annotations[naming.AnnotationConfigHash] != shard.ConfigHash ||
		len(existing.BinaryData) != 1 ||
		len(existing.Data) != len(shard.ExtraData) {
		return false
	}
	got, ok := existing.BinaryData[shard.FileName]
	if !ok || !configMapBinaryDataMatchesDigest(got, shard.DataDigest) {
		return false
	}
	for k, want := range shard.ExtraData {
		gotVal, exists := existing.Data[k]
		if !exists || !configMapDataMatchesDigest(gotVal, configMapDataDigest(want)) {
			return false
		}
	}
	return true
}

func proxyPlannedConfigShardMap(
	gw *v1.SSHGateway,
	cmName string,
	shard *plannedShard,
	data []byte,
) *corev1.ConfigMap {
	lbls := proxyLabels(gw)
	lbls[naming.LabelConfigShard] = strconv.Itoa(shard.Index)
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: gw.Namespace,
			Name:      cmName,
			Labels:    lbls,
			Annotations: map[string]string{
				naming.AnnotationConfigHash: shard.ConfigHash,
			},
		},
		BinaryData: map[string][]byte{shard.FileName: data},
	}
	if len(shard.ExtraData) > 0 {
		cm.Data = maps.Clone(shard.ExtraData)
	}
	return cm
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
	if err == nil {
		if ownErr := checkResourceOwnership(gw, existing, kindDeployment); ownErr != nil {
			return nil, ownErr
		}
	}
	desiredCopy := desired.DeepCopy()
	if err := controllerutil.SetControllerReference(gw, desiredCopy, r.Scheme); err != nil {
		return nil, err
	}
	if err == nil && !podSecurityInvariantsMatch(&existing.Spec.Template.Spec, &desiredCopy.Spec.Template.Spec) {
		// Server-side apply never removes fields owned by another field manager
		// (an out-of-band hostNetwork, sidecar, command or envFrom), so tampering
		// with the hardening invariants is repaired by replacing the whole object.
		return r.replaceTamperedDeployment(ctx, existing, desiredCopy)
	}
	if err := apply(ctx, r.Client, desiredCopy); err != nil {
		return nil, err
	}
	return desiredCopy, nil
}

func (r *SSHGatewayReconciler) replaceTamperedDeployment(
	ctx context.Context,
	existing, desired *appsv1.Deployment,
) (*appsv1.Deployment, error) {
	for k, v := range existing.Spec.Template.Annotations {
		if strings.HasPrefix(k, "kubectl.kubernetes.io/") {
			if desired.Spec.Template.Annotations == nil {
				desired.Spec.Template.Annotations = map[string]string{}
			}
			desired.Spec.Template.Annotations[k] = v
		}
	}
	desired.ResourceVersion = existing.ResourceVersion
	if err := r.Update(ctx, desired, fieldOwner); err != nil {
		return nil, err
	}
	logf.FromContext(ctx).Info("Replaced tampered SSHGateway Deployment",
		"deployment", client.ObjectKeyFromObject(desired))
	return desired, nil
}

// suspendDataPlane scales the gateway Deployment to zero replicas so a gateway
// that is no longer accepted (including one left in another namespace after
// --gateway-namespace changes) stops serving its last routing table (fail
// closed: route removals, key revocations and access-policy denies would
// otherwise stop propagating while the old proxies keep accepting connections).
// The Service, ConfigMaps and host key are preserved so a later re-acceptance
// or rollback restores the same address and host identity.
func (r *SSHGatewayReconciler) suspendDataPlane(ctx context.Context, gw *v1.SSHGateway) error {
	if !isValidGatewayName(gw.Name) {
		return nil
	}
	inGWNS := r.inGatewayNamespace(gw.Namespace)
	reader := client.Reader(r.Client)
	if !inGWNS {
		// The Deployment informer is scoped strictly to GatewayNamespace, so
		// out-of-namespace lookups must read live from the API server.
		reader = r.liveReader()
	}
	deploy := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: gw.Namespace, Name: naming.SSHGatewayName(gw.Name)}
	if err := reader.Get(ctx, key, deploy); err != nil {
		if !inGWNS && apierrors.IsForbidden(err) {
			logf.FromContext(ctx).Info(
				"Skipping out-of-namespace Deployment suspension due to missing RBAC permissions",
				"sshgateway", client.ObjectKeyFromObject(gw), "deployment", key,
			)
			return nil
		}
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(deploy, gw) ||
		deploy.Labels[naming.LabelManagedBy] != naming.ManagedBy ||
		deploy.Labels[naming.LabelSSHGateway] != gw.Name {
		return nil
	}
	if deploy.Spec.Replicas != nil && *deploy.Spec.Replicas == 0 {
		return nil
	}
	if inGWNS {
		patch := client.MergeFrom(deploy.DeepCopy())
		scaled := deploy.DeepCopy()
		scaled.Spec.Replicas = ptr.To[int32](0)
		if err := r.Patch(ctx, scaled, patch, fieldOwner); err != nil {
			return client.IgnoreNotFound(err)
		}
	} else {
		// Outside GatewayNamespace, cluster-wide Deployment scale suspension is an
		// optional Helm RBAC opt-in (rbac.allowOutOfNamespaceSuspend).
		scale := &autoscalingv1.Scale{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       deploy.Namespace,
				Name:            deploy.Name,
				UID:             deploy.UID,
				ResourceVersion: deploy.ResourceVersion,
			},
			Spec: autoscalingv1.ScaleSpec{Replicas: 0},
		}
		if err := r.SubResource("scale").Update(
			ctx,
			deploy.DeepCopy(),
			client.WithSubResourceBody(scale),
			fieldOwner,
		); err != nil {
			if apierrors.IsForbidden(err) {
				logf.FromContext(ctx).Info(
					"Skipping out-of-namespace Deployment scale suspension due to missing RBAC permissions",
					"sshgateway", client.ObjectKeyFromObject(gw), "deployment", key,
				)
				return nil
			}
			return client.IgnoreNotFound(err)
		}
	}
	logf.FromContext(ctx).Info("Suspended rejected SSHGateway data plane",
		"sshgateway", client.ObjectKeyFromObject(gw), "deployment", key)
	return nil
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
	desired := r.StateCache.desiredPDB(gw, func() *policyv1.PodDisruptionBudget {
		return proxyPDB(gw, name)
	})
	if err == nil && pdbMatches(gw, existing, desired) {
		return nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err == nil {
		if ownErr := checkResourceOwnership(gw, existing, kindPDB); ownErr != nil {
			return ownErr
		}
	}
	desiredCopy := desired.DeepCopy()
	if err := controllerutil.SetControllerReference(gw, desiredCopy, r.Scheme); err != nil {
		return err
	}
	return apply(ctx, r.Client, desiredCopy)
}

func (r *SSHGatewayReconciler) reconcileNetworkPolicy(
	ctx context.Context,
	gw *v1.SSHGateway,
	name string,
	listener v1.SSHListener,
	backendNamespaces []string,
	snapshotURL string,
) error {
	if !networkPolicyEnabled(gw) {
		return deleteOwnedIfExists(ctx, r.Client, gw, &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
		})
	}
	key := types.NamespacedName{Namespace: gw.Namespace, Name: name}
	existing := &networkingv1.NetworkPolicy{}
	err := r.Get(ctx, key, existing)
	desired := r.StateCache.desiredNetworkPolicy(gw, backendNamespaces, snapshotURL, func() *networkingv1.NetworkPolicy {
		return proxyNetworkPolicyWithSnapshot(gw, name, listener, backendNamespaces, snapshotURL)
	})
	if err == nil && networkPolicyMatches(gw, existing, desired) {
		return nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err == nil {
		if ownErr := checkResourceOwnership(gw, existing, kindNetworkPolicy); ownErr != nil {
			return ownErr
		}
	}
	desiredCopy := desired.DeepCopy()
	if err := controllerutil.SetControllerReference(gw, desiredCopy, r.Scheme); err != nil {
		return err
	}
	return apply(ctx, r.Client, desiredCopy)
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
		!ptrEqual(existing.HostUsers, desired.HostUsers) ||
		(existing.ShareProcessNamespace != nil && *existing.ShareProcessNamespace) ||
		len(existing.HostAliases) != 0 ||
		existing.ServiceAccountName != "" ||
		existing.DeprecatedServiceAccount != "" ||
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
		equality.Semantic.DeepEqual(existing.VolumeMounts, desired.VolumeMounts) &&
		equality.Semantic.DeepEqual(existing.ReadinessProbe, desired.ReadinessProbe) &&
		equality.Semantic.DeepEqual(existing.LivenessProbe, desired.LivenessProbe)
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

func proxyMeta(gw *v1.SSHGateway, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Namespace: gw.Namespace,
		Name:      name,
		Labels:    proxyLabels(gw),
	}
}

// proxyLabels select the gateway proxy pods of gw.
func proxyLabels(gw *v1.SSHGateway) map[string]string {
	return map[string]string{
		naming.LabelManagedBy:  naming.ManagedBy,
		naming.LabelComponent:  naming.ComponentSSHGateway,
		naming.LabelSSHGateway: gw.Name,
	}
}

func proxyService(gw *v1.SSHGateway, name string, port int32, sourceRanges []string) *corev1.Service {
	objMeta := proxyMeta(gw, name)
	if len(gw.Spec.ServiceAnnotations) > 0 {
		ann := make(map[string]string, len(gw.Spec.ServiceAnnotations)+1)
		for k, v := range gw.Spec.ServiceAnnotations {
			if !isDisallowedServiceAnnotation(k) {
				ann[k] = v
			}
		}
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
		Selector: proxyLabels(gw),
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

func proxyMetricsService(gw *v1.SSHGateway, name string) *corev1.Service {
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
		Selector: proxyLabels(gw),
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

func proxyResources(gw *v1.SSHGateway) corev1.ResourceRequirements {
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

func proxyDeploymentStrategy(gw *v1.SSHGateway, replicas int32) appsv1.DeploymentStrategy {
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

// proxyDeployment runs the native Go sshgw proxy engine ("proxy" subcommand)
// unprivileged with a read-only rootfs, no port forwarding, no API access, and
// dedicated HTTP /healthz and /readyz probes. Pre-projected optional shard slots
// keep the PodTemplate invariant across shard count changes so scaling shards
// never restarts pods.
func proxyDeployment(
	gw *v1.SSHGateway,
	name, image string,
	cfg validatedGatewayConfig,
	hostKeySecret, hostKeyHash string,
) *appsv1.Deployment {
	selectorLabels := proxyLabels(gw)
	podLabels := make(map[string]string, len(selectorLabels)+len(gw.Spec.PodLabels))
	for k, v := range gw.Spec.PodLabels {
		if !isDisallowedPodLabel(k) {
			podLabels[k] = v
		}
	}
	maps.Copy(podLabels, selectorLabels)

	podAnnotations := proxyPodAnnotations(gw, hostKeyHash)
	replicas := gatewayReplicas(gw)
	gracePeriod := defaultTerminationGracePeriodSeconds
	if gw.Spec.TerminationGracePeriodSeconds != nil {
		gracePeriod = *gw.Spec.TerminationGracePeriodSeconds
	}

	port := cfg.listener.Port
	pPort := proxyProbePort(gw, port)
	ports := []corev1.ContainerPort{
		{Name: sshPortName, ContainerPort: port, Protocol: corev1.ProtocolTCP},
		{Name: probePortName, ContainerPort: pPort, Protocol: corev1.ProtocolTCP},
	}
	if metricsEnabled(gw) {
		ports = append(ports, corev1.ContainerPort{
			Name:          metricsPortName,
			ContainerPort: metricsPort(gw),
			Protocol:      corev1.ProtocolTCP,
		})
	}

	var affinity *corev1.Affinity
	if gw.Spec.Affinity != nil {
		affinity = gw.Spec.Affinity.DeepCopy()
	}

	objMeta := proxyMeta(gw, name)
	spec := appsv1.DeploymentSpec{
		Replicas: new(replicas),
		Strategy: proxyDeploymentStrategy(gw, replicas),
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
					RunAsUser:    new(proxyUID),
					RunAsGroup:   new(proxyUID),
					FSGroup:      new(proxyUID),
					SeccompProfile: &corev1.SeccompProfile{
						Type: corev1.SeccompProfileTypeRuntimeDefault,
					},
				},
				Containers: []corev1.Container{{
					Name:      proxyContainerName,
					Image:     image,
					Args:      proxyArgs(gw, cfg, gracePeriod, pPort),
					Env:       proxyEnv(gw),
					Ports:     ports,
					Resources: proxyResources(gw),
					ReadinessProbe: &corev1.Probe{
						ProbeHandler: corev1.ProbeHandler{
							HTTPGet: &corev1.HTTPGetAction{
								Path:   "/readyz",
								Port:   intstr.FromInt32(pPort),
								Scheme: corev1.URISchemeHTTP,
							},
						},
						InitialDelaySeconds: 1,
						TimeoutSeconds:      2,
						PeriodSeconds:       5,
						SuccessThreshold:    1,
						FailureThreshold:    3,
					},
					LivenessProbe: &corev1.Probe{
						ProbeHandler: corev1.ProbeHandler{
							HTTPGet: &corev1.HTTPGetAction{
								Path:   "/healthz",
								Port:   intstr.FromInt32(pPort),
								Scheme: corev1.URISchemeHTTP,
							},
						},
						InitialDelaySeconds: 5,
						TimeoutSeconds:      2,
						PeriodSeconds:       15,
						SuccessThreshold:    1,
						FailureThreshold:    3,
					},
					VolumeMounts: proxyVolumeMounts(gw, cfg),
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: new(false),
						ReadOnlyRootFilesystem:   new(true),
						Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					},
				}},
				Volumes: proxyVolumes(gw, hostKeySecret, cfg),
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

func proxyPodAnnotations(gw *v1.SSHGateway, hostKeyHash string) map[string]string {
	var out map[string]string
	if metricsEnabled(gw) {
		out = map[string]string{
			"prometheus.io/scrape": boolTrueString,
			"prometheus.io/port":   strconv.Itoa(int(metricsPort(gw))),
			"prometheus.io/path":   "/metrics",
		}
	}
	for k, v := range gw.Spec.PodAnnotations {
		if !isDisallowedPodAnnotation(k) {
			if out == nil {
				out = make(map[string]string, len(gw.Spec.PodAnnotations)+1)
			}
			out[k] = v
		}
	}
	if hostKeyHash != "" {
		if out == nil {
			out = make(map[string]string, 1)
		}
		out[naming.AnnotationHostKeyHash] = hostKeyHash
	}
	return out
}

func shutdownDrainSeconds(gracePeriod int64) int64 {
	if gracePeriod > 15 {
		return gracePeriod - 10
	}
	if gracePeriod > 1 {
		return gracePeriod - 1
	}
	return 1
}

func proxyArgs(gw *v1.SSHGateway, cfg validatedGatewayConfig, gracePeriod int64, pPort int32) []string {
	args := []string{
		"proxy",
		"--listen-addr", ":" + strconv.Itoa(int(cfg.listener.Port)),
		"--probe-addr", ":" + strconv.Itoa(int(pPort)),
		"--config-dir", proxyConfigDir,
		"--host-key-dir", proxyHostKeyDir,
		"--identity-key", proxyIdentityDir + "/" + proxyIdentityFile,
		"--log-level", gatewayLogLevel(gw),
		"--shutdown-drain-timeout", strconv.FormatInt(shutdownDrainSeconds(gracePeriod), 10) + "s",
	}
	if metricsEnabled(gw) {
		args = append(args, "--metrics-addr", ":"+strconv.Itoa(int(metricsPort(gw))))
	}
	if gw.Spec.LoginGraceTime != nil {
		args = append(args, "--login-grace-time", gw.Spec.LoginGraceTime.Duration.String())
	}
	if gw.Spec.IdleTimeout != nil {
		args = append(args, "--idle-timeout", gw.Spec.IdleTimeout.Duration.String())
	}
	if gw.Spec.MaxSessionDuration != nil {
		args = append(args, "--max-session-duration", gw.Spec.MaxSessionDuration.Duration.String())
	}
	if gw.Spec.MaxConcurrentSessionsPerUser != nil && *gw.Spec.MaxConcurrentSessionsPerUser > 0 {
		args = append(args, "--max-concurrent-sessions-per-user", strconv.Itoa(int(*gw.Spec.MaxConcurrentSessionsPerUser)))
	}
	if gw.Spec.UpstreamDialTimeout != nil {
		args = append(args, "--upstream-dial-timeout", gw.Spec.UpstreamDialTimeout.Duration.String())
	}
	if gw.Spec.AutoWake != nil && gw.Spec.AutoWake.Enabled && strings.TrimSpace(gw.Spec.AutoWake.URL) != "" {
		args = append(args, "--auto-wake-url", strings.TrimSpace(gw.Spec.AutoWake.URL))
		if strings.TrimSpace(gw.Spec.AutoWake.AuthTokenSecretName) != "" {
			args = append(args, "--auto-wake-token-file", proxyAutoWakeTokenDir+"/"+proxyAutoWakeTokenFile)
		}
		if gw.Spec.AutoWake.Timeout != nil && gw.Spec.AutoWake.Timeout.Duration > 0 {
			args = append(args, "--auto-wake-timeout", gw.Spec.AutoWake.Timeout.Duration.String())
		}
	}
	if k8sHost := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")); k8sHost != "" {
		args = append(args, "--blocked-upstream-ips", k8sHost)
	}
	if cfg.snapshotURL != "" && cfg.snapshotVerifyPubKey != "" {
		args = append(args,
			"--snapshot-url", cfg.snapshotURL,
			"--snapshot-verify-pubkey", cfg.snapshotVerifyPubKey,
			"--snapshot-cache-dir", proxySnapshotCacheDir,
		)
	}
	if gw.Spec.BannerText != "" {
		// Escape '$' so Kubernetes container arg expansion never interpolates env vars.
		args = append(args, "--banner-text", strings.ReplaceAll(gw.Spec.BannerText, "$", "$$"))
	}
	if gw.Spec.ProxyProtocol != nil && gw.Spec.ProxyProtocol.Enabled {
		args = append(args, "--proxy-protocol-allowed", strings.Join(cfg.proxyAllowedAddrs, ","))
		if gw.Spec.ProxyProtocol.ReadHeaderTimeout != nil {
			args = append(args, "--proxy-protocol-timeout", gw.Spec.ProxyProtocol.ReadHeaderTimeout.Duration.String())
		}
	}
	if failToBanEnabled(gw) {
		args = appendFailToBanArgs(args, gw.Spec.FailToBan, cfg.failToBanIgnores)
	}
	args = appendConnectionLimitArgs(args, gw)
	if fwd := gw.Spec.Forwarding; fwd != nil {
		if fwd.Local == v1.SSHPortForwardingLoopbackOnly {
			args = append(args, "--forwarding-local", "loopback-only")
		}
		if fwd.Remote == v1.SSHPortForwardingLoopbackOnly {
			args = append(args, "--forwarding-remote", "loopback-only")
		}
		if fwd.Agent {
			args = append(args, "--forwarding-agent")
		}
	}
	if auditEnabled(gw) {
		args = append(args,
			"--audit-dir", proxyRecordingsDir,
			"--audit-format", auditFormat(gw),
			"--audit-gateway-subdir", gw.Name,
		)
		if auditUsernameAsSubdir(gw) {
			args = append(args, "--audit-username-subdir")
		}
		if gw.Spec.Audit.MaxSessionSize != nil {
			args = append(args, "--audit-max-session-bytes", strconv.FormatInt(gw.Spec.Audit.MaxSessionSize.Value(), 10))
		}
	}
	return args
}

func autoWakeTokenSecretRef(gw *v1.SSHGateway) (secretName, secretKey string, ok bool) {
	if gw == nil || gw.Spec.AutoWake == nil || !gw.Spec.AutoWake.Enabled ||
		strings.TrimSpace(gw.Spec.AutoWake.URL) == "" {
		return "", "", false
	}
	secretName = strings.TrimSpace(gw.Spec.AutoWake.AuthTokenSecretName)
	if secretName == "" {
		return "", "", false
	}
	secretKey = strings.TrimSpace(gw.Spec.AutoWake.AuthTokenSecretKey)
	if secretKey == "" {
		secretKey = proxyAutoWakeTokenFile
	}
	return secretName, secretKey, true
}

func proxyEnv(_ *v1.SSHGateway) []corev1.EnvVar {
	return nil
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
		"--failtoban-enabled",
		"--failtoban-max-failures", strconv.Itoa(int(maxFailures)),
		"--failtoban-ban-duration", banDur.String(),
	)
	if ftb.LogOnly {
		args = append(args, "--failtoban-log-only")
	}
	if len(ignoreIPs) > 0 {
		args = append(args, "--failtoban-ignore-cidrs", strings.Join(ignoreIPs, ","))
	}
	return args
}

func proxyVolumeMounts(gw *v1.SSHGateway, cfg validatedGatewayConfig) []corev1.VolumeMount {
	mounts := []corev1.VolumeMount{
		{Name: proxyServerKeyVolume, MountPath: proxyHostKeyDir, ReadOnly: true},
		{Name: proxyConfigVolume, MountPath: proxyConfigDir, ReadOnly: true},
		{Name: proxyIdentityVolume, MountPath: proxyIdentityDir, ReadOnly: true},
		{Name: proxyTmpVolume, MountPath: proxyTmpDir},
	}
	if cfg.snapshotURL != "" && cfg.snapshotVerifyPubKey != "" {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      proxySnapshotCacheVolume,
			MountPath: proxySnapshotCacheDir,
		})
	}
	if _, _, hasAutoWakeTok := autoWakeTokenSecretRef(gw); hasAutoWakeTok {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      proxyAutoWakeVolume,
			MountPath: proxyAutoWakeTokenDir,
			ReadOnly:  true,
		})
	}
	if auditEnabled(gw) {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      proxyRecordingsVolume,
			MountPath: proxyRecordingsDir,
		})
	}
	return mounts
}

func proxyVolumes(gw *v1.SSHGateway, hostKeySecret string, cfg validatedGatewayConfig) []corev1.Volume {
	tmpLimit := resource.MustParse("16Mi")
	vols := []corev1.Volume{
		proxyHostKeyVolume(gw, hostKeySecret, cfg.extraHostKeyDataKey),
		proxyConfigVolumeSpec(gw),
		{
			Name: proxyIdentityVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  naming.SSHIdentitySecretName,
				DefaultMode: new(int32(0o440)),
				Items: []corev1.KeyToPath{{
					Key:  sshgateway.SSHIdentityPrivateKeyKey,
					Path: proxyIdentityFile,
				}},
			}},
		},
		{
			Name: proxyTmpVolume,
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
				Medium:    corev1.StorageMediumMemory,
				SizeLimit: &tmpLimit,
			}},
		},
	}
	if cfg.snapshotURL != "" && cfg.snapshotVerifyPubKey != "" {
		snapshotLimit := resource.MustParse(defaultSnapshotCacheEmptyDirSize)
		vols = append(vols, corev1.Volume{
			Name: proxySnapshotCacheVolume,
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
				SizeLimit: &snapshotLimit,
			}},
		})
	}
	if secName, secKey, hasAutoWakeTok := autoWakeTokenSecretRef(gw); hasAutoWakeTok {
		vols = append(vols, corev1.Volume{
			Name: proxyAutoWakeVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  secName,
				DefaultMode: new(int32(0o440)),
				Items: []corev1.KeyToPath{{
					Key:  secKey,
					Path: proxyAutoWakeTokenFile,
				}},
			}},
		})
	}
	if auditEnabled(gw) {
		vols = append(vols, proxyRecordingsVolumeSpec(gw))
	}
	return vols
}

func proxyHostKeyVolume(gw *v1.SSHGateway, hostKeySecret, extraHostKeyDataKey string) corev1.Volume {
	if gw.Spec.ExtraHostKeySecretName == "" {
		return corev1.Volume{
			Name: proxyServerKeyVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  hostKeySecret,
				DefaultMode: new(int32(0o440)),
				Items: []corev1.KeyToPath{{
					Key:  sshgateway.SSHHostKeyKey,
					Path: sshgateway.SSHHostKeyKey,
				}},
			}},
		}
	}
	extraKey := extraHostKeyDataKey
	if extraKey == "" {
		extraKey = sshHostECDSAKey
	}
	return corev1.Volume{
		Name: proxyServerKeyVolume,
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
							Path: proxyExtraHostKeyFile,
						}},
					},
				},
			},
		}},
	}
}

// proxyConfigVolumeSpec pre-projects shard 0 (required: routes-00.dat) plus
// optional shard slots 1..MaxConfigShards-1 (routes-NN.dat) so scaling shard
// count up or down never mutates the Deployment pod template.
func proxyConfigVolumeSpec(gw *v1.SSHGateway) corev1.Volume {
	shard0File := sshgateway.RouteShardFileName(0)
	sources := make([]corev1.VolumeProjection, 0, sshgateway.MaxConfigShards)
	sources = append(sources, corev1.VolumeProjection{
		ConfigMap: &corev1.ConfigMapProjection{
			LocalObjectReference: corev1.LocalObjectReference{
				Name: naming.SSHGatewayConfigShardName(gw.Name, 0),
			},
			Items: []corev1.KeyToPath{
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
		Name: proxyConfigVolume,
		VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: new(int32(0o440)),
			Sources:     sources,
		}},
	}
}

func proxyRecordingsVolumeSpec(gw *v1.SSHGateway) corev1.Volume {
	if auditUsesPVC(gw) {
		return corev1.Volume{
			Name: proxyRecordingsVolume,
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
		Name: proxyRecordingsVolume,
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			SizeLimit: &limit,
		}},
	}
}

func proxyPDB(gw *v1.SSHGateway, name string) *policyv1.PodDisruptionBudget {
	spec := policyv1.PodDisruptionBudgetSpec{
		Selector: &metav1.LabelSelector{MatchLabels: proxyLabels(gw)},
	}
	if pdb := gw.Spec.PodDisruptionBudget; pdb != nil && pdb.MinAvailable != nil {
		spec.MinAvailable = new(*pdb.MinAvailable)
	} else if pdb != nil && pdb.MaxUnavailable != nil {
		spec.MaxUnavailable = new(*pdb.MaxUnavailable)
	} else {
		spec.MinAvailable = new(intstr.FromInt32(1))
	}
	objMeta := proxyMeta(gw, name)
	stampSpecHash(&objMeta, struct {
		Labels map[string]string
		Spec   policyv1.PodDisruptionBudgetSpec
	}{objMeta.Labels, spec})
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

func proxyNetworkPolicy(
	gw *v1.SSHGateway,
	name string,
	listener v1.SSHListener,
	backendNamespaces []string,
) *networkingv1.NetworkPolicy {
	return proxyNetworkPolicyWithSnapshot(gw, name, listener, backendNamespaces, "")
}

func proxyNetworkPolicyWithSnapshot(
	gw *v1.SSHGateway,
	name string,
	listener v1.SSHListener,
	backendNamespaces []string,
	snapshotURL string,
) *networkingv1.NetworkPolicy {
	var np v1.SSHGatewayNetworkPolicySpec
	if gw.Spec.NetworkPolicy != nil {
		np = *gw.Spec.NetworkPolicy
	}
	pPort := proxyProbePort(gw, listener.Port)
	ingress := []networkingv1.NetworkPolicyIngressRule{
		{
			From: cloneNetworkPolicyPeers(np.IngressFrom),
			Ports: []networkingv1.NetworkPolicyPort{{
				Protocol: new(corev1.ProtocolTCP),
				Port:     new(intstr.FromInt32(listener.Port)),
			}},
		},
		{
			// Allow kubelet HTTP /healthz and /readyz checks on the dedicated probe port.
			Ports: []networkingv1.NetworkPolicyPort{{
				Protocol: new(corev1.ProtocolTCP),
				Port:     new(intstr.FromInt32(pPort)),
			}},
		},
	}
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
	} else {
		if backendRule, ok := defaultBackendEgressRule(backendNamespaces); ok {
			egress = append(egress, backendRule)
		}
		if snapRule, ok := snapshotEgressRule(gw.Namespace, snapshotURL); ok {
			egress = append(egress, snapRule)
		}
		if gw.Spec.AutoWake != nil && gw.Spec.AutoWake.Enabled {
			if wakeRule, ok := snapshotEgressRule(gw.Namespace, strings.TrimSpace(gw.Spec.AutoWake.URL)); ok {
				egress = append(egress, wakeRule)
			}
		}
	}

	objMeta := proxyMeta(gw, name)
	spec := networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: proxyLabels(gw)},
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
	cleanNS := make([]string, 0, len(backendNamespaces))
	for _, ns := range backendNamespaces {
		if ns != "" {
			cleanNS = append(cleanNS, ns)
		}
	}
	if len(cleanNS) == 0 {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	slices.Sort(cleanNS)
	cleanNS = slices.Compact(cleanNS)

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

// snapshotEgressRule permits TCP egress from Hyperscale proxy Pods to the
// controller's signed snapshot endpoint. When snapshotURL targets a Kubernetes
// Service DNS name (<svc>.<ns>.svc...), egress is scoped to <ns>; otherwise it
// defaults to the gateway namespace so default NetworkPolicies never wildcard
// all namespaces.
func snapshotEgressRule(gwNamespace, snapshotURL string) (networkingv1.NetworkPolicyEgressRule, bool) {
	if snapshotURL == "" {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	u, err := url.Parse(snapshotURL)
	if err != nil || u.Hostname() == "" {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	var port int32
	if rawPort := u.Port(); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return networkingv1.NetworkPolicyEgressRule{}, false
		}
		port = int32(p)
	} else if u.Scheme == schemeHTTPS {
		port = 443
	} else {
		port = 80
	}
	targetNS := gwNamespace
	if parts := strings.Split(u.Hostname(), "."); len(parts) >= 3 && parts[2] == "svc" && parts[1] != "" {
		targetNS = parts[1]
	}
	rule := networkingv1.NetworkPolicyEgressRule{
		Ports: []networkingv1.NetworkPolicyPort{{
			Protocol: new(corev1.ProtocolTCP),
			Port:     new(intstr.FromInt32(port)),
		}},
	}
	if targetNS != "" {
		rule.To = []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{labelNamespaceMetadataName: targetNS},
			},
		}}
	}
	return rule, true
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
