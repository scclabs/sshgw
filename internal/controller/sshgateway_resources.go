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
	"fmt"
	"maps"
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

	v1alpha1 "github.com/scclabs/sshgw/api/v1alpha1"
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

// sshpiperPluginPath runs the yaml plugin of sshpiper, which routes logins by
// the config file it is given. The image keeps the plugin off PATH, so it is
// named by its path. The yaml plugin ships in the "full" image.
const (
	sshpiperPluginPath          = "/sshpiperd/plugins/yaml"
	sshpiperMetricsPluginPath   = "/sshpiperd/plugins/metrics"
	sshpiperFailToBanPluginPath = "/sshpiperd/plugins/failtoban"
)

const (
	// sshpiperServerKeyDir is where the gateway's host keys are mounted.
	sshpiperServerKeyDir = "/etc/sshpiper"
	// sshpiperExtraHostKeyFile is the projected filename of an extra host key.
	sshpiperExtraHostKeyFile = "ssh_host_extra_key"
	// sshpiperConfigDir is where the routing table is mounted.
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
	sshpiperIdentityFile = sshPrivateKeyKey

	defaultMetricsPort                   int32 = 9000
	defaultFailToBanMaxFailures          int32 = 5
	defaultFailToBanDuration                   = 60 * time.Minute
	defaultTerminationGracePeriodSeconds int64 = 300
	minLoginGraceTime                          = time.Second
	maxLoginGraceTime                          = 10 * time.Minute
	maxProxyReadHeaderTimeout                  = 30 * time.Second
	defaultAuditEmptyDirSize                   = "256Mi"

	ignoreIPFlag               = "--ignore-ip"
	loopbackIPv4CIDR           = "127.0.0.1/32"
	loopbackIPv6CIDR           = "::1/128"
	labelNamespaceMetadataName = "kubernetes.io/metadata.name"
	eventActionReconcile       = "Reconcile"
)

type validatedGatewayConfig struct {
	listener          v1alpha1.SSHListener
	sourceRanges      []string
	proxyAllowedAddrs []string
	failToBanIgnores  []string
	extraHostKeyPub   ssh.PublicKey
}

func (r *SSHGatewayReconciler) validateGatewaySpec(
	ctx context.Context,
	gw *v1alpha1.SSHGateway,
) (validatedGatewayConfig, string, string, error) {
	if gw.Namespace != r.GatewayNamespace {
		return validatedGatewayConfig{}, v1alpha1.SSHReasonNotGatewayNamespace,
			"SSHGateways are served in the gateway namespace only", nil
	}
	if len(gw.Spec.Listeners) == 0 {
		return validatedGatewayConfig{}, v1alpha1.SSHReasonInvalid, "the SSHGateway has no listener", nil
	}
	listener := gw.Spec.Listeners[0]
	if _, err := validateAllowedRoutes(listener); err != nil {
		return validatedGatewayConfig{}, v1alpha1.SSHReasonInvalid, err.Error(), nil
	}
	if strings.TrimSpace(gw.Spec.ExternalHost) != "" && normalizeExternalHost(gw.Spec.ExternalHost, listener.Port) == "" {
		return validatedGatewayConfig{}, v1alpha1.SSHReasonInvalid, "invalid externalHost", nil
	}
	sourceRanges, err := sshgateway.ParseCIDRList(gw.Spec.LoadBalancerSourceRanges)
	if err != nil {
		return validatedGatewayConfig{}, v1alpha1.SSHReasonInvalidCIDR,
			fmt.Sprintf("invalid loadBalancerSourceRanges: %s", err), nil
	}

	proxyAddrs, ftbIgnores, reason, msg := validateGatewayOptions(gw, listener)
	if reason != "" {
		return validatedGatewayConfig{}, reason, msg, nil
	}

	extraPub, reason, msg, err := validateExtraHostKey(ctx, r.Client, gw)
	if err != nil || reason != "" {
		return validatedGatewayConfig{}, reason, msg, err
	}

	return validatedGatewayConfig{
		listener:          listener,
		sourceRanges:      sourceRanges,
		proxyAllowedAddrs: proxyAddrs,
		failToBanIgnores:  ftbIgnores,
		extraHostKeyPub:   extraPub,
	}, "", "", nil
}

func validateGatewayOptions(gw *v1alpha1.SSHGateway, listener v1alpha1.SSHListener) ([]string, []string, string, string) {
	if gw.Spec.LoginGraceTime != nil {
		d := gw.Spec.LoginGraceTime.Duration
		if d < minLoginGraceTime || d > maxLoginGraceTime {
			return nil, nil, v1alpha1.SSHReasonInvalid, "loginGraceTime must be between 1s and 10m"
		}
	}
	if strings.ContainsRune(gw.Spec.BannerText, '\x00') {
		return nil, nil, v1alpha1.SSHReasonInvalid, "bannerText must not contain NUL bytes"
	}
	proxyAddrs, reason, msg := validateProxyProtocol(gw.Spec.ProxyProtocol)
	if reason != "" {
		return nil, nil, reason, msg
	}
	ftbIgnores, reason, msg := validateFailToBan(gw.Spec.FailToBan)
	if reason != "" {
		return nil, nil, reason, msg
	}
	if metricsEnabled(gw) && metricsPort(gw) == listener.Port {
		return nil, nil, v1alpha1.SSHReasonInvalid, "metrics.port must not equal the listener port"
	}
	if reason, msg := validateAuditAndPDB(gw); reason != "" {
		return nil, nil, reason, msg
	}
	return proxyAddrs, ftbIgnores, "", ""
}

func validateProxyProtocol(pp *v1alpha1.SSHGatewayProxyProtocolSpec) ([]string, string, string) {
	if pp == nil || !pp.Enabled {
		return nil, "", ""
	}
	if len(pp.AllowedAddresses) == 0 {
		return nil, v1alpha1.SSHReasonInvalid, "proxyProtocol.allowedAddresses must be non-empty when proxyProtocol is enabled"
	}
	addrs, err := sshgateway.ParseIPOrCIDRList(pp.AllowedAddresses)
	if err != nil {
		return nil, v1alpha1.SSHReasonInvalidCIDR, fmt.Sprintf("invalid proxyProtocol.allowedAddresses: %s", err)
	}
	if pp.ReadHeaderTimeout != nil {
		d := pp.ReadHeaderTimeout.Duration
		if d <= 0 || d > maxProxyReadHeaderTimeout {
			return nil, v1alpha1.SSHReasonInvalid, "proxyProtocol.readHeaderTimeout must be greater than 0 and at most 30s"
		}
	}
	return addrs, "", ""
}

func validateFailToBan(ftb *v1alpha1.SSHGatewayFailToBanSpec) ([]string, string, string) {
	if ftb == nil || !ftb.Enabled {
		return nil, "", ""
	}
	if ftb.BanDuration != nil && ftb.BanDuration.Duration <= 0 {
		return nil, v1alpha1.SSHReasonInvalid, "failToBan.banDuration must be positive"
	}
	ignores, err := sshgateway.ParseIPOrCIDRList(ftb.IgnoreIPs)
	if err != nil {
		return nil, v1alpha1.SSHReasonInvalidCIDR, fmt.Sprintf("invalid failToBan.ignoreIPs: %s", err)
	}
	return ignores, "", ""
}

func validateAuditAndPDB(gw *v1alpha1.SSHGateway) (string, string) {
	if auditEnabled(gw) {
		hasPVC := gw.Spec.Audit.PersistentVolumeClaimName != ""
		if hasPVC == gw.Spec.Audit.EmptyDir {
			return v1alpha1.SSHReasonInvalid, "when audit is enabled, specify exactly one of persistentVolumeClaimName or emptyDir"
		}
		if gw.Spec.Audit.EmptyDirSizeLimit != nil && gw.Spec.Audit.EmptyDirSizeLimit.Sign() <= 0 {
			return v1alpha1.SSHReasonInvalid, "audit.emptyDirSizeLimit must be positive"
		}
	}
	if pdbEnabled(gw) && gw.Spec.PodDisruptionBudget.MinAvailable != nil && gw.Spec.PodDisruptionBudget.MaxUnavailable != nil {
		return v1alpha1.SSHReasonInvalid, "podDisruptionBudget.minAvailable and maxUnavailable are mutually exclusive"
	}
	return "", ""
}

func validateExtraHostKey(
	ctx context.Context,
	c client.Reader,
	gw *v1alpha1.SSHGateway,
) (ssh.PublicKey, string, string, error) {
	secretName := gw.Spec.ExtraHostKeySecretName
	if secretName == "" {
		return nil, "", "", nil
	}
	if secretName == naming.SSHIdentitySecretName {
		return nil, v1alpha1.SSHReasonInvalid, "extraHostKeySecretName must not reference the platform identity Secret", nil
	}
	if secretName == naming.SSHHostKeySecret(naming.SSHGatewayName(gw.Name)) {
		return nil, v1alpha1.SSHReasonInvalid, "extraHostKeySecretName must not reference the gateway primary host key Secret", nil
	}
	sec := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: secretName}, sec); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, v1alpha1.SSHReasonInvalid, fmt.Sprintf("extraHostKeySecretName Secret %q not found", secretName), nil
		}
		return nil, "", "", err
	}
	pub, err := sshgateway.PublicKeyOf(sec.Data[sshgateway.SSHHostKeyKey])
	if err != nil {
		return nil, v1alpha1.SSHReasonInvalid,
			fmt.Sprintf("extraHostKeySecretName Secret %q has invalid private key under %q: %s",
				secretName, sshgateway.SSHHostKeyKey, err), nil
	}
	if pub.Type() == ssh.KeyAlgoED25519 {
		return nil, v1alpha1.SSHReasonInvalid,
			fmt.Sprintf("extraHostKeySecretName Secret %q must use a different key algorithm (e.g. ECDSA or RSA) than the primary %s host key",
				secretName, ssh.KeyAlgoED25519), nil
	}
	return pub, "", "", nil
}

func metricsEnabled(gw *v1alpha1.SSHGateway) bool {
	return gw.Spec.Metrics != nil && gw.Spec.Metrics.Enabled
}

func metricsPort(gw *v1alpha1.SSHGateway) int32 {
	if gw.Spec.Metrics != nil && gw.Spec.Metrics.Port > 0 {
		return gw.Spec.Metrics.Port
	}
	return defaultMetricsPort
}

func failToBanEnabled(gw *v1alpha1.SSHGateway) bool {
	return gw.Spec.FailToBan != nil && gw.Spec.FailToBan.Enabled
}

func auditEnabled(gw *v1alpha1.SSHGateway) bool {
	return gw.Spec.Audit != nil && gw.Spec.Audit.Enabled
}

func auditUsesPVC(gw *v1alpha1.SSHGateway) bool {
	return auditEnabled(gw) && gw.Spec.Audit.PersistentVolumeClaimName != ""
}

func auditFormat(gw *v1alpha1.SSHGateway) string {
	if gw.Spec.Audit != nil && gw.Spec.Audit.Format != "" {
		return string(gw.Spec.Audit.Format)
	}
	return string(v1alpha1.SSHScreenRecordingFormatAsciicast)
}

func auditUsernameAsSubdir(gw *v1alpha1.SSHGateway) bool {
	if gw.Spec.Audit != nil && gw.Spec.Audit.UsernameAsSubdir != nil {
		return *gw.Spec.Audit.UsernameAsSubdir
	}
	return true
}

func pdbEnabled(gw *v1alpha1.SSHGateway) bool {
	return gw.Spec.PodDisruptionBudget != nil && gw.Spec.PodDisruptionBudget.Enabled
}

func networkPolicyEnabled(gw *v1alpha1.SSHGateway) bool {
	return gw.Spec.NetworkPolicy != nil && gw.Spec.NetworkPolicy.Enabled
}

func gatewayLogLevel(gw *v1alpha1.SSHGateway) string {
	if gw.Spec.LogLevel != "" {
		return string(gw.Spec.LogLevel)
	}
	return string(v1alpha1.SSHLogLevelInfo)
}

func (r *SSHGatewayReconciler) reconcileService(
	ctx context.Context,
	gw *v1alpha1.SSHGateway,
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
	if err := r.Get(ctx, key, existing); err != nil {
		return nil, err
	}
	return existing, nil
}

func (r *SSHGatewayReconciler) reconcileMetricsService(ctx context.Context, gw *v1alpha1.SSHGateway) error {
	name := naming.SSHGatewayMetricsServiceName(gw.Name)
	if !metricsEnabled(gw) {
		existing := &corev1.Service{}
		err := r.Get(ctx, types.NamespacedName{Namespace: gw.Namespace, Name: name}, existing)
		if err != nil {
			return client.IgnoreNotFound(err)
		}
		if metav1.IsControlledBy(existing, gw) {
			return client.IgnoreNotFound(r.Delete(ctx, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
			}))
		}
		return nil
	}
	desired := sshpiperMetricsService(gw, name)
	_, err := r.reconcileService(ctx, gw, desired)
	return err
}

func (r *SSHGatewayReconciler) reconcileConfigShards(
	ctx context.Context,
	gw *v1alpha1.SSHGateway,
	shards []sshgateway.ConfigShard,
) error {
	keep := make(map[string]struct{}, len(shards))
	for _, shard := range shards {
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
	gw *v1alpha1.SSHGateway,
	desired *corev1.ConfigMap,
) error {
	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if err == nil &&
		metav1.IsControlledBy(existing, gw) &&
		maps.Equal(existing.Labels, desired.Labels) &&
		maps.Equal(existing.Data, desired.Data) {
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

func (r *SSHGatewayReconciler) reconcileDeployment(
	ctx context.Context,
	gw *v1alpha1.SSHGateway,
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
	if err := r.Get(ctx, key, existing); err != nil {
		return nil, err
	}
	return existing, nil
}

func (r *SSHGatewayReconciler) reconcilePDB(ctx context.Context, gw *v1alpha1.SSHGateway, name string) error {
	key := types.NamespacedName{Namespace: gw.Namespace, Name: name}
	existing := &policyv1.PodDisruptionBudget{}
	err := r.Get(ctx, key, existing)
	if !pdbEnabled(gw) {
		if err != nil {
			return client.IgnoreNotFound(err)
		}
		if metav1.IsControlledBy(existing, gw) {
			return client.IgnoreNotFound(r.Delete(ctx, &policyv1.PodDisruptionBudget{
				ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
			}))
		}
		return nil
	}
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
	gw *v1alpha1.SSHGateway,
	name string,
	listener v1alpha1.SSHListener,
	backendNamespaces []string,
) error {
	key := types.NamespacedName{Namespace: gw.Namespace, Name: name}
	existing := &networkingv1.NetworkPolicy{}
	err := r.Get(ctx, key, existing)
	if !networkPolicyEnabled(gw) {
		if err != nil {
			return client.IgnoreNotFound(err)
		}
		if metav1.IsControlledBy(existing, gw) {
			return client.IgnoreNotFound(r.Delete(ctx, &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name},
			}))
		}
		return nil
	}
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

func serviceMatches(gw *v1alpha1.SSHGateway, existing, desired *corev1.Service) bool {
	if !metav1.IsControlledBy(existing, gw) ||
		!maps.Equal(existing.Labels, desired.Labels) ||
		!serviceAnnotationsMatch(existing.Annotations, desired.Annotations) {
		return false
	}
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
	existingTracked := existing[naming.AnnotationManagedServiceAnnotations]
	desiredTracked := desired[naming.AnnotationManagedServiceAnnotations]
	if existingTracked != desiredTracked {
		return false
	}
	if desiredTracked == "" {
		return true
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

func deploymentMatches(gw *v1alpha1.SSHGateway, existing, desired *appsv1.Deployment) bool {
	if !metav1.IsControlledBy(existing, gw) ||
		!maps.Equal(existing.Labels, desired.Labels) ||
		!maps.Equal(existing.Spec.Template.Labels, desired.Spec.Template.Labels) ||
		!podTemplateAnnotationsMatch(existing.Spec.Template.Annotations, desired.Spec.Template.Annotations) ||
		!equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) {
		return false
	}
	if !ptrEqual(existing.Spec.Replicas, desired.Spec.Replicas) ||
		!deploymentStrategyMatches(existing.Spec.Strategy, desired.Spec.Strategy) {
		return false
	}
	return podSpecMatches(&existing.Spec.Template.Spec, &desired.Spec.Template.Spec)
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

func deploymentStrategyMatches(existing, desired appsv1.DeploymentStrategy) bool {
	if existing.Type != desired.Type {
		return false
	}
	if desired.Type == appsv1.RecreateDeploymentStrategyType {
		return existing.RollingUpdate == nil
	}
	return equality.Semantic.DeepEqual(existing.RollingUpdate, desired.RollingUpdate)
}

func podSpecMatches(existing, desired *corev1.PodSpec) bool {
	if existing.AutomountServiceAccountToken == nil || *existing.AutomountServiceAccountToken {
		return false
	}
	if !ptrEqual(existing.TerminationGracePeriodSeconds, desired.TerminationGracePeriodSeconds) ||
		existing.PriorityClassName != desired.PriorityClassName ||
		!slices.Equal(existing.ImagePullSecrets, desired.ImagePullSecrets) ||
		!maps.Equal(existing.NodeSelector, desired.NodeSelector) ||
		!equality.Semantic.DeepEqual(existing.Tolerations, desired.Tolerations) ||
		!equality.Semantic.DeepEqual(existing.Affinity, desired.Affinity) ||
		!equality.Semantic.DeepEqual(existing.TopologySpreadConstraints, desired.TopologySpreadConstraints) ||
		!equality.Semantic.DeepEqual(existing.SecurityContext, desired.SecurityContext) ||
		!equality.Semantic.DeepEqual(existing.Volumes, desired.Volumes) {
		return false
	}
	if len(existing.Containers) != 1 || len(desired.Containers) != 1 {
		return false
	}
	return containerMatches(&existing.Containers[0], &desired.Containers[0])
}

func containerMatches(existing, desired *corev1.Container) bool {
	return existing.Name == desired.Name &&
		existing.Image == desired.Image &&
		slices.Equal(existing.Args, desired.Args) &&
		equality.Semantic.DeepEqual(existing.Env, desired.Env) &&
		equality.Semantic.DeepEqual(existing.Ports, desired.Ports) &&
		equality.Semantic.DeepEqual(existing.Resources, desired.Resources) &&
		equality.Semantic.DeepEqual(existing.ReadinessProbe, desired.ReadinessProbe) &&
		equality.Semantic.DeepEqual(existing.LivenessProbe, desired.LivenessProbe) &&
		equality.Semantic.DeepEqual(existing.VolumeMounts, desired.VolumeMounts) &&
		equality.Semantic.DeepEqual(existing.SecurityContext, desired.SecurityContext)
}

func pdbMatches(gw *v1alpha1.SSHGateway, existing, desired *policyv1.PodDisruptionBudget) bool {
	return metav1.IsControlledBy(existing, gw) &&
		maps.Equal(existing.Labels, desired.Labels) &&
		equality.Semantic.DeepEqual(existing.Spec.Selector, desired.Spec.Selector) &&
		equality.Semantic.DeepEqual(existing.Spec.MinAvailable, desired.Spec.MinAvailable) &&
		equality.Semantic.DeepEqual(existing.Spec.MaxUnavailable, desired.Spec.MaxUnavailable)
}

func networkPolicyMatches(gw *v1alpha1.SSHGateway, existing, desired *networkingv1.NetworkPolicy) bool {
	return metav1.IsControlledBy(existing, gw) &&
		maps.Equal(existing.Labels, desired.Labels) &&
		equality.Semantic.DeepEqual(existing.Spec, desired.Spec)
}

func sshpiperMeta(gw *v1alpha1.SSHGateway, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Namespace: gw.Namespace,
		Name:      name,
		Labels:    sshpiperLabels(gw),
	}
}

// sshpiperLabels select the sshpiper pods of gw.
func sshpiperLabels(gw *v1alpha1.SSHGateway) map[string]string {
	return map[string]string{
		naming.LabelManagedBy:  naming.ManagedBy,
		naming.LabelComponent:  naming.ComponentSSHGateway,
		naming.LabelSSHGateway: gw.Name,
	}
}

func sshpiperService(gw *v1alpha1.SSHGateway, name string, port int32, sourceRanges []string) *corev1.Service {
	objMeta := sshpiperMeta(gw, name)
	if len(gw.Spec.ServiceAnnotations) > 0 {
		ann := maps.Clone(gw.Spec.ServiceAnnotations)
		delete(ann, naming.AnnotationManagedServiceAnnotations)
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
	return &corev1.Service{
		ObjectMeta: objMeta,
		Spec:       spec,
	}
}

func sshpiperMetricsService(gw *v1alpha1.SSHGateway, name string) *corev1.Service {
	mPort := metricsPort(gw)
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: gw.Namespace,
			Name:      name,
			Labels: map[string]string{
				naming.LabelManagedBy:  naming.ManagedBy,
				naming.LabelComponent:  naming.ComponentSSHGatewayMetrics,
				naming.LabelSSHGateway: gw.Name,
			},
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: sshpiperLabels(gw),
			Ports: []corev1.ServicePort{{
				Name:       metricsPortName,
				Port:       mPort,
				TargetPort: intstr.FromInt32(mPort),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}
}

// sshpiperConfigShardMap holds one shard of the sshpiper routing table of gw.
func sshpiperConfigShardMap(gw *v1alpha1.SSHGateway, shard sshgateway.ConfigShard) *corev1.ConfigMap {
	lbls := sshpiperLabels(gw)
	lbls[naming.LabelConfigShard] = strconv.Itoa(shard.Index)
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: gw.Namespace,
			Name:      naming.SSHGatewayConfigShardName(gw.Name, shard.Index),
			Labels:    lbls,
		},
		Data: map[string]string{shard.FileName: string(shard.Data)},
	}
}

func sshpiperResources(gw *v1alpha1.SSHGateway) corev1.ResourceRequirements {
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

func sshpiperDeploymentStrategy(gw *v1alpha1.SSHGateway, replicas int32) appsv1.DeploymentStrategy {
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

// sshpiperDeployment runs sshpiper with the yaml plugin (and optional metrics
// and failtoban plugins). It runs unprivileged, without forwarding, and has no
// API access: it reads only its mounted files.
func sshpiperDeployment(
	gw *v1alpha1.SSHGateway,
	name, image string,
	cfg validatedGatewayConfig,
	hostKeySecret string,
	shardCount int,
) *appsv1.Deployment {
	selectorLabels := sshpiperLabels(gw)
	podLabels := make(map[string]string, len(selectorLabels)+len(gw.Spec.PodLabels))
	maps.Copy(podLabels, gw.Spec.PodLabels)
	maps.Copy(podLabels, selectorLabels)

	podAnnotations := sshpiperPodAnnotations(gw)
	replicas := int32(1)
	if gw.Spec.Replicas != nil && *gw.Spec.Replicas > 0 {
		replicas = *gw.Spec.Replicas
	}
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
	if failToBanEnabled(gw) {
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

	return &appsv1.Deployment{
		ObjectMeta: sshpiperMeta(gw, name),
		Spec: appsv1.DeploymentSpec{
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
						FSGroup:      new(sshpiperUID),
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
					Containers: []corev1.Container{{
						Name:      "sshpiper",
						Image:     image,
						Args:      sshpiperArgs(gw, cfg, shardCount),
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
					Volumes: sshpiperVolumes(gw, name, hostKeySecret, shardCount),
				},
			},
		},
	}
}

func sshpiperPodAnnotations(gw *v1alpha1.SSHGateway) map[string]string {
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
			out = make(map[string]string, len(gw.Spec.PodAnnotations))
		}
		maps.Copy(out, gw.Spec.PodAnnotations)
	}
	return out
}

func sshpiperArgs(gw *v1alpha1.SSHGateway, cfg validatedGatewayConfig, shardCount int) []string {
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
		args = append(args, "--banner-text", gw.Spec.BannerText)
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
	// Plugin 1: yaml MUST be first so NextAuthMethods only offers publickey.
	configArg := sshpiperConfigDir + "/" + sshgateway.ConfigKey
	if shardCount > 1 {
		configArg = sshpiperConfigDir + "/*.yaml"
	}
	args = append(args,
		sshpiperPluginPath,
		"--config", configArg,
		// The config is a read-only mount that the fsGroup makes
		// group-readable, which the plugin's 0400 check refuses.
		"--no-check-perm",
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

func appendFailToBanArgs(args []string, ftb *v1alpha1.SSHGatewayFailToBanSpec, ignoreIPs []string) []string {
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

func sshpiperVolumeMounts(gw *v1alpha1.SSHGateway) []corev1.VolumeMount {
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

func sshpiperVolumes(gw *v1alpha1.SSHGateway, name, hostKeySecret string, shardCount int) []corev1.Volume {
	tmpLimit := resource.MustParse("16Mi")
	vols := []corev1.Volume{
		sshpiperHostKeyVolume(gw, hostKeySecret),
		sshpiperConfigVolumeSpec(gw, name, shardCount),
		{
			Name: sshpiperIdentityVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  naming.SSHIdentitySecretName,
				DefaultMode: new(int32(0o440)),
				Items: []corev1.KeyToPath{{
					Key:  sshPrivateKeyKey,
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

func sshpiperHostKeyVolume(gw *v1alpha1.SSHGateway, hostKeySecret string) corev1.Volume {
	if gw.Spec.ExtraHostKeySecretName == "" {
		return corev1.Volume{
			Name: sshpiperServerKeyVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  hostKeySecret,
				DefaultMode: new(int32(0o440)),
			}},
		}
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
							Key:  sshgateway.SSHHostKeyKey,
							Path: sshpiperExtraHostKeyFile,
						}},
					},
				},
			},
		}},
	}
}

func sshpiperConfigVolumeSpec(gw *v1alpha1.SSHGateway, name string, shardCount int) corev1.Volume {
	if shardCount <= 1 {
		return corev1.Volume{
			Name: sshpiperConfigVolume,
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: name},
				DefaultMode:          new(int32(0o440)),
			}},
		}
	}
	sources := make([]corev1.VolumeProjection, 0, shardCount)
	for i := range shardCount {
		proj := &corev1.ConfigMapProjection{
			LocalObjectReference: corev1.LocalObjectReference{
				Name: naming.SSHGatewayConfigShardName(gw.Name, i),
			},
		}
		if i >= 1 {
			proj.Optional = new(true)
		}
		sources = append(sources, corev1.VolumeProjection{ConfigMap: proj})
	}
	return corev1.Volume{
		Name: sshpiperConfigVolume,
		VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: new(int32(0o440)),
			Sources:     sources,
		}},
	}
}

func sshpiperRecordingsVolumeSpec(gw *v1alpha1.SSHGateway) corev1.Volume {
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

func sshpiperPDB(gw *v1alpha1.SSHGateway, name string) *policyv1.PodDisruptionBudget {
	spec := policyv1.PodDisruptionBudgetSpec{
		Selector: &metav1.LabelSelector{MatchLabels: sshpiperLabels(gw)},
	}
	if gw.Spec.PodDisruptionBudget.MinAvailable != nil {
		spec.MinAvailable = new(*gw.Spec.PodDisruptionBudget.MinAvailable)
	} else if gw.Spec.PodDisruptionBudget.MaxUnavailable != nil {
		spec.MaxUnavailable = new(*gw.Spec.PodDisruptionBudget.MaxUnavailable)
	} else {
		spec.MinAvailable = new(intstr.FromInt32(1))
	}
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: sshpiperMeta(gw, name),
		Spec:       spec,
	}
}

func sshpiperNetworkPolicy(
	gw *v1alpha1.SSHGateway,
	name string,
	listener v1alpha1.SSHListener,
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
		ingress = append(ingress, networkingv1.NetworkPolicyIngressRule{
			From: cloneNetworkPolicyPeers(np.MetricsIngressFrom),
			Ports: []networkingv1.NetworkPolicyPort{{
				Protocol: new(corev1.ProtocolTCP),
				Port:     new(intstr.FromInt32(metricsPort(gw))),
			}},
		})
	}

	dnsPort := intstr.FromInt32(53)
	egressPeers := cloneNetworkPolicyPeers(np.EgressTo)
	if len(egressPeers) == 0 {
		egressPeers = defaultBackendEgressPeers(gw.Namespace, listener, backendNamespaces)
	}
	egress := []networkingv1.NetworkPolicyEgressRule{
		{
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: new(corev1.ProtocolUDP), Port: new(dnsPort)},
				{Protocol: new(corev1.ProtocolTCP), Port: new(dnsPort)},
			},
		},
		{
			To: egressPeers,
		},
	}

	return &networkingv1.NetworkPolicy{
		ObjectMeta: sshpiperMeta(gw, name),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: sshpiperLabels(gw)},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: ingress,
			Egress:  egress,
		},
	}
}

func defaultBackendEgressPeers(
	gwNS string,
	listener v1alpha1.SSHListener,
	backendNamespaces []string,
) []networkingv1.NetworkPolicyPeer {
	from := v1alpha1.RouteNamespacesSame
	if listener.AllowedRoutes != nil && listener.AllowedRoutes.Namespaces != nil && listener.AllowedRoutes.Namespaces.From != "" {
		from = listener.AllowedRoutes.Namespaces.From
	}
	switch from {
	case v1alpha1.RouteNamespacesAll:
		return []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}}
	case v1alpha1.RouteNamespacesSelector:
		peers := make([]networkingv1.NetworkPolicyPeer, 0, 1+len(backendNamespaces))
		if listener.AllowedRoutes.Namespaces.Selector != nil {
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				NamespaceSelector: listener.AllowedRoutes.Namespaces.Selector.DeepCopy(),
			})
		}
		for _, ns := range backendNamespaces {
			if ns == "" {
				continue
			}
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{labelNamespaceMetadataName: ns},
				},
			})
		}
		return peers
	default:
		peers := make([]networkingv1.NetworkPolicyPeer, 0, 1+len(backendNamespaces))
		peers = append(peers, networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}})
		for _, ns := range backendNamespaces {
			if ns == "" || ns == gwNS {
				continue
			}
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{labelNamespaceMetadataName: ns},
				},
			})
		}
		return peers
	}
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
