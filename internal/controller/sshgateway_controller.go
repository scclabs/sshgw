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
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const defaultGatewayConcurrency = 4

// SSHGatewayReconciler serves each SSHGateway in GatewayNamespace with its own
// sshpiper Deployment. The configuration it writes is sshpiper's routing table,
// one pipe per active rule of each attached SSHRoute.
type SSHGatewayReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// GatewayNamespace is where the platform keeps the SSH identity and where
	// SSHGateways are served.
	GatewayNamespace string
	// GatewayImage is the sshpiper image that serves the gateways.
	GatewayImage string
	// MaxConcurrentReconciles bounds parallel SSHGateway reconciles.
	MaxConcurrentReconciles int
	// Recorder emits Kubernetes Events on condition and lifecycle transitions.
	Recorder events.EventRecorder
	// Now returns the current time; defaults to time.Now when nil.
	Now func() time.Time
}

func (r *SSHGatewayReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *SSHGatewayReconciler) inGatewayNamespace(namespace string) bool {
	return r.GatewayNamespace == "" || namespace == r.GatewayNamespace
}

// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgateways,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgateways/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgatewayclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshroutes,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshreferencegrants,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services;secrets;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile serves the SSHGateway in the gateway namespace and reconciles its
// data-plane resources (Deployment, Services, sharded ConfigMaps, host key
// Secret, optional PDB and NetworkPolicy).
func (r *SSHGatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	orig := &v1alpha1.SSHGateway{}
	if err := r.Get(ctx, req.NamespacedName, orig); err != nil {
		if apierrors.IsNotFound(err) {
			if r.inGatewayNamespace(req.Namespace) {
				clearGatewayMetrics(req.Name)
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !orig.DeletionTimestamp.IsZero() {
		// The owned objects are garbage collected with the gateway.
		if r.inGatewayNamespace(orig.Namespace) {
			clearGatewayMetrics(orig.Name)
		}
		return ctrl.Result{}, nil
	}
	ours, err := ownsClass(ctx, r.Client, orig.Spec.GatewayClassName)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !ours {
		if r.inGatewayNamespace(orig.Namespace) {
			clearGatewayMetrics(orig.Name)
		}
		return ctrl.Result{}, nil
	}

	gw := orig.DeepCopy()
	requeueAfter, err := r.program(ctx, gw)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !equality.Semantic.DeepEqual(orig.Status, gw.Status) {
		if err := r.Status().Patch(ctx, gw, client.MergeFrom(orig)); err != nil {
			return ctrl.Result{}, err
		}
		emitConditionTransitionEvents(r.Recorder, gw, orig.Status.Conditions, gw.Status.Conditions)
	}
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// program makes the cluster serve gw and sets its status to what it did.
func (r *SSHGatewayReconciler) program(ctx context.Context, gw *v1alpha1.SSHGateway) (time.Duration, error) {
	log := logf.FromContext(ctx)
	now := r.now()
	gen := gw.Generation
	start := time.Now()

	cfg, reason, msg, err := r.validateGatewaySpec(ctx, gw)
	if err != nil {
		return 0, err
	}
	if reason != "" {
		r.reject(gw, reason, msg)
		return 0, nil
	}

	planRes, err := planSSHGateway(ctx, r.Client, r.GatewayNamespace, gw, now)
	if err != nil {
		return 0, err
	}
	planDuration := time.Since(start)

	shards, err := planRes.plan.Config.MarshalSharded(sshgateway.DefaultMaxShardBytes)
	if err != nil {
		if errors.Is(err, sshgateway.ErrConfigTooLarge) {
			r.reject(gw, v1alpha1.SSHReasonConfigTooLarge, err.Error())
			return 0, nil
		}
		return 0, err
	}
	var totalConfigBytes int64
	for _, s := range shards {
		totalConfigBytes += int64(len(s.Data))
	}

	name := naming.SSHGatewayName(gw.Name)
	hostKey, createdHostKey, err := r.ensureHostKey(ctx, gw, naming.SSHHostKeySecret(name))
	if err != nil {
		return 0, err
	}
	if createdHostKey {
		emitNormalEvent(r.Recorder, gw, "HostKeyCreated", eventActionReconcile,
			fmt.Sprintf("Created SSH host key Secret %q", hostKey.Name))
	}
	var hostKeyFP string
	if hostKeyPub, err := sshgateway.PublicKeyOf(hostKey.Data[sshgateway.SSHHostKeyKey]); err == nil {
		hostKeyFP = sshgateway.FingerprintSHA256(hostKeyPub)
	}

	idRes, err := ensureSSHIdentity(ctx, r.Client, r.GatewayNamespace)
	if err != nil {
		return 0, err
	}
	emitIdentityEvent(r.Recorder, gw, idRes)

	svc, deploy, err := r.reconcileGatewayResources(ctx, gw, name, cfg, hostKey.Name, shards, planRes.backendNamespaces)
	if err != nil {
		return 0, err
	}

	gw.Status.Addresses = gatewayAddresses(gw, svc, cfg.listener.Port)
	gw.Status.Listeners = []v1alpha1.SSHListenerStatus{{
		Name:           cfg.listener.Name,
		AttachedRoutes: int32(planRes.plan.AcceptedRoutes),
	}}
	gw.Status.HostKeyFingerprint = hostKeyFP
	gw.Status.ExtraHostKeyFingerprint = sshgateway.FingerprintSHA256(cfg.extraHostKeyPub)
	if idRes != nil {
		gw.Status.IdentityPublicKeyFingerprint = sshgateway.FingerprintSHA256(idRes.ActivePublicKey)
		gw.Status.NextIdentityPublicKeyFingerprint = sshgateway.FingerprintSHA256(idRes.NextPublicKey)
	}
	gw.Status.ConfigShards = int32(len(shards))
	gw.Status.ConfigSizeBytes = totalConfigBytes

	setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionAccepted, metav1.ConditionTrue,
		v1alpha1.SSHReasonAccepted, "the SSHGateway is served")
	setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionProgrammed, metav1.ConditionTrue,
		v1alpha1.SSHReasonProgrammed, "sshpiper is configured with the routes")
	ready := deploy.Status.AvailableReplicas > 0
	if ready {
		setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionReady, metav1.ConditionTrue,
			v1alpha1.SSHReasonReady, "sshpiper accepts connections")
	} else {
		setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionReady, metav1.ConditionFalse,
			v1alpha1.SSHReasonNotReady, "sshpiper has no available replica")
	}

	var unresolved, rejected int
	for _, p := range planRes.plan.Problems {
		if isUnresolvedReason(p.Reason) {
			unresolved++
		} else {
			rejected++
		}
	}
	observeGatewayPlan(
		gw.Name,
		planDuration,
		planRes.plan.AcceptedRoutes,
		unresolved,
		rejected,
		len(planRes.plan.Config.Pipes),
		len(shards),
		totalConfigBytes,
		ready,
	)

	log.V(1).Info("Programmed SSHGateway",
		"sshgateway", gw.Name,
		"pipes", len(planRes.plan.Config.Pipes),
		"routes", planRes.plan.AcceptedRoutes,
		"shards", len(shards),
	)
	return requeueDurationForExpiry(planRes.nextExpiry, now), nil
}

func emitIdentityEvent(recorder events.EventRecorder, gw *v1alpha1.SSHGateway, idRes *IdentityResult) {
	if idRes == nil || idRes.EventReason == "" {
		return
	}
	if idRes.EventWarning {
		emitWarningEvent(recorder, gw, idRes.EventReason, eventActionReconcile, idRes.EventMessage)
		return
	}
	emitNormalEvent(recorder, gw, idRes.EventReason, eventActionReconcile, idRes.EventMessage)
}

func (r *SSHGatewayReconciler) reconcileGatewayResources(
	ctx context.Context,
	gw *v1alpha1.SSHGateway,
	name string,
	cfg validatedGatewayConfig,
	hostKeySecret string,
	shards []sshgateway.ConfigShard,
	backendNamespaces []string,
) (*corev1.Service, *appsv1.Deployment, error) {
	desiredSvc := sshpiperService(gw, name, cfg.listener.Port, cfg.sourceRanges)
	svc, err := r.reconcileService(ctx, gw, desiredSvc)
	if err != nil {
		return nil, nil, err
	}
	if err := r.reconcileMetricsService(ctx, gw); err != nil {
		return nil, nil, err
	}
	prevShards := gw.Status.ConfigShards
	if err := r.reconcileConfigShards(ctx, gw, shards); err != nil {
		return nil, nil, err
	}
	if (prevShards > 1 || len(shards) > 1) && prevShards != int32(len(shards)) {
		emitNormalEvent(r.Recorder, gw, "ConfigShardsChanged", eventActionReconcile,
			fmt.Sprintf("Gateway config shards updated to %d", len(shards)))
	}
	desiredDeploy := sshpiperDeployment(gw, name, r.GatewayImage, cfg, hostKeySecret, len(shards))
	deploy, err := r.reconcileDeployment(ctx, gw, desiredDeploy)
	if err != nil {
		return nil, nil, err
	}
	if err := r.reconcilePDB(ctx, gw, name); err != nil {
		return nil, nil, err
	}
	if err := r.reconcileNetworkPolicy(ctx, gw, name, cfg.listener, backendNamespaces); err != nil {
		return nil, nil, err
	}
	return svc, deploy, nil
}

// reject sets the status of a gateway that does not serve and clears stale fields.
func (r *SSHGatewayReconciler) reject(gw *v1alpha1.SSHGateway, reason, message string) {
	gen := gw.Generation
	gw.Status.Addresses = nil
	gw.Status.Listeners = nil
	gw.Status.HostKeyFingerprint = ""
	gw.Status.ExtraHostKeyFingerprint = ""
	gw.Status.IdentityPublicKeyFingerprint = ""
	gw.Status.NextIdentityPublicKeyFingerprint = ""
	gw.Status.ConfigShards = 0
	gw.Status.ConfigSizeBytes = 0
	programmedReason := v1alpha1.SSHReasonInvalid
	if reason == v1alpha1.SSHReasonConfigTooLarge {
		programmedReason = v1alpha1.SSHReasonConfigTooLarge
	}
	setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionAccepted, metav1.ConditionFalse, reason, message)
	setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionProgrammed, metav1.ConditionFalse,
		programmedReason, "the SSHGateway is not served")
	setSSHCondition(&gw.Status.Conditions, gen, v1alpha1.SSHConditionReady, metav1.ConditionFalse,
		v1alpha1.SSHReasonNotReady, "the SSHGateway is not served")
	if r.inGatewayNamespace(gw.Namespace) {
		observeGatewayRejected(gw.Name)
	}
}

// ensureHostKey returns the Secret holding the sshpiper host key, generating the
// key once: clients pin it, so a new key would fail them all.
func (r *SSHGatewayReconciler) ensureHostKey(
	ctx context.Context,
	gw *v1alpha1.SSHGateway,
	name string,
) (*corev1.Secret, bool, error) {
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}}
	generated := false
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, sec, func() error {
		if err := controllerutil.SetControllerReference(gw, sec, r.Scheme); err != nil {
			return err
		}
		sec.Labels = map[string]string{
			naming.LabelManagedBy: naming.ManagedBy,
			naming.LabelComponent: naming.ComponentSSHGateway,
		}
		sec.Type = corev1.SecretTypeOpaque
		if len(sec.Data[sshgateway.SSHHostKeyKey]) == 0 {
			priv, _, err := sshgateway.GenerateEd25519()
			if err != nil {
				return err
			}
			sec.Data = map[string][]byte{sshgateway.SSHHostKeyKey: priv}
			generated = true
		}
		return nil
	}); err != nil {
		return nil, false, err
	}
	return sec, generated, nil
}

// gatewayAddresses returns the host:port addresses the gateway is reachable at.
func gatewayAddresses(gw *v1alpha1.SSHGateway, svc *corev1.Service, port int32) []string {
	var out []string
	if ext := normalizeExternalHost(gw.Spec.ExternalHost, port); ext != "" {
		out = append(out, ext)
	}
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		host := ing.IP
		if host == "" {
			host = ing.Hostname
		}
		if host != "" {
			addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
			if !slices.Contains(out, addr) {
				out = append(out, addr)
			}
		}
	}
	return out
}

// normalizeExternalHost validates and returns host:port for a configured
// externalHost, appending defaultPort when externalHost omits a port.
// Malformed hosts containing URI delimiters, userinfo, or invalid ports return "".
func normalizeExternalHost(raw string, defaultPort int32) string {
	host := strings.TrimSpace(raw)
	if host == "" || strings.ContainsAny(host, " \t\r\n@/?#\\") {
		return ""
	}
	for i := range len(host) {
		if host[i] < 0x20 || host[i] == 0x7f {
			return ""
		}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		portNum, ok := sshgateway.ParsePort(p)
		if h == "" || !ok || !isValidHostToken(h) {
			return ""
		}
		return net.JoinHostPort(h, strconv.Itoa(portNum))
	}
	trimmed := strings.Trim(host, "[]")
	if trimmed == "" || !isValidHostToken(trimmed) {
		return ""
	}
	return net.JoinHostPort(trimmed, strconv.Itoa(int(defaultPort)))
}

func isValidHostToken(h string) bool {
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Zone() == ""
	}
	return !strings.Contains(h, ":")
}

// SetupWithManager watches the gateways, their owned resources, and targeted
// dependencies (routes, classes, backend Services/Secrets, authorizedKeys
// ConfigMaps/Secrets, SSHReferenceGrants, identity and extra host key Secrets,
// and namespace labels).
func (r *SSHGatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	concurrency := r.MaxConcurrentReconciles
	if concurrency <= 0 {
		concurrency = defaultGatewayConcurrency
	}
	c := mgr.GetClient()
	enqueueAll := func(q workqueue.TypedRateLimitingInterface[reconcile.Request], reqs []reconcile.Request) {
		for _, req := range reqs {
			q.Add(req)
		}
	}
	routeHandler := handler.Funcs{
		CreateFunc: func(_ context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueAll(q, gatewaysForRouteObjects(r.GatewayNamespace, e.Object))
		},
		UpdateFunc: func(_ context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueAll(q, gatewaysForRouteObjects(r.GatewayNamespace, e.ObjectOld, e.ObjectNew))
		},
		DeleteFunc: func(_ context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueAll(q, gatewaysForRouteObjects(r.GatewayNamespace, e.Object))
		},
		GenericFunc: func(_ context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueAll(q, gatewaysForRouteObjects(r.GatewayNamespace, e.Object))
		},
	}
	forClass := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewayRequestsForClass(ctx, c, r.GatewayNamespace, obj.GetName())
	}
	forService := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForBackend(ctx, c, obj))
	}
	forRouteSecret := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForSecret(ctx, c, obj))
	}
	forIdentity := func(ctx context.Context, _ client.Object) []reconcile.Request {
		return gatewayRequests(ctx, c, r.GatewayNamespace)
	}
	forExtraHostKey := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewayRequestsForExtraHostKey(ctx, c, r.GatewayNamespace, obj.GetName())
	}
	forAuthKeysCM := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForAuthorizedKeysSource(ctx, c, obj))
	}
	forRefGrant := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForReferenceGrant(ctx, c, obj))
	}
	forNamespace := func(ctx context.Context, _ client.Object) []reconcile.Request {
		return gatewayRequestsForSelectorNamespaces(ctx, c, r.GatewayNamespace)
	}

	return ctrl.NewControllerManagedBy(mgr).
		Named("sshgateway").
		WithOptions(controller.Options{MaxConcurrentReconciles: concurrency}).
		For(&v1alpha1.SSHGateway{}, builder.WithPredicates(generationOrDeletionPredicate())).
		Owns(&appsv1.Deployment{}, builder.WithPredicates(gatewayOwnedDeploymentPredicate())).
		Owns(&corev1.Service{}, builder.WithPredicates(gatewayOwnedServicePredicate())).
		Owns(&corev1.Secret{}, builder.WithPredicates(gatewayOwnedSecretPredicate())).
		Owns(&corev1.ConfigMap{}, builder.WithPredicates(gatewayOwnedConfigMapPredicate())).
		Owns(&policyv1.PodDisruptionBudget{}, builder.WithPredicates(gatewayOwnedPDBPredicate())).
		Owns(&networkingv1.NetworkPolicy{}, builder.WithPredicates(gatewayOwnedNetworkPolicyPredicate())).
		Watches(&v1alpha1.SSHGatewayClass{}, handler.EnqueueRequestsFromMapFunc(forClass),
			builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&v1alpha1.SSHRoute{}, routeHandler,
			builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(forService),
			builder.WithPredicates(serviceSpecChangedPredicate())).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(forRouteSecret),
			builder.WithPredicates(secretForRoutesPredicate())).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(forIdentity),
			builder.WithPredicates(identitySecretPredicate(r.GatewayNamespace))).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(forExtraHostKey),
			builder.WithPredicates(extraHostKeySecretPredicate(r.GatewayNamespace))).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(forAuthKeysCM),
			builder.WithPredicates(authorizedKeysConfigMapPredicate(r.GatewayNamespace))).
		Watches(&v1alpha1.SSHReferenceGrant{}, handler.EnqueueRequestsFromMapFunc(forRefGrant),
			builder.WithPredicates(referenceGrantSpecChangedPredicate())).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(forNamespace),
			builder.WithPredicates(namespaceLabelsChangedPredicate())).
		Complete(r)
}
