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
	"errors"
	"fmt"
	"maps"
	"net"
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
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultGatewayConcurrency = 4
	maxGatewayNameLength      = 49
	corruptSecretRequeueDelay = 30 * time.Second
	defaultWatchCoalesceDelay = 50 * time.Millisecond
)

type invalidSecretKeyError struct {
	msg string
}

func (e *invalidSecretKeyError) Error() string {
	return e.msg
}

// SSHGatewayReconciler serves each SSHGateway in GatewayNamespace with its own
// native sshgw proxy Deployment. The configuration it writes is a sharded
// routing table, one entry per active rule of each attached SSHRoute.
type SSHGatewayReconciler struct {
	client.Client
	// APIReader performs live uncached reads (e.g. non-Opaque Secret collision
	// handling and live identity rotation reads). Optional; falls back to Client.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	// GatewayNamespace is where the platform keeps the SSH identity and where
	// SSHGateways are served.
	GatewayNamespace string
	// WatchNamespace, when non-empty, enables single-namespace mode and disables
	// cluster-scoped SSHGatewayClass and Namespace watches.
	WatchNamespace string
	// GatewayImage is the sshgw proxy image that serves the gateways.
	GatewayImage string
	// LegacyClusterSecretRead enables reading labeled cross-namespace Secrets
	// for authorizedKeysFrom and legacy <service>-hostkey Secrets.
	LegacyClusterSecretRead bool
	// SnapshotServer serves Ed25519-signed snapshots for Hyperscale gateways. Optional.
	SnapshotServer *SnapshotServer
	// MaxConcurrentReconciles bounds parallel SSHGateway reconciles.
	MaxConcurrentReconciles int
	// CoalesceDelay debounces secondary watch events (routes, backends, grants,
	// policies) so burst updates collapse into a single gateway reconcile.
	// Defaults to 50ms when <= 0.
	CoalesceDelay time.Duration
	// StateCache caches incremental route plans and shard metadata across
	// reconciles. Optional.
	StateCache *GatewayStateCache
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

func (r *SSHGatewayReconciler) liveReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *SSHGatewayReconciler) inGatewayNamespace(namespace string) bool {
	return r.GatewayNamespace == "" || namespace == r.GatewayNamespace
}

func (r *SSHGatewayReconciler) invalidateGatewayCache(gwName string) {
	if r.StateCache != nil {
		r.StateCache.InvalidateGateway(gwName)
	}
	if r.SnapshotServer != nil {
		r.SnapshotServer.Delete(gwName)
	}
}

func (r *SSHGatewayReconciler) planShards(
	gwName string,
	plan sshgateway.Plan,
	hint shardPlanHint,
) ([]plannedShard, error) {
	if r.StateCache != nil {
		return r.StateCache.planShardsHinted(gwName, plan, hint, sshgateway.DefaultMaxShardBytes)
	}
	return planShardsUncached(plan, sshgateway.DefaultMaxShardBytes)
}

// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgateways,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgateways/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgatewayclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshroutes,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshreferencegrants,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshaccesspolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=services;configmaps;namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete,namespace=system
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete,namespace=system
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete,namespace=system
// +kubebuilder:rbac:groups="",resources=services;configmaps,verbs=get;list;watch;create;update;patch;delete,namespace=system
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch,namespace=system

// Reconcile serves the SSHGateway in the gateway namespace and reconciles its
// data-plane resources (Deployment, Services, sharded ConfigMaps, host key
// Secret, optional PDB and NetworkPolicy).
func (r *SSHGatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	orig := &v1.SSHGateway{}
	if err := r.Get(ctx, req.NamespacedName, orig); err != nil {
		if apierrors.IsNotFound(err) {
			if r.inGatewayNamespace(req.Namespace) {
				clearGatewayMetrics(req.Name)
				r.invalidateGatewayCache(req.Name)
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !orig.DeletionTimestamp.IsZero() {
		// The owned objects are garbage collected with the gateway.
		if r.inGatewayNamespace(orig.Namespace) {
			clearGatewayMetrics(orig.Name)
			r.invalidateGatewayCache(orig.Name)
		}
		return ctrl.Result{}, nil
	}
	ours, err := ownsClassScoped(ctx, r.Client, r.WatchNamespace, orig.Spec.GatewayClassName)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !ours {
		if r.inGatewayNamespace(orig.Namespace) {
			clearGatewayMetrics(orig.Name)
			r.invalidateGatewayCache(orig.Name)
			cleaned, cleanErr := r.cleanupOwnedDataPlane(ctx, orig)
			if cleanErr != nil {
				return ctrl.Result{}, cleanErr
			}
			if (cleaned || statusOwnedBySshgw(orig.Status)) && !equality.Semantic.DeepEqual(orig.Status, v1.SSHGatewayStatus{}) {
				gw := orig.DeepCopy()
				gw.Status = v1.SSHGatewayStatus{}
				if patchErr := r.Status().Patch(ctx, gw, client.MergeFrom(orig)); patchErr != nil {
					return ctrl.Result{}, patchErr
				}
			}
		}
		return ctrl.Result{}, nil
	}

	// Cache may have UnsafeDisableDeepCopy enabled on SSHGateway; copy before mutating.
	gw := orig.DeepCopy()
	requeueAfter, err := r.program(ctx, gw)
	if err != nil {
		if !equality.Semantic.DeepEqual(orig.Status, gw.Status) {
			if patchErr := r.Status().Patch(ctx, gw, client.MergeFrom(orig)); patchErr == nil {
				emitConditionTransitionEvents(r.Recorder, gw, orig.Status.Conditions, gw.Status.Conditions)
			}
		}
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

// cleanupOwnedDataPlane deletes data-plane resources created by sshgw for gw
// when ownership is handed off to another GatewayClass controller. The host key
// Secret is intentionally preserved so keys are never regenerated if ownership
// returns.
func (r *SSHGatewayReconciler) cleanupOwnedDataPlane(ctx context.Context, gw *v1.SSHGateway) (bool, error) {
	name := naming.SSHGatewayName(gw.Name)
	targets := []client.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: naming.SSHGatewayMetricsServiceName(gw.Name)}},
		&policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: gw.Namespace, Name: name}},
	}
	cleaned := false
	for _, obj := range targets {
		deleted, err := deleteManagedOwnedIfExists(ctx, r.Client, gw, obj)
		if err != nil {
			return cleaned, err
		}
		cleaned = cleaned || deleted
	}
	list := &corev1.ConfigMapList{}
	if err := r.List(ctx, list,
		client.InNamespace(gw.Namespace),
		client.MatchingLabels(proxyLabels(gw)),
	); err != nil {
		return cleaned, err
	}
	for i := range list.Items {
		cm := &list.Items[i]
		if !metav1.IsControlledBy(cm, gw) {
			continue
		}
		if err := client.IgnoreNotFound(r.Delete(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: cm.Namespace, Name: cm.Name},
		})); err != nil {
			return cleaned, err
		}
		cleaned = true
	}
	return cleaned, nil
}

func deleteManagedOwnedIfExists(
	ctx context.Context,
	c client.Client,
	owner metav1.Object,
	obj client.Object,
) (bool, error) {
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(obj, owner) || obj.GetLabels()[naming.LabelManagedBy] != naming.ManagedBy {
		return false, nil
	}
	if err := client.IgnoreNotFound(c.Delete(ctx, obj)); err != nil {
		return false, err
	}
	return true, nil
}

func statusOwnedBySshgw(status v1.SSHGatewayStatus) bool {
	if status.IdentityPublicKeyFingerprint != "" || status.ConfigShards > 0 {
		return true
	}
	for _, cond := range status.Conditions {
		if strings.HasPrefix(cond.Message, "sshgw proxy ") ||
			strings.HasPrefix(cond.Message, "the SSHGateway ") {
			return true
		}
	}
	return false
}

type gatewayKeyFingerprints struct {
	hostKeyName string
	hostKeyFP   string
	extraHostFP string
	hostKeyHash string
	idActiveFP  string
	idNextFP    string
}

// program makes the cluster serve gw and sets its status to what it did.
func (r *SSHGatewayReconciler) program(ctx context.Context, gw *v1.SSHGateway) (time.Duration, error) {
	log := logf.FromContext(ctx)
	now := r.now()

	cfg, reason, msg, err := r.validateGatewaySpec(ctx, gw)
	if err != nil {
		return 0, err
	}
	if reason != "" {
		if r.inGatewayNamespace(gw.Namespace) {
			r.invalidateGatewayCache(gw.Name)
		}
		r.reject(gw, reason, msg)
		if err := r.suspendDataPlane(ctx, gw); err != nil {
			return 0, err
		}
		return 0, nil
	}

	name := naming.SSHGatewayName(gw.Name)
	keyInfo, requeue, err := r.ensureGatewayKeys(ctx, gw, name, cfg.extraHostKeyPub)
	if err != nil {
		return 0, err
	}
	if requeue > 0 {
		return requeue, nil
	}

	planStart := time.Now()
	planRes, err := planSSHGatewayWithCache(
		ctx, r.Client, r.GatewayNamespace, r.WatchNamespace, r.LegacyClusterSecretRead, gw, now, r.StateCache,
	)
	if err != nil {
		return 0, err
	}
	planDuration := time.Since(planStart)

	plan := planRes.plan
	plan.GatewayAllowedCIDRs = cfg.allowedCIDRs
	plan.GatewayDeniedCIDRs = cfg.deniedCIDRs
	plan.GatewayRateLimit = cfg.rateLimit

	partIdx, partCount, shardHint := applyGatewayPartition(gw, &plan, planRes.shardHint)
	shards, err := r.planShards(gw.Name, plan, shardHint)
	if err != nil {
		if errors.Is(err, sshgateway.ErrConfigTooLarge) {
			// Preserve Accepted=True and current serving state (Ready, Addresses,
			// ConfigShards) while keeping fingerprints current and surfacing Programmed=False.
			gw.Status.HostKeyFingerprint = keyInfo.hostKeyFP
			gw.Status.ExtraHostKeyFingerprint = keyInfo.extraHostFP
			gw.Status.IdentityPublicKeyFingerprint = keyInfo.idActiveFP
			gw.Status.NextIdentityPublicKeyFingerprint = keyInfo.idNextFP
			r.markProgrammedFailure(gw, v1.SSHReasonConfigTooLarge, err.Error())
			return requeueDurationForExpiry(planRes.nextExpiry, now), nil
		}
		return 0, err
	}
	if err := r.publishGatewaySnapshot(ctx, gw, &cfg, shards, partIdx, partCount); err != nil {
		return 0, err
	}
	var totalConfigBytes int64
	for i := range shards {
		totalConfigBytes += int64(shards[i].SizeBytes)
	}

	svc, deploy, err := r.reconcileGatewayResources(
		ctx, gw, name, cfg, keyInfo.hostKeyName, keyInfo.hostKeyHash, shards,
		planRes.backendNamespaces,
	)
	if err != nil {
		if !apierrors.IsConflict(err) {
			r.markProgrammedFailure(gw, v1.SSHReasonInvalid, fmt.Sprintf("failed to reconcile gateway resources: %v", err))
		}
		return 0, err
	}

	recordProgrammedGatewayStatus(gw, cfg.listener, svc, deploy, planRes, planDuration, shards, totalConfigBytes, keyInfo)

	log.V(1).Info("Programmed SSHGateway",
		"sshgateway", gw.Name,
		"routes", len(planRes.plan.Routes),
		"acceptedRoutes", planRes.plan.AcceptedRoutes,
		"shards", len(shards),
	)
	return requeueDurationForExpiry(planRes.nextExpiry, now), nil
}

func (r *SSHGatewayReconciler) ensureGatewayKeys(
	ctx context.Context,
	gw *v1.SSHGateway,
	name string,
	extraHostKeyPub ssh.PublicKey,
) (gatewayKeyFingerprints, time.Duration, error) {
	hostKey, hostKeyPub, createdHostKey, err := r.ensureHostKey(ctx, gw, naming.SSHHostKeySecret(name))
	if err != nil {
		if keyErr, ok := errors.AsType[*invalidSecretKeyError](err); ok {
			gw.Status.HostKeyFingerprint = ""
			r.markProgrammedFailure(gw, v1.SSHReasonInvalid, keyErr.Error())
			return gatewayKeyFingerprints{}, corruptSecretRequeueDelay, nil
		}
		return gatewayKeyFingerprints{}, 0, err
	}
	if createdHostKey {
		emitNormalEvent(r.Recorder, gw, "HostKeyCreated", eventActionReconcile,
			fmt.Sprintf("Created SSH host key Secret %q", hostKey.Name))
	}
	hostKeyFP := sshgateway.FingerprintSHA256(hostKeyPub)

	// Reconcile the platform identity Secret before route shard marshaling so
	// ConfigTooLarge on a gateway can never block identity key creation or rotation.
	idRes, err := ensureSSHIdentity(ctx, r.Client, r.APIReader, r.GatewayNamespace)
	emitIdentitySecretEvent(r.Recorder, idRes)
	if err != nil {
		if isCorruptIdentityError(err) {
			gw.Status.IdentityPublicKeyFingerprint = ""
			gw.Status.NextIdentityPublicKeyFingerprint = ""
			r.markProgrammedFailure(gw, v1.SSHReasonInvalid, err.Error())
			return gatewayKeyFingerprints{}, corruptSecretRequeueDelay, nil
		}
		return gatewayKeyFingerprints{}, 0, err
	}
	if idRes == nil || idRes.ActivePublicKey == nil {
		gw.Status.IdentityPublicKeyFingerprint = ""
		gw.Status.NextIdentityPublicKeyFingerprint = ""
		r.markProgrammedFailure(gw, v1.SSHReasonInvalid,
			fmt.Sprintf("identity Secret %q has no valid active private key", naming.SSHIdentitySecretName))
		return gatewayKeyFingerprints{}, corruptSecretRequeueDelay, nil
	}

	extraHostKeyFP := sshgateway.FingerprintSHA256(extraHostKeyPub)
	return gatewayKeyFingerprints{
		hostKeyName: hostKey.Name,
		hostKeyFP:   hostKeyFP,
		extraHostFP: extraHostKeyFP,
		hostKeyHash: computeHostKeyHash(hostKeyFP, extraHostKeyFP),
		idActiveFP:  sshgateway.FingerprintSHA256(idRes.ActivePublicKey),
		idNextFP:    sshgateway.FingerprintSHA256(idRes.NextPublicKey),
	}, 0, nil
}

func applyGatewayPartition(
	gw *v1.SSHGateway,
	plan *sshgateway.Plan,
	shardHint shardPlanHint,
) (int, int, shardPlanHint) {
	if gw.Spec.Partition == nil || gw.Spec.Partition.Count <= 1 {
		return 0, 1, shardHint
	}
	partIdx := int(gw.Spec.Partition.Index)
	partCount := int(gw.Spec.Partition.Count)
	filtered := make([]sshgateway.RouteEntry, 0, len(plan.Routes)/partCount+1)
	for i := range plan.Routes {
		if sshgateway.ShardIndexForKey(sshgateway.ShardKey(plan.Routes[i]), partCount) == partIdx {
			filtered = append(filtered, plan.Routes[i])
		}
	}
	plan.Routes = filtered
	return partIdx, partCount, shardPlanHint{}
}

func (r *SSHGatewayReconciler) publishGatewaySnapshot(
	ctx context.Context,
	gw *v1.SSHGateway,
	cfg *validatedGatewayConfig,
	shards []plannedShard,
	partIdx, partCount int,
) error {
	if r.SnapshotServer == nil {
		return nil
	}
	if gw.Spec.ScaleProfile != v1.SSHScaleProfileHyperscale {
		r.SnapshotServer.Delete(gw.Name)
		return nil
	}
	if err := r.SnapshotServer.EnsureSigningKey(ctx); err != nil {
		return err
	}
	if err := r.SnapshotServer.PublishPlannedShards(gw.Name, partIdx, partCount, shards); err != nil {
		return err
	}
	cfg.snapshotURL = r.SnapshotServer.AdvertiseURL(gw.Namespace, gw.Name)
	cfg.snapshotVerifyPubKey = r.SnapshotServer.PublicKeyBase64()
	for i := range shards {
		if shards[i].Index == 0 {
			shards[i].ExtraData = map[string]string{
				naming.SnapshotVerifyPubKeyDataKey: cfg.snapshotVerifyPubKey,
			}
			break
		}
	}
	return nil
}

func recordProgrammedGatewayStatus(
	gw *v1.SSHGateway,
	listener v1.SSHListener,
	svc *corev1.Service,
	deploy *appsv1.Deployment,
	planRes gatewayPlanResult,
	planDuration time.Duration,
	shards []plannedShard,
	totalConfigBytes int64,
	keyInfo gatewayKeyFingerprints,
) {
	gen := gw.Generation
	gw.Status.Addresses = gatewayAddresses(gw, svc, listener.Port)
	gw.Status.Listeners = []v1.SSHListenerStatus{{
		Name:           listener.Name,
		AttachedRoutes: int32(planRes.plan.AcceptedRoutes),
	}}
	gw.Status.HostKeyFingerprint = keyInfo.hostKeyFP
	gw.Status.ExtraHostKeyFingerprint = keyInfo.extraHostFP
	gw.Status.IdentityPublicKeyFingerprint = keyInfo.idActiveFP
	gw.Status.NextIdentityPublicKeyFingerprint = keyInfo.idNextFP
	gw.Status.ConfigShards = int32(len(shards))
	gw.Status.ConfigSizeBytes = totalConfigBytes

	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionAccepted, metav1.ConditionTrue,
		v1.SSHReasonAccepted, "the SSHGateway is served")
	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionProgrammed, metav1.ConditionTrue,
		v1.SSHReasonProgrammed, "sshgw proxy is configured with the routes")
	ready := deploy.Status.AvailableReplicas > 0
	if ready {
		setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionReady, metav1.ConditionTrue,
			v1.SSHReasonReady, "sshgw proxy accepts connections")
	} else {
		setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionReady, metav1.ConditionFalse,
			v1.SSHReasonNotReady, "sshgw proxy has no available replica")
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
		len(planRes.plan.Routes),
		len(shards),
		totalConfigBytes,
		ready,
	)
}

func (r *SSHGatewayReconciler) reconcileGatewayResources(
	ctx context.Context,
	gw *v1.SSHGateway,
	name string,
	cfg validatedGatewayConfig,
	hostKeySecret, hostKeyHash string,
	shards []plannedShard,
	backendNamespaces []string,
) (*corev1.Service, *appsv1.Deployment, error) {
	desiredSvc := r.StateCache.desiredService(gw, func() *corev1.Service {
		return proxyService(gw, name, cfg.listener.Port, cfg.sourceRanges)
	})
	svc, err := r.reconcileService(ctx, gw, desiredSvc)
	if err != nil {
		return nil, nil, err
	}
	if err := r.reconcileMetricsService(ctx, gw); err != nil {
		return nil, nil, err
	}
	prevShards := gw.Status.ConfigShards
	if err := r.reconcilePlannedConfigShards(ctx, gw, shards); err != nil {
		return nil, nil, err
	}
	if (prevShards > 1 || len(shards) > 1) && prevShards != int32(len(shards)) {
		emitNormalEvent(r.Recorder, gw, "ConfigShardsChanged", eventActionReconcile,
			fmt.Sprintf("Gateway config shards updated to %d", len(shards)))
	}
	desiredDeploy := r.StateCache.desiredDeployment(
		gw, r.GatewayImage, hostKeySecret, hostKeyHash, cfg.extraHostKeyDataKey, cfg.snapshotURL, cfg.snapshotVerifyPubKey,
		func() *appsv1.Deployment {
			return proxyDeployment(gw, name, r.GatewayImage, cfg, hostKeySecret, hostKeyHash)
		},
	)
	deploy, err := r.reconcileDeployment(ctx, gw, desiredDeploy)
	if err != nil {
		return nil, nil, err
	}
	if err := r.reconcilePDB(ctx, gw, name); err != nil {
		return nil, nil, err
	}
	if err := r.reconcileNetworkPolicy(ctx, gw, name, cfg.listener, backendNamespaces, cfg.snapshotURL); err != nil {
		return nil, nil, err
	}
	return svc, deploy, nil
}

// markProgrammedFailure keeps Accepted=True and existing serving status fields
// (Addresses, Ready, fingerprints) while reporting Programmed=False.
func (r *SSHGatewayReconciler) markProgrammedFailure(gw *v1.SSHGateway, reason, message string) {
	gen := gw.Generation
	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionAccepted, metav1.ConditionTrue,
		v1.SSHReasonAccepted, "the SSHGateway is served")
	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionProgrammed, metav1.ConditionFalse,
		reason, message)
	if meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionReady) == nil {
		setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionReady, metav1.ConditionFalse,
			v1.SSHReasonNotReady, "sshgw proxy has no available replica")
	}
}

// reject sets the status of a gateway whose spec is rejected and clears stale fields.
func (r *SSHGatewayReconciler) reject(gw *v1.SSHGateway, reason, message string) {
	gen := gw.Generation
	gw.Status.Addresses = nil
	gw.Status.Listeners = nil
	gw.Status.HostKeyFingerprint = ""
	gw.Status.ExtraHostKeyFingerprint = ""
	gw.Status.IdentityPublicKeyFingerprint = ""
	gw.Status.NextIdentityPublicKeyFingerprint = ""
	gw.Status.ConfigShards = 0
	gw.Status.ConfigSizeBytes = 0
	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionAccepted, metav1.ConditionFalse, reason, message)
	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionProgrammed, metav1.ConditionFalse,
		v1.SSHReasonInvalid, "the SSHGateway is not served")
	setSSHCondition(&gw.Status.Conditions, gen, v1.SSHConditionReady, metav1.ConditionFalse,
		v1.SSHReasonNotReady, "the SSHGateway is not served")
	if r.inGatewayNamespace(gw.Namespace) {
		observeGatewayRejected(gw.Name)
	}
}

// fetchGatewaySecret reads a Secret from the informer cache, falling back to
// APIReader on NotFound so pre-existing non-Opaque Secrets are detected cleanly.
func (r *SSHGatewayReconciler) fetchGatewaySecret(
	ctx context.Context,
	key types.NamespacedName,
) (*corev1.Secret, bool, error) {
	return fetchSecretWithFallback(ctx, r.Client, r.APIReader, key)
}

// ensureHostKey returns the Secret holding the gateway SSH host key and its parsed
// public key, generating the key once on first creation. Existing Secrets are
// never mutated in-place and existing host keys are never auto-regenerated.
func (r *SSHGatewayReconciler) ensureHostKey(
	ctx context.Context,
	gw *v1.SSHGateway,
	name string,
) (*corev1.Secret, ssh.PublicKey, bool, error) {
	key := types.NamespacedName{Namespace: gw.Namespace, Name: name}
	existing, found, err := r.fetchGatewaySecret(ctx, key)
	if err != nil {
		return nil, nil, false, err
	}
	if !found {
		created, pub, createdNew, createErr := r.createHostKeySecret(ctx, gw, key)
		if createErr != nil {
			return nil, nil, false, createErr
		}
		if createdNew {
			return created, pub, true, nil
		}
		existing = created
	}
	if existing.Type != "" && existing.Type != corev1.SecretTypeOpaque {
		return existing, nil, false, &invalidSecretKeyError{
			msg: fmt.Sprintf("host key Secret %q must have type Opaque (got %q)", name, existing.Type),
		}
	}
	rawKey := existing.Data[sshgateway.SSHHostKeyKey]
	if len(rawKey) == 0 {
		return existing, nil, false, &invalidSecretKeyError{
			msg: fmt.Sprintf("host key Secret %q is missing key %q; refusing to regenerate existing host key",
				name, sshgateway.SSHHostKeyKey),
		}
	}
	pub, err := sshgateway.PublicKeyOf(rawKey)
	if err != nil {
		return existing, nil, false, &invalidSecretKeyError{
			msg: fmt.Sprintf("host key Secret %q has invalid private key under %q: %v",
				name, sshgateway.SSHHostKeyKey, err),
		}
	}
	updated, err := r.syncHostKeySecretMetadata(ctx, gw, key, existing)
	if err != nil {
		return nil, nil, false, err
	}
	return updated, pub, false, nil
}

func (r *SSHGatewayReconciler) createHostKeySecret(
	ctx context.Context,
	gw *v1.SSHGateway,
	key types.NamespacedName,
) (*corev1.Secret, ssh.PublicKey, bool, error) {
	priv, pubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		return nil, nil, false, err
	}
	pub, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		return nil, nil, false, err
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace,
			Name:      key.Name,
			Labels:    proxyLabels(gw),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{sshgateway.SSHHostKeyKey: priv},
	}
	if err := controllerutil.SetControllerReference(gw, sec, r.Scheme); err != nil {
		return nil, nil, false, err
	}
	if err := r.Create(ctx, sec); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Another reconcile or an operator created it first: never regenerate.
			existing := &corev1.Secret{}
			if getErr := r.liveReader().Get(ctx, key, existing); getErr != nil {
				return nil, nil, false, getErr
			}
			return existing, nil, false, nil
		}
		return nil, nil, false, err
	}
	return sec, pub, true, nil
}

func checkHostKeySecretController(gw *v1.SSHGateway, sec *corev1.Secret) (externalOwner bool, err error) {
	ctrlRef := metav1.GetControllerOf(sec)
	if ctrlRef == nil || metav1.IsControlledBy(sec, gw) {
		return false, nil
	}
	if ctrlRef.Kind == kindSSHGateway {
		return false, &invalidSecretKeyError{
			msg: fmt.Sprintf("host key Secret %q is owned by another SSHGateway %q", sec.Name, ctrlRef.Name),
		}
	}
	return true, nil
}

func (r *SSHGatewayReconciler) syncHostKeySecretMetadata(
	ctx context.Context,
	gw *v1.SSHGateway,
	key types.NamespacedName,
	existing *corev1.Secret,
) (*corev1.Secret, error) {
	if extOwner, err := checkHostKeySecretController(gw, existing); err != nil {
		return nil, err
	} else if extOwner {
		// Externally managed Secret (e.g. ExternalSecrets): use the key as-is
		// without hijacking its controllerReference or labels.
		return existing, nil
	}
	requiredLabels := proxyLabels(gw)
	// A Secret without any controller reference was pre-created (or restored)
	// by an operator: never adopt it, otherwise deleting and recreating the
	// SSHGateway (e.g. a GitOps re-sync) would garbage collect the operator's
	// host key and a new one would be generated. Only labels are synced.
	needsLabels := false
	for k, v := range requiredLabels {
		if existing.Labels[k] != v {
			needsLabels = true
			break
		}
	}
	if !needsLabels {
		return existing, nil
	}
	base := existing
	if r.APIReader != nil {
		live := &corev1.Secret{}
		if err := r.APIReader.Get(ctx, key, live); err != nil {
			return nil, err
		}
		base = live
	}
	if extOwner, err := checkHostKeySecretController(gw, base); err != nil {
		return nil, err
	} else if extOwner {
		return base, nil
	}
	updated := base.DeepCopy()
	if updated.Labels == nil {
		updated.Labels = make(map[string]string, len(requiredLabels))
	}
	maps.Copy(updated.Labels, requiredLabels)
	if err := r.Patch(ctx, updated, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return nil, err
	}
	return updated, nil
}

func isCorruptIdentityError(err error) bool {
	return errors.Is(err, ErrCorruptIdentity)
}

func computeHostKeyHash(primaryFP, extraFP string) string {
	sum := sha256.Sum256([]byte(primaryFP + "\n" + extraFP))
	return hex.EncodeToString(sum[:])
}

// gatewayAddresses returns the host:port addresses the gateway is reachable at.
func gatewayAddresses(gw *v1.SSHGateway, svc *corev1.Service, port int32) []string {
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
// Malformed hosts, mismatched brackets, IPv6 zones, URI delimiters, whitespace,
// control characters, or shell metacharacters return "".
func normalizeExternalHost(raw string, defaultPort int32) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return ""
	}
	for i := range len(host) {
		if host[i] <= 0x20 || host[i] >= 0x7f {
			return ""
		}
	}
	if host[0] == '[' {
		end := strings.IndexByte(host, ']')
		if end <= 1 {
			return ""
		}
		addr, err := netip.ParseAddr(host[1:end])
		if err != nil || !addr.Is6() || addr.Zone() != "" || addr.IsUnspecified() {
			return ""
		}
		rest := host[end+1:]
		if rest == "" {
			return net.JoinHostPort(addr.String(), strconv.Itoa(int(defaultPort)))
		}
		if rest[0] != ':' {
			return ""
		}
		portNum, ok := sshgateway.ParsePort(rest[1:])
		if !ok {
			return ""
		}
		return net.JoinHostPort(addr.String(), strconv.Itoa(portNum))
	}
	if strings.ContainsAny(host, "[]") {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || addr.IsUnspecified() {
			return ""
		}
		return net.JoinHostPort(addr.String(), strconv.Itoa(int(defaultPort)))
	}
	if strings.Count(host, ":") == 1 {
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			return ""
		}
		portNum, ok := sshgateway.ParsePort(p)
		if !ok || !isValidUnbracketedHost(h) {
			return ""
		}
		return net.JoinHostPort(h, strconv.Itoa(portNum))
	}
	if strings.Contains(host, ":") || !isValidDNSName(host) {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(int(defaultPort)))
}

func isValidUnbracketedHost(h string) bool {
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Is4() && addr.Zone() == ""
	}
	return isValidDNSName(h)
}

func isValidDNSName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if !isASCIIAlnum(label[0]) || !isASCIIAlnum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isASCIIAlnum(c) && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// isValidGatewayName enforces lowercase DNS label syntax and a 49-character cap
// so derived Service names (e.g. sshgw-<name>-metrics, max 63 chars) always fit
// Kubernetes DNS-1035 limits.
func isValidGatewayName(name string) bool {
	return isValidDNSLabel(name, maxGatewayNameLength)
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func enqueueWithDelay(
	q workqueue.TypedRateLimitingInterface[reconcile.Request],
	delay time.Duration,
	reqs []reconcile.Request,
) {
	for _, req := range reqs {
		if delay > 0 {
			q.AddAfter(req, delay)
		} else {
			q.Add(req)
		}
	}
}

func coalescedObjectHandler(
	stateCache *GatewayStateCache,
	depKind routeDepKind,
	delay time.Duration,
	mapFn func(context.Context, client.Object) []reconcile.Request,
) handler.EventHandler {
	run := func(ctx context.Context, obj client.Object, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		stateCache.BumpEpoch(depKind)
		enqueueWithDelay(q, delay, mapFn(ctx, obj))
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, ev event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, ev.Object, q)
		},
		UpdateFunc: func(ctx context.Context, ev event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, ev.ObjectNew, q)
		},
		DeleteFunc: func(ctx context.Context, ev event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, ev.Object, q)
		},
		GenericFunc: func(ctx context.Context, ev event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, ev.Object, q)
		},
	}
}

func coalescedMultiObjectHandler(
	stateCache *GatewayStateCache,
	depKind routeDepKind,
	delay time.Duration,
	mapFn func(context.Context, ...client.Object) []reconcile.Request,
) handler.EventHandler {
	run := func(ctx context.Context, q workqueue.TypedRateLimitingInterface[reconcile.Request], objs ...client.Object) {
		stateCache.BumpEpoch(depKind)
		enqueueWithDelay(q, delay, mapFn(ctx, objs...))
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, ev event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, q, ev.Object)
		},
		UpdateFunc: func(ctx context.Context, ev event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, q, ev.ObjectOld, ev.ObjectNew)
		},
		DeleteFunc: func(ctx context.Context, ev event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, q, ev.Object)
		},
		GenericFunc: func(ctx context.Context, ev event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			run(ctx, q, ev.Object)
		},
	}
}

func isControlledBySSHGateway(gwNS string, obj client.Object) (types.NamespacedName, bool) {
	if obj == nil || (gwNS != "" && obj.GetNamespace() != gwNS) {
		return types.NamespacedName{}, false
	}
	ctrlRef := metav1.GetControllerOf(obj)
	if ctrlRef == nil || ctrlRef.Kind != kindSSHGateway || ctrlRef.APIVersion != v1.GroupVersion.String() {
		return types.NamespacedName{}, false
	}
	return types.NamespacedName{Namespace: obj.GetNamespace(), Name: ctrlRef.Name}, true
}

func ownedConfigMapHandler(c client.Reader, gwNS string, stateCache *GatewayStateCache) handler.EventHandler {
	enqueueTrustedKeys := func(ctx context.Context, obj client.Object, q workqueue.TypedRateLimitingInterface[reconcile.Request]) bool {
		if obj == nil || (gwNS != "" && obj.GetNamespace() != gwNS) ||
			obj.GetName() != naming.SSHIdentityTrustedKeysConfigMapName || c == nil {
			return false
		}
		for _, req := range gatewayRequests(ctx, c, gwNS) {
			q.Add(req)
		}
		return true
	}
	return handler.Funcs{
		CreateFunc: func(_ context.Context, ev event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if gwKey, ok := isControlledBySSHGateway(gwNS, ev.Object); ok {
				stateCache.MarkShardsDirty(gwKey.Name)
				q.Add(reconcile.Request{NamespacedName: gwKey})
			}
		},
		UpdateFunc: func(ctx context.Context, ev event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if enqueueTrustedKeys(ctx, ev.ObjectNew, q) {
				return
			}
			metaChanged := ev.ObjectOld == nil || ev.ObjectNew == nil ||
				!maps.Equal(ev.ObjectOld.GetLabels(), ev.ObjectNew.GetLabels()) ||
				!equality.Semantic.DeepEqual(ev.ObjectOld.GetOwnerReferences(), ev.ObjectNew.GetOwnerReferences())
			oldGW, oldOK := isControlledBySSHGateway(gwNS, ev.ObjectOld)
			newGW, newOK := isControlledBySSHGateway(gwNS, ev.ObjectNew)
			if oldOK {
				if metaChanged {
					stateCache.MarkShardsDirty(oldGW.Name)
				}
				q.Add(reconcile.Request{NamespacedName: oldGW})
			}
			if newOK && (!oldOK || newGW != oldGW) {
				if metaChanged {
					stateCache.MarkShardsDirty(newGW.Name)
				}
				q.Add(reconcile.Request{NamespacedName: newGW})
			}
		},
		DeleteFunc: func(ctx context.Context, ev event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if enqueueTrustedKeys(ctx, ev.Object, q) {
				return
			}
			if gwKey, ok := isControlledBySSHGateway(gwNS, ev.Object); ok {
				stateCache.MarkShardsDirty(gwKey.Name)
				q.Add(reconcile.Request{NamespacedName: gwKey})
			}
		},
		GenericFunc: func(ctx context.Context, ev event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if enqueueTrustedKeys(ctx, ev.Object, q) {
				return
			}
			if gwKey, ok := isControlledBySSHGateway(gwNS, ev.Object); ok {
				stateCache.MarkShardsDirty(gwKey.Name)
				q.Add(reconcile.Request{NamespacedName: gwKey})
			}
		},
	}
}

func gatewayNamespaceWatchHandler(
	c client.Reader,
	gwNS string,
	stateCache *GatewayStateCache,
	delay time.Duration,
) handler.EventHandler {
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, ev event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			stateCache.BumpEpoch(depKindNamespace)
			enqueueWithDelay(q, delay, gatewayRequestsForNamespaceUpdate(ctx, c, gwNS, nil, ev.Object))
		},
		UpdateFunc: func(ctx context.Context, ev event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			stateCache.BumpEpoch(depKindNamespace)
			enqueueWithDelay(q, delay, gatewayRequestsForNamespaceUpdate(ctx, c, gwNS, ev.ObjectOld, ev.ObjectNew))
		},
		DeleteFunc: func(ctx context.Context, ev event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			stateCache.BumpEpoch(depKindNamespace)
			enqueueWithDelay(q, delay, gatewayRequestsForNamespaceUpdate(ctx, c, gwNS, ev.Object, nil))
		},
		GenericFunc: func(ctx context.Context, ev event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			stateCache.BumpEpoch(depKindNamespace)
			enqueueWithDelay(q, delay, gatewayRequestsForNamespaceUpdate(ctx, c, gwNS, nil, ev.Object))
		},
	}
}

// SetupWithManager watches the gateways, their owned resources, and targeted
// dependencies (routes, classes, backend Services/Secrets, authorizedKeys
// ConfigMaps/Secrets, SSHReferenceGrants, SSHAccessPolicies, identity and extra
// host key Secrets, and namespace labels).
func (r *SSHGatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	concurrency := r.MaxConcurrentReconciles
	if concurrency <= 0 {
		concurrency = defaultGatewayConcurrency
	}
	delay := r.CoalesceDelay
	if delay <= 0 {
		delay = defaultWatchCoalesceDelay
	}
	r.StateCache.EnableWatchEpochs()

	c := mgr.GetClient()
	routeHandler := coalescedMultiObjectHandler(r.StateCache, 0, delay, func(_ context.Context, objs ...client.Object) []reconcile.Request {
		return gatewaysForRouteObjects(r.GatewayNamespace, objs...)
	})
	serviceHandler := coalescedObjectHandler(r.StateCache, depKindService, delay, func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForBackend(ctx, c, obj))
	})
	secretHandler := coalescedObjectHandler(r.StateCache, depKindSecret, delay, func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaySecretRequests(ctx, c, r.GatewayNamespace, obj)
	})
	authKeysCMHandler := coalescedObjectHandler(r.StateCache, depKindConfigMap, delay, func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForConfigMap(ctx, c, obj))
	})
	refGrantHandler := coalescedMultiObjectHandler(r.StateCache, depKindGrantNamespace, delay, func(ctx context.Context, objs ...client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForReferenceGrantObjects(ctx, c, objs...))
	})
	accessPolicyHandler := coalescedMultiObjectHandler(r.StateCache, depKindAccessPolicyNamespace, delay, func(ctx context.Context, objs ...client.Object) []reconcile.Request {
		return gatewaysForRoutes(r.GatewayNamespace, routesForAccessPolicyObjects(ctx, c, objs...))
	})
	classHandler := coalescedObjectHandler(r.StateCache, 0, delay, func(ctx context.Context, obj client.Object) []reconcile.Request {
		return gatewayRequestsForClass(ctx, c, r.GatewayNamespace, obj.GetName())
	})

	b := ctrl.NewControllerManagedBy(mgr).
		Named("sshgateway").
		WithOptions(controller.Options{MaxConcurrentReconciles: concurrency}).
		For(&v1.SSHGateway{}, builder.WithPredicates(generationOrDeletionPredicate())).
		Owns(&appsv1.Deployment{}, builder.WithPredicates(gatewayOwnedDeploymentPredicate())).
		Owns(&corev1.Service{}, builder.WithPredicates(gatewayOwnedServicePredicate())).
		Owns(&corev1.Secret{}, builder.WithPredicates(gatewayOwnedSecretPredicate())).
		Watches(&corev1.ConfigMap{}, ownedConfigMapHandler(c, r.GatewayNamespace, r.StateCache),
			builder.WithPredicates(gatewayOwnedConfigMapPredicate())).
		Owns(&policyv1.PodDisruptionBudget{}, builder.WithPredicates(gatewayOwnedPDBPredicate())).
		Owns(&networkingv1.NetworkPolicy{}, builder.WithPredicates(gatewayOwnedNetworkPolicyPredicate())).
		Watches(&v1.SSHRoute{}, routeHandler,
			builder.WithPredicates(sshRouteWatchPredicate())).
		Watches(&corev1.Service{}, serviceHandler,
			builder.WithPredicates(serviceSpecChangedPredicate())).
		Watches(&corev1.Secret{}, secretHandler,
			builder.WithPredicates(gatewaySecretPredicate(r.GatewayNamespace))).
		Watches(&corev1.ConfigMap{}, authKeysCMHandler,
			builder.WithPredicates(authorizedKeysConfigMapPredicate(r.GatewayNamespace))).
		Watches(&v1.SSHReferenceGrant{}, refGrantHandler,
			builder.WithPredicates(referenceGrantSpecChangedPredicate())).
		Watches(&v1.SSHAccessPolicy{}, accessPolicyHandler,
			builder.WithPredicates(accessPolicySpecChangedPredicate()))
	if r.WatchNamespace == "" {
		b = b.
			Watches(&v1.SSHGatewayClass{}, classHandler,
				builder.WithPredicates(generationOrDeletionPredicate())).
			Watches(&corev1.Namespace{}, gatewayNamespaceWatchHandler(c, r.GatewayNamespace, r.StateCache, delay),
				builder.WithPredicates(namespaceLabelsChangedPredicate()))
	}
	return b.Complete(r)
}
