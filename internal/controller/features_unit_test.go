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
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	testForeignLBAnn      = "metallb.io/ip-allocated-from-pool"
	testForeignLBPool     = "default-pool"
	testAuditPVCName      = "audit-recordings"
	testExtraHostKeyName  = "extra-hostkey"
	testTargetSvcName     = "target-svc"
	testOtherSvcName      = "other-svc"
	testCallerNS          = "feat-ref-caller"
	testTargetNS          = "feat-ref-target"
	testUserContested     = "contested"
	testSubcmdProxy       = "proxy"
	testBadPortExtHost    = "bad:99999"
	testAuthorizedKeysVal = "true"
	testBackendSvc        = "sshd"
	testCustomLBClass     = "example.com/nlb"
	testCustomLBIP        = "192.0.2.10"
	testClientIP          = "10.0.0.1"
	testCIDR10            = "10.0.0.0/8"
	testPriorityClass     = "system-cluster-critical"
	testLabelApp          = "app"
	testEdgePool          = "edge"
	testAnnPromScrape     = "prometheus.io/scrape"
	testAnnPromPort       = "prometheus.io/port"
	testAnnPromPath       = "prometheus.io/path"
	testFlagHostKeyDir    = "--host-key-dir"
	testFlagConfigDir     = "--config-dir"
	testFlagMetricsAddr   = "--metrics-addr"
	testFlagFailToBan     = "--failtoban-enabled"
	testFlagAuditDir      = "--audit-dir"
	testFlagAuditSubdir   = "--audit-username-subdir"
	testFlagProxyAllowed  = "--proxy-protocol-allowed"
	testFlagBannerText    = "--banner-text"
	testFlagLoginGrace    = "--login-grace-time"
	testFlagLogLevel      = "--log-level"
	testHostKeyHash       = "hostkey-hash-v1"
	testHostKeyFP         = "SHA256:host"
	testKeepFinalizer     = "example.com/keep-identity"
	testMetricRoutesTotal = "sshgw_routes_total"
	testMetricPipes       = "sshgw_gateway_pipes"
	testMetricReady       = "sshgw_gateway_ready"
	testMetricConfigBytes = "sshgw_gateway_config_bytes"
	testMetricShards      = "sshgw_gateway_config_shards"
	testMetricPlanDur     = "sshgw_gateway_plan_duration_seconds"
	testTeamPlatform      = "platform"
	testLabelTeam         = "team"
	testOtherKey          = "other"
	testEvilValue         = "evil"
	testDropValue         = "drop"
)

func mustGenEd25519(t *testing.T) ([]byte, string) {
	t.Helper()
	priv, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func drainEvents(rec *events.FakeRecorder) []string {
	var out []string
	for {
		select {
		case ev := <-rec.Events:
			out = append(out, ev)
		default:
			return out
		}
	}
}

func hasEvent(evList []string, eventType, reason string) bool {
	prefix := eventType + " " + reason + " "
	for _, ev := range evList {
		if strings.HasPrefix(ev, prefix) {
			return true
		}
	}
	return false
}

func gatherGatewayGauge(metricName, gwName string, extraLabels map[string]string) (float64, bool) {
	mfs, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		return 0, false
	}
	for _, mf := range mfs {
		if mf.GetName() != metricName {
			continue
		}
		for _, m := range mf.GetMetric() {
			if !metricLabelsMatch(m.GetLabel(), gwName, extraLabels) {
				continue
			}
			return m.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func gatherGatewayHistogramCount(gwName string) (uint64, bool) {
	mfs, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		return 0, false
	}
	for _, mf := range mfs {
		if mf.GetName() != testMetricPlanDur {
			continue
		}
		for _, m := range mf.GetMetric() {
			if !metricLabelsMatch(m.GetLabel(), gwName, nil) {
				continue
			}
			return m.GetHistogram().GetSampleCount(), true
		}
	}
	return 0, false
}

type labelPairLike interface {
	GetName() string
	GetValue() string
}

func metricLabelsMatch[T labelPairLike](pairs []T, gwName string, extra map[string]string) bool {
	gwMatched := false
	matchedExtra := 0
	for _, lp := range pairs {
		if lp.GetName() == metricLabelGateway && lp.GetValue() == gwName {
			gwMatched = true
		}
		if want, ok := extra[lp.GetName()]; ok && lp.GetValue() == want {
			matchedExtra++
		}
	}
	return gwMatched && matchedExtra == len(extra)
}

type spyTargetGetClient struct {
	client.Client
	watchNS    string
	targetGets int
}

func (s *spyTargetGetClient) Get(
	ctx context.Context,
	key client.ObjectKey,
	obj client.Object,
	opts ...client.GetOption,
) error {
	if key.Namespace == s.watchNS {
		switch obj.(type) {
		case *corev1.Service, *corev1.Secret:
			s.targetGets++
		}
	}
	return s.Client.Get(ctx, key, obj, opts...)
}

func makeUnitGateway(name string) *v1.SSHGateway {
	return &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  configNamespace,
			UID:        types.UID("uid-" + name),
			Generation: 1,
		},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{
				Name:          sshPortName,
				Port:          2222,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			}},
		},
	}
}

func setControllerOwner(gw *v1.SSHGateway, obj metav1.Object) {
	obj.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1.GroupVersion.String(),
		Kind:       kindSSHGateway,
		Name:       gw.Name,
		UID:        gw.UID,
		Controller: new(true),
	}})
}

func annotateIdentitySecret(t *testing.T, cl client.Client, action string) {
	t.Helper()
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: configNamespace, Name: naming.SSHIdentitySecretName}
	if err := cl.Get(t.Context(), key, sec); err != nil {
		t.Fatal(err)
	}
	if sec.Annotations == nil {
		sec.Annotations = map[string]string{}
	}
	sec.Annotations[naming.AnnotationRotateIdentity] = action
	if err := cl.Update(t.Context(), sec); err != nil {
		t.Fatal(err)
	}
}

func TestBugFix1_AttachedRoutesCountsAcceptedOnly(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := makeUnitGateway("bf1-gw")

	mkRoute := func(name string, created int64, rules ...v1.SSHRouteRule) *v1.SSHRoute {
		return &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				Namespace:         testTenantNS,
				CreationTimestamp: metav1.NewTime(time.Unix(created, 0)),
			},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gw.Name}},
				Rules:      rules,
			},
		}
	}
	validRule := func(user string) v1.SSHRouteRule {
		return v1.SSHRouteRule{
			Matches:        []v1.SSHRouteMatch{{Username: user}},
			AuthorizedKeys: []string{pub},
			BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
		}
	}

	disabledRoute := mkRoute("r-disabled", 50, validRule("u-dis"))
	disabledRoute.Spec.Disabled = true
	expiredRoute := mkRoute("r-expired", 60, validRule("u-exp"))
	expiredRoute.Spec.ExpiresAt = new(metav1.NewTime(now.Add(-time.Minute)))

	cl := newTestFakeClient(t,
		gw,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		mkRoute("r-ok-1", 10, validRule("u1")),
		mkRoute("r-ok-multi", 20, validRule("u2"), validRule("u3")),
		mkRoute("r-conflict", 30, validRule("u1")),
		mkRoute("r-missing", 40, v1.SSHRouteRule{
			Matches:        []v1.SSHRouteMatch{{Username: "u-miss"}},
			AuthorizedKeys: []string{pub},
			BackendRefs:    []v1.SSHBackendRef{{Name: "absent-svc", Username: testBackendUser}},
		}),
		disabledRoute,
		expiredRoute,
	)

	res, err := planSSHGateway(t.Context(), cl, configNamespace, gw, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.plan.AcceptedRoutes != 2 {
		t.Fatalf("AcceptedRoutes = %d, want 2 (problems=%+v)", res.plan.AcceptedRoutes, res.plan.Problems)
	}
	if len(res.plan.Routes) != 3 {
		t.Fatalf("routes = %d, want 3", len(res.plan.Routes))
	}
	if len(res.plan.Problems) != 4 {
		t.Fatalf("problems = %+v, want 4", res.plan.Problems)
	}
}

func TestBugFix2_ServiceMatchesFastPath(t *testing.T) {
	const emptyAnnKey = "custom.io/empty"
	gw := makeUnitGateway("bf2-gw")
	gw.Spec.ServiceType = corev1.ServiceTypeNodePort
	gw.Spec.ServiceAnnotations = map[string]string{"custom.io/a": "1"}

	svcName := naming.SSHGatewayName(gw.Name)
	desired := proxyService(gw, svcName, 2222, nil)
	existing := desired.DeepCopy()
	setControllerOwner(gw, existing)

	if !serviceMatches(gw, existing, desired) {
		t.Fatal("serviceMatches() = false for identical Service")
	}

	// Foreign annotations (e.g. MetalLB) and auto-assigned NodePort must match.
	existing.Annotations[testForeignLBAnn] = testForeignLBPool
	existing.Spec.Ports[0].NodePort = 31234
	if !serviceMatches(gw, existing, desired) {
		t.Fatal("serviceMatches() rejected foreign annotation or auto-assigned NodePort")
	}

	// Explicit NodePort mismatch must trigger update.
	gwPinned := gw.DeepCopy()
	gwPinned.Spec.NodePort = new(int32(30222))
	if serviceMatches(gwPinned, existing, proxyService(gwPinned, svcName, 2222, nil)) {
		t.Fatal("serviceMatches() missed explicit NodePort mismatch")
	}

	// Changing, clearing, or missing empty-string managed serviceAnnotations must trigger update.
	gwChanged := gw.DeepCopy()
	gwChanged.Spec.ServiceAnnotations = map[string]string{"custom.io/a": "2"}
	if serviceMatches(gwChanged, existing, proxyService(gwChanged, svcName, 2222, nil)) {
		t.Fatal("serviceMatches() missed changed serviceAnnotations value")
	}
	gwCleared := gw.DeepCopy()
	gwCleared.Spec.ServiceAnnotations = nil
	if serviceMatches(gwCleared, existing, proxyService(gwCleared, svcName, 2222, nil)) {
		t.Fatal("serviceMatches() missed cleared serviceAnnotations")
	}
	gwEmpty := gw.DeepCopy()
	gwEmpty.Spec.ServiceAnnotations = map[string]string{emptyAnnKey: ""}
	desiredEmpty := proxyService(gwEmpty, svcName, 2222, nil)
	missingEmpty := desiredEmpty.DeepCopy()
	setControllerOwner(gwEmpty, missingEmpty)
	delete(missingEmpty.Annotations, emptyAnnKey)
	if serviceMatches(gwEmpty, missingEmpty, desiredEmpty) {
		t.Fatal("serviceMatches() missed absent empty-string managed annotation")
	}

	// LoadBalancer extensions drift must be detected.
	gwLB := makeUnitGateway("bf2-lb")
	gwLB.Spec.ServiceType = corev1.ServiceTypeLoadBalancer
	gwLB.Spec.LoadBalancerClass = new(testCustomLBClass)
	gwLB.Spec.LoadBalancerIP = testCustomLBIP
	gwLB.Spec.IPFamilyPolicy = new(corev1.IPFamilyPolicyPreferDualStack)
	gwLB.Spec.IPFamilies = []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol}
	desiredLB := proxyService(gwLB, naming.SSHGatewayName(gwLB.Name), 2222, nil)
	existingLB := desiredLB.DeepCopy()
	setControllerOwner(gwLB, existingLB)
	if !serviceMatches(gwLB, existingLB, desiredLB) {
		t.Fatal("serviceMatches(LB) = false for identical Service")
	}
	driftedLB := existingLB.DeepCopy()
	driftedLB.Spec.LoadBalancerIP = "192.0.2.99"
	if serviceMatches(gwLB, driftedLB, desiredLB) {
		t.Fatal("serviceMatches(LB) missed LoadBalancerIP drift")
	}
}

func assertRejectClearsStatus(t *testing.T) {
	t.Helper()
	const gwName = "bf3-gw"
	defer clearGatewayMetrics(gwName)

	gw := makeUnitGateway(gwName)
	gw.Status = v1.SSHGatewayStatus{
		Addresses:                        []string{testExtHostAddr},
		Listeners:                        []v1.SSHListenerStatus{{Name: sshPortName, AttachedRoutes: 3}},
		HostKeyFingerprint:               testHostKeyFP,
		ExtraHostKeyFingerprint:          "SHA256:extra",
		IdentityPublicKeyFingerprint:     "SHA256:id",
		NextIdentityPublicKeyFingerprint: "SHA256:next",
		ConfigShards:                     2,
		ConfigSizeBytes:                  4096,
	}
	r := &SSHGatewayReconciler{GatewayNamespace: configNamespace}
	r.reject(gw, v1.SSHReasonInvalid, "broken spec")

	if len(gw.Status.Addresses) != 0 || len(gw.Status.Listeners) != 0 ||
		gw.Status.HostKeyFingerprint != "" || gw.Status.ExtraHostKeyFingerprint != "" ||
		gw.Status.IdentityPublicKeyFingerprint != "" || gw.Status.NextIdentityPublicKeyFingerprint != "" ||
		gw.Status.ConfigShards != 0 || gw.Status.ConfigSizeBytes != 0 {
		t.Fatalf("reject() left stale status fields: %+v", gw.Status)
	}
	if cond := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted); cond == nil ||
		cond.Status != metav1.ConditionFalse || cond.Reason != v1.SSHReasonInvalid {
		t.Fatalf("Accepted = %+v, want False/Invalid", cond)
	}
	if cond := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionProgrammed); cond == nil ||
		cond.Reason != v1.SSHReasonInvalid {
		t.Fatalf("Programmed = %+v, want Invalid", cond)
	}
}

func assertMarkProgrammedFailurePreservesStatus(t *testing.T) {
	t.Helper()
	r := &SSHGatewayReconciler{GatewayNamespace: configNamespace}
	gwServe := makeUnitGateway("bf3-progfail")
	gwServe.Status = v1.SSHGatewayStatus{
		Addresses:          []string{testExtHostAddr},
		HostKeyFingerprint: testHostKeyFP,
		ConfigShards:       2,
		Conditions: []metav1.Condition{{
			Type:   v1.SSHConditionReady,
			Status: metav1.ConditionTrue,
			Reason: v1.SSHReasonReady,
		}},
	}
	r.markProgrammedFailure(gwServe, v1.SSHReasonConfigTooLarge, "exceeded limit")
	if cond := meta.FindStatusCondition(gwServe.Status.Conditions, v1.SSHConditionAccepted); cond == nil ||
		cond.Status != metav1.ConditionTrue || cond.Reason != v1.SSHReasonAccepted {
		t.Fatalf("Accepted(ConfigTooLarge) = %+v, want True/Accepted", cond)
	}
	if cond := meta.FindStatusCondition(gwServe.Status.Conditions, v1.SSHConditionProgrammed); cond == nil ||
		cond.Status != metav1.ConditionFalse || cond.Reason != v1.SSHReasonConfigTooLarge {
		t.Fatalf("Programmed(ConfigTooLarge) = %+v, want False/ConfigTooLarge", cond)
	}
	if cond := meta.FindStatusCondition(gwServe.Status.Conditions, v1.SSHConditionReady); cond == nil ||
		cond.Status != metav1.ConditionTrue {
		t.Fatalf("Ready(ConfigTooLarge) = %+v, want preserved True", cond)
	}
	if len(gwServe.Status.Addresses) != 1 || gwServe.Status.HostKeyFingerprint != testHostKeyFP || gwServe.Status.ConfigShards != 2 {
		t.Fatalf("markProgrammedFailure() cleared active serving fields: %+v", gwServe.Status)
	}
}

func TestBugFix3_RejectClearsStaleStatusAndInvalidSelector(t *testing.T) {
	assertRejectClearsStatus(t)
	assertMarkProgrammedFailurePreservesStatus(t)

	// Reconcile invalid selector & invalid externalHost via fake client + FakeRecorder.
	badSelGW := makeUnitGateway("bf3-badsel")
	defer clearGatewayMetrics(badSelGW.Name)
	badSelGW.Status.Addresses = []string{testExtHostAddr}
	badSelGW.Spec.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
		Namespaces: &v1.RouteNamespaces{
			From: v1.RouteNamespacesSelector,
			Selector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      "selector-key",
					Operator: metav1.LabelSelectorOperator("BogusOp"),
					Values:   []string{"selector-val"},
				}},
			},
		},
	}
	badHostGW := makeUnitGateway("bf3-badhost")
	defer clearGatewayMetrics(badHostGW.Name)
	badHostGW.Spec.ExternalHost = testBadPortExtHost

	cl := newTestFakeClient(t, badSelGW, badHostGW)
	rec := events.NewFakeRecorder(16)
	reconciler := &SSHGatewayReconciler{
		Client:           cl,
		Scheme:           cl.Scheme(),
		GatewayNamespace: configNamespace,
		GatewayImage:     testGatewayImage,
		Recorder:         rec,
	}

	for _, target := range []*v1.SSHGateway{badSelGW, badHostGW} {
		if _, err := reconciler.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: client.ObjectKeyFromObject(target),
		}); err != nil {
			t.Fatal(err)
		}
		got := &v1.SSHGateway{}
		if err := cl.Get(t.Context(), client.ObjectKeyFromObject(target), got); err != nil {
			t.Fatal(err)
		}
		cond := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != v1.SSHReasonInvalid {
			t.Fatalf("%s Accepted = %+v, want False/Invalid", target.Name, cond)
		}
		if len(got.Status.Addresses) != 0 {
			t.Fatalf("%s still has Addresses: %v", target.Name, got.Status.Addresses)
		}
	}
	evList := drainEvents(rec)
	if !hasEvent(evList, corev1.EventTypeWarning, v1.SSHReasonInvalid) {
		t.Fatalf("expected Warning Invalid event, got %v", evList)
	}
}

func TestP0_HAAndSchedulingBuilders(t *testing.T) {
	gw := makeUnitGateway("ha-gw")
	gw.Spec.Replicas = new(int32(2))
	gw.Spec.TerminationGracePeriodSeconds = new(int64(600))
	gw.Spec.PriorityClassName = testPriorityClass
	gw.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}}
	gw.Spec.NodeSelector = map[string]string{"role": testEdgePool}
	gw.Spec.Tolerations = []corev1.Toleration{{Key: "dedicated", Value: "ssh", Effect: corev1.TaintEffectNoSchedule}}
	gw.Spec.Affinity = &corev1.Affinity{
		NodeAffinity: &corev1.NodeAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
				NodeSelectorTerms: []corev1.NodeSelectorTerm{{
					MatchExpressions: []corev1.NodeSelectorRequirement{{
						Key:      "kubernetes.io/os",
						Operator: corev1.NodeSelectorOpIn,
						Values:   []string{"linux"},
					}},
				}},
			},
		},
	}
	gw.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
		MaxSkew:           1,
		TopologyKey:       "topology.kubernetes.io/zone",
		WhenUnsatisfiable: corev1.ScheduleAnyway,
	}}
	gw.Spec.PodLabels = map[string]string{
		testLabelTeam:          testTeamPlatform,
		naming.LabelSSHGateway: "attempt-override",
	}
	gw.Spec.PodAnnotations = map[string]string{"custom.io/pod": "annotated"}

	gwResName := naming.SSHGatewayName(gw.Name)
	deploy := proxyDeployment(
		gw, gwResName, testGatewayImage,
		validatedGatewayConfig{listener: gw.Spec.Listeners[0]},
		naming.SSHHostKeySecret(gwResName), testHostKeyHash,
	)
	setControllerOwner(gw, deploy)

	if deploy.Spec.Strategy.Type != appsv1.RollingUpdateDeploymentStrategyType ||
		deploy.Spec.Strategy.RollingUpdate == nil ||
		deploy.Spec.Strategy.RollingUpdate.MaxUnavailable.IntVal != 0 {
		t.Fatalf("strategy for replicas=2 = %+v, want RollingUpdate maxUnavailable=0", deploy.Spec.Strategy)
	}
	ps := deploy.Spec.Template.Spec
	if ps.TerminationGracePeriodSeconds == nil || *ps.TerminationGracePeriodSeconds != 600 {
		t.Fatalf("TerminationGracePeriodSeconds = %v, want 600", ps.TerminationGracePeriodSeconds)
	}
	if ps.PriorityClassName != testPriorityClass ||
		len(ps.ImagePullSecrets) != 1 || ps.ImagePullSecrets[0].Name != "regcred" ||
		ps.NodeSelector["role"] != testEdgePool ||
		len(ps.Tolerations) != 1 || ps.Tolerations[0].Operator != corev1.TolerationOpEqual ||
		ps.Affinity == nil || len(ps.TopologySpreadConstraints) != 1 {
		t.Fatalf("scheduling fields not applied: %+v", ps)
	}
	if deploy.Spec.Template.Labels[naming.LabelSSHGateway] != gw.Name || deploy.Spec.Template.Labels[testLabelTeam] != testTeamPlatform {
		t.Fatalf("podLabels = %v, selector label must not be overridden", deploy.Spec.Template.Labels)
	}
	if deploy.Spec.Template.Annotations["custom.io/pod"] != "annotated" ||
		deploy.Spec.Template.Annotations[naming.AnnotationHostKeyHash] != testHostKeyHash {
		t.Fatalf("podAnnotations = %v", deploy.Spec.Template.Annotations)
	}

	if !deploymentMatches(gw, deploy.DeepCopy(), deploy) {
		t.Fatal("deploymentMatches() = false for identical HA Deployment")
	}
	withRestart := deploy.DeepCopy()
	withRestart.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = "2026-06-01T00:00:00Z"
	if !deploymentMatches(gw, withRestart, deploy) {
		t.Fatal("deploymentMatches() failed to tolerate kubectl.kubernetes.io/restartedAt")
	}
	gwUpdated := gw.DeepCopy()
	gwUpdated.Spec.TerminationGracePeriodSeconds = new(int64(30))
	desiredUpdated := proxyDeployment(
		gwUpdated, gwResName, testGatewayImage,
		validatedGatewayConfig{listener: gwUpdated.Spec.Listeners[0]},
		naming.SSHHostKeySecret(gwResName), testHostKeyHash,
	)
	if deploymentMatches(gwUpdated, deploy, desiredUpdated) {
		t.Fatal("deploymentMatches() missed TerminationGracePeriodSeconds spec change")
	}
	desiredNewHostKey := proxyDeployment(
		gw, gwResName, testGatewayImage,
		validatedGatewayConfig{listener: gw.Spec.Listeners[0]},
		naming.SSHHostKeySecret(gwResName), "hostkey-hash-v2",
	)
	if deploymentMatches(gw, deploy, desiredNewHostKey) {
		t.Fatal("deploymentMatches() missed hostKeyHash annotation change")
	}

	// Default PDB is created only when replicas > 1 unless explicitly configured.
	for _, tc := range []struct {
		name     string
		replicas int32
		pdbSpec  *v1.SSHGatewayPDBSpec
		want     bool
	}{
		{"default replicas=1", 1, nil, false},
		{"default replicas=2", 2, nil, true},
		{"explicit disabled replicas=2", 2, &v1.SSHGatewayPDBSpec{Enabled: false}, false},
		{"explicit enabled replicas=1", 1, &v1.SSHGatewayPDBSpec{Enabled: true}, true},
	} {
		cand := makeUnitGateway("pdb-check")
		cand.Spec.Replicas = new(tc.replicas)
		cand.Spec.PodDisruptionBudget = tc.pdbSpec
		if got := shouldCreatePDB(cand); got != tc.want {
			t.Fatalf("shouldCreatePDB(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	// PDB default minAvailable=1, custom maxUnavailable=1, and pdbMatches.
	gw.Spec.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{Enabled: true}
	pdb := proxyPDB(gw, gwResName)
	setControllerOwner(gw, pdb)
	if pdb.Spec.MinAvailable == nil || pdb.Spec.MinAvailable.IntVal != 1 {
		t.Fatalf("default PDB MinAvailable = %v, want 1", pdb.Spec.MinAvailable)
	}
	if !pdbMatches(gw, pdb.DeepCopy(), pdb) {
		t.Fatal("pdbMatches() = false for identical PDB")
	}
	gw.Spec.PodDisruptionBudget.MaxUnavailable = new(intstr.FromInt32(1))
	pdbMax := proxyPDB(gw, gwResName)
	if pdbMatches(gw, pdb, pdbMax) {
		t.Fatal("pdbMatches() missed MinAvailable -> MaxUnavailable change")
	}
}

func TestP0_EventRecorderTransitions(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	classObj := &v1.SSHGatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "ev-class", Generation: 1},
		Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
	}
	gw := makeUnitGateway("ev-gw")
	gw.Spec.GatewayClassName = classObj.Name
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "ev-route", Namespace: testTenantNS, Generation: 1},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			ExpiresAt:  new(metav1.NewTime(now.Add(5 * time.Minute))),
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "ev-user"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		classObj, gw, route,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)

	rec := events.NewFakeRecorder(32)
	classRec := &SSHGatewayClassReconciler{Client: cl, Recorder: rec}
	if _, err := classRec.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Name: classObj.Name}}); err != nil {
		t.Fatal(err)
	}
	if evs := drainEvents(rec); !hasEvent(evs, corev1.EventTypeNormal, v1.SSHReasonAccepted) {
		t.Fatalf("class events = %v, want Normal Accepted", evs)
	}
	// Second no-op reconcile must not re-emit events.
	if _, err := classRec.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Name: classObj.Name}}); err != nil {
		t.Fatal(err)
	}
	if evs := drainEvents(rec); len(evs) != 0 {
		t.Fatalf("no-op class reconcile emitted %v, want none", evs)
	}

	curTime := now
	routeRec := &SSHRouteReconciler{
		Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
		Recorder: rec, Now: func() time.Time { return curTime },
	}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}
	if _, err := routeRec.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	// Initial happy-path route events are suppressed to avoid API Event storms at scale.
	if evs := drainEvents(rec); len(evs) != 0 {
		t.Fatalf("initial healthy route emitted %v, want none", evs)
	}

	// Expiry transition emits Warning Expired prefixed with the parent gateway name.
	curTime = now.Add(6 * time.Minute)
	if _, err := routeRec.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	evs := drainEvents(rec)
	if !hasEvent(evs, corev1.EventTypeWarning, v1.SSHReasonExpired) {
		t.Fatalf("expired route events = %v, want Warning Expired", evs)
	}
	if !slices.ContainsFunc(evs, func(ev string) bool { return strings.Contains(ev, "gateway ev-gw: ") }) {
		t.Fatalf("expired route events missing parent gateway prefix: %v", evs)
	}

	// Extending expiresAt recovers from Warning to healthy, emitting Normal recovery events.
	latestRoute := &v1.SSHRoute{}
	if err := cl.Get(t.Context(), req.NamespacedName, latestRoute); err != nil {
		t.Fatal(err)
	}
	latestRoute.Spec.ExpiresAt = new(metav1.NewTime(now.Add(15 * time.Minute)))
	latestRoute.Generation = 2
	if err := cl.Update(t.Context(), latestRoute); err != nil {
		t.Fatal(err)
	}
	if _, err := routeRec.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if evs = drainEvents(rec); !hasEvent(evs, corev1.EventTypeNormal, v1.SSHReasonAccepted) ||
		!hasEvent(evs, corev1.EventTypeNormal, v1.SSHReasonNotExpired) {
		t.Fatalf("recovered route events = %v, want Normal Accepted and NotExpired", evs)
	}

	// Gateway condition transitions & identity Secret events.
	prevConds := []metav1.Condition{{Type: v1.SSHConditionReady, Status: metav1.ConditionFalse, Reason: v1.SSHReasonNotReady}}
	currConds := []metav1.Condition{{Type: v1.SSHConditionReady, Status: metav1.ConditionTrue, Reason: v1.SSHReasonReady, Message: "ok"}}
	emitConditionTransitionEvents(rec, gw, prevConds, currConds)
	idSec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: configNamespace, Name: naming.SSHIdentitySecretName}}
	emitIdentitySecretEvent(rec, &IdentityResult{Secret: idSec, EventReason: eventReasonIdentityCreated, EventMessage: "created"})
	emitIdentitySecretEvent(rec, &IdentityResult{Secret: idSec, EventReason: eventReasonIdentityRotationRejected, EventMessage: "bad", EventWarning: true})
	evs = drainEvents(rec)
	if !hasEvent(evs, corev1.EventTypeNormal, v1.SSHReasonReady) ||
		!hasEvent(evs, corev1.EventTypeNormal, eventReasonIdentityCreated) ||
		!hasEvent(evs, corev1.EventTypeWarning, eventReasonIdentityRotationRejected) {
		t.Fatalf("gateway/identity events = %v", evs)
	}
}

func TestP1_ControlPlaneMetricsAndCleanup(t *testing.T) {
	const gwName = "metrics-unit-gw"
	defer clearGatewayMetrics(gwName)

	observeGatewayPlan(gwName, 25*time.Millisecond, 3, 1, 2, 5, 2, 12345, true)

	checkGauge := func(name string, extra map[string]string, want float64) {
		t.Helper()
		got, ok := gatherGatewayGauge(name, gwName, extra)
		if !ok || got != want {
			t.Fatalf("%s(%v) = (%v, %v), want (%v, true)", name, extra, got, ok, want)
		}
	}
	checkGauge(testMetricRoutesTotal, map[string]string{metricLabelStatus: routeStatusAccepted}, 3)
	checkGauge(testMetricRoutesTotal, map[string]string{metricLabelStatus: routeStatusUnresolved}, 1)
	checkGauge(testMetricRoutesTotal, map[string]string{metricLabelStatus: routeStatusRejected}, 2)
	checkGauge(testMetricPipes, nil, 5)
	checkGauge(testMetricReady, nil, 1)
	checkGauge(testMetricConfigBytes, nil, 12345)
	checkGauge(testMetricShards, nil, 2)
	if count, ok := gatherGatewayHistogramCount(gwName); !ok || count == 0 {
		t.Fatalf("plan duration histogram = (%d, %v), want count >= 1", count, ok)
	}

	observeGatewayRejected(gwName)
	checkGauge(testMetricReady, nil, 0)
	checkGauge(testMetricPipes, nil, 0)
	checkGauge(testMetricShards, nil, 0)

	// Reconciling a deleted/NotFound gateway must delete all series for gwName.
	cl := newTestFakeClient(t)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: configNamespace, Name: gwName},
	}); err != nil {
		t.Fatal(err)
	}
	for _, mName := range []string{testMetricRoutesTotal, testMetricPipes, testMetricReady, testMetricConfigBytes, testMetricShards} {
		if _, ok := gatherGatewayGauge(mName, gwName, nil); ok {
			t.Fatalf("metric %s still present after gateway deletion", mName)
		}
	}
	if _, ok := gatherGatewayHistogramCount(gwName); ok {
		t.Fatalf("histogram %s still present after gateway deletion", testMetricPlanDur)
	}
}

func TestP1_ProxyArgsFailToBanTuningAndProxyProtocol(t *testing.T) {
	gw := makeUnitGateway("plugins-gw")
	gw.Spec.LogLevel = v1.SSHLogLevelDebug
	gw.Spec.BannerText = "Authorized access only"
	gw.Spec.LoginGraceTime = new(metav1.Duration{Duration: 30 * time.Second})
	gw.Spec.Metrics = &v1.SSHGatewayMetricsSpec{
		Enabled: true,
		Port:    9100,
	}
	gw.Spec.FailToBan = &v1.SSHGatewayFailToBanSpec{
		Enabled:     true,
		MaxFailures: 3,
		BanDuration: new(metav1.Duration{Duration: 15 * time.Minute}),
		LogOnly:     true,
		IgnoreIPs:   []string{testClientIP, "192.168.0.5/24"},
	}
	gw.Spec.ProxyProtocol = &v1.SSHGatewayProxyProtocolSpec{
		Enabled:           true,
		AllowedAddresses:  []string{"10.10.0.5/16", "10.0.0.5"},
		ReadHeaderTimeout: new(metav1.Duration{Duration: 5 * time.Second}),
	}
	gw.Spec.PodAnnotations = map[string]string{testAnnPromPath: "/custom-metrics"}

	cl := newTestFakeClient(t, gw)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	vcfg, reason, msg, err := r.validateGatewaySpec(t.Context(), gw)
	if err != nil || reason != "" {
		t.Fatalf("validateGatewaySpec() = (%q, %q, %v), want valid", reason, msg, err)
	}

	gwResName := naming.SSHGatewayName(gw.Name)
	deploy := proxyDeployment(gw, gwResName, testGatewayImage, vcfg, naming.SSHHostKeySecret(gwResName), testHostKeyHash)
	c := deploy.Spec.Template.Spec.Containers[0]
	args := c.Args

	if len(args) == 0 || args[0] != testSubcmdProxy {
		t.Fatalf("proxy args must start with 'proxy': %v", args)
	}
	if len(c.Env) != 0 {
		t.Fatalf("native proxy deployment should have no Env vars, got %+v", c.Env)
	}
	for _, want := range []string{
		testFlagLogLevel, "debug",
		testFlagBannerText, "Authorized access only",
		testFlagLoginGrace, "30s",
		testFlagMetricsAddr, ":9100",
		testFlagProxyAllowed, "10.10.0.0/16,10.0.0.5",
		"--proxy-protocol-timeout", "5s",
		testFlagFailToBan,
		"--failtoban-max-failures", "3",
		"--failtoban-ban-duration", "15m0s",
		"--failtoban-log-only",
		"--failtoban-ignore-cidrs", testClientIP + ",192.168.0.0/24",
	} {
		if !slices.Contains(args, want) {
			t.Fatalf("args missing %q: %v", want, args)
		}
	}
	if deploy.Spec.Template.Annotations[testAnnPromScrape] != testAuthorizedKeysVal ||
		deploy.Spec.Template.Annotations[testAnnPromPort] != "9100" ||
		deploy.Spec.Template.Annotations[testAnnPromPath] != "/custom-metrics" {
		t.Fatalf("pod annotations = %v", deploy.Spec.Template.Annotations)
	}

	// Probe port shifts cleanly if listener or metrics port collides with defaultProbePort.
	gwCollide := makeUnitGateway("probe-collide")
	gwCollide.Spec.Listeners[0].Port = defaultProbePort
	gwCollide.Spec.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true, Port: defaultProbePort + 1}
	if got := proxyProbePort(gwCollide, defaultProbePort); got != defaultProbePort+2 {
		t.Fatalf("proxyProbePort(collision) = %d, want %d", got, defaultProbePort+2)
	}

	// Runtime validation rejections.
	invalidCases := []struct {
		name   string
		mutate func(*v1.SSHGateway)
		reason string
	}{
		{
			name:   "loginGraceTime too short",
			mutate: func(g *v1.SSHGateway) { g.Spec.LoginGraceTime = new(metav1.Duration{Duration: 500 * time.Millisecond}) },
			reason: v1.SSHReasonInvalid,
		},
		{
			name:   "bannerText NUL byte",
			mutate: func(g *v1.SSHGateway) { g.Spec.BannerText = "hello\x00world" },
			reason: v1.SSHReasonInvalid,
		},
		{
			name: "proxyProtocol readHeaderTimeout > 30s",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.ProxyProtocol = &v1.SSHGatewayProxyProtocolSpec{
					Enabled: true, AllowedAddresses: []string{testClientIP},
					ReadHeaderTimeout: new(metav1.Duration{Duration: 31 * time.Second}),
				}
			},
			reason: v1.SSHReasonInvalid,
		},
		{
			name: "proxyProtocol invalid CIDR",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.ProxyProtocol = &v1.SSHGatewayProxyProtocolSpec{Enabled: true, AllowedAddresses: []string{"bad-ip"}}
			},
			reason: v1.SSHReasonInvalidCIDR,
		},
		{
			name: "failToBan invalid ignoreIP",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.FailToBan = &v1.SSHGatewayFailToBanSpec{Enabled: true, IgnoreIPs: []string{"not-ip"}}
			},
			reason: v1.SSHReasonInvalidCIDR,
		},
		{
			name: "metrics port collides with listener",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true, Port: 2222}
			},
			reason: v1.SSHReasonInvalid,
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			cand := makeUnitGateway("val-gw")
			tc.mutate(cand)
			_, gotReason, _, gotErr := r.validateGatewaySpec(t.Context(), cand)
			if gotErr != nil || gotReason != tc.reason {
				t.Fatalf("validateGatewaySpec() = (%q, %v), want %q", gotReason, gotErr, tc.reason)
			}
		})
	}
}

func TestP1_ServiceExtensionsAndNetworkPolicy(t *testing.T) {
	gw := makeUnitGateway("net-gw")
	gw.Spec.ServiceType = corev1.ServiceTypeLoadBalancer
	gw.Spec.NodePort = new(int32(30222))
	gw.Spec.LoadBalancerClass = new(testCustomLBClass)
	gw.Spec.LoadBalancerIP = testCustomLBIP
	gw.Spec.IPFamilyPolicy = new(corev1.IPFamilyPolicyPreferDualStack)
	gw.Spec.IPFamilies = []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol}
	gw.Spec.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true, Port: 9101}
	gw.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{
		Enabled: true,
		IngressFrom: []networkingv1.NetworkPolicyPeer{{
			IPBlock: &networkingv1.IPBlock{CIDR: testCIDR10},
		}},
		MetricsIngressFrom: []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{testLabelApp: "prometheus"}},
		}},
	}

	svc := proxyService(gw, naming.SSHGatewayName(gw.Name), 2222, []string{testCIDR10})
	if svc.Spec.Ports[0].NodePort != 30222 ||
		svc.Spec.LoadBalancerClass == nil || *svc.Spec.LoadBalancerClass != testCustomLBClass ||
		svc.Spec.LoadBalancerIP != testCustomLBIP ||
		svc.Spec.IPFamilyPolicy == nil || *svc.Spec.IPFamilyPolicy != corev1.IPFamilyPolicyPreferDualStack ||
		!slices.Equal(svc.Spec.IPFamilies, []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol}) {
		t.Fatalf("extended Service spec = %+v", svc.Spec)
	}

	mSvc := proxyMetricsService(gw, naming.SSHGatewayMetricsServiceName(gw.Name))
	if mSvc.Spec.Type != corev1.ServiceTypeClusterIP ||
		mSvc.Spec.Ports[0].Port != 9101 ||
		mSvc.Labels[naming.LabelComponent] != naming.ComponentSSHGatewayMetrics {
		t.Fatalf("metrics Service = %+v", mSvc)
	}

	assertGatewayNetworkPolicyRules(t, gw)
	assertGatewayNetworkPolicyDefaultPeers(t, gw)
}

func assertGatewayNetworkPolicyRules(t *testing.T, gw *v1.SSHGateway) {
	t.Helper()
	// DNS egress allows ports 53 & 5353 (UDP/TCP) with empty To (CoreDNS & NodeLocal DNSCache);
	// default backend egress is scoped to planned namespaces with empty Ports (post-DNAT targetPort compatibility).
	sameListener := v1.SSHListener{Name: sshPortName, Port: 2222}
	np := proxyNetworkPolicy(
		gw, naming.SSHGatewayName(gw.Name), sameListener,
		[]string{testTenantNS, testTargetNS},
	)
	setControllerOwner(gw, np)
	if len(np.Spec.Ingress) != 3 ||
		np.Spec.Ingress[0].Ports[0].Port.IntVal != 2222 ||
		np.Spec.Ingress[1].Ports[0].Port.IntVal != defaultProbePort ||
		np.Spec.Ingress[2].Ports[0].Port.IntVal != 9101 {
		t.Fatalf("NetworkPolicy Ingress = %+v, want SSH + probe + metrics rules", np.Spec.Ingress)
	}
	wantDNSPorts := []struct {
		proto corev1.Protocol
		port  int32
	}{
		{corev1.ProtocolUDP, 53},
		{corev1.ProtocolTCP, 53},
		{corev1.ProtocolUDP, 5353},
		{corev1.ProtocolTCP, 5353},
	}
	if len(np.Spec.Egress) != 2 ||
		len(np.Spec.Egress[0].To) != 0 ||
		len(np.Spec.Egress[0].Ports) != len(wantDNSPorts) {
		t.Fatalf("NetworkPolicy Egress DNS = %+v, want empty To with 4 DNS ports (53 & 5353 UDP/TCP)", np.Spec.Egress)
	}
	for i, want := range wantDNSPorts {
		p := np.Spec.Egress[0].Ports[i]
		if p.Protocol == nil || *p.Protocol != want.proto || p.Port == nil || p.Port.IntVal != want.port {
			t.Fatalf("NetworkPolicy Egress DNS port[%d] = %+v, want %s/%d", i, p, want.proto, want.port)
		}
	}
	if len(np.Spec.Egress[1].To) != 2 ||
		np.Spec.Egress[1].To[0].NamespaceSelector.MatchLabels[labelNamespaceMetadataName] != testTargetNS ||
		np.Spec.Egress[1].To[1].NamespaceSelector.MatchLabels[labelNamespaceMetadataName] != testTenantNS ||
		len(np.Spec.Egress[1].Ports) != 0 {
		t.Fatalf("NetworkPolicy Egress backends = %+v, want sorted backend namespaces with empty Ports", np.Spec.Egress[1])
	}
	if !networkPolicyMatches(gw, np.DeepCopy(), np) {
		t.Fatal("networkPolicyMatches() = false for identical NetworkPolicy")
	}
}

func assertGatewayNetworkPolicyDefaultPeers(t *testing.T, gw *v1.SSHGateway) {
	t.Helper()
	// Default metricsIngressFrom (nil) scopes metrics ingress to gw.Namespace; no backends => DNS-only egress.
	sameListener := v1.SSHListener{Name: sshPortName, Port: 2222}
	gwDefaultNP := gw.DeepCopy()
	gwDefaultNP.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
	npDefault := proxyNetworkPolicy(gwDefaultNP, naming.SSHGatewayName(gwDefaultNP.Name), sameListener, nil)
	if len(npDefault.Spec.Ingress) != 3 ||
		len(npDefault.Spec.Ingress[2].From) != 1 ||
		npDefault.Spec.Ingress[2].From[0].NamespaceSelector.MatchLabels[labelNamespaceMetadataName] != configNamespace {
		t.Fatalf("default metrics ingress peers = %+v, want namespace=%s", npDefault.Spec.Ingress, configNamespace)
	}
	if len(npDefault.Spec.Egress) != 1 ||
		len(npDefault.Spec.Egress[0].To) != 0 ||
		len(npDefault.Spec.Egress[0].Ports) != 4 {
		t.Fatalf("egress with no planned backends = %+v, want 1 DNS-only rule (empty To, 4 ports)", npDefault.Spec.Egress)
	}
}

func TestP2_ExpiresAtDeterministicClockAndAutoUnblock(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	expAt := t0.Add(10 * time.Minute)
	gw := makeUnitGateway("exp-gw")

	older := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name: testOlderRouteName, Namespace: testTenantNS,
			CreationTimestamp: metav1.NewTime(t0.Add(-time.Minute)),
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			ExpiresAt:  new(metav1.NewTime(expAt)),
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testUserContested}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	newer := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name: "newer", Namespace: testTenantNS,
			CreationTimestamp: metav1.NewTime(t0),
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testUserContested}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		gw, older, newer,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)

	now := t0
	r := &SSHRouteReconciler{
		Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
		Now: func() time.Time { return now },
	}
	wantRequeue := 10*time.Minute + expiryRequeueCushion

	// Before expiry: older accepted with NotExpired & RequeueAfter; newer blocked with UsernameConflict & same RequeueAfter.
	resOld, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(older)})
	if err != nil || resOld.RequeueAfter != wantRequeue {
		t.Fatalf("older before expiry = (%v, %v), want RequeueAfter=%v", resOld, err, wantRequeue)
	}
	resNew, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(newer)})
	if err != nil || resNew.RequeueAfter != wantRequeue {
		t.Fatalf("newer before expiry = (%v, %v), want RequeueAfter=%v", resNew, err, wantRequeue)
	}
	gotNew := &v1.SSHRoute{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(newer), gotNew); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(gotNew.Status.Parents[0].Conditions, v1.SSHConditionAccepted); cond == nil ||
		cond.Reason != v1.SSHReasonUsernameConflict {
		t.Fatalf("newer before expiry condition = %+v, want UsernameConflict", cond)
	}

	// Advance clock past expiry: older expires, newer automatically unblocks!
	now = expAt.Add(time.Second)
	resOld, err = r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(older)})
	if err != nil || resOld.RequeueAfter != 0 {
		t.Fatalf("older after expiry = (%v, %v), want RequeueAfter=0", resOld, err)
	}
	gotOld := &v1.SSHRoute{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(older), gotOld); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(gotOld.Status.Parents[0].Conditions, v1.SSHConditionAccepted); acc == nil ||
		acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonExpired {
		t.Fatalf("older Accepted = %+v, want False/Expired", acc)
	}
	if exp := meta.FindStatusCondition(gotOld.Status.Parents[0].Conditions, v1.SSHConditionExpired); exp == nil ||
		exp.Status != metav1.ConditionTrue || exp.Reason != v1.SSHReasonExpired {
		t.Fatalf("older Expired = %+v, want True/Expired", exp)
	}

	resNew, err = r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(newer)})
	if err != nil || resNew.RequeueAfter != 0 {
		t.Fatalf("newer after expiry = (%v, %v), want RequeueAfter=0", resNew, err)
	}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(newer), gotNew); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(gotNew.Status.Parents[0].Conditions, v1.SSHConditionAccepted); acc == nil ||
		acc.Status != metav1.ConditionTrue {
		t.Fatalf("newer after older expired = %+v, want Accepted=True", acc)
	}
}

// TestP2_ShardBucketOverflowRejectsNewestRoutes: routes whose usernames all
// hash to one shard bucket overflow that bucket even at MaxConfigShards. Only
// the newest routes must be rejected; the gateway itself stays programmed so
// route removals and key revocations keep reaching the data plane.
func TestP2_ShardBucketOverflowRejectsNewestRoutes(t *testing.T) {
	const gwName = "toolarge-gw"
	defer clearGatewayMetrics(gwName)

	priv, _ := mustGenEd25519(t)
	var keyBlock strings.Builder
	for range sshgateway.MaxAuthorizedKeysPerRule - 1 {
		_, pub := mustGenEd25519(t)
		keyBlock.WriteString(pub)
		keyBlock.WriteByte('\n')
	}

	// Build 48 individually valid 256-key rules (~17.6 KiB each in Base64 routes-00.dat)
	// whose usernames all hash to shard 0 mod MaxConfigShards so shard 0 exceeds
	// DefaultMaxShardBytes (~845 KiB > 768 KiB) even at MaxConfigShards.
	const (
		routeCount    = 4
		rulesPerRoute = 12
		totalRules    = routeCount * rulesPerRoute
	)
	bucket0Users := make([]string, 0, totalRules)
	for k := 0; len(bucket0Users) < totalRules; k++ {
		cand := fmt.Sprintf("b0_%d", k)
		if sshgateway.ShardIndexForKey(cand, sshgateway.MaxConfigShards) == 0 {
			bucket0Users = append(bucket0Users, cand)
		}
	}

	gwHostPriv, gwHostPubStr := mustGenEd25519(t)
	gwHostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(gwHostPubStr))
	if err != nil {
		t.Fatal(err)
	}
	existingHostKeyFP := sshgateway.FingerprintSHA256(gwHostPub)

	gw := makeUnitGateway(gwName)
	gw.Status = v1.SSHGatewayStatus{
		Addresses:          []string{testExtHostAddr},
		HostKeyFingerprint: existingHostKeyFP,
		ConfigShards:       1,
		Conditions: []metav1.Condition{
			{Type: v1.SSHConditionAccepted, Status: metav1.ConditionTrue, Reason: v1.SSHReasonAccepted},
			{Type: v1.SSHConditionProgrammed, Status: metav1.ConditionTrue, Reason: v1.SSHReasonProgrammed},
			{Type: v1.SSHConditionReady, Status: metav1.ConditionTrue, Reason: v1.SSHReasonReady},
		},
	}

	objs := make([]client.Object, 0, 6+routeCount)
	objs = append(objs,
		gw,
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      naming.SSHHostKeySecret(naming.SSHGatewayName(gwName)),
				Namespace: configNamespace,
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{sshgateway.SSHHostKeyKey: gwHostPriv},
		},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "huge-keys", Namespace: testTenantNS},
			Data:       map[string]string{sshgateway.DefaultAuthorizedKeysDataKey: keyBlock.String()},
		},
	)
	userIdx := 0
	for rIdx := range routeCount {
		rules := make([]v1.SSHRouteRule, rulesPerRoute)
		for i := range rules {
			_, uniqPub := mustGenEd25519(t)
			rules[i] = v1.SSHRouteRule{
				Matches:        []v1.SSHRouteMatch{{Username: bucket0Users[userIdx]}},
				AuthorizedKeys: []string{uniqPub},
				AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{
					ConfigMapRef: &v1.SSHObjectKeySelector{Name: "huge-keys"},
				}},
				BackendRefs: []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}
			userIdx++
		}
		objs = append(objs, &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("huge-route-%d", rIdx), Namespace: testTenantNS},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwName}},
				Rules:      rules,
			},
		})
	}
	cl := newTestFakeClient(t, objs...)

	rec := events.NewFakeRecorder(16)
	r := &SSHGatewayReconciler{
		Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
		GatewayImage: testGatewayImage, Recorder: rec,
	}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHGateway{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(gw), got); err != nil {
		t.Fatal(err)
	}
	acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
	prog := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionProgrammed)
	if acc == nil || acc.Status != metav1.ConditionTrue || acc.Reason != v1.SSHReasonAccepted {
		t.Fatalf("Accepted = %+v, want True/Accepted", acc)
	}
	if prog == nil || prog.Status != metav1.ConditionTrue {
		t.Fatalf("Programmed = %+v, want True (bucket overflow must not freeze the gateway)", prog)
	}
	if got.Status.HostKeyFingerprint != existingHostKeyFP || got.Status.ConfigShards < 1 {
		t.Fatalf("unexpected serving status: %+v", got.Status)
	}
	if len(got.Status.Listeners) != 1 {
		t.Fatalf("Listeners = %+v", got.Status.Listeners)
	}
	attached := int(got.Status.Listeners[0].AttachedRoutes)
	if attached < 1 || attached >= routeCount {
		t.Fatalf("AttachedRoutes = %d, want the oldest routes only (1..%d)", attached, routeCount-1)
	}

	res, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", got, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for rIdx := range routeCount {
		key := fmt.Sprintf("%s/huge-route-%d", testTenantNS, rIdx)
		p, rejected := res.plan.Problems[key]
		if rIdx < attached {
			if rejected {
				t.Fatalf("older route %s rejected: %+v", key, p)
			}
			continue
		}
		if !rejected || p.Reason != sshgateway.ReasonConfigTooLarge {
			t.Fatalf("newest route %s problem = %+v (rejected=%v), want ConfigTooLarge", key, p, rejected)
		}
	}
	if evs := drainEvents(rec); hasEvent(evs, corev1.EventTypeWarning, v1.SSHReasonConfigTooLarge) {
		t.Fatalf("events = %v, gateway must not report ConfigTooLarge", evs)
	}
}

func TestP2_ReferenceGrantNoProbeOracle(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	gw := makeUnitGateway("rg-unit-gw")
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "xns-route", Namespace: testCallerNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "xns-user"}},
				AuthorizedKeys: []string{pub},
				BackendRefs: []v1.SSHBackendRef{{
					Name: testTargetSvcName, Namespace: new(testTargetNS), Username: testBackendUser,
				}},
			}},
		},
	}
	baseClient := newTestFakeClient(t,
		gw, route,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testCallerNS}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTargetNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testTargetSvcName, Namespace: testTargetNS},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testTargetSvcName}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testTargetSvcName), Namespace: testTargetNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)
	spy := &spyTargetGetClient{Client: baseClient, watchNS: testTargetNS}
	r := &SSHRouteReconciler{Client: spy, Scheme: baseClient.Scheme(), GatewayNamespace: configNamespace}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	// Without grant: RefNotPermitted and ZERO probes to target Service/Secret.
	if _, err := r.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHRoute{}
	if err := baseClient.Get(t.Context(), req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs); cond == nil ||
		cond.Status != metav1.ConditionFalse || cond.Reason != v1.SSHReasonRefNotPermitted {
		t.Fatalf("without grant ResolvedRefs = %+v, want RefNotPermitted", cond)
	}
	if spy.targetGets != 0 {
		t.Fatalf("target namespace Service/Secret was probed %d times when RefNotPermitted", spy.targetGets)
	}

	// Grant permitting a different Service still denies without probing.
	grant := &v1.SSHReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-other", Namespace: testTargetNS},
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: testCallerNS}},
			To:   []v1.SSHReferenceGrantTo{{Kind: kindService, Name: new(testOtherSvcName)}},
		},
	}
	if err := baseClient.Create(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if spy.targetGets != 0 {
		t.Fatalf("target namespace probed %d times with mismatched grant", spy.targetGets)
	}

	// Specific grant permits resolution; wildcard grant also permits resolution.
	grant.Spec.To[0].Name = new(testTargetSvcName)
	if err := baseClient.Update(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if err := baseClient.Get(t.Context(), req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs); cond == nil ||
		cond.Status != metav1.ConditionTrue {
		t.Fatalf("with specific grant ResolvedRefs = %+v, want True", cond)
	}
	if spy.targetGets == 0 {
		t.Fatal("expected target backend to be resolved after grant")
	}

	grant.Spec.To[0].Name = nil
	if err := baseClient.Update(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if err := baseClient.Get(t.Context(), req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs); cond == nil ||
		cond.Status != metav1.ConditionTrue {
		t.Fatalf("with wildcard grant ResolvedRefs = %+v, want True", cond)
	}
}

func TestP2_IdentityCreationSafetyAndInvalidRotation(t *testing.T) {
	cl := newTestFakeClient(t)
	testCtx := t.Context()

	res0, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if res0.EventReason != eventReasonIdentityCreated || res0.ActivePublicKey == nil || res0.NextPublicKey != nil {
		t.Fatalf("initial ensureSSHIdentity = %+v", res0)
	}
	priv1 := slices.Clone(res0.Secret.Data[sshgateway.SSHIdentityPrivateKeyKey])
	pub1Line := sshgateway.AuthorizedKeyLine(res0.ActivePublicKey)
	if got := string(res0.Secret.Data[sshgateway.SSHIdentityAuthorizedKeysKey]); got != pub1Line+"\n" {
		t.Fatalf("initial authorized-publickeys = %q, want %q", got, pub1Line+"\n")
	}

	// Steady-state calls must never regenerate existing keys.
	resRepeat, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if resRepeat.EventReason != "" || !bytes.Equal(resRepeat.Secret.Data[sshgateway.SSHIdentityPrivateKeyKey], priv1) {
		t.Fatalf("steady-state ensureSSHIdentity mutated key or emitted event: %+v", resRepeat)
	}

	// Promote without prepare & unknown action must fail safely without mutating K1.
	for _, badAction := range []string{rotateActionPromote, "bogus-action"} {
		annotateIdentitySecret(t, cl, badAction)
		badRes, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
		if err != nil {
			t.Fatal(err)
		}
		if !badRes.EventWarning || badRes.EventReason != eventReasonIdentityRotationRejected ||
			!bytes.Equal(badRes.Secret.Data[sshgateway.SSHIdentityPrivateKeyKey], priv1) {
			t.Fatalf("bad action %q result = %+v", badAction, badRes)
		}
	}
}

func TestP2_IdentityRotationPreparePromoteFinalize(t *testing.T) {
	cl := newTestFakeClient(t)
	testCtx := t.Context()

	res0, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	priv1 := slices.Clone(res0.Secret.Data[sshgateway.SSHIdentityPrivateKeyKey])
	pub1Line := sshgateway.AuthorizedKeyLine(res0.ActivePublicKey)

	// Step 1: prepare generates K2 while keeping K1 active.
	annotateIdentitySecret(t, cl, rotateActionPrepare)
	prep, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if prep.EventReason != eventReasonIdentityPrepared || prep.NextPublicKey == nil {
		t.Fatalf("prepare result = %+v", prep)
	}
	pub2Line := sshgateway.AuthorizedKeyLine(prep.NextPublicKey)
	if pub2Line == pub1Line || !bytes.Equal(prep.Secret.Data[sshgateway.SSHIdentityPrivateKeyKey], priv1) ||
		string(prep.Secret.Data[sshgateway.SSHIdentityAuthorizedKeysKey]) != pub1Line+"\n"+pub2Line+"\n" ||
		prep.Secret.Annotations[naming.AnnotationIdentityRotationPhase] != rotationPhasePrepared {
		t.Fatalf("prepared state invalid: ann=%v", prep.Secret.Annotations)
	}

	// Step 2: promote activates K2 and moves K1 to previous.
	annotateIdentitySecret(t, cl, rotateActionPromote)
	prom, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if prom.EventReason != eventReasonIdentityPromoted || prom.NextPublicKey != nil ||
		sshgateway.AuthorizedKeyLine(prom.ActivePublicKey) != pub2Line ||
		!bytes.Equal(prom.Secret.Data[sshgateway.SSHIdentityPrevPrivateKeyKey], priv1) ||
		len(prom.Secret.Data[sshgateway.SSHIdentityNextPrivateKeyKey]) != 0 ||
		string(prom.Secret.Data[sshgateway.SSHIdentityAuthorizedKeysKey]) != pub2Line+"\n"+pub1Line+"\n" ||
		prom.Secret.Annotations[naming.AnnotationIdentityRotationPhase] != rotationPhasePromoted {
		t.Fatalf("promoted secret state invalid: ann=%v", prom.Secret.Annotations)
	}

	// Guard: prepare while in promoted phase (before finalize) must be rejected without dropping K1.
	assertPrepareRejectedWhilePromoted(t, cl, priv1, pub2Line, pub1Line)

	// Step 3: finalize drops K1 and clears rotation annotations.
	annotateIdentitySecret(t, cl, rotateActionFinalize)
	fin, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if fin.EventReason != eventReasonIdentityFinalized ||
		len(fin.Secret.Data[sshgateway.SSHIdentityPrevPrivateKeyKey]) != 0 ||
		string(fin.Secret.Data[sshgateway.SSHIdentityAuthorizedKeysKey]) != pub2Line+"\n" ||
		len(fin.Secret.Annotations) != 0 {
		t.Fatalf("finalized secret state invalid: %+v", fin)
	}
}

func TestP2_ExtraHostKeyValidationAndAudit(t *testing.T) {
	const (
		ed25519SecName    = "ed25519-hostkey"
		ecdsaKeyedSecName = "ecdsa-keyed-hostkey"
	)
	ed25519Priv, _ := mustGenEd25519(t)
	extraPriv, extraPubLine := mustGenECDSAP256(t)
	gw := makeUnitGateway("extra-audit-gw")

	hostKeyLabels := map[string]string{naming.LabelHostKey: testAuthorizedKeysVal}
	cl := newTestFakeClient(t,
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: testExtraHostKeyName, Namespace: configNamespace, Labels: hostKeyLabels},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: extraPriv},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: ecdsaKeyedSecName, Namespace: configNamespace, Labels: hostKeyLabels},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshHostECDSAKey: extraPriv},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: ed25519SecName, Namespace: configNamespace, Labels: hostKeyLabels},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: ed25519Priv},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "corrupt-hostkey", Namespace: configNamespace, Labels: hostKeyLabels},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: []byte("not-a-pem")},
		},
	)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}

	for _, badName := range []string{
		naming.SSHIdentitySecretName,
		naming.SSHHostKeySecret(naming.SSHGatewayName(gw.Name)),
		"missing-hostkey",
		"corrupt-hostkey",
		ed25519SecName,
	} {
		cand := gw.DeepCopy()
		cand.Spec.ExtraHostKeySecretName = badName
		_, _, reason, msg, err := r.validateExtraHostKey(t.Context(), cand)
		if err != nil || reason != v1.SSHReasonInvalid {
			t.Fatalf("validateExtraHostKey(%q) = (%q, %v), want Invalid", badName, reason, err)
		}
		if badName == ed25519SecName && !strings.Contains(msg, ssh.KeyAlgoED25519) {
			t.Fatalf("validateExtraHostKey(%q) msg = %q, want mention of %s", badName, msg, ssh.KeyAlgoED25519)
		}
	}

	gwECDSA := gw.DeepCopy()
	gwECDSA.Spec.ExtraHostKeySecretName = ecdsaKeyedSecName
	ecdsaPub, ecdsaKeyName, ecdsaReason, _, err := r.validateExtraHostKey(t.Context(), gwECDSA)
	if err != nil || ecdsaReason != "" || ecdsaKeyName != sshHostECDSAKey || sshgateway.AuthorizedKeyLine(ecdsaPub) != extraPubLine {
		t.Fatalf("validateExtraHostKey(ecdsa key) = (%v, %q, %q, %v)", ecdsaPub, ecdsaKeyName, ecdsaReason, err)
	}

	gw.Spec.ExtraHostKeySecretName = testExtraHostKeyName
	pub, keyName, reason, _, err := r.validateExtraHostKey(t.Context(), gw)
	if err != nil || reason != "" || keyName != sshgateway.SSHHostKeyKey || sshgateway.AuthorizedKeyLine(pub) != extraPubLine {
		t.Fatalf("validateExtraHostKey(valid) = (%v, %q, %q, %v)", pub, keyName, reason, err)
	}

	// Audit emptyDir mode with dual host keys.
	gw.Spec.Audit = &v1.SSHGatewayAuditSpec{
		Enabled:           true,
		EmptyDir:          true,
		EmptyDirSizeLimit: new(resource.MustParse("512Mi")),
	}
	gwResName := naming.SSHGatewayName(gw.Name)
	deployEmpty := proxyDeployment(
		gw, gwResName, testGatewayImage,
		validatedGatewayConfig{listener: gw.Spec.Listeners[0], extraHostKeyPub: pub, extraHostKeyDataKey: keyName},
		naming.SSHHostKeySecret(gwResName), testHostKeyHash,
	)
	cEmpty := deployEmpty.Spec.Template.Spec.Containers[0]
	for _, want := range []string{
		testFlagHostKeyDir, proxyHostKeyDir,
		testFlagAuditDir, proxyRecordingsDir,
		"--audit-format", string(v1.SSHScreenRecordingFormatAsciicast),
		"--audit-gateway-subdir", gw.Name,
		testFlagAuditSubdir,
	} {
		if !slices.Contains(cEmpty.Args, want) {
			t.Fatalf("emptyDir audit args missing %q: %v", want, cEmpty.Args)
		}
	}
	if cEmpty.SecurityContext.ReadOnlyRootFilesystem == nil || !*cEmpty.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("ReadOnlyRootFilesystem must remain true with audit enabled")
	}

	// Audit PVC mode with replicas=1 uses Recreate strategy and omits --audit-username-subdir when false.
	gw.Spec.Audit = &v1.SSHGatewayAuditSpec{
		Enabled:                   true,
		Format:                    v1.SSHScreenRecordingFormatTypescript,
		UsernameAsSubdir:          new(false),
		PersistentVolumeClaimName: testAuditPVCName,
	}
	deployPVC := proxyDeployment(
		gw, gwResName, testGatewayImage,
		validatedGatewayConfig{listener: gw.Spec.Listeners[0], extraHostKeyPub: pub, extraHostKeyDataKey: keyName},
		naming.SSHHostKeySecret(gwResName), testHostKeyHash,
	)
	if deployPVC.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Fatalf("PVC audit replicas=1 strategy = %v, want Recreate", deployPVC.Spec.Strategy.Type)
	}
	cPVC := deployPVC.Spec.Template.Spec.Containers[0]
	if slices.Contains(cPVC.Args, testFlagAuditSubdir) ||
		!slices.Contains(cPVC.Args, "--audit-gateway-subdir") ||
		!slices.Contains(cPVC.Args, string(v1.SSHScreenRecordingFormatTypescript)) {
		t.Fatalf("PVC audit args unexpected: %v", cPVC.Args)
	}
	if cPVC.SecurityContext.ReadOnlyRootFilesystem == nil || !*cPVC.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("ReadOnlyRootFilesystem must remain true with PVC audit")
	}
	foundPVCVol := false
	for _, vol := range deployPVC.Spec.Template.Spec.Volumes {
		if vol.Name == proxyRecordingsVolume && vol.PersistentVolumeClaim != nil &&
			vol.PersistentVolumeClaim.ClaimName == testAuditPVCName {
			foundPVCVol = true
		}
	}
	if !foundPVCVol {
		t.Fatalf("recordings PVC volume not found: %+v", deployPVC.Spec.Template.Spec.Volumes)
	}
}

func TestP2_CacheTransforms(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	assertConfigMapCacheTransform(t, priv, pub)
	assertSecretCacheTransform(t, priv, pub)
	assertServiceCacheTransform(t)

	opts := CacheOptions(configNamespace, "")
	if len(opts.ByObject) < 10 {
		t.Fatalf("CacheOptions ByObject count = %d, want >= 10", len(opts.ByObject))
	}
}

func assertConfigMapCacheTransform(t *testing.T, priv []byte, pub string) {
	t.Helper()
	cmTransform := transformConfigMap(configNamespace)

	// ConfigMap: managed gwNS shard Data hashed in-transform, non-last-applied annotations kept, BinaryData stripped.
	shard1Key := sshgateway.RouteShardFileName(1)
	shard1Body := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
	gwCMObj, err := cmTransform(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: "sshgw-main-shard-1", Namespace: configNamespace,
			Labels: map[string]string{
				naming.LabelManagedBy:  naming.ManagedBy,
				naming.LabelSSHGateway: sshGatewayName,
			},
			Annotations: map[string]string{
				naming.AnnotationConfigHash: "h1",
				lastAppliedAnnotation:       testDropValue,
			},
		},
		Data:       map[string]string{shard1Key: shard1Body},
		BinaryData: map[string][]byte{"bin": {1, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gwCM := gwCMObj.(*corev1.ConfigMap)
	if gwCM.Data[shard1Key] != configMapDataDigest(shard1Body) ||
		gwCM.BinaryData != nil ||
		gwCM.Annotations[naming.AnnotationConfigHash] != "h1" ||
		gwCM.Annotations[lastAppliedAnnotation] != "" {
		t.Fatalf("gw shard ConfigMap transform invalid: %+v", gwCM)
	}

	largePubBlock := strings.Repeat(pub+"\n", 1000)
	tenantCMObj, err := cmTransform(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "team-keys", Namespace: testTenantNS},
		Data: map[string]string{
			sshgateway.DefaultAuthorizedKeysDataKey: pub,
			"detected-pub":                          largePubBlock,
			"leaked-priv":                           string(priv),
			"too-big":                               pub + " " + strings.Repeat("a", maxCachedAuthKeysBytes),
			"unrelated":                             "hello-world",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenantCM := tenantCMObj.(*corev1.ConfigMap)
	if len(tenantCM.Data) != 2 || tenantCM.Data[sshgateway.DefaultAuthorizedKeysDataKey] != pub ||
		tenantCM.Data["detected-pub"] != largePubBlock {
		t.Fatalf("tenant ConfigMap Data = %v, want only authorized_keys and detected-pub", tenantCM.Data)
	}
}

func assertSecretCacheTransform(t *testing.T, priv []byte, pub string) {
	t.Helper()
	secTransform := transformSecret(configNamespace)

	// Secret in gwNS: preserves Finalizers, non-last-applied Annotations, and all Data keys.
	idObj, err := secTransform(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:       naming.SSHIdentitySecretName,
			Namespace:  configNamespace,
			Finalizers: []string{testKeepFinalizer},
			Annotations: map[string]string{
				naming.AnnotationRotateIdentity:        rotateActionPrepare,
				naming.AnnotationIdentityRotationPhase: rotationPhasePrepared,
				lastAppliedAnnotation:                  "drop-me",
			},
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			sshgateway.SSHIdentityPrivateKeyKey:     priv,
			sshgateway.SSHIdentityPublicKeyKey:      []byte(pub),
			sshgateway.SSHIdentityNextPrivateKeyKey: priv,
			sshgateway.SSHIdentityNextPublicKeyKey:  []byte(pub),
			sshgateway.SSHIdentityPrevPrivateKeyKey: priv,
			sshgateway.SSHIdentityPrevPublicKeyKey:  []byte(pub),
			sshgateway.SSHIdentityAuthorizedKeysKey: []byte(pub),
			"extra-key":                             []byte("keep-me"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	idSec := idObj.(*corev1.Secret)
	if idSec.Annotations[naming.AnnotationRotateIdentity] != rotateActionPrepare ||
		idSec.Annotations[naming.AnnotationIdentityRotationPhase] != rotationPhasePrepared ||
		idSec.Annotations[lastAppliedAnnotation] != "" ||
		idSec.ManagedFields != nil ||
		!slices.Equal(idSec.Finalizers, []string{testKeepFinalizer}) ||
		len(idSec.Data) != 8 || string(idSec.Data["extra-key"]) != "keep-me" {
		t.Fatalf("identity Secret transform invalid: ann=%v fin=%v keys=%d", idSec.Annotations, idSec.Finalizers, len(idSec.Data))
	}

	// Secret outside gwNS: labeled authorizedKeysFrom preserves public keys and replaces
	// private key material with a non-secret invalid sentinel so routes report
	// InvalidAuthorizedKeys instead of AuthorizedKeysSourceNotFound.
	authSecObj, err := secTransform(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "team-auth-secret",
			Namespace: testTenantNS,
			Labels:    map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"keys.pub": []byte(pub),
			"priv":     priv,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	authSec := authSecObj.(*corev1.Secret)
	if len(authSec.Data) != 2 ||
		string(authSec.Data["keys.pub"]) != pub ||
		string(authSec.Data["priv"]) != invalidCachedAuthKeysSentinel {
		t.Fatalf("authorizedKeys Secret Data = %v, want keys.pub + invalid sentinel for priv", authSec.Data)
	}

	// Unlabeled Secret outside gwNS must drop all non-hostkey keys (including authorized_keys).
	unlabeledSecObj, err := secTransform(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "unlabeled-app-sec", Namespace: testTenantNS},
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			sshgateway.DefaultAuthorizedKeysDataKey: []byte(pub),
			"api-token":                             []byte("super-secret"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(unlabeledSecObj.(*corev1.Secret).Data) != 0 {
		t.Fatalf("unlabeled Secret outside gwNS retained Data = %v, want empty", unlabeledSecObj.(*corev1.Secret).Data)
	}
	// Unlabeled <svc>-hostkey Secret keeps only compacted ssh_host_key and drops other keys.
	hkOnlyObj, err := secTransform(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "svc-hostkey", Namespace: testTenantNS},
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			sshgateway.SSHHostKeyKey:                priv,
			sshgateway.DefaultAuthorizedKeysDataKey: []byte(pub),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hkOnlySec := hkOnlyObj.(*corev1.Secret)
	if len(hkOnlySec.Data) != 1 || len(hkOnlySec.Data[sshgateway.SSHHostKeyKey]) == 0 {
		t.Fatalf("unlabeled hostkey Secret Data = %v, want only %s", hkOnlySec.Data, sshgateway.SSHHostKeyKey)
	}
}

func assertServiceCacheTransform(t *testing.T) {
	t.Helper()
	svcTransform := transformService(configNamespace)

	// Service: preserves extended fields & foreign annotations in gwNS; strips outside gwNS.
	gwSvcObj, err := svcTransform(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name: naming.SSHGatewayName(sshGatewayName), Namespace: configNamespace,
			Annotations: map[string]string{testForeignLBAnn: testForeignLBPool, lastAppliedAnnotation: testDropValue},
		},
		Spec: corev1.ServiceSpec{
			Type:              corev1.ServiceTypeLoadBalancer,
			LoadBalancerClass: new(testCustomLBClass),
			LoadBalancerIP:    testCustomLBIP,
			IPFamilyPolicy:    new(corev1.IPFamilyPolicySingleStack),
			IPFamilies:        []corev1.IPFamily{corev1.IPv4Protocol},
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: testCustomLBIP}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gwSvc := gwSvcObj.(*corev1.Service)
	if gwSvc.Spec.LoadBalancerClass == nil || *gwSvc.Spec.LoadBalancerClass != testCustomLBClass ||
		gwSvc.Spec.LoadBalancerIP != testCustomLBIP ||
		gwSvc.Annotations[testForeignLBAnn] != testForeignLBPool ||
		gwSvc.Annotations[lastAppliedAnnotation] != "" ||
		len(gwSvc.Status.LoadBalancer.Ingress) != 1 {
		t.Fatalf("gwNS Service transform invalid: %+v", gwSvc)
	}

	extSvcObj, err := svcTransform(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:            testBackendSvc,
			Namespace:       testTenantNS,
			Labels:          map[string]string{testLabelTeam: testTeamPlatform},
			Annotations:     map[string]string{"a": "b"},
			OwnerReferences: []metav1.OwnerReference{{Name: "owner"}},
		},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.96.0.1",
			Selector:  map[string]string{testLabelApp: testBackendSvc},
			Ports:     []corev1.ServicePort{{Name: sshPortName, Port: 22}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	extSvc := extSvcObj.(*corev1.Service)
	if extSvc.Spec.Type != corev1.ServiceTypeClusterIP ||
		extSvc.Spec.ClusterIP != "" ||
		extSvc.Spec.Ports != nil ||
		extSvc.Spec.Selector[testLabelApp] != testBackendSvc ||
		extSvc.Labels != nil ||
		extSvc.OwnerReferences != nil ||
		extSvc.Annotations != nil {
		t.Fatalf("outside gwNS Service transform invalid: %+v", extSvc)
	}
}

func TestProxyArgsConnectionLimitsAndUpstreamMux(t *testing.T) {
	gw := makeUnitGateway("limits-gw")
	gw.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{
		MaxConnections:           20000,
		MaxUnauthConnections:     2048,
		MaxUnauthPerIP:           64,
		MaxSessionsPerConnection: 32,
	}
	gw.Spec.UpstreamMultiplexing = &v1.SSHGatewayUpstreamMultiplexingSpec{
		Enabled:                  true,
		MaxSessionsPerConnection: 6,
		IdleTimeout:              new(metav1.Duration{Duration: 2 * time.Minute}),
	}
	cl := newTestFakeClient(t, gw)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	vcfg, reason, msg, err := r.validateGatewaySpec(t.Context(), gw)
	if err != nil || reason != "" {
		t.Fatalf("validateGatewaySpec() = (%q, %q, %v), want valid", reason, msg, err)
	}
	gwResName := naming.SSHGatewayName(gw.Name)
	args := proxyDeployment(gw, gwResName, testGatewayImage, vcfg, naming.SSHHostKeySecret(gwResName), testHostKeyHash).
		Spec.Template.Spec.Containers[0].Args
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--max-connections 20000",
		"--max-unauth-connections 2048",
		"--max-unauth-per-ip 64",
		"--max-sessions-per-connection 32",
		"--upstream-mux --upstream-mux-max-sessions 6 --upstream-mux-idle-timeout 2m0s",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args missing %q: %v", want, args)
		}
	}

	// Defaults render no extra flags and multiplexing stays off.
	plain := makeUnitGateway("plain-gw")
	plain.Spec.UpstreamMultiplexing = &v1.SSHGatewayUpstreamMultiplexingSpec{MaxSessionsPerConnection: 4}
	if got := appendConnectionLimitArgs(nil, plain); len(got) != 0 {
		t.Fatalf("disabled multiplexing must not render flags, got %v", got)
	}

	for name, mutate := range map[string]func(*v1.SSHGateway){
		"unauth exceeds conns": func(g *v1.SSHGateway) {
			g.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{MaxConnections: 100, MaxUnauthConnections: 200}
		},
		"default unauth exceeds small conns": func(g *v1.SSHGateway) {
			g.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{MaxConnections: 100, MaxUnauthPerIP: 101}
		},
		"sessions too large": func(g *v1.SSHGateway) {
			g.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{MaxSessionsPerConnection: 1000}
		},
		"mux sessions too large": func(g *v1.SSHGateway) {
			g.Spec.UpstreamMultiplexing = &v1.SSHGatewayUpstreamMultiplexingSpec{Enabled: true, MaxSessionsPerConnection: 65}
		},
		"mux idle too short": func(g *v1.SSHGateway) {
			g.Spec.UpstreamMultiplexing = &v1.SSHGatewayUpstreamMultiplexingSpec{
				Enabled: true, IdleTimeout: new(metav1.Duration{Duration: time.Millisecond}),
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := makeUnitGateway("bad-limits")
			mutate(bad)
			if reason, _ := validateConnectionLimits(bad); reason != v1.SSHReasonInvalid {
				t.Fatalf("validateConnectionLimits() reason = %q, want Invalid", reason)
			}
		})
	}
}

func TestNudgeGatewayPodsAnnotatesOnlyMatchingLivePods(t *testing.T) {
	gw := makeUnitGateway("nudge-gw")
	mkPod := func(name string, lbls map[string]string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: configNamespace, Name: name, Labels: lbls}}
	}
	gwPod := mkPod("gw-pod", proxyLabels(gw))
	other := mkPod("other-pod", map[string]string{"app": "x"})
	cl := newTestFakeClient(t, gw, gwPod, other)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}

	shards := []plannedShard{{Index: 0, ConfigHash: "h0", DataDigest: "d0"}}
	r.nudgeGatewayPods(t.Context(), gw, shards)

	got := &corev1.Pod{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(gwPod), got); err != nil {
		t.Fatal(err)
	}
	rev := configRevision(shards)
	if got.Annotations[naming.AnnotationConfigRevision] != rev {
		t.Fatalf("gateway pod annotation = %q, want %q", got.Annotations[naming.AnnotationConfigRevision], rev)
	}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(other), got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Annotations[naming.AnnotationConfigRevision]; ok {
		t.Fatal("unrelated pod must not be annotated")
	}
	if configRevision(shards) == configRevision([]plannedShard{{Index: 0, ConfigHash: "h1", DataDigest: "d0"}}) {
		t.Fatal("config revision must change with shard content")
	}
}
