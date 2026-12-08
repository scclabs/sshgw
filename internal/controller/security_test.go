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
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	testAliceUser      = "alice"
	testOlderRouteName = "older"
)

func newTestFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := v1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objs...).
		WithIndex(&v1.SSHRoute{}, indexRouteBackend, routeBackendIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteParent, routeParentIndexFunc(configNamespace)).
		WithIndex(&v1.SSHRoute{}, indexRouteUsername, routeUsernameIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteBackendNamespace, routeBackendNamespaceIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAllBackendNamespaces, routeAllBackendNamespacesIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAuthKeysConfigMap, routeAuthKeysConfigMapIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAuthKeysSecret, routeAuthKeysSecretIndexFunc).
		WithStatusSubresource(&v1.SSHGatewayClass{}, &v1.SSHGateway{}, &v1.SSHRoute{}, &v1.SSHAccessPolicy{}).
		Build()
}

func TestExternalNameServiceRejectedAsSSRFVector(t *testing.T) {
	priv, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	const (
		tenantNS = "tenant-evil"
		evilSvc  = "evil-cname"
	)

	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: sshGatewayName, Namespace: configNamespace},
		Spec: v1.SSHGatewaySpec{
			GatewayClassName: sshClassName,
			Listeners: []v1.SSHListener{{
				Name:          sshPortName,
				Port:          2222,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			}},
		},
	}
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "ssrf", Namespace: tenantNS, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "attacker"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: evilSvc, Port: 22, Username: "root"}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		gw,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tenantNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: evilSvc, Namespace: tenantNS},
			Spec: corev1.ServiceSpec{
				Type:         corev1.ServiceTypeExternalName,
				ExternalName: "kubernetes.default.svc.cluster.local",
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(evilSvc), Namespace: tenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		route,
	)

	planRes, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", false, gw, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := planRes.plan
	if len(plan.Routes) != 0 {
		t.Fatalf("expected 0 routes for ExternalName Service, got %+v", plan.Routes)
	}
	p, ok := plan.Problems[tenantNS+"/ssrf"]
	if !ok || p.Reason != sshgateway.ReasonBackendNotFound {
		t.Fatalf("problem = %+v, want %s", p, sshgateway.ReasonBackendNotFound)
	}
}

func TestAdmitsMissingNamespaceWithEmptySelectorDenied(t *testing.T) {
	cl := newTestFakeClient(t)
	listener := v1.SSHListener{
		Name: sshPortName,
		AllowedRoutes: &v1.AllowedRoutes{
			Namespaces: &v1.RouteNamespaces{
				From:     v1.RouteNamespacesSelector,
				Selector: &metav1.LabelSelector{},
			},
		},
	}
	ok, err := admitsCached(t.Context(), cl, listener, configNamespace, "non-existent-ns", "", nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("admits() error = %v", err)
	}
	if ok {
		t.Fatal("admits() returned true for a missing namespace with empty LabelSelector")
	}
}

func TestNormalizeExternalHostRejectsInjection(t *testing.T) {
	valid := []struct {
		in   string
		port int32
		want string
	}{
		{testExtHost, 2222, testExtHostAddr},
		{testExtHostPort, 2222, testExtHostPort},
		{"2001:db8::1", 2222, "[2001:db8::1]:2222"},
		{"[2001:db8::1]:2200", 2222, "[2001:db8::1]:2200"},
	}
	for _, tc := range valid {
		if got := normalizeExternalHost(tc.in, tc.port); got != tc.want {
			t.Errorf("normalizeExternalHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	malicious := []string{
		"admin@evil.example.com",
		"evil.example.com/path",
		"evil.example.com?foo=bar",
		"evil.example.com#frag",
		"evil.example.com\nssh.good.com",
		"evil.example.com:0",
		"evil.example.com:70000",
		"evil.example.com:+2222",
		"evil.example.com:-22",
		"evil.example.com:abc",
		"fe80::1%eth0",
	}
	for _, in := range malicious {
		if got := normalizeExternalHost(in, 2222); got != "" {
			t.Errorf("normalizeExternalHost(%q) = %q, want empty", in, got)
		}
	}
}

func TestProxyDeploymentSecurityHardening(t *testing.T) {
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: sshGatewayName, Namespace: configNamespace},
		Spec:       v1.SSHGatewaySpec{BannerText: "Welcome $USER $(HOME)"},
	}
	gwName := naming.SSHGatewayName(sshGatewayName)
	deploy := proxyDeployment(
		gw,
		gwName,
		sshgateway.DefaultGatewayImage,
		validatedGatewayConfig{listener: v1.SSHListener{Name: sshPortName, Port: 2222}},
		naming.SSHHostKeySecret(gwName),
		testHostKeyHash,
	)
	assertPodSecurityHardening(t, deploy)
	assertProxyHardenedArgs(t, deploy.Spec.Template.Spec.Containers[0])
	assertProjectedConfigShardVolume(t, deploy.Spec.Template.Spec)
}

func assertPodSecurityHardening(t *testing.T, deploy *appsv1.Deployment) {
	t.Helper()
	podSpec := deploy.Spec.Template.Spec
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		t.Fatal("AutomountServiceAccountToken must be false")
	}
	if podSpec.EnableServiceLinks == nil || *podSpec.EnableServiceLinks {
		t.Fatal("EnableServiceLinks must be false")
	}
	if podSpec.SecurityContext == nil ||
		podSpec.SecurityContext.RunAsNonRoot == nil || !*podSpec.SecurityContext.RunAsNonRoot ||
		podSpec.SecurityContext.RunAsUser == nil || *podSpec.SecurityContext.RunAsUser != proxyUID ||
		podSpec.SecurityContext.RunAsGroup == nil || *podSpec.SecurityContext.RunAsGroup != proxyUID ||
		podSpec.SecurityContext.FSGroup == nil || *podSpec.SecurityContext.FSGroup != proxyUID ||
		podSpec.SecurityContext.SeccompProfile == nil ||
		podSpec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("PodSecurityContext not hardened: %+v", podSpec.SecurityContext)
	}
	if deploy.Spec.Template.Annotations[naming.AnnotationHostKeyHash] != testHostKeyHash {
		t.Fatalf("pod hostkey hash annotation = %q, want %q",
			deploy.Spec.Template.Annotations[naming.AnnotationHostKeyHash], testHostKeyHash)
	}
}

func assertProxyHardenedArgs(t *testing.T, c corev1.Container) {
	t.Helper()
	if c.Name != proxyContainerName {
		t.Fatalf("container name = %q, want %q", c.Name, proxyContainerName)
	}
	if len(c.Env) != 0 {
		t.Fatalf("container env must be empty, got %+v", c.Env)
	}
	if c.SecurityContext == nil ||
		c.SecurityContext.AllowPrivilegeEscalation == nil || *c.SecurityContext.AllowPrivilegeEscalation ||
		c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem ||
		c.SecurityContext.Capabilities == nil || !slices.Equal(c.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("Container SecurityContext not hardened: %+v", c.SecurityContext)
	}
	if c.ReadinessProbe == nil || c.ReadinessProbe.HTTPGet == nil || c.ReadinessProbe.HTTPGet.Path != "/readyz" {
		t.Fatalf("ReadinessProbe must use HTTP GET /readyz: %+v", c.ReadinessProbe)
	}
	if c.LivenessProbe == nil || c.LivenessProbe.HTTPGet == nil || c.LivenessProbe.HTTPGet.Path != "/healthz" {
		t.Fatalf("LivenessProbe must use HTTP GET /healthz: %+v", c.LivenessProbe)
	}
	if len(c.Args) == 0 || c.Args[0] != testSubcmdProxy {
		t.Fatalf("proxy args must start with 'proxy': %v", c.Args)
	}
	for _, required := range []string{
		"--listen-addr", ":2222",
		"--probe-addr", ":18081",
		"--config-dir", proxyConfigDir,
		"--host-key-dir", proxyHostKeyDir,
		"--identity-key", proxyIdentityDir + "/" + proxyIdentityFile,
		testFlagBannerText, "Welcome $$USER $$(HOME)",
	} {
		if !slices.Contains(c.Args, required) {
			t.Fatalf("proxy args missing %q: %v", required, c.Args)
		}
	}
}

func assertProjectedConfigShardVolume(t *testing.T, podSpec corev1.PodSpec) {
	t.Helper()
	var cfgVol *corev1.Volume
	for i := range podSpec.Volumes {
		if podSpec.Volumes[i].Name == proxyConfigVolume {
			cfgVol = &podSpec.Volumes[i]
			break
		}
	}
	if cfgVol == nil || cfgVol.Projected == nil || len(cfgVol.Projected.Sources) != sshgateway.MaxConfigShards {
		t.Fatalf("config volume must pre-project %d shard slots: %+v", sshgateway.MaxConfigShards, cfgVol)
	}
	shard0Proj := cfgVol.Projected.Sources[0].ConfigMap
	if shard0Proj == nil || shard0Proj.Optional != nil || len(shard0Proj.Items) != 1 ||
		shard0Proj.Items[0].Path != sshgateway.RouteShardFileName(0) {
		t.Fatalf("shard 0 projection must require only routes-00.dat: %+v", shard0Proj)
	}
	for i := 1; i < sshgateway.MaxConfigShards; i++ {
		cmProj := cfgVol.Projected.Sources[i].ConfigMap
		if cmProj == nil || cmProj.Optional == nil || !*cmProj.Optional ||
			len(cmProj.Items) != 1 || cmProj.Items[0].Path != sshgateway.RouteShardFileName(i) {
			t.Fatalf("shard %d projection invalid: %+v", i, cmProj)
		}
	}
}

func TestCacheTransformStripsSensitivePayloads(t *testing.T) {
	secTransform := transformSecret(configNamespace)
	cmTransform := transformConfigMap(configNamespace)

	unrelated := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "db-credentials",
			Namespace:   testTenantNS,
			Annotations: map[string]string{lastAppliedAnnotation: `{"secret":"huge"}`},
			ManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: "kubectl",
			}},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"password": []byte("super-secret-password")},
	}
	outObj, err := secTransform(unrelated)
	if err != nil {
		t.Fatal(err)
	}
	outSec := outObj.(*corev1.Secret)
	if outSec.Data != nil || outSec.Annotations != nil || outSec.ManagedFields != nil {
		t.Fatalf("unrelated secret not stripped: Data=%v Ann=%v MF=%v",
			outSec.Data, outSec.Annotations, outSec.ManagedFields)
	}

	hostKeySec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testSSHDHostKeyName, Namespace: testTenantNS},
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			sshgateway.SSHHostKeyKey: []byte("key-bytes"),
			"extra-sensitive-key":    []byte("must-be-stripped"),
		},
	}
	outHostObj, err := secTransform(hostKeySec)
	if err != nil {
		t.Fatal(err)
	}
	outHostSec := outHostObj.(*corev1.Secret)
	if len(outHostSec.Data) != 1 || string(outHostSec.Data[sshgateway.SSHHostKeyKey]) != "key-bytes" {
		t.Fatalf("hostkey secret data = %v, want only %s", outHostSec.Data, sshgateway.SSHHostKeyKey)
	}

	cmObj, err := cmTransform(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: configNamespace},
		Data:       map[string]string{"ca.crt": "cert-pem"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cmObj.(*corev1.ConfigMap).Data != nil {
		t.Fatal("non-sshgw ConfigMap Data was not stripped")
	}

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:          naming.SSHGatewayName(sshGatewayName),
			Namespace:     configNamespace,
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: naming.ManagedBy}},
			Annotations:   map[string]string{lastAppliedAnnotation: "huge"},
		},
	}
	depObj, err := stripCommonMeta(dep)
	if err != nil {
		t.Fatal(err)
	}
	if depObj.(*appsv1.Deployment).ManagedFields != nil || depObj.(*appsv1.Deployment).Annotations != nil {
		t.Fatal("Deployment ManagedFields or last-applied annotation not stripped")
	}
}

func TestUsernameConflictResolutionCascade(t *testing.T) {
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	const ns = testTenantNS
	const newerName = "newer"

	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: sshGatewayName, Namespace: configNamespace},
		Spec: v1.SSHGatewaySpec{
			GatewayClassName: sshClassName,
			Listeners: []v1.SSHListener{{
				Name:          sshPortName,
				Port:          2222,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			}},
		},
	}
	older := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: testOlderRouteName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(10, 0))},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testAliceUser}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	newer := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: newerName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(20, 0))},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testAliceUser}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		gw,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: ns},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: ns},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
		older, newer,
	)

	r := &SSHRouteReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	testCtx := t.Context()

	if _, err := r.Reconcile(testCtx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: newerName}}); err != nil {
		t.Fatal(err)
	}
	gotNewer := &v1.SSHRoute{}
	if err := cl.Get(testCtx, types.NamespacedName{Namespace: ns, Name: newerName}, gotNewer); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(gotNewer.Status.Parents[0].Conditions, v1.SSHConditionAccepted)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != v1.SSHReasonUsernameConflict {
		t.Fatalf("newer route condition = %+v, want UsernameConflict", c)
	}

	// Deleting older must allow newer to claim "alice" cleanly on reconcile.
	if err := cl.Delete(testCtx, older); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(testCtx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: newerName}}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(testCtx, types.NamespacedName{Namespace: ns, Name: newerName}, gotNewer); err != nil {
		t.Fatal(err)
	}
	c = meta.FindStatusCondition(gotNewer.Status.Parents[0].Conditions, v1.SSHConditionAccepted)
	if c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("newer route condition after older deleted = %+v, want Accepted=True", c)
	}
}

func TestGatewayOwnedServicePredicateDetectsSpecDrift(t *testing.T) {
	pred := gatewayOwnedServicePredicate()
	base := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      naming.SSHGatewayName(sshGatewayName),
			Namespace: configNamespace,
			Labels:    map[string]string{naming.LabelManagedBy: naming.ManagedBy},
		},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			Ports:                 []corev1.ServicePort{{Name: sshPortName, Port: 2222}},
		},
	}

	unchanged := base.DeepCopy()
	if pred.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: unchanged}) {
		t.Fatal("gatewayOwnedServicePredicate() fired on identical Service")
	}

	drifted := base.DeepCopy()
	drifted.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyCluster
	drifted.Spec.LoadBalancerSourceRanges = []string{"0.0.0.0/0"}
	if !pred.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: drifted}) {
		t.Fatal("gatewayOwnedServicePredicate() missed Service.Spec drift when Generation stayed 0")
	}
}

func TestDeploymentMatchesDetectsTemplateAndContainerDrift(t *testing.T) {
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: sshGatewayName, Namespace: configNamespace, UID: "gw-uid"},
	}
	gwName := naming.SSHGatewayName(sshGatewayName)
	desired := proxyDeployment(
		gw,
		gwName,
		sshgateway.DefaultGatewayImage,
		validatedGatewayConfig{listener: v1.SSHListener{Name: sshPortName, Port: 2222}},
		naming.SSHHostKeySecret(gwName),
		testHostKeyHash,
	)
	desired.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: v1.GroupVersion.String(),
		Kind:       kindSSHGateway,
		Name:       gw.Name,
		UID:        gw.UID,
		Controller: new(true),
	}}

	if !deploymentMatches(gw, desired.DeepCopy(), desired) {
		t.Fatal("deploymentMatches() returned false for identical Deployment")
	}

	// Out-of-band tampering with security invariants must be detected even if AnnotationSpecHash matches.
	tamperCases := []struct {
		name   string
		mutate func(*appsv1.Deployment)
	}{
		{"VolumeMounts", func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].VolumeMounts = nil }},
		{"Volumes", func(d *appsv1.Deployment) { d.Spec.Template.Spec.Volumes = nil }},
		{"PodTemplate Labels", func(d *appsv1.Deployment) { d.Spec.Template.Labels["tampered"] = "yes" }},
		{"HostKeyHash", func(d *appsv1.Deployment) { d.Spec.Template.Annotations[naming.AnnotationHostKeyHash] = testOtherKey }},
		{"EnableServiceLinks", func(d *appsv1.Deployment) { d.Spec.Template.Spec.EnableServiceLinks = new(true) }},
		{"AutomountServiceAccountToken", func(d *appsv1.Deployment) { d.Spec.Template.Spec.AutomountServiceAccountToken = new(true) }},
		{"HostNetwork", func(d *appsv1.Deployment) { d.Spec.Template.Spec.HostNetwork = true }},
		{"RunAsNonRoot", func(d *appsv1.Deployment) { d.Spec.Template.Spec.SecurityContext.RunAsNonRoot = new(false) }},
		{"Container Command", func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].Command = []string{"/bin/sh"} }},
		{"Container Args", func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[0].Args = []string{testSubcmdProxy, "--listen-addr", ":2222"}
		}},
		{"Container Env", func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SSHGW_EXTRA", Value: testEvilValue}}
		}},
		{"Container EnvFrom", func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{
				ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: testEvilValue}},
			}}
		}},
		{"ReadinessProbe", func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].ReadinessProbe = nil }},
	}
	for _, tc := range tamperCases {
		drifted := desired.DeepCopy()
		tc.mutate(drifted)
		if deploymentMatches(gw, drifted, desired) {
			t.Fatalf("deploymentMatches() missed out-of-band %s drift", tc.name)
		}
	}

	// Gateway spec changes (port, resources) must invalidate AnnotationSpecHash.
	desiredNewPort := proxyDeployment(
		gw, gwName, sshgateway.DefaultGatewayImage,
		validatedGatewayConfig{listener: v1.SSHListener{Name: sshPortName, Port: 2200}},
		naming.SSHHostKeySecret(gwName), testHostKeyHash,
	)
	if deploymentMatches(gw, desired, desiredNewPort) {
		t.Fatal("deploymentMatches() missed listener port spec change")
	}

	gwRes := gw.DeepCopy()
	gwRes.Spec.Resources = &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")},
	}
	desiredNewRes := proxyDeployment(
		gwRes, gwName, sshgateway.DefaultGatewayImage,
		validatedGatewayConfig{listener: v1.SSHListener{Name: sshPortName, Port: 2222}},
		naming.SSHHostKeySecret(gwName), testHostKeyHash,
	)
	if deploymentMatches(gwRes, desired, desiredNewRes) {
		t.Fatal("deploymentMatches() missed container Resources spec change")
	}
}

func TestGatewayClassReconcilerAndOptionalGatewayClassName(t *testing.T) {
	const (
		ownedClassName   = "default-class"
		foreignClassName = "foreign-class"
	)
	owned := &v1.SSHGatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: ownedClassName, Generation: 1},
		Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
	}
	foreign := &v1.SSHGatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: foreignClassName, Generation: 1},
		Spec:       v1.SSHGatewayClassSpec{ControllerName: "example.com/other"},
	}
	cl := newTestFakeClient(t, owned, foreign)
	r := &SSHGatewayClassReconciler{Client: cl}
	testCtx := t.Context()

	if _, err := r.Reconcile(testCtx, ctrl.Request{NamespacedName: types.NamespacedName{Name: ownedClassName}}); err != nil {
		t.Fatal(err)
	}
	gotOwned := &v1.SSHGatewayClass{}
	if err := cl.Get(testCtx, types.NamespacedName{Name: ownedClassName}, gotOwned); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(gotOwned.Status.Conditions, v1.SSHConditionAccepted)
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != v1.SSHReasonAccepted {
		t.Fatalf("owned class condition = %+v, want Accepted=True", c)
	}

	if _, err := r.Reconcile(testCtx, ctrl.Request{NamespacedName: types.NamespacedName{Name: foreignClassName}}); err != nil {
		t.Fatal(err)
	}
	gotForeign := &v1.SSHGatewayClass{}
	if err := cl.Get(testCtx, types.NamespacedName{Name: foreignClassName}, gotForeign); err != nil {
		t.Fatal(err)
	}
	if len(gotForeign.Status.Conditions) != 0 {
		t.Fatalf("foreign class status was mutated: %+v", gotForeign.Status.Conditions)
	}

	// Empty gatewayClassName defaults to this controller.
	ok, err := ownsClassScoped(testCtx, cl, "", "")
	if err != nil || !ok {
		t.Fatalf("ownsClassScoped('', '') = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestConflictingRoutesUpdateEventEnqueuesRemovedUsername(t *testing.T) {
	const ns = testTenantNS
	oldRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: testOlderRouteName, Namespace: ns},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches: []v1.SSHRouteMatch{{Username: testAliceUser}},
			}},
		},
	}
	newRoute := oldRoute.DeepCopy()
	newRoute.Spec.Rules[0].Matches[0].Username = "bob"

	contending := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "contender", Namespace: ns},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches: []v1.SSHRouteMatch{{Username: testAliceUser}},
			}},
		},
	}
	cl := newTestFakeClient(t, newRoute, contending)

	reqs := conflictingRoutesForGatewayNS(t.Context(), cl, "", oldRoute, newRoute)
	want := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "contender"}}
	if !slices.Contains(reqs, want) {
		t.Fatalf("conflictingRoutesForGatewayNS(old, new) = %v, want %v", reqs, want)
	}
}

func TestResolveBackendRejectsProtectedServicesAndExtractsClusterIP(t *testing.T) {
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cl := newTestFakeClient(t,
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
			Spec: corev1.ServiceSpec{
				ClusterIP: testK8sClusterIP,
				Selector:  map[string]string{testLabelApp: "apiserver"},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "sshgw-main",
				Namespace: configNamespace,
				Labels:    map[string]string{naming.LabelManagedBy: naming.ManagedBy},
			},
			Spec: corev1.ServiceSpec{
				ClusterIP: "10.96.0.2",
				Selector:  map[string]string{naming.LabelManagedBy: naming.ManagedBy},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testGoodSSHDSvc, Namespace: testTenantNS},
			Spec: corev1.ServiceSpec{
				ClusterIP: "10.96.1.42",
				Selector:  map[string]string{testLabelApp: testGoodSSHDSvc},
			},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testGoodSSHDSvc), Namespace: testTenantNS},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
	)

	rb, err := resolveBackend(t.Context(), cl, "default", v1.SSHBackendRef{Name: "kubernetes", Port: 443}, false, nil, nil)
	if err != nil || !rb.forbiddenTarget {
		t.Fatalf("default/kubernetes rb = %+v err=%v, want forbiddenTarget", rb, err)
	}
	rb, err = resolveBackend(t.Context(), cl, configNamespace, v1.SSHBackendRef{Name: "sshgw-main", Port: 2222}, false, nil, nil)
	if err != nil || !rb.forbiddenTarget {
		t.Fatalf("gateway svc rb = %+v err=%v, want forbiddenTarget", rb, err)
	}
	rb, err = resolveBackend(t.Context(), cl, testTenantNS, v1.SSHBackendRef{Name: testGoodSSHDSvc, Port: 22}, false, nil, nil)
	if err != nil || rb.addr != "10.96.1.42:22" || !rb.resolvedClusterIP || rb.hostKey == nil {
		t.Fatalf("good-sshd rb = %+v err=%v, want ClusterIP 10.96.1.42:22 + hostKey", rb, err)
	}
}

func TestEmitRouteEventsLosslessCoalescing(t *testing.T) {
	c := NewGatewayStateCache()
	const total = routeEventsBufferSize + 200
	keys := make([]types.NamespacedName, total)
	for i := range total {
		keys[i] = types.NamespacedName{Namespace: "ns", Name: "r-" + time.Duration(i).String()}
	}
	c.emitRouteEvents(keys)

	seen := make(map[types.NamespacedName]struct{}, total)
	ch := c.RouteEvents()
	deadline := time.After(5 * time.Second)
	for len(seen) < total {
		select {
		case ev := <-ch:
			seen[types.NamespacedName{Namespace: ev.Object.GetNamespace(), Name: ev.Object.GetName()}] = struct{}{}
		case <-deadline:
			t.Fatalf("received %d/%d events before timeout", len(seen), total)
		}
	}
}

func TestProxyArgsUpstreamDialTimeoutAndBlockedIPs(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", testK8sClusterIP)
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: sshGatewayName, Namespace: configNamespace},
		Spec: v1.SSHGatewaySpec{
			UpstreamDialTimeout: &metav1.Duration{Duration: 15 * time.Second},
		},
	}
	args := proxyArgs(gw, validatedGatewayConfig{
		listener:             v1.SSHListener{Name: sshPortName, Port: 2222},
		snapshotURL:          "http://snap/v1/gateways/main/manifest",
		snapshotVerifyPubKey: "pub-b64",
	}, 300, 18081)
	if !containsAllStrings(args,
		"--upstream-dial-timeout", "15s",
		"--blocked-upstream-ips", testK8sClusterIP,
		"--snapshot-url", "http://snap/v1/gateways/main/manifest",
		"--snapshot-verify-pubkey", "pub-b64",
	) {
		t.Fatalf("missing expected flags in proxyArgs: %v", args)
	}
}
