package controller

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	testAutoWakeBaseURL = "http://devbox-wake.devbox-system.svc:8082"
	testRegWinnerNS     = "winner-ns"
	testRegAttackerNS   = "attacker-ns"
	testRegSSHDA        = "sshd-a"
	testRegSSHDB        = "sshd-b"
	testRegBackendUser  = "ubuntu"
	testRegSnapAddr     = "127.0.0.1:9443"
)

func newControllerUnitScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatalf("corev1.AddToScheme: %v", err)
	}
	if err := v1.AddToScheme(s); err != nil {
		t.Fatalf("v1.AddToScheme: %v", err)
	}
	return s
}

func TestValidateAutoWakeSecurityAndProjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := newControllerUnitScheme(t)

	privPEM, _, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}

	validTokSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: configNamespace,
			Name:      "devbox-wake-token",
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{proxyAutoWakeTokenFile: []byte("wake-bearer-secret")},
	}
	managedSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: configNamespace,
			Name:      "managed-secret",
			Labels:    map[string]string{naming.LabelManagedBy: naming.ManagedBy},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{proxyAutoWakeTokenFile: []byte("forbidden")},
	}
	pemSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: configNamespace,
			Name:      "pem-secret",
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{proxyAutoWakeTokenFile: privPEM},
	}

	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(validTokSec, managedSec, pemSec).Build()
	rec := &SSHGatewayReconciler{
		Client:           cl,
		Scheme:           scheme,
		GatewayNamespace: configNamespace,
	}

	badCases := []struct {
		name string
		aw   *v1.SSHGatewayAutoWakeSpec
	}{
		{
			name: "loopback SSRF URL",
			aw:   &v1.SSHGatewayAutoWakeSpec{Enabled: true, URL: "http://127.0.0.1:8082"},
		},
		{
			name: "metadata SSRF URL",
			aw:   &v1.SSHGatewayAutoWakeSpec{Enabled: true, URL: "http://169.254.169.254/latest"},
		},
		{
			name: "kubernetes apiserver DNS",
			aw:   &v1.SSHGatewayAutoWakeSpec{Enabled: true, URL: "https://kubernetes.default.svc"},
		},
		{
			name: "timeout above 300s",
			aw: &v1.SSHGatewayAutoWakeSpec{
				Enabled: true,
				URL:     testAutoWakeBaseURL,
				Timeout: &metav1.Duration{Duration: 301 * time.Second},
			},
		},
		{
			name: "protected identity secret",
			aw: &v1.SSHGatewayAutoWakeSpec{
				Enabled:             true,
				URL:                 testAutoWakeBaseURL,
				AuthTokenSecretName: naming.SSHIdentitySecretName,
			},
		},
		{
			name: "sshgw-managed secret",
			aw: &v1.SSHGatewayAutoWakeSpec{
				Enabled:             true,
				URL:                 testAutoWakeBaseURL,
				AuthTokenSecretName: "managed-secret",
			},
		},
		{
			name: "private key PEM in token secret",
			aw: &v1.SSHGatewayAutoWakeSpec{
				Enabled:             true,
				URL:                 testAutoWakeBaseURL,
				AuthTokenSecretName: "pem-secret",
			},
		},
	}

	for _, tc := range badCases {
		gw := makeUnitGateway(sshGatewayName)
		gw.Spec.AutoWake = tc.aw
		_, reason, _, err := rec.validateGatewaySpec(ctx, gw)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if reason != v1.SSHReasonInvalid {
			t.Fatalf("%s: reason = %q, want %q", tc.name, reason, v1.SSHReasonInvalid)
		}
	}

	// Valid unlabeled Opaque Secret passes validation, projects read-only file volume
	// (no container Env leakage), and adds NetworkPolicy egress to devbox-system:8082.
	gw := makeUnitGateway(sshGatewayName)
	gw.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
	gw.Spec.AutoWake = &v1.SSHGatewayAutoWakeSpec{
		Enabled:             true,
		URL:                 testAutoWakeBaseURL,
		AuthTokenSecretName: "devbox-wake-token",
		Timeout:             &metav1.Duration{Duration: 150 * time.Second},
	}
	cfg, reason, msg, err := rec.validateGatewaySpec(ctx, gw)
	if err != nil || reason != "" {
		t.Fatalf("valid autoWake rejected: reason=%q msg=%q err=%v", reason, msg, err)
	}

	dep := proxyDeployment(gw, naming.SSHGatewayName(gw.Name), testGatewayImage, cfg, "sshgw-main-hostkey", testHostKeyHash)
	c := dep.Spec.Template.Spec.Containers[0]
	if len(c.Env) != 0 {
		t.Fatalf("proxy container Env = %+v, want empty (token must not be exposed via env)", c.Env)
	}
	wantTokenPath := proxyAutoWakeTokenDir + "/" + proxyAutoWakeTokenFile
	if !slices.Contains(c.Args, "--auto-wake-token-file") || !slices.Contains(c.Args, wantTokenPath) {
		t.Fatalf("proxy args missing --auto-wake-token-file %s: %v", wantTokenPath, c.Args)
	}

	np := proxyNetworkPolicyWithSnapshot(gw, naming.SSHGatewayName(gw.Name), cfg.listener, []string{testTenantNS}, "")
	var hasWakeEgress bool
	for _, rule := range np.Spec.Egress {
		for _, p := range rule.Ports {
			if p.Protocol != nil && *p.Protocol == corev1.ProtocolTCP && p.Port != nil && p.Port.IntVal == 8082 {
				if len(rule.To) == 1 && rule.To[0].NamespaceSelector != nil &&
					rule.To[0].NamespaceSelector.MatchLabels[labelNamespaceMetadataName] == "devbox-system" {
					hasWakeEgress = true
				}
			}
		}
	}
	if !hasWakeEgress {
		t.Fatalf("NetworkPolicy missing TCP:8082 egress to devbox-system: %+v", np.Spec.Egress)
	}
}

func TestPlanGatewayCrossTenantExpiresAtIsolationAndShardHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := newControllerUnitScheme(t)

	_, clientPub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519 client: %v", err)
	}
	_, hostPub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519 host: %v", err)
	}

	gw := makeUnitGateway(sshGatewayName)
	fromAll := v1.RouteNamespacesAll
	gw.Spec.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
		Namespaces: &v1.RouteNamespaces{From: fromAll},
	}

	svcA := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: testRegWinnerNS, Name: testRegSSHDA},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.10.10",
			Selector:  map[string]string{testLabelApp: testRegSSHDA},
			Ports:     []corev1.ServicePort{{Port: 22}},
		},
	}
	svcB := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: testRegAttackerNS, Name: testRegSSHDB},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.20.20",
			Selector:  map[string]string{testLabelApp: testRegSSHDB},
			Ports:     []corev1.ServicePort{{Port: 22}},
		},
	}

	expLate := metav1.NewTime(time.Now().Add(2 * time.Hour).Truncate(time.Second))
	expEarly := metav1.NewTime(time.Now().Add(5 * time.Minute).Truncate(time.Second))

	routeWinner := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         testRegWinnerNS,
			Name:              "winner",
			UID:               "uid-winner",
			Generation:        1,
			CreationTimestamp: metav1.NewTime(time.Unix(100, 0)),
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			ExpiresAt:  &expLate,
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "shared-user"}},
				AuthorizedKeys: []string{clientPub},
				BackendRefs: []v1.SSHBackendRef{{
					Name:     testRegSSHDA,
					Username: testRegBackendUser,
					HostKey:  hostPub,
				}},
			}},
		},
	}
	// Later conflicting route claiming the same username with an earlier expiresAt
	// must NOT overwrite winner's ExpiresAtUnix!
	routeAttacker := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         testRegAttackerNS,
			Name:              "attacker",
			UID:               "uid-attacker",
			Generation:        1,
			CreationTimestamp: metav1.NewTime(time.Unix(200, 0)),
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			ExpiresAt:  &expEarly,
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "shared-user"}},
				AuthorizedKeys: []string{clientPub},
				BackendRefs: []v1.SSHBackendRef{{
					Name:     testRegSSHDB,
					Username: testRegBackendUser,
					HostKey:  hostPub,
				}},
			}},
		},
	}

	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithIndex(&v1.SSHRoute{}, indexRouteParent, routeParentIndexFunc(configNamespace)).
		WithObjects(gw, svcA, svcB, routeWinner, routeAttacker).
		Build()
	sc := NewGatewayStateCache()
	t.Cleanup(sc.Close)

	now := time.Now()
	res, err := planSSHGatewayWithCache(ctx, cl, configNamespace, "", false, gw, now, sc)
	if err != nil {
		t.Fatalf("planGateway: %v", err)
	}
	if len(res.plan.Routes) != 1 {
		t.Fatalf("planned routes = %d, want 1", len(res.plan.Routes))
	}
	if got := res.plan.Routes[0].ExpiresAtUnix; got != expLate.Unix() {
		t.Fatalf("winner ExpiresAtUnix = %d, want %d (poisoned by conflicting route %d)", got, expLate.Unix(), expEarly.Unix())
	}
	if !res.plan.Routes[0].ResolvedClusterIP || res.plan.Routes[0].Backend != "10.96.10.10:22" {
		t.Fatalf("expected ClusterIP fast-path before auto-wake annotation, got Backend=%q ResolvedClusterIP=%v",
			res.plan.Routes[0].Backend, res.plan.Routes[0].ResolvedClusterIP)
	}

	hashBefore := hashShard(sha256.New(), 0, 1, sshgateway.ShardOptions{}, res.plan.Routes)

	// Enable auto-wake annotation on winner and bump Generation: shard hash and WakeTarget must update.
	routeWinnerUpdated := routeWinner.DeepCopy()
	routeWinnerUpdated.Generation = 2
	routeWinnerUpdated.Annotations = map[string]string{naming.AnnotationAutoWake: "true"}
	if err := cl.Update(ctx, routeWinnerUpdated); err != nil {
		t.Fatalf("Update winner route: %v", err)
	}

	res2, err := planSSHGatewayWithCache(ctx, cl, configNamespace, "", false, gw, now, sc)
	if err != nil {
		t.Fatalf("planGateway after auto-wake annotation: %v", err)
	}
	if len(res2.plan.Routes) != 1 {
		t.Fatalf("planned routes after update = %d, want 1", len(res2.plan.Routes))
	}
	wantWakeTarget := testRegWinnerNS + "/" + testRegSSHDA
	if res2.plan.Routes[0].WakeTarget != wantWakeTarget {
		t.Fatalf("WakeTarget = %q, want %s", res2.plan.Routes[0].WakeTarget, wantWakeTarget)
	}
	if !res2.plan.Routes[0].ResolvedClusterIP {
		t.Fatal("ResolvedClusterIP = false on auto-wake route, want true (ClusterIP fast-path preserved with explicit WakeTarget)")
	}
	hashAfter := hashShard(sha256.New(), 0, 1, sshgateway.ShardOptions{}, res2.plan.Routes)
	if hashBefore == hashAfter {
		t.Fatal("hashShard did not change when WakeTarget / auto-wake changed")
	}
}

func TestSnapshotServerRejectsEmptyTokenFileAndDeduplicatesPublish(t *testing.T) {
	t.Parallel()
	emptyFile := filepath.Join(t.TempDir(), "empty-token")
	if err := os.WriteFile(emptyFile, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("WriteFile empty: %v", err)
	}
	if _, err := NewSnapshotServerWithOptions(SnapshotServerOptions{
		BindAddr:      testRegSnapAddr,
		AuthTokenFile: emptyFile,
	}); err == nil {
		t.Fatal("NewSnapshotServerWithOptions accepted whitespace-only token file, want fail-closed error")
	}

	tokFile := filepath.Join(t.TempDir(), proxyAutoWakeTokenFile)
	if err := os.WriteFile(tokFile, []byte("snap-tok-1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile snap-tok-1: %v", err)
	}
	srv, err := NewSnapshotServerWithOptions(SnapshotServerOptions{
		BindAddr:      testRegSnapAddr,
		AuthTokenFile: tokFile,
	})
	if err != nil {
		t.Fatalf("NewSnapshotServerWithOptions valid: %v", err)
	}

	shards := []plannedShard{{
		Index:      0,
		DataDigest: "sha256:1111",
		RouteCount: 1,
		Data:       []byte("payload-0"),
	}}
	if err := srv.PublishPlannedShards("gw-1", 0, 1, shards); err != nil {
		t.Fatalf("PublishPlannedShards first: %v", err)
	}

	h := srv.Handler()
	fetchGen := func(tok string) uint64 {
		req := httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("manifest status = %d, want 200", rec.Code)
		}
		m, decErr := sshgateway.DecodeSnapshotManifest(rec.Body.Bytes())
		if decErr != nil {
			t.Fatalf("DecodeSnapshotManifest: %v", decErr)
		}
		return m.Generation
	}
	genFirst := fetchGen("snap-tok-1")

	// Re-publishing identical DataDigests must short-circuit without re-materializing or bumping Generation.
	dupShards := []plannedShard{{
		Index:      0,
		DataDigest: "sha256:1111",
		RouteCount: 1,
	}}
	if err := srv.PublishPlannedShards("gw-1", 0, 1, dupShards); err != nil {
		t.Fatalf("PublishPlannedShards duplicate: %v", err)
	}
	if genDup := fetchGen("snap-tok-1"); genDup != genFirst {
		t.Fatalf("duplicate PublishPlannedShards bumped generation from %d to %d", genFirst, genDup)
	}

	// Verify missing header returns 401, wrong token returns 403, and rotated token returns 200.
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", unauthRec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil)
	req.Header.Set("Authorization", "Bearer snap-tok-2")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("stale token status = %d, want 403", rec.Code)
	}
	if err := os.WriteFile(tokFile, []byte("snap-tok-2\n"), 0o600); err != nil {
		t.Fatalf("WriteFile snap-tok-2: %v", err)
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("rotated token status = %d, want 200", rec2.Code)
	}
}
