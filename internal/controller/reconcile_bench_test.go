package controller

import (
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func buildBenchCluster(b *testing.B, routeCount int) (client.Client, *v1.SSHGateway, *v1.SSHRoute, *corev1.Service) {
	b.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		b.Fatal(err)
	}
	if err := v1.AddToScheme(s); err != nil {
		b.Fatal(err)
	}

	priv, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}

	objs := make([]client.Object, 0, routeCount*3+10)
	objs = append(objs,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: configNamespace}},
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
	)
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:              sshGatewayName,
			Namespace:         configNamespace,
			CreationTimestamp: metav1.NewTime(time.Unix(1700000000, 0)),
		},
		Spec: v1.SSHGatewaySpec{
			GatewayClassName: sshClassName,
			Listeners: []v1.SSHListener{{
				Name:          sshPortName,
				Port:          2222,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			}},
			ServiceType:  corev1.ServiceTypeClusterIP,
			ExternalHost: testExtHost,
		},
		Status: v1.SSHGatewayStatus{
			Addresses: []string{testExtHostAddr},
		},
	}
	objs = append(objs, gw)

	nsCount := min(max(routeCount/10, 1), 50)
	for i := range nsCount {
		objs = append(objs, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("project-%d", i)},
		})
	}

	var targetRoute *v1.SSHRoute
	var targetSvc *corev1.Service
	for i := range routeCount {
		ns := fmt.Sprintf("project-%d", i%nsCount)
		svcName := fmt.Sprintf("sshd-%d", i)
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: svcName, Namespace: ns},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeClusterIP,
				Ports: []corev1.ServicePort{{
					Name: sshPortName,
					Port: 22,
				}},
			},
		}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(svcName), Namespace: ns},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		}
		route := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name:              fmt.Sprintf("route-%d", i),
				Namespace:         ns,
				CreationTimestamp: metav1.NewTime(time.Unix(1700000000+int64(i), 0)),
			},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: fmt.Sprintf("user_%d", i)}},
					AuthorizedKeys: []string{pub},
					AllowedCIDRs:   []string{"10.0.0.0/8"},
					BackendRefs:    []v1.SSHBackendRef{{Name: svcName, Port: 22, Username: testBackendUser}},
				}},
			},
		}
		objs = append(objs, svc, sec, route)
		if i == routeCount-1 {
			targetRoute = route
			targetSvc = svc
		}
	}

	// Add unrelated objects to simulate realistic cluster noise.
	for i := range 20 {
		ns := fmt.Sprintf("project-%d", i%nsCount)
		objs = append(objs,
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("helm-release-%d", i), Namespace: ns},
				Type:       "helm.sh/release.v1",
				Data:       map[string][]byte{"release": make([]byte, 4096)},
			},
			&appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("app-%d", i), Namespace: ns},
			},
		)
	}

	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objs...).
		WithIndex(&v1.SSHRoute{}, indexRouteBackend, routeBackendIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteParent, routeParentIndexFunc(configNamespace)).
		WithIndex(&v1.SSHRoute{}, indexRouteUsername, routeUsernameIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteBackendNamespace, routeBackendNamespaceIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAuthKeysConfigMap, routeAuthKeysConfigMapIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAuthKeysSecret, routeAuthKeysSecretIndexFunc).
		WithStatusSubresource(&v1.SSHGateway{}, &v1.SSHRoute{}).
		Build()
	return cl, gw, targetRoute, targetSvc
}

func BenchmarkPlanSSHGateway_100Routes(b *testing.B) {
	cl, gw, _, _ := buildBenchCluster(b, 100)
	benchCtx := b.Context()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := planSSHGateway(benchCtx, cl, gw.Namespace, gw, now)
		if err != nil {
			b.Fatal(err)
		}
		if res.plan.AcceptedRoutes != 100 || len(res.plan.Problems) != 0 {
			b.Fatalf("accepted=%d problems=%v", res.plan.AcceptedRoutes, res.plan.Problems)
		}
	}
}

func BenchmarkPlanSSHGateway_10000Routes(b *testing.B) {
	cl, gw, _, _ := buildBenchCluster(b, 10000)
	benchCtx := b.Context()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := planSSHGateway(benchCtx, cl, gw.Namespace, gw, now)
		if err != nil {
			b.Fatal(err)
		}
		if res.plan.AcceptedRoutes != 10000 || len(res.plan.Problems) != 0 {
			b.Fatalf("accepted=%d problems=%v", res.plan.AcceptedRoutes, res.plan.Problems)
		}
	}
}

func BenchmarkSSHRouteReconcile_100Routes(b *testing.B) {
	cl, gw, route, _ := buildBenchCluster(b, 100)
	r := &SSHRouteReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: gw.Namespace}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: route.Namespace, Name: route.Name}}
	benchCtx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := r.Reconcile(benchCtx, req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSSHRouteReconcile_10000Routes(b *testing.B) {
	cl, gw, route, _ := buildBenchCluster(b, 10000)
	r := &SSHRouteReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: gw.Namespace}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: route.Namespace, Name: route.Name}}
	benchCtx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := r.Reconcile(benchCtx, req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBackendRequests_100Routes(b *testing.B) {
	cl, _, _, svc := buildBenchCluster(b, 100)
	benchCtx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reqs := backendRequests(benchCtx, cl, svc)
		if len(reqs) != 1 {
			b.Fatalf("reqs=%d, want 1", len(reqs))
		}
	}
}

func BenchmarkBackendRequests_10000Routes(b *testing.B) {
	cl, _, _, svc := buildBenchCluster(b, 10000)
	benchCtx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reqs := backendRequests(benchCtx, cl, svc)
		if len(reqs) != 1 {
			b.Fatalf("reqs=%d, want 1", len(reqs))
		}
	}
}

// BenchmarkIndexedInformerLookup_10000Routes measures the real O(1) SharedIndexInformer
// ByIndex lookup used by controller-runtime's informer cache in production.
func BenchmarkIndexedInformerLookup_10000Routes(b *testing.B) {
	indexer := toolscache.NewIndexer(toolscache.MetaNamespaceKeyFunc, toolscache.Indexers{
		indexRouteBackend: func(obj any) ([]string, error) {
			return routeBackendIndexFunc(obj.(client.Object)), nil
		},
		indexRouteUsername: func(obj any) ([]string, error) {
			return routeUsernameIndexFunc(obj.(client.Object)), nil
		},
	})
	for i := range 10000 {
		ns := fmt.Sprintf("project-%d", i%50)
		route := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("route-%d", i), Namespace: ns},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:     []v1.SSHRouteMatch{{Username: fmt.Sprintf("user_%d", i)}},
					BackendRefs: []v1.SSHBackendRef{{Name: fmt.Sprintf("sshd-%d", i), Port: 22, Username: testBackendUser}},
				}},
			},
		}
		if err := indexer.Add(route); err != nil {
			b.Fatal(err)
		}
	}

	targetBackend := backendKey(fmt.Sprintf("project-%d", 9999%50), "sshd-9999")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		items, err := indexer.ByIndex(indexRouteBackend, targetBackend)
		if err != nil || len(items) != 1 {
			b.Fatalf("items=%d err=%v", len(items), err)
		}
		uItems, err := indexer.ByIndex(indexRouteUsername, "user_9999")
		if err != nil || len(uItems) != 1 {
			b.Fatalf("uItems=%d err=%v", len(uItems), err)
		}
	}
}

var benchSink any

// BenchmarkCacheTransform_RawVsStripped compares retaining raw cluster objects
// vs CacheOptions-transformed objects across 1,000 unrelated Secrets and Services.
func BenchmarkCacheTransform_RawVsStripped(b *testing.B) {
	secTransform := transformSecret(configNamespace)
	svcTransform := transformService(configNamespace)
	hugePayload := []byte(strings.Repeat("x", 4096))
	managedFields := []metav1.ManagedFieldsEntry{{
		Manager:    "helm",
		Operation:  metav1.ManagedFieldsOperationApply,
		APIVersion: "v1",
	}}
	rawSecs := make([]*corev1.Secret, 1000)
	rawSvcs := make([]*corev1.Service, 1000)
	strippedSecs := make([]*corev1.Secret, 1000)
	strippedSvcs := make([]*corev1.Service, 1000)
	for i := range 1000 {
		rawSecs[i] = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:          fmt.Sprintf("app-secret-%d", i),
				Namespace:     testTenantNS,
				Annotations:   map[string]string{lastAppliedAnnotation: string(hugePayload)},
				ManagedFields: managedFields,
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"token": hugePayload},
		}
		rawSvcs[i] = &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:          fmt.Sprintf("app-svc-%d", i),
				Namespace:     testTenantNS,
				Annotations:   map[string]string{lastAppliedAnnotation: string(hugePayload)},
				ManagedFields: managedFields,
			},
			Spec: corev1.ServiceSpec{
				Type:  corev1.ServiceTypeClusterIP,
				Ports: []corev1.ServicePort{{Name: "http", Port: 80}},
			},
		}
		s1, _ := secTransform(rawSecs[i].DeepCopy())
		strippedSecs[i] = s1.(*corev1.Secret)
		s2, _ := svcTransform(rawSvcs[i].DeepCopy())
		strippedSvcs[i] = s2.(*corev1.Service)
	}

	b.Run("raw-cached-1000-objects", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for i := range 1000 {
				benchSink = rawSecs[i].DeepCopy()
				benchSink = rawSvcs[i].DeepCopy()
			}
		}
	})

	b.Run("stripped-cached-1000-objects", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for i := range 1000 {
				benchSink = strippedSecs[i].DeepCopy()
				benchSink = strippedSvcs[i].DeepCopy()
			}
		}
	})
}
