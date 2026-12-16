package controller

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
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

	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}

	objs := make([]client.Object, 0, routeCount*3+10)
	objs = append(objs,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: configNamespace, ResourceVersion: "1"}},
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName, ResourceVersion: "1"},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
	)
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:              sshGatewayName,
			Namespace:         configNamespace,
			ResourceVersion:   "1",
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
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("ns-%d", i), ResourceVersion: "1"},
		})
	}

	var targetRoute *v1.SSHRoute
	var targetSvc *corev1.Service
	for i := range routeCount {
		ns := fmt.Sprintf("ns-%d", i%nsCount)
		svcName := fmt.Sprintf("sshd-%d", i)
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: svcName, Namespace: ns, ResourceVersion: "1"},
			Spec: corev1.ServiceSpec{
				Type:     corev1.ServiceTypeClusterIP,
				Selector: map[string]string{testLabelApp: svcName},
				Ports: []corev1.ServicePort{{
					Name: sshPortName,
					Port: 22,
				}},
			},
		}
		hkCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(svcName), Namespace: ns, ResourceVersion: "1"},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		}
		route := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name:              fmt.Sprintf("route-%d", i),
				Namespace:         ns,
				UID:               types.UID(fmt.Sprintf("uid-route-%d", i)),
				Generation:        1,
				ResourceVersion:   "1",
				CreationTimestamp: metav1.NewTime(time.Unix(1700000000+int64(i), 0)),
			},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: fmt.Sprintf("user_%d", i)}},
					AuthorizedKeys: []string{pub},
					AllowedCIDRs:   []string{testCIDR10},
					BackendRefs:    []v1.SSHBackendRef{{Name: svcName, Port: 22, Username: testBackendUser}},
				}},
			},
		}
		objs = append(objs, svc, hkCM, route)
		if i == routeCount-1 {
			targetRoute = route
			targetSvc = svc
		}
	}

	for i := range 20 {
		ns := fmt.Sprintf("ns-%d", i%nsCount)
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
		WithIndex(&v1.SSHRoute{}, indexRouteAllBackendNamespaces, routeAllBackendNamespacesIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAuthKeysConfigMap, routeAuthKeysConfigMapIndexFunc).
		WithIndex(&v1.SSHRoute{}, indexRouteAuthKeysSecret, routeAuthKeysSecretIndexFunc).
		WithStatusSubresource(&v1.SSHGateway{}, &v1.SSHRoute{}).
		Build()
	return cl, gw, targetRoute, targetSvc
}

// indexedBenchReader mimics controller-runtime's production SharedIndexInformer
// cache (O(1) ByIndex lookup + UnsafeDisableDeepCopy on Get) without fake.Client's
// O(N) full-table scan and deep-copy distortion on MatchingFields Lists.
type indexedBenchReader struct {
	routeIdx toolscache.Indexer
	svcs     map[types.NamespacedName]*corev1.Service
	cms      map[types.NamespacedName]*corev1.ConfigMap
	secs     map[types.NamespacedName]*corev1.Secret
	gws      map[types.NamespacedName]*v1.SSHGateway
	classes  map[string]*v1.SSHGatewayClass
}

const benchIndexedRouteCount = 10000

func buildIndexedBenchReader(b *testing.B) (*indexedBenchReader, *v1.SSHGateway, *v1.SSHRoute, *corev1.Service) {
	b.Helper()
	const routeCount = benchIndexedRouteCount
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	r := &indexedBenchReader{
		routeIdx: toolscache.NewIndexer(toolscache.MetaNamespaceKeyFunc, toolscache.Indexers{
			indexRouteBackend: func(obj any) ([]string, error) {
				return routeBackendIndexFunc(obj.(client.Object)), nil
			},
			indexRouteParent: func(obj any) ([]string, error) {
				return routeParentIndexFunc(configNamespace)(obj.(client.Object)), nil
			},
			indexRouteUsername: func(obj any) ([]string, error) {
				return routeUsernameIndexFunc(obj.(client.Object)), nil
			},
		}),
		svcs: make(map[types.NamespacedName]*corev1.Service, routeCount),
		cms:  make(map[types.NamespacedName]*corev1.ConfigMap, routeCount),
		secs: make(map[types.NamespacedName]*corev1.Secret),
		gws:  make(map[types.NamespacedName]*v1.SSHGateway, 1),
		classes: map[string]*v1.SSHGatewayClass{
			sshClassName: {
				ObjectMeta: metav1.ObjectMeta{Name: sshClassName, ResourceVersion: "1"},
				Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
			},
		},
	}
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:              sshGatewayName,
			Namespace:         configNamespace,
			ResourceVersion:   "1",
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
		Status: v1.SSHGatewayStatus{Addresses: []string{testExtHostAddr}},
	}
	r.gws[client.ObjectKeyFromObject(gw)] = gw

	nsCount := min(max(routeCount/10, 1), 50)
	var targetRoute *v1.SSHRoute
	var targetSvc *corev1.Service
	for i := range routeCount {
		ns := fmt.Sprintf("ns-%d", i%nsCount)
		svcName := fmt.Sprintf("sshd-%d", i)
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: svcName, Namespace: ns, ResourceVersion: "1"},
			Spec: corev1.ServiceSpec{
				Type:     corev1.ServiceTypeClusterIP,
				Selector: map[string]string{testLabelApp: svcName},
			},
		}
		hkCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(svcName), Namespace: ns, ResourceVersion: "1"},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		}
		route := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name:              fmt.Sprintf("route-%d", i),
				Namespace:         ns,
				UID:               types.UID(fmt.Sprintf("uid-idx-%d", i)),
				Generation:        1,
				ResourceVersion:   "1",
				CreationTimestamp: metav1.NewTime(time.Unix(1700000000+int64(i), 0)),
			},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: fmt.Sprintf("user_%d", i)}},
					AuthorizedKeys: []string{pub},
					AllowedCIDRs:   []string{testCIDR10},
					BackendRefs:    []v1.SSHBackendRef{{Name: svcName, Port: 22, Username: testBackendUser}},
				}},
			},
		}
		r.svcs[types.NamespacedName{Namespace: ns, Name: svcName}] = svc
		r.cms[types.NamespacedName{Namespace: ns, Name: hkCM.Name}] = hkCM
		if err := r.routeIdx.Add(route); err != nil {
			b.Fatal(err)
		}
		if i == routeCount-1 {
			targetRoute = route
			targetSvc = svc
		}
	}
	return r, gw, targetRoute, targetSvc
}

func (r *indexedBenchReader) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	switch o := obj.(type) {
	case *corev1.Service:
		svc, ok := r.svcs[key]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "services"}, key.Name)
		}
		*o = *svc
		return nil
	case *corev1.ConfigMap:
		cm, ok := r.cms[key]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, key.Name)
		}
		*o = *cm
		return nil
	case *corev1.Secret:
		sec, ok := r.secs[key]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
		}
		*o = *sec
		return nil
	case *v1.SSHGateway:
		gw, ok := r.gws[key]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "sshgateways"}, key.Name)
		}
		*o = *gw
		return nil
	case *v1.SSHGatewayClass:
		sc, ok := r.classes[key.Name]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "sshgatewayclasses"}, key.Name)
		}
		*o = *sc
		return nil
	default:
		return apierrors.NewNotFound(schema.GroupResource{Resource: "unknown"}, key.Name)
	}
}

func (r *indexedBenchReader) List(_ context.Context, list client.ObjectList, opts ...client.ListOption) error {
	routeList, ok := list.(*v1.SSHRouteList)
	if !ok {
		return nil
	}
	var lo client.ListOptions
	for _, opt := range opts {
		opt.ApplyToList(&lo)
	}
	if lo.FieldSelector != nil {
		if reqs := lo.FieldSelector.Requirements(); len(reqs) > 0 {
			items, err := r.routeIdx.ByIndex(reqs[0].Field, reqs[0].Value)
			if err != nil {
				return err
			}
			routeList.Items = make([]v1.SSHRoute, len(items))
			for i, it := range items {
				routeList.Items[i] = *it.(*v1.SSHRoute)
			}
			return nil
		}
	}
	return nil
}

func BenchmarkPlanSSHGateway_100Routes(b *testing.B) {
	cl, gw, _, _ := buildBenchCluster(b, 100)
	benchCtx := b.Context()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := planSSHGatewayWithCache(benchCtx, cl, gw.Namespace, "", false, gw, now, nil)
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
		res, err := planSSHGatewayWithCache(benchCtx, cl, gw.Namespace, "", false, gw, now, nil)
		if err != nil {
			b.Fatal(err)
		}
		if res.plan.AcceptedRoutes != 10000 || len(res.plan.Problems) != 0 {
			b.Fatalf("accepted=%d problems=%v", res.plan.AcceptedRoutes, res.plan.Problems)
		}
	}
}

func BenchmarkPlanSSHGatewayIncremental_10000Routes(b *testing.B) {
	reader, gw, targetRoute, _ := buildIndexedBenchReader(b)
	stateCache := NewGatewayStateCache()
	benchCtx := b.Context()
	now := time.Now()

	if res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache); err != nil ||
		res.plan.AcceptedRoutes != 10000 {
		b.Fatalf("warmup failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	rev := 2
	for b.Loop() {
		targetRoute.Generation++
		targetRoute.ResourceVersion = fmt.Sprintf("%d", rev)
		rev++
		res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache)
		if err != nil || res.plan.AcceptedRoutes != 10000 {
			b.Fatalf("incremental plan failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
		}
	}
}

func BenchmarkPlanSSHGatewayIncremental_WithWatchEpochs_10000Routes(b *testing.B) {
	reader, gw, targetRoute, _ := buildIndexedBenchReader(b)
	stateCache := NewGatewayStateCache()
	stateCache.EnableWatchEpochs()
	benchCtx := b.Context()
	now := time.Now()

	if res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache); err != nil ||
		res.plan.AcceptedRoutes != 10000 {
		b.Fatalf("warmup failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	rev := 2
	for b.Loop() {
		targetRoute.Generation++
		targetRoute.ResourceVersion = fmt.Sprintf("%d", rev)
		rev++
		res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache)
		if err != nil || res.plan.AcceptedRoutes != 10000 {
			b.Fatalf("incremental plan failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
		}
	}
}

func toggleBenchRouteContent(route *v1.SSHRoute, rev int) {
	if rev%2 == 0 {
		route.Spec.Rules[0].AllowedCIDRs = []string{testCIDR10}
	} else {
		route.Spec.Rules[0].AllowedCIDRs = []string{"192.168.0.0/16"}
	}
	route.Generation++
	route.ResourceVersion = strconv.Itoa(rev)
}

func BenchmarkPlanSSHGatewayContentChange_WithWatchEpochs_10000Routes(b *testing.B) {
	reader, gw, targetRoute, _ := buildIndexedBenchReader(b)
	stateCache := NewGatewayStateCache()
	stateCache.EnableWatchEpochs()
	benchCtx := b.Context()
	now := time.Now()

	if res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache); err != nil ||
		res.plan.AcceptedRoutes != benchIndexedRouteCount {
		b.Fatalf("warmup failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	rev := 2
	for b.Loop() {
		toggleBenchRouteContent(targetRoute, rev)
		rev++
		res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache)
		if err != nil || res.plan.AcceptedRoutes != benchIndexedRouteCount {
			b.Fatalf("incremental plan failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
		}
	}
}

func BenchmarkPlanAndShardsContentChange_WithWatchEpochs_10000Routes(b *testing.B) {
	const benchShardLimit = 64 * 1024
	reader, gw, targetRoute, _ := buildIndexedBenchReader(b)
	stateCache := NewGatewayStateCache()
	stateCache.EnableWatchEpochs()
	benchCtx := b.Context()
	now := time.Now()

	res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache)
	if err != nil {
		b.Fatal(err)
	}
	if shards, err := stateCache.planShardsHinted(gw.Name, res.plan, res.shardHint, benchShardLimit); err != nil ||
		len(shards) < 2 {
		b.Fatalf("warmup shards=%d err=%v", len(shards), err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	rev := 2
	for b.Loop() {
		toggleBenchRouteContent(targetRoute, rev)
		rev++
		res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache)
		if err != nil || res.plan.AcceptedRoutes != benchIndexedRouteCount {
			b.Fatalf("incremental plan failed: accepted=%d err=%v", res.plan.AcceptedRoutes, err)
		}
		planned, err := stateCache.planShardsHinted(gw.Name, res.plan, res.shardHint, benchShardLimit)
		if err != nil || len(planned) < 2 {
			b.Fatalf("planned shards=%d err=%v", len(planned), err)
		}
		benchSink = planned
	}
}

func BenchmarkMarshalShardsCached_10000Routes(b *testing.B) {
	const benchShardLimit = 64 * 1024
	reader, gw, _, _ := buildIndexedBenchReader(b)
	stateCache := NewGatewayStateCache()
	benchCtx := b.Context()
	now := time.Now()

	res, err := planSSHGatewayWithCache(benchCtx, reader, gw.Namespace, "", false, gw, now, stateCache)
	if err != nil {
		b.Fatal(err)
	}
	shards, err := stateCache.planShardsHinted(gw.Name, res.plan, shardPlanHint{}, benchShardLimit)
	if err != nil || len(shards) < 2 {
		b.Fatalf("warmup shards=%d err=%v", len(shards), err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	toggle := false
	for b.Loop() {
		toggle = !toggle
		if toggle {
			res.plan.Routes[0].Backend = "sshd-0-a.ns-0.svc:22"
		} else {
			res.plan.Routes[0].Backend = "sshd-0-b.ns-0.svc:22"
		}
		planned, err := stateCache.planShardsHinted(gw.Name, res.plan, shardPlanHint{}, benchShardLimit)
		if err != nil || len(planned) < 2 {
			b.Fatalf("planned shards=%d err=%v", len(planned), err)
		}
		benchSink = planned
	}
}

func benchmarkDeltaPlanSingleRoute(b *testing.B, totalRoutes int) {
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	parsedPub, err := sshgateway.ParsePublicKey(pub)
	if err != nil {
		b.Fatal(err)
	}
	wireB64 := base64.StdEncoding.EncodeToString(parsedPub.Marshal())

	db := sshgateway.NewDeltaBuilder(sshgateway.MaxConfigShards)
	base := sshgateway.RouteEntry{
		Backend:           "10.96.0.10:22",
		BackendUser:       testBackendUser,
		ResolvedClusterIP: true,
		WireKeysB64:       []string{wireB64},
		HostKeyLine:       pub,
		AllowedCIDRs:      []string{testCIDR10},
	}
	for i := range totalRoutes {
		e := base
		e.RouteKey = fmt.Sprintf("bench/route-%d", i)
		e.Usernames = []string{fmt.Sprintf("user_%d", i)}
		db.UpsertRoute(e)
	}
	for _, idx := range db.DirtyShards() {
		if _, err := db.EncodeShardEnvelope(idx, 1); err != nil {
			b.Fatal(err)
		}
	}

	targetA := base
	targetA.RouteKey = "bench/route-0"
	targetA.Usernames = []string{"user_0"}
	targetA.Backend = "10.96.0.11:22"
	targetB := base
	targetB.RouteKey = "bench/route-0"
	targetB.Usernames = []string{"user_0"}
	targetB.Backend = "10.96.0.12:22"

	b.ReportAllocs()
	b.ResetTimer()
	var gen uint64 = 2
	for b.Loop() {
		e := targetA
		if gen%2 == 0 {
			e = targetB
		}
		shardIdx, _ := db.UpsertRoute(e)
		buf, err := db.EncodeShardEnvelope(shardIdx, gen)
		if err != nil {
			b.Fatal(err)
		}
		benchSink = buf
		gen++
	}
}

func BenchmarkDeltaPlanSingleRoute_10000Routes(b *testing.B) {
	benchmarkDeltaPlanSingleRoute(b, 10000)
}

func BenchmarkDeltaPlanSingleRoute_100000Routes(b *testing.B) {
	benchmarkDeltaPlanSingleRoute(b, 100000)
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

// BenchmarkResolveRouteConflict_10000Routes verifies O(1) conflict resolution
// via indexRouteUsername when a route collides with an older route among 10,000.
func BenchmarkResolveRouteConflict_10000Routes(b *testing.B) {
	reader, gw, targetRoute, _ := buildIndexedBenchReader(b)
	contender := targetRoute.DeepCopy()
	contender.Name = "route-conflict"
	contender.CreationTimestamp = metav1.NewTime(targetRoute.CreationTimestamp.Add(time.Minute))
	if err := reader.routeIdx.Add(contender); err != nil {
		b.Fatal(err)
	}
	benchCtx := b.Context()
	now := time.Now()
	if v, err := resolveParentScoped(benchCtx, reader, gw.Namespace, "", contender, contender.Spec.ParentRefs[0]); err != nil || v.reason != "" {
		b.Fatalf("resolveParentScoped failed: %+v err=%v", v, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		acceptProb, _, _, err := resolveRouteForGatewayDetailed(benchCtx, reader, gw.Namespace, "", false, contender, gw, now)
		if err != nil || acceptProb.Reason != sshgateway.ReasonUsernameConflict {
			b.Fatalf("prob=%+v err=%v, want UsernameConflict", acceptProb, err)
		}
	}
}

func BenchmarkBackendRequests_100Routes(b *testing.B) {
	cl, _, _, svc := buildBenchCluster(b, 100)
	benchCtx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reqs := backendRequestsForGatewayNS(benchCtx, cl, "", svc)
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
		reqs := backendRequestsForGatewayNS(benchCtx, cl, "", svc)
		if len(reqs) != 1 {
			b.Fatalf("reqs=%d, want 1", len(reqs))
		}
	}
}

func BenchmarkBackendRequestsIndexed_10000Routes(b *testing.B) {
	reader, _, _, svc := buildIndexedBenchReader(b)
	benchCtx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reqs := backendRequestsForGatewayNS(benchCtx, reader, "", svc)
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
		ns := fmt.Sprintf("ns-%d", i%50)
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

	targetBackend := backendKey(fmt.Sprintf("ns-%d", 9999%50), "sshd-9999")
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

// BenchmarkCacheTransform_ConfigMapHash measures hash-in-transform on a 768 KiB
// gateway shard ConfigMap (retaining 71 bytes instead of 786,432 bytes).
func BenchmarkCacheTransform_ConfigMapHash(b *testing.B) {
	cmTransform := transformConfigMap(configNamespace)
	payload := strings.Repeat("a", sshgateway.DefaultMaxShardBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		shardKey := sshgateway.RouteShardFileName(0)
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      naming.SSHGatewayName(sshGatewayName),
				Namespace: configNamespace,
				Labels: map[string]string{
					naming.LabelManagedBy:  naming.ManagedBy,
					naming.LabelSSHGateway: sshGatewayName,
				},
				Annotations: map[string]string{naming.AnnotationConfigHash: "abc"},
			},
			Data: map[string]string{shardKey: payload},
		}
		out, err := cmTransform(cm)
		if err != nil {
			b.Fatal(err)
		}
		hashedCM := out.(*corev1.ConfigMap)
		if len(hashedCM.Data[shardKey]) != configMapDigestLen {
			b.Fatalf("digest len = %d, want %d", len(hashedCM.Data[shardKey]), configMapDigestLen)
		}
		benchSink = hashedCM
	}
}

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
			Data: map[string][]byte{proxyAutoWakeTokenFile: hugePayload},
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
