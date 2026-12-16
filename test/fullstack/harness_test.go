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

package fullstack

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/controller"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/internal/proxy"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	fsGatewayNS       = "sshgw-system"
	fsGatewayImage    = "ghcr.io/scclabs/sshgw:0.7.1"
	fsDefaultTimeout  = 25 * time.Second
	fsDefaultInterval = 100 * time.Millisecond
	fsBackendUser     = "dev"
	fsClassName       = "fs-sshgw"
	fsLoopbackIP      = "127.0.0.1"
	fsLoopbackCIDR    = "127.0.0.1/32"
	fsSSHPortName     = "ssh"
	fsTrueVal         = "true"
	fsTokenKey        = "token"
)

var (
	sharedEnv        *envtest.Environment
	sharedRestCfg    *rest.Config
	sharedScheme     *runtime.Scheme
	sharedClient     client.Client
	sharedProxyBin   string
	sharedSnapTokDir string
	sharedHarness    *fullStackHarness
	nameSeq          atomic.Uint64
)

func TestMain(m *testing.M) {
	logf.SetLogger(zap.New(zap.UseDevMode(true)))

	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		fmt.Fprintf(os.Stderr, "add clientgo scheme: %v\n", err)
		os.Exit(1)
	}
	if err := v1.AddToScheme(s); err != nil {
		fmt.Fprintf(os.Stderr, "add sshgw scheme: %v\n", err)
		os.Exit(1)
	}
	sharedScheme = s

	testEnv := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if dir := findEnvTestAssets(); dir != "" {
			testEnv.BinaryAssetsDirectory = dir
		}
	}
	restCfg, err := testEnv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start envtest: %v\n", err)
		os.Exit(1)
	}
	sharedEnv = testEnv
	sharedRestCfg = restCfg

	cl, err := client.New(restCfg, client.Options{Scheme: sharedScheme})
	if err != nil {
		_ = testEnv.Stop()
		fmt.Fprintf(os.Stderr, "create k8s client: %v\n", err)
		os.Exit(1)
	}
	sharedClient = cl

	if err := cl.Create(context.Background(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: fsGatewayNS},
	}); err != nil && !apierrors.IsAlreadyExists(err) {
		_ = testEnv.Stop()
		fmt.Fprintf(os.Stderr, "create gateway namespace: %v\n", err)
		os.Exit(1)
	}

	tmpDir, err := os.MkdirTemp("", "sshgw-fullstack-*")
	if err != nil {
		_ = testEnv.Stop()
		fmt.Fprintf(os.Stderr, "mkdirtemp: %v\n", err)
		os.Exit(1)
	}
	sharedSnapTokDir = tmpDir
	sharedProxyBin = filepath.Join(tmpDir, "sshgw-proxy")
	buildCmd := exec.Command("go", "build", "-o", sharedProxyBin, "../../cmd/sshgw-proxy")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		_ = os.RemoveAll(tmpDir)
		_ = testEnv.Stop()
		fmt.Fprintf(os.Stderr, "build sshgw-proxy binary: %v\n%s\n", bErr, string(out))
		os.Exit(1)
	}

	snapTokPath := filepath.Join(tmpDir, "snapshot-token")
	if err := os.WriteFile(snapTokPath, []byte("snap-token-v1\n"), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		_ = testEnv.Stop()
		fmt.Fprintf(os.Stderr, "write snapshot token: %v\n", err)
		os.Exit(1)
	}

	h := &fullStackHarness{
		client:            cl,
		restCfg:           restCfg,
		scheme:            sharedScheme,
		snapshotTokenFile: snapTokPath,
		dnat:              make(map[string]string),
	}
	if err := h.startManager(); err != nil {
		_ = os.RemoveAll(tmpDir)
		_ = testEnv.Stop()
		fmt.Fprintf(os.Stderr, "start manager: %v\n", err)
		os.Exit(1)
	}
	sharedHarness = h

	code := m.Run()

	h.stopManager()
	_ = os.RemoveAll(tmpDir)
	if err := testEnv.Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "stop envtest: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func findEnvTestAssets() string {
	base := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(base)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			p := filepath.Join(base, entry.Name())
			if abs, absErr := filepath.Abs(p); absErr == nil {
				return abs
			}
			return p
		}
	}
	return ""
}

func uniqueName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, nameSeq.Add(1))
}

type fullStackHarness struct {
	client            client.Client
	restCfg           *rest.Config
	scheme            *runtime.Scheme
	snapshotTokenFile string

	mgrMu      sync.Mutex
	mgrCancel  context.CancelFunc
	mgrDone    chan struct{}
	stateCache *controller.GatewayStateCache
	snapServer *controller.SnapshotServer
	snapAddr   string

	dnatMu sync.RWMutex
	dnat   map[string]string
}

func (h *fullStackHarness) startManager() error {
	h.mgrMu.Lock()
	defer h.mgrMu.Unlock()

	snapAddr, err := reserveLocalAddr()
	if err != nil {
		return fmt.Errorf("reserve snapshot addr: %w", err)
	}
	skipNameVal := true
	mgr, err := ctrl.NewManager(h.restCfg, ctrl.Options{
		Scheme:  h.scheme,
		Cache:   controller.CacheOptions(fsGatewayNS, "", false),
		Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: ctrlconfig.Controller{
			SkipNameValidation: &skipNameVal,
		},
	})
	if err != nil {
		return fmt.Errorf("new manager: %w", err)
	}
	mgrCtx, mgrCancel := context.WithCancel(context.Background())
	if err := controller.SetupIndexes(mgrCtx, mgr.GetFieldIndexer(), fsGatewayNS); err != nil {
		mgrCancel()
		return fmt.Errorf("setup indexes: %w", err)
	}

	recorder := mgr.GetEventRecorder("sshgw")
	sc := controller.NewGatewayStateCache()
	snapSrv, err := controller.NewSnapshotServerWithOptions(controller.SnapshotServerOptions{
		BindAddr:      snapAddr,
		Client:        mgr.GetClient(),
		APIReader:     mgr.GetAPIReader(),
		Namespace:     fsGatewayNS,
		AuthTokenFile: h.snapshotTokenFile,
	})
	if err != nil {
		sc.Close()
		mgrCancel()
		return fmt.Errorf("new snapshot server: %w", err)
	}
	if err := mgr.Add(snapSrv); err != nil {
		sc.Close()
		mgrCancel()
		return fmt.Errorf("register snapshot server: %w", err)
	}

	for _, r := range []interface{ SetupWithManager(ctrl.Manager) error }{
		&controller.SSHGatewayClassReconciler{
			Client:   mgr.GetClient(),
			Recorder: recorder,
		},
		&controller.SSHGatewayReconciler{
			Client:           mgr.GetClient(),
			APIReader:        mgr.GetAPIReader(),
			Scheme:           mgr.GetScheme(),
			GatewayNamespace: fsGatewayNS,
			GatewayImage:     fsGatewayImage,
			SnapshotServer:   snapSrv,
			StateCache:       sc,
			Recorder:         recorder,
		},
		&controller.SSHRouteReconciler{
			Client:           mgr.GetClient(),
			Scheme:           mgr.GetScheme(),
			GatewayNamespace: fsGatewayNS,
			StateCache:       sc,
			Recorder:         recorder,
		},
		&controller.SSHAccessPolicyReconciler{
			Client:   mgr.GetClient(),
			Recorder: recorder,
		},
	} {
		if err := r.SetupWithManager(mgr); err != nil {
			sc.Close()
			mgrCancel()
			return fmt.Errorf("setup controller: %w", err)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.Start(mgrCtx)
	}()
	if !mgr.GetCache().WaitForCacheSync(mgrCtx) {
		mgrCancel()
		<-done
		sc.Close()
		return errors.New("manager cache failed to sync")
	}

	h.mgrCancel = mgrCancel
	h.mgrDone = done
	h.stateCache = sc
	h.snapServer = snapSrv
	h.snapAddr = snapAddr
	return nil
}

func (h *fullStackHarness) stopManager() {
	h.mgrMu.Lock()
	cancel := h.mgrCancel
	done := h.mgrDone
	sc := h.stateCache
	h.mgrCancel = nil
	h.mgrDone = nil
	h.stateCache = nil
	h.snapServer = nil
	h.mgrMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	if sc != nil {
		sc.Close()
	}
}

func (h *fullStackHarness) snapshotServer() *controller.SnapshotServer {
	h.mgrMu.Lock()
	defer h.mgrMu.Unlock()
	return h.snapServer
}

func (h *fullStackHarness) setDNAT(clusterAddr, localAddr string) {
	h.dnatMu.Lock()
	defer h.dnatMu.Unlock()
	if localAddr == "" {
		delete(h.dnat, clusterAddr)
		return
	}
	h.dnat[clusterAddr] = localAddr
}

func (h *fullStackHarness) dialUpstreamDNAT(ctx context.Context, network, addr string) (net.Conn, error) {
	h.dnatMu.RLock()
	target, mapped := h.dnat[addr]
	h.dnatMu.RUnlock()
	if !mapped {
		target = addr
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func reserveLocalAddr() (string, error) {
	ln, err := net.Listen("tcp", fsLoopbackIP+":0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

type keyMaterial struct {
	privPEM []byte
	pubLine string
	pub     ssh.PublicKey
	signer  ssh.Signer
}

func genEd25519Key(t *testing.T) keyMaterial {
	t.Helper()
	privPEM, pubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	pub, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	return keyMaterial{
		privPEM: privPEM,
		pubLine: pubLine,
		pub:     pub,
		signer:  signer,
	}
}

func genECDSAKey(t *testing.T) keyMaterial {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey(ecdsa): %v", err)
	}
	pub := signer.PublicKey()
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return keyMaterial{
		privPEM: privPEM,
		pubLine: pubLine,
		pub:     pub,
		signer:  signer,
	}
}

func eventually(t *testing.T, fn func() error) {
	t.Helper()
	eventuallyWithTimeout(t, fsDefaultTimeout, fn)
}

func eventuallyWithTimeout(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		lastErr = fn()
		if lastErr == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within %s: %v", timeout, lastErr)
		}
		time.Sleep(fsDefaultInterval)
	}
}

func createNamespace(t *testing.T, name string) {
	t.Helper()
	ctx := context.Background()
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}
	if err := sharedClient.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace %s: %v", name, err)
	}
}

func ensureGatewayClass(t *testing.T, name string) {
	t.Helper()
	ctx := context.Background()
	cls := &v1.SSHGatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
	}
	if err := sharedClient.Create(ctx, cls); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create SSHGatewayClass %s: %v", name, err)
	}
	eventually(t, func() error {
		got := &v1.SSHGatewayClass{}
		if err := sharedClient.Get(ctx, types.NamespacedName{Name: name}, got); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, v1.SSHConditionAccepted) {
			return fmt.Errorf("SSHGatewayClass %s not yet Accepted", name)
		}
		return nil
	})
}

func createBackendService(t *testing.T, ns, name string) string {
	t.Helper()
	ctx := context.Background()
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": name},
			Ports:    []corev1.ServicePort{{Name: fsSSHPortName, Port: 22}},
		},
	}
	if err := sharedClient.Create(ctx, svc); err != nil {
		t.Fatalf("create backend Service %s/%s: %v", ns, name, err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), svc))
	})
	if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		t.Fatalf("Service %s/%s missing allocated ClusterIP: %q", ns, name, svc.Spec.ClusterIP)
	}
	return net.JoinHostPort(svc.Spec.ClusterIP, "22")
}

// projectedGatewayFS mirrors controller ConfigMaps and Secrets to local directories
// using kubelet-style atomic "..data" symlink swaps so inotify/kqueue hot reload fires.
type projectedGatewayFS struct {
	gwName         string
	rootDir        string
	configDir      string
	hostKeyDir     string
	identityDir    string
	autoWakeDir    string
	auditDir       string
	snapshotCache  string
	swapSeq        atomic.Uint64
	extraHostKey   string
	autoWakeSecret string
	autoWakeKey    string
}

func newProjectedGatewayFS(t *testing.T, gwName string) *projectedGatewayFS {
	t.Helper()
	root := t.TempDir()
	fs := &projectedGatewayFS{
		gwName:        gwName,
		rootDir:       root,
		configDir:     filepath.Join(root, "config"),
		hostKeyDir:    filepath.Join(root, "hostkeys"),
		identityDir:   filepath.Join(root, "identity"),
		autoWakeDir:   filepath.Join(root, "autowake"),
		auditDir:      filepath.Join(root, "recordings"),
		snapshotCache: filepath.Join(root, "snapshot-cache"),
		autoWakeKey:   fsTokenKey,
	}
	for _, dir := range []string{
		fs.configDir, fs.hostKeyDir, fs.identityDir,
		fs.autoWakeDir, fs.auditDir, fs.snapshotCache,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	return fs
}

func (p *projectedGatewayFS) atomicSwapDir(dir string, files map[string][]byte) error {
	seq := p.swapSeq.Add(1)
	tsDirName := fmt.Sprintf("..data_%d", seq)
	tsDirPath := filepath.Join(dir, tsDirName)
	if err := os.MkdirAll(tsDirPath, 0o700); err != nil {
		return err
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(tsDirPath, name), content, 0o600); err != nil {
			return err
		}
	}
	tmpLink := filepath.Join(dir, "..data_tmp")
	dataLink := filepath.Join(dir, "..data")
	_ = os.Remove(tmpLink)
	if err := os.Symlink(tsDirName, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, dataLink); err != nil {
		return err
	}
	// Ensure top-level symlinks point into ..data/<file> and remove stale ones.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "..") {
			continue
		}
		if _, ok := files[name]; !ok {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	for name := range files {
		linkPath := filepath.Join(dir, name)
		target := filepath.Join("..data", name)
		if cur, rErr := os.Readlink(linkPath); rErr == nil && cur == target {
			continue
		}
		_ = os.Remove(linkPath)
		if err := os.Symlink(target, linkPath); err != nil {
			return err
		}
	}
	// Clean old timestamped directories other than current.
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "..data_") && name != tsDirName && name != "..data_tmp" {
			_ = os.RemoveAll(filepath.Join(dir, name))
		}
	}
	return nil
}

func (p *projectedGatewayFS) syncAll(t *testing.T) {
	t.Helper()
	if err := p.trySyncAll(); err != nil {
		t.Fatalf("syncAll(%s): %v", p.gwName, err)
	}
}

func waitGatewayShardUsers(t *testing.T, gwName string, usernames ...string) {
	t.Helper()
	eventually(t, func() error {
		ctx := context.Background()
		found := make(map[string]bool, len(usernames))
		for i := range sshgateway.MaxConfigShards {
			cm := &corev1.ConfigMap{}
			key := types.NamespacedName{
				Namespace: fsGatewayNS,
				Name:      naming.SSHGatewayConfigShardName(gwName, i),
			}
			if err := sharedClient.Get(ctx, key, cm); err != nil {
				if apierrors.IsNotFound(err) {
					if i == 0 {
						return err
					}
					break
				}
				return err
			}
			raw := cm.BinaryData[sshgateway.RouteShardFileName(i)]
			if len(raw) == 0 {
				continue
			}
			uncompressed, err := sshgateway.DecompressShardEnvelope(raw)
			if err != nil {
				return err
			}
			bs, err := sshgateway.OpenBinaryShard(uncompressed)
			if err != nil {
				return err
			}
			for _, u := range usernames {
				if !found[u] {
					if _, ok := bs.LookupUser(u); ok {
						found[u] = true
					}
				}
			}
		}
		for _, u := range usernames {
			if !found[u] {
				return fmt.Errorf("gateway %s shard ConfigMaps missing user %q", gwName, u)
			}
		}
		return nil
	})
}

func (p *projectedGatewayFS) trySyncAll() error {
	ctx := context.Background()
	if err := p.syncConfigShards(ctx); err != nil {
		return err
	}
	if err := p.syncHostKeys(ctx); err != nil {
		return err
	}
	if err := p.syncIdentity(ctx); err != nil {
		return err
	}
	return p.syncAutoWakeToken(ctx)
}

func (p *projectedGatewayFS) syncConfigShards(ctx context.Context) error {
	files := make(map[string][]byte)
	for i := range sshgateway.MaxConfigShards {
		cm := &corev1.ConfigMap{}
		key := types.NamespacedName{
			Namespace: fsGatewayNS,
			Name:      naming.SSHGatewayConfigShardName(p.gwName, i),
		}
		if err := sharedClient.Get(ctx, key, cm); err != nil {
			if apierrors.IsNotFound(err) {
				if i == 0 {
					return err
				}
				break
			}
			return err
		}
		fileName := sshgateway.RouteShardFileName(i)
		if b, ok := cm.BinaryData[fileName]; ok && len(b) > 0 {
			files[fileName] = b
		} else if s, ok := cm.Data[fileName]; ok && s != "" {
			files[fileName] = []byte(s)
		}
	}
	if len(files) == 0 {
		return errors.New("no route shard files found")
	}
	return p.atomicSwapDir(p.configDir, files)
}

func (p *projectedGatewayFS) syncHostKeys(ctx context.Context) error {
	sec := &corev1.Secret{}
	key := types.NamespacedName{
		Namespace: fsGatewayNS,
		Name:      naming.SSHHostKeySecret(naming.SSHGatewayName(p.gwName)),
	}
	if err := sharedClient.Get(ctx, key, sec); err != nil {
		return err
	}
	primary := sec.Data[sshgateway.SSHHostKeyKey]
	if len(primary) == 0 {
		return errors.New("hostkey secret missing primary key")
	}
	files := map[string][]byte{sshgateway.SSHHostKeyKey: primary}
	if p.extraHostKey != "" {
		extra := &corev1.Secret{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS,
			Name:      p.extraHostKey,
		}, extra); err != nil {
			return err
		}
		for _, k := range []string{"ssh_host_ecdsa_key", "ssh_host_rsa_key", "ssh_host_key"} {
			if len(extra.Data[k]) > 0 {
				files["ssh_host_extra_key"] = extra.Data[k]
				break
			}
		}
	}
	return p.atomicSwapDir(p.hostKeyDir, files)
}

func (p *projectedGatewayFS) syncIdentity(ctx context.Context) error {
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName}
	if err := sharedClient.Get(ctx, key, sec); err != nil {
		return err
	}
	priv := sec.Data[sshgateway.SSHIdentityPrivateKeyKey]
	if len(priv) == 0 {
		return errors.New("identity secret missing private key")
	}
	return p.atomicSwapDir(p.identityDir, map[string][]byte{
		sshgateway.SSHIdentityPrivateKeyKey: priv,
	})
}

func (p *projectedGatewayFS) syncAutoWakeToken(ctx context.Context) error {
	if p.autoWakeSecret == "" {
		return nil
	}
	sec := &corev1.Secret{}
	key := types.NamespacedName{Namespace: fsGatewayNS, Name: p.autoWakeSecret}
	if err := sharedClient.Get(ctx, key, sec); err != nil {
		return err
	}
	tok := sec.Data[p.autoWakeKey]
	if len(tok) == 0 {
		return fmt.Errorf("auto-wake secret %s missing key %s", p.autoWakeSecret, p.autoWakeKey)
	}
	return p.atomicSwapDir(p.autoWakeDir, map[string][]byte{fsTokenKey: tok})
}

func (p *projectedGatewayFS) identityKeyPath() string {
	return filepath.Join(p.identityDir, sshgateway.SSHIdentityPrivateKeyKey)
}

func (p *projectedGatewayFS) autoWakeTokenPath() string {
	return filepath.Join(p.autoWakeDir, fsTokenKey)
}

func getGatewayHostPublicKey(t *testing.T, gwName string) ssh.PublicKey {
	t.Helper()
	sec := &corev1.Secret{}
	key := types.NamespacedName{
		Namespace: fsGatewayNS,
		Name:      naming.SSHHostKeySecret(naming.SSHGatewayName(gwName)),
	}
	if err := sharedClient.Get(context.Background(), key, sec); err != nil {
		t.Fatalf("get gateway hostkey secret: %v", err)
	}
	pub, err := sshgateway.PublicKeyOf(sec.Data[sshgateway.SSHHostKeyKey])
	if err != nil {
		t.Fatalf("parse gateway hostkey: %v", err)
	}
	return pub
}

func syncTrustedKeysFromConfigMap(t *testing.T, backend *mockSSHBackend) {
	t.Helper()
	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: fsGatewayNS, Name: naming.SSHIdentityTrustedKeysConfigMapName}
	if err := sharedClient.Get(context.Background(), key, cm); err != nil {
		t.Fatalf("get trusted keys ConfigMap: %v", err)
	}
	raw := cm.Data[sshgateway.SSHIdentityAuthorizedKeysKey]
	if strings.TrimSpace(raw) == "" {
		t.Fatalf("trusted keys ConfigMap missing %s", sshgateway.SSHIdentityAuthorizedKeysKey)
	}
	var pubs []ssh.PublicKey
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		pub, err := sshgateway.ParsePublicKey(line)
		if err != nil {
			t.Fatalf("parse trusted key line %q: %v", line, err)
		}
		pubs = append(pubs, pub)
	}
	backend.setAcceptedKeys(pubs...)
}

// mockSSHBackend simulates a real backend sshd that authenticates gateway
// identity keys, handles exec/pty/shell/window-change, emits hostkeys-00,
// and supports stop/start cycles for auto-wake and disconnect testing.
type mockSSHBackend struct {
	mu              sync.Mutex
	hostKey         ssh.Signer
	expectedUser    string
	acceptedWire    map[string]struct{}
	ln              net.Listener
	addr            string
	running         bool
	activeConns     map[net.Conn]struct{}
	wg              sync.WaitGroup
	connections     atomic.Int64
	sendHostKeysReq bool
	winChanges      atomic.Int64
}

func newMockSSHBackend(t *testing.T, hostKey keyMaterial) *mockSSHBackend {
	t.Helper()
	b := &mockSSHBackend{
		hostKey:         hostKey.signer,
		expectedUser:    fsBackendUser,
		acceptedWire:    make(map[string]struct{}),
		activeConns:     make(map[net.Conn]struct{}),
		sendHostKeysReq: true,
	}
	b.start(t)
	t.Cleanup(b.stop)
	return b
}

func (b *mockSSHBackend) setAcceptedKeys(pubs ...ssh.PublicKey) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := make(map[string]struct{}, len(pubs))
	for _, pub := range pubs {
		if pub != nil {
			m[string(pub.Marshal())] = struct{}{}
		}
	}
	b.acceptedWire = m
}

func (b *mockSSHBackend) address() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.addr
}

func (b *mockSSHBackend) start(t *testing.T) {
	t.Helper()
	if err := b.startAt(fsLoopbackIP + ":0"); err != nil {
		t.Fatalf("start mock backend: %v", err)
	}
}

func (b *mockSSHBackend) startAt(listenAddr string) error {
	b.mu.Lock()
	if b.running {
		b.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	b.ln = ln
	b.addr = ln.Addr().String()
	b.running = true
	b.mu.Unlock()

	b.wg.Go(func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			b.mu.Lock()
			b.activeConns[c] = struct{}{}
			b.mu.Unlock()
			b.wg.Go(func() {
				defer func() {
					b.mu.Lock()
					delete(b.activeConns, c)
					b.mu.Unlock()
					_ = c.Close()
				}()
				b.handleConn(c)
			})
		}
	})
	return nil
}

func (b *mockSSHBackend) stop() {
	b.mu.Lock()
	if !b.running {
		b.mu.Unlock()
		return
	}
	b.running = false
	ln := b.ln
	b.ln = nil
	conns := make([]net.Conn, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	b.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	b.wg.Wait()
}

func (b *mockSSHBackend) handleConn(raw net.Conn) {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != b.expectedUser {
				return nil, fmt.Errorf("unexpected backend user %q", meta.User())
			}
			b.mu.Lock()
			_, ok := b.acceptedWire[string(key.Marshal())]
			b.mu.Unlock()
			if !ok {
				return nil, errors.New("untrusted identity key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(b.hostKey)

	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()
	b.connections.Add(1)

	if b.sendHostKeysReq {
		// Emit OpenSSH hostkeys-00@openssh.com to verify proxy strips it.
		_, _, _ = sConn.SendRequest("hostkeys-00@openssh.com", false, b.hostKey.PublicKey().Marshal())
	}
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "only session")
			continue
		}
		ch, chReqs, accErr := newCh.Accept()
		if accErr != nil {
			continue
		}
		go b.handleSession(ch, chReqs)
	}
}

func (b *mockSSHBackend) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		switch req.Type {
		case "pty-req", "env":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "window-change":
			b.winChanges.Add(1)
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "exec":
			cmd := parseSSHStringPayload(req.Payload)
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			b.runExecCommand(ch, cmd)
			return
		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			_, _ = io.WriteString(ch, "SHELL_READY\r\n")
			buf := make([]byte, 256)
			n, _ := ch.Read(buf)
			if n > 0 {
				_, _ = io.WriteString(ch, "ECHO:"+strings.TrimSpace(string(buf[:n]))+"\r\n")
			}
			sendExitStatus(ch, 0)
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (b *mockSSHBackend) runExecCommand(ch ssh.Channel, cmd string) {
	switch {
	case strings.HasPrefix(cmd, "exit "):
		code, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(cmd, "exit ")))
		_, _ = io.WriteString(ch.Stderr(), fmt.Sprintf("exiting:%d\n", code))
		sendExitStatus(ch, uint32(max(code, 0)))
	case strings.HasPrefix(cmd, "sleep "):
		d, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(cmd, "sleep ")))
		if err != nil {
			d = 200 * time.Millisecond
		}
		_, _ = io.WriteString(ch, "SLEEPING\n")
		time.Sleep(d)
		_, _ = io.WriteString(ch, "AWAKE\n")
		sendExitStatus(ch, 0)
	case strings.HasPrefix(cmd, "flood "):
		n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(cmd, "flood ")))
		if n <= 0 {
			n = 4096
		}
		chunk := bytes.Repeat([]byte("X"), 1024)
		for written := 0; written < n; written += len(chunk) {
			if _, err := ch.Write(chunk); err != nil {
				return
			}
		}
		sendExitStatus(ch, 0)
	default:
		_, _ = io.WriteString(ch, "ok:"+cmd+"\n")
		_, _ = io.WriteString(ch.Stderr(), "err:"+cmd+"\n")
		sendExitStatus(ch, 0)
	}
}

func parseSSHStringPayload(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if uint32(len(payload)-4) < n {
		return ""
	}
	return string(payload[4 : 4+n])
}

func sendExitStatus(ch ssh.Channel, status uint32) {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], status)
	_, _ = ch.SendRequest("exit-status", false, payload[:])
}

func startInProcessProxy(
	t *testing.T,
	pfs *projectedGatewayFS,
	customize func(*proxy.ServerConfig),
) (*proxy.Server, string, string) {
	t.Helper()
	probeAddr, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve probe addr: %v", err)
	}
	metricsAddr, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve metrics addr: %v", err)
	}
	cfg := proxy.ServerConfig{
		ListenAddr:            fsLoopbackIP + ":0",
		ProbeAddr:             probeAddr,
		MetricsAddr:           metricsAddr,
		ConfigDir:             pfs.configDir,
		HostKeyDir:            pfs.hostKeyDir,
		IdentityKeyPath:       pfs.identityKeyPath(),
		ConfigPollInterval:    50 * time.Millisecond,
		SecretPollInterval:    50 * time.Millisecond,
		LoginGraceTime:        5 * time.Second,
		UpstreamDialTimeout:   2 * time.Second,
		ShutdownDrainTimeout:  3 * time.Second,
		AllowLoopbackUpstream: true,
		UpstreamDialContext:   sharedHarness.dialUpstreamDNAT,
		Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if customize != nil {
		customize(&cfg)
	}
	srv, err := proxy.NewServer(cfg)
	if err != nil {
		t.Fatalf("proxy.NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Errorf("proxy server did not shut down within 10s")
		}
	})

	eventually(t, func() error {
		if srv.Addr() == "" {
			return errors.New("proxy listen addr not ready")
		}
		code, _, getErr := httpGetBody("http://" + probeAddr + "/readyz")
		if getErr != nil || code != http.StatusOK {
			return fmt.Errorf("/readyz code=%d err=%v", code, getErr)
		}
		return nil
	})
	return srv, probeAddr, metricsAddr
}

func dialSSHClient(
	t *testing.T,
	proxyAddr, user string,
	clientKey ssh.Signer,
	hostKey ssh.PublicKey,
) (*ssh.Client, error) {
	t.Helper()
	return ssh.Dial("tcp", proxyAddr, &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(clientKey)},
		HostKeyAlgorithms: []string{hostKey.Type()},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		Timeout:           5 * time.Second,
	})
}

func execSSH(
	t *testing.T,
	proxyAddr, user string,
	clientKey ssh.Signer,
	hostKey ssh.PublicKey,
	command string,
) (stdout, stderr string, err error) {
	t.Helper()
	cli, dialErr := dialSSHClient(t, proxyAddr, user, clientKey, hostKey)
	if dialErr != nil {
		return "", "", dialErr
	}
	defer func() { _ = cli.Close() }()

	sess, sessErr := cli.NewSession()
	if sessErr != nil {
		return "", "", sessErr
	}
	defer func() { _ = sess.Close() }()

	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	runErr := sess.Run(command)
	return outBuf.String(), errBuf.String(), runErr
}

func httpGetBody(rawURL string) (int, string, error) {
	cli := &http.Client{Timeout: 3 * time.Second}
	resp, err := cli.Get(rawURL)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return resp.StatusCode, "", readErr
	}
	return resp.StatusCode, string(b), nil
}

func waitGatewayReadyConditions(t *testing.T, gwName string) *v1.SSHGateway {
	t.Helper()
	var out *v1.SSHGateway
	eventually(t, func() error {
		got := &v1.SSHGateway{}
		if err := sharedClient.Get(context.Background(), types.NamespacedName{
			Namespace: fsGatewayNS,
			Name:      gwName,
		}, got); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, v1.SSHConditionAccepted) ||
			!meta.IsStatusConditionTrue(got.Status.Conditions, v1.SSHConditionProgrammed) {
			return fmt.Errorf("gateway %s not Accepted+Programmed yet: %+v", gwName, got.Status.Conditions)
		}
		if got.Status.HostKeyFingerprint == "" || got.Status.IdentityPublicKeyFingerprint == "" {
			return fmt.Errorf("gateway %s missing status fingerprints", gwName)
		}
		out = got
		return nil
	})
	return out
}

func waitRouteAccepted(t *testing.T, ns, name string) *v1.SSHRoute {
	t.Helper()
	var out *v1.SSHRoute
	eventually(t, func() error {
		got := &v1.SSHRoute{}
		if err := sharedClient.Get(context.Background(), types.NamespacedName{
			Namespace: ns,
			Name:      name,
		}, got); err != nil {
			return err
		}
		if len(got.Status.Parents) == 0 {
			return fmt.Errorf("route %s/%s has no parent statuses", ns, name)
		}
		conds := got.Status.Parents[0].Conditions
		if !meta.IsStatusConditionTrue(conds, v1.SSHConditionAccepted) ||
			!meta.IsStatusConditionTrue(conds, v1.SSHConditionResolvedRefs) {
			return fmt.Errorf("route %s/%s not Accepted+ResolvedRefs: %+v", ns, name, conds)
		}
		out = got
		return nil
	})
	return out
}

func waitRouteConditionReason(t *testing.T, ns, name, condType, wantReason string) {
	t.Helper()
	eventually(t, func() error {
		got := &v1.SSHRoute{}
		if err := sharedClient.Get(context.Background(), types.NamespacedName{
			Namespace: ns,
			Name:      name,
		}, got); err != nil {
			return err
		}
		if len(got.Status.Parents) == 0 {
			return fmt.Errorf("route %s/%s missing parent status", ns, name)
		}
		c := meta.FindStatusCondition(got.Status.Parents[0].Conditions, condType)
		if c == nil || c.Reason != wantReason {
			return fmt.Errorf("route %s/%s %s = %+v, want reason %q", ns, name, condType, c, wantReason)
		}
		return nil
	})
}

func updateDeploymentReady(t *testing.T, gwName string, readyReplicas int32) {
	t.Helper()
	ctx := context.Background()
	eventually(t, func() error {
		dep := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName)}
		if err := sharedClient.Get(ctx, key, dep); err != nil {
			return err
		}
		dep.Status.Replicas = readyReplicas
		dep.Status.ReadyReplicas = readyReplicas
		dep.Status.AvailableReplicas = readyReplicas
		return sharedClient.Status().Update(ctx, dep)
	})
}

type proxySubprocess struct {
	cmd         *exec.Cmd
	listenAddr  string
	probeAddr   string
	metricsAddr string
	output      bytes.Buffer
	mu          sync.Mutex
	done        chan error
}

func startProxySubprocess(t *testing.T, pfs *projectedGatewayFS, extraArgs ...string) *proxySubprocess {
	t.Helper()
	listenAddr, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve subprocess listen addr: %v", err)
	}
	probeAddr, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve subprocess probe addr: %v", err)
	}
	metricsAddr, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve subprocess metrics addr: %v", err)
	}

	args := make([]string, 0, 16+len(extraArgs))
	args = append(args,
		"--listen-addr", listenAddr,
		"--probe-addr", probeAddr,
		"--metrics-addr", metricsAddr,
		"--config-dir", pfs.configDir,
		"--host-key-dir", pfs.hostKeyDir,
		"--identity-key", pfs.identityKeyPath(),
		"--shutdown-drain-timeout", "5s",
		"--log-level", "info",
	)
	args = append(args, extraArgs...)

	ps := &proxySubprocess{
		cmd:         exec.Command(sharedProxyBin, args...),
		listenAddr:  listenAddr,
		probeAddr:   probeAddr,
		metricsAddr: metricsAddr,
		done:        make(chan error, 1),
	}
	ps.cmd.Stdout = &lockedWriter{mu: &ps.mu, buf: &ps.output}
	ps.cmd.Stderr = &lockedWriter{mu: &ps.mu, buf: &ps.output}

	if err := ps.cmd.Start(); err != nil {
		t.Fatalf("start sshgw-proxy subprocess: %v", err)
	}
	go func() {
		ps.done <- ps.cmd.Wait()
	}()
	t.Cleanup(func() {
		ps.forceKill()
	})

	eventually(t, func() error {
		select {
		case waitErr := <-ps.done:
			ps.done <- waitErr
			return fmt.Errorf("subprocess exited early (%v): %s", waitErr, ps.logs())
		default:
		}
		code, _, getErr := httpGetBody("http://" + probeAddr + "/readyz")
		if getErr != nil || code != http.StatusOK {
			return fmt.Errorf("subprocess /readyz code=%d err=%v", code, getErr)
		}
		return nil
	})
	return ps
}

func (p *proxySubprocess) logs() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.output.String()
}

func (p *proxySubprocess) signalAndWait(sig syscall.Signal, timeout time.Duration) error {
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	if err := p.cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case err := <-p.done:
		return err
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		<-p.done
		return fmt.Errorf("process did not exit within %s after %s", timeout, sig)
	}
}

func (p *proxySubprocess) forceKill() {
	if p.cmd == nil || p.cmd.Process == nil {
		return
	}
	select {
	case err := <-p.done:
		p.done <- err
		return
	default:
	}
	_ = p.cmd.Process.Kill()
	select {
	case err := <-p.done:
		p.done <- err
	case <-time.After(5 * time.Second):
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
