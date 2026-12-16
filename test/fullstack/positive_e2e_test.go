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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/internal/proxy"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func createStandardGateway(t *testing.T, gwName string, mutate func(*v1.SSHGateway)) *v1.SSHGateway {
	t.Helper()
	ensureGatewayClass(t, fsClassName)
	ctx := context.Background()
	replicas := int32(1)
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS,
			Name:      gwName,
		},
		Spec: v1.SSHGatewaySpec{
			GatewayClassName: fsClassName,
			Replicas:         &replicas,
			ServiceType:      corev1.ServiceTypeClusterIP,
			ExternalHost:     "ssh.fullstack.local:2222",
			Listeners: []v1.SSHListener{{
				Name: fsSSHPortName,
				Port: 2222,
				AllowedRoutes: &v1.AllowedRoutes{
					Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll},
				},
			}},
		},
	}
	if mutate != nil {
		mutate(gw)
	}
	if err := sharedClient.Create(ctx, gw); err != nil {
		t.Fatalf("create SSHGateway %s: %v", gwName, err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), gw))
	})
	return waitGatewayReadyConditions(t, gwName)
}

func assertGatewayHardening(t *testing.T, gwName string) {
	t.Helper()
	ctx := context.Background()
	dep := &appsv1.Deployment{}
	if err := sharedClient.Get(ctx, types.NamespacedName{
		Namespace: fsGatewayNS,
		Name:      naming.SSHGatewayName(gwName),
	}, dep); err != nil {
		t.Fatalf("get gateway Deployment: %v", err)
	}
	podSpec := dep.Spec.Template.Spec
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		t.Fatalf("AutomountServiceAccountToken must be false")
	}
	if podSpec.EnableServiceLinks == nil || *podSpec.EnableServiceLinks {
		t.Fatalf("EnableServiceLinks must be false")
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.RunAsUser == nil ||
		*podSpec.SecurityContext.RunAsUser != 65532 || *podSpec.SecurityContext.RunAsGroup != 65532 {
		t.Fatalf("Pod SecurityContext UID/GID must be 65532, got %+v", podSpec.SecurityContext)
	}
	c := podSpec.Containers[0]
	if len(c.Env) != 0 {
		t.Fatalf("gateway proxy container Env must be empty, got %+v", c.Env)
	}
	if c.SecurityContext == nil || c.SecurityContext.ReadOnlyRootFilesystem == nil ||
		!*c.SecurityContext.ReadOnlyRootFilesystem || c.SecurityContext.AllowPrivilegeEscalation == nil ||
		*c.SecurityContext.AllowPrivilegeEscalation {
		t.Fatalf("container SecurityContext not hardened: %+v", c.SecurityContext)
	}
	if c.SecurityContext.Capabilities == nil || !slices.Contains(c.SecurityContext.Capabilities.Drop, "ALL") {
		t.Fatalf("container must drop ALL capabilities: %+v", c.SecurityContext.Capabilities)
	}
}

func TestFullStack_CoreLifecycleAndSSHRouting(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("core")
	tenantNS := uniqueName("tenant")
	createNamespace(t, tenantNS)

	maxAuditSize := resource.MustParse("1Mi")
	gw := createStandardGateway(t, gwName, func(g *v1.SSHGateway) {
		replicas := int32(2)
		g.Spec.Replicas = &replicas
		g.Spec.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true, Port: 9000}
		g.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
		g.Spec.Audit = &v1.SSHGatewayAuditSpec{
			Enabled:        true,
			Format:         v1.SSHScreenRecordingFormatAsciicast,
			EmptyDir:       true,
			MaxSessionSize: &maxAuditSize,
		}
	})
	updateDeploymentReady(t, gwName, 2)
	assertGatewayHardening(t, gwName)
	assertCoreGatewayObjects(t, ctx, gwName)

	// Start real mock sshd backend trusting ConfigMap/sshgw-trusted-keys.
	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	svcAddr := createBackendService(t, tenantNS, "app-sshd")
	sharedHarness.setDNAT(svcAddr, backend.address())
	t.Cleanup(func() { sharedHarness.setDNAT(svcAddr, "") })

	// Create labeled ConfigMap for authorizedKeysFrom + inline key.
	inlineKey := genEd25519Key(t)
	cmKey := genEd25519Key(t)
	keysCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: tenantNS,
			Name:      "alice-keys",
			Labels:    map[string]string{naming.LabelAuthorizedKeys: fsTrueVal},
		},
		Data: map[string]string{"authorized_keys": cmKey.pubLine + "\n"},
	}
	if err := sharedClient.Create(ctx, keysCM); err != nil {
		t.Fatalf("create keys ConfigMap: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), keysCM)) })

	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "app-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "alice"}, {Username: "alice-alt"}},
				AuthorizedKeys: []string{inlineKey.pubLine},
				AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{
					ConfigMapRef: &v1.SSHObjectKeySelector{Name: "alice-keys"},
				}},
				BackendRefs: []v1.SSHBackendRef{{
					Name:     "app-sshd",
					Port:     22,
					Username: fsBackendUser,
					HostKey:  backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route); err != nil {
		t.Fatalf("create SSHRoute: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), route)) })

	accepted := waitRouteAccepted(t, tenantNS, "app-route")
	if wantEP := "ssh://alice@ssh.fullstack.local:2222"; accepted.Status.Endpoint != wantEP {
		t.Fatalf("route Status.Endpoint = %q, want %q", accepted.Status.Endpoint, wantEP)
	}
	waitGatewayShardUsers(t, gwName, "alice", "alice-alt")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.syncAll(t)

	srv, probeAddr, metricsAddr := startInProcessProxy(t, pfs, func(cfg *proxy.ServerConfig) {
		cfg.Audit = proxy.AuditConfig{
			Enabled:          true,
			Dir:              pfs.auditDir,
			Format:           proxy.AuditFormatAsciicast,
			GatewaySubdir:    gwName,
			UsernameAsSubdir: true,
			MaxSessionBytes:  1 << 20,
		}
	})
	gwHostPub := getGatewayHostPublicKey(t, gwName)
	if fp := sshgateway.FingerprintSHA256(gwHostPub); fp != gw.Status.HostKeyFingerprint {
		t.Fatalf("hostKey fingerprint mismatch: status=%q secret=%q", gw.Status.HostKeyFingerprint, fp)
	}

	// Verify /healthz, /readyz, /metrics endpoints.
	if code, _, err := httpGetBody("http://" + probeAddr + "/healthz"); err != nil || code != http.StatusOK {
		t.Fatalf("/healthz code=%d err=%v", code, err)
	}
	if code, body, err := httpGetBody("http://" + metricsAddr + "/metrics"); err != nil || code != http.StatusOK ||
		!strings.Contains(body, "sshgw_proxy_config_ready 1") {
		t.Fatalf("/metrics invalid: code=%d err=%v", code, err)
	}

	assertExecAndInteractiveShell(t, srv.Addr(), inlineKey.signer, cmKey.signer, gwHostPub)
	assertGracefulDrainInFlightSession(t, gwName, inlineKey.signer, gwHostPub)
	assertAsciicastAuditFile(t, pfs.auditDir, gwName, "alice")
}

func assertCoreGatewayObjects(t *testing.T, ctx context.Context, gwName string) {
	t.Helper()
	for _, check := range []struct {
		name string
		obj  client.Object
	}{
		{"ssh Service", &corev1.Service{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
		{"metrics Service", &corev1.Service{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayMetricsServiceName(gwName),
		}}},
		{"PDB", &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
		{"NetworkPolicy", &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
		{"trusted-keys ConfigMap", &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHIdentityTrustedKeysConfigMapName,
		}}},
	} {
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(check.obj), check.obj); err != nil {
			t.Fatalf("expected %s to exist: %v", check.name, err)
		}
	}
}

func assertExecAndInteractiveShell(
	t *testing.T,
	proxyAddr string,
	inlineSigner, cmSigner ssh.Signer,
	gwHostPub ssh.PublicKey,
) {
	t.Helper()
	stdout, stderr, err := execSSH(t, proxyAddr, "alice", inlineSigner, gwHostPub, "hello")
	if err != nil {
		t.Fatalf("execSSH inline key: %v", err)
	}
	if stdout != "ok:hello\n" || stderr != "err:hello\n" {
		t.Fatalf("exec outputs = (%q, %q), want (ok:hello\\n, err:hello\\n)", stdout, stderr)
	}

	_, stderr2, err2 := execSSH(t, proxyAddr, "alice-alt", cmSigner, gwHostPub, "exit 7")
	var exitErr *ssh.ExitError
	if !errors.As(err2, &exitErr) || exitErr.ExitStatus() != 7 {
		t.Fatalf("execSSH exit 7 err = %v, want ExitStatus 7", err2)
	}
	if !strings.Contains(stderr2, "exiting:7") {
		t.Fatalf("execSSH exit 7 stderr = %q", stderr2)
	}

	// Interactive PTY shell + window-change + verify upstream hostkeys-00@openssh.com is dropped.
	var leakedHostKeys atomic.Bool
	rawConn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	cConn, cChans, cReqs, err := ssh.NewClientConn(rawConn, proxyAddr, &ssh.ClientConfig{
		User:              "alice",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(inlineSigner)},
		HostKeyAlgorithms: []string{gwHostPub.Type()},
		HostKeyCallback:   ssh.FixedHostKey(gwHostPub),
		Timeout:           5 * time.Second,
	})
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	watchedReqs := make(chan *ssh.Request, 16)
	go func() {
		defer close(watchedReqs)
		for req := range cReqs {
			if req.Type == "hostkeys-00@openssh.com" || req.Type == "hostkeys-prove-00@openssh.com" {
				leakedHostKeys.Store(true)
			}
			watchedReqs <- req
		}
	}()
	cli := ssh.NewClient(cConn, cChans, watchedReqs)
	defer func() { _ = cli.Close() }()

	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var shellOut bytes.Buffer
	sess.Stdout = &shellOut
	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if err := sess.WindowChange(40, 120); err != nil {
		t.Fatalf("WindowChange: %v", err)
	}
	_, _ = io.WriteString(stdinPipe, "ping-shell\n")
	if err := sess.Wait(); err != nil {
		t.Fatalf("shell Wait: %v", err)
	}
	_ = sess.Close()
	if !strings.Contains(shellOut.String(), "SHELL_READY") ||
		!strings.Contains(shellOut.String(), "ECHO:ping-shell") {
		t.Fatalf("unexpected shell output: %q", shellOut.String())
	}
	if leakedHostKeys.Load() {
		t.Fatal("upstream hostkeys-00@openssh.com was leaked to downstream client")
	}
}

func assertGracefulDrainInFlightSession(
	t *testing.T,
	gwName string,
	inlineSigner ssh.Signer,
	gwHostPub ssh.PublicKey,
) {
	t.Helper()
	drainPFS := newProjectedGatewayFS(t, gwName)
	drainPFS.syncAll(t)
	drainProbe, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve drain probe addr: %v", err)
	}
	drainSrv, err := proxy.NewServer(proxy.ServerConfig{
		ListenAddr:            fsLoopbackIP + ":0",
		ProbeAddr:             drainProbe,
		ConfigDir:             drainPFS.configDir,
		HostKeyDir:            drainPFS.hostKeyDir,
		IdentityKeyPath:       drainPFS.identityKeyPath(),
		LoginGraceTime:        5 * time.Second,
		UpstreamDialTimeout:   2 * time.Second,
		ShutdownDrainTimeout:  5 * time.Second,
		AllowLoopbackUpstream: true,
		UpstreamDialContext:   sharedHarness.dialUpstreamDNAT,
	})
	if err != nil {
		t.Fatalf("NewServer(drain): %v", err)
	}
	drainCtx, drainCancel := context.WithCancel(context.Background())
	drainRunDone := make(chan error, 1)
	go func() { drainRunDone <- drainSrv.Run(drainCtx) }()
	eventually(t, func() error {
		code, _, gErr := httpGetBody("http://" + drainProbe + "/readyz")
		if gErr != nil || code != http.StatusOK {
			return fmt.Errorf("drain /readyz code=%d err=%v", code, gErr)
		}
		return nil
	})
	drainCli, err := dialSSHClient(t, drainSrv.Addr(), "alice", inlineSigner, gwHostPub)
	if err != nil {
		drainCancel()
		t.Fatalf("dial drain client: %v", err)
	}
	drainSess, err := drainCli.NewSession()
	if err != nil {
		_ = drainCli.Close()
		drainCancel()
		t.Fatalf("drain NewSession: %v", err)
	}
	var drainOut bytes.Buffer
	drainSess.Stdout = &drainOut
	drainSessDone := make(chan error, 1)
	go func() {
		drainSessDone <- drainSess.Run("sleep 600ms")
	}()
	time.Sleep(150 * time.Millisecond)
	drainCancel()
	eventually(t, func() error {
		code, _, gErr := httpGetBody("http://" + drainProbe + "/readyz")
		if gErr == nil && code != http.StatusServiceUnavailable {
			return fmt.Errorf("expected /readyz 503 during drain, got %d", code)
		}
		return nil
	})
	if sErr := <-drainSessDone; sErr != nil {
		t.Fatalf("in-flight session failed during graceful drain: %v", sErr)
	}
	_ = drainSess.Close()
	_ = drainCli.Close()
	if !strings.Contains(drainOut.String(), "AWAKE") {
		t.Fatalf("in-flight session did not finish cleanly during drain: %q", drainOut.String())
	}
	select {
	case runErr := <-drainRunDone:
		if runErr != nil {
			t.Fatalf("drainSrv.Run returned error: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("drainSrv did not exit after active session finished")
	}
}

func assertAsciicastAuditFile(t *testing.T, auditDir, gwName, user string) {
	t.Helper()
	castFiles, err := filepath.Glob(filepath.Join(auditDir, gwName, user, "*.cast"))
	if err != nil || len(castFiles) == 0 {
		t.Fatalf("expected asciicast .cast files under %s/%s/%s, got %v err=%v",
			auditDir, gwName, user, castFiles, err)
	}
	castBytes, err := os.ReadFile(castFiles[0])
	if err != nil {
		t.Fatalf("read cast file: %v", err)
	}
	firstLine, _, _ := strings.Cut(string(castBytes), "\n")
	var hdr map[string]any
	if err := json.Unmarshal([]byte(firstLine), &hdr); err != nil || hdr["version"] != float64(2) {
		t.Fatalf("invalid asciicast v2 header %q: err=%v", firstLine, err)
	}
}

func TestFullStack_CrossNamespaceGrantAndThreeLayerCIDR(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("acl")
	srcNS := uniqueName("src")
	dstNS := uniqueName("dst")
	createNamespace(t, srcNS)
	createNamespace(t, dstNS)
	createStandardGateway(t, gwName, nil)

	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	svcAddr := createBackendService(t, dstNS, "shared-sshd")
	sharedHarness.setDNAT(svcAddr, backend.address())
	t.Cleanup(func() { sharedHarness.setDNAT(svcAddr, "") })

	clientKey := genEd25519Key(t)
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: srcNS, Name: "xns-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "xns-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name:      "shared-sshd",
					Namespace: &dstNS,
					Port:      22,
					Username:  fsBackendUser,
					HostKey:   backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route); err != nil {
		t.Fatalf("create cross-ns SSHRoute: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), route)) })

	// 1. Without SSHReferenceGrant -> RefNotPermitted.
	waitRouteConditionReason(t, srcNS, "xns-route", v1.SSHConditionResolvedRefs, v1.SSHReasonRefNotPermitted)

	// 2. Grant with wrong username -> still RefNotPermitted.
	grant := &v1.SSHReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: dstNS, Name: "allow-src"},
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{
				Group:     v1.GroupVersion.Group,
				Kind:      "SSHRoute",
				Namespace: srcNS,
			}},
			To: []v1.SSHReferenceGrantTo{{
				Group:     "",
				Kind:      "Service",
				Name:      new("shared-sshd"),
				Usernames: []string{"other-user"},
				Ports:     []int32{22},
			}},
		},
	}
	if err := sharedClient.Create(ctx, grant); err != nil {
		t.Fatalf("create restrictive SSHReferenceGrant: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), grant)) })
	waitRouteConditionReason(t, srcNS, "xns-route", v1.SSHConditionResolvedRefs, v1.SSHReasonRefNotPermitted)

	// 3. Update grant to permit backend user -> ResolvedRefs=True.
	eventually(t, func() error {
		cur := &v1.SSHReferenceGrant{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(grant), cur); err != nil {
			return err
		}
		cur.Spec.To[0].Usernames = []string{fsBackendUser}
		return sharedClient.Update(ctx, cur)
	})
	waitRouteAccepted(t, srcNS, "xns-route")
	waitGatewayShardUsers(t, gwName, "xns-user")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.syncAll(t)
	srv, _, metricsAddr := startInProcessProxy(t, pfs, nil)
	gwHostPub := getGatewayHostPublicKey(t, gwName)

	// Verify cross-namespace SSH login succeeds.
	if out, _, err := execSSH(t, srv.Addr(), "xns-user", clientKey.signer, gwHostPub, "xns"); err != nil ||
		out != "ok:xns\n" {
		t.Fatalf("cross-ns execSSH = (%q, %v), want ok:xns\\n", out, err)
	}

	// 4. Layer 2: SSHAccessPolicy AllowList blocking loopback -> policy_denied.
	pol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: dstNS, Name: "dst-policy"},
		Spec: v1.SSHAccessPolicySpec{
			Mode: v1.SSHAccessPolicyModeAllowList,
			AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{
				CIDR: "198.51.100.0/24",
			}},
		},
	}
	if err := sharedClient.Create(ctx, pol); err != nil {
		t.Fatalf("create SSHAccessPolicy: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), pol)) })

	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		_, _, err := execSSH(t, srv.Addr(), "xns-user", clientKey.signer, gwHostPub, "blocked")
		if err == nil {
			return errors.New("expected policy_denied, got success")
		}
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if !strings.Contains(body, `sshgw_proxy_auth_total{result="policy_denied"} `) ||
			strings.Contains(body, `sshgw_proxy_auth_total{result="policy_denied"} 0`) {
			return errors.New("waiting for policy_denied metric increment")
		}
		return nil
	})

	// 5. Add temporary 127.0.0.1/32 entry with short expiresAt -> allowed, then auto-denied after expiry.
	exp := metav1.NewTime(time.Now().Add(3 * time.Second).Truncate(time.Second))
	eventually(t, func() error {
		cur := &v1.SSHAccessPolicy{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(pol), cur); err != nil {
			return err
		}
		cur.Spec.AllowedCIDRs = []v1.SSHAccessPolicyCIDR{{CIDR: fsLoopbackCIDR, ExpiresAt: &exp}}
		return sharedClient.Update(ctx, cur)
	})
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		out, _, err := execSSH(t, srv.Addr(), "xns-user", clientKey.signer, gwHostPub, "temp-allow")
		if err != nil || out != "ok:temp-allow\n" {
			return fmt.Errorf("temp allow not yet active: out=%q err=%v", out, err)
		}
		return nil
	})
	// After expiresAt elapses, empty AllowList MUST fail closed!
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		if _, _, err := execSSH(t, srv.Addr(), "xns-user", clientKey.signer, gwHostPub, "expired"); err == nil {
			return errors.New("temporary AllowList CIDR still accepted after expiry")
		}
		return nil
	})

	// 6. Layer 3 (route deniedCIDRs) & Layer 1 (gateway deniedCIDRs).
	_ = sharedClient.Delete(ctx, pol)
	eventually(t, func() error {
		cur := &v1.SSHRoute{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(route), cur); err != nil {
			return err
		}
		cur.Spec.Rules[0].DeniedCIDRs = []string{fsLoopbackCIDR}
		return sharedClient.Update(ctx, cur)
	})
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		if _, _, err := execSSH(t, srv.Addr(), "xns-user", clientKey.signer, gwHostPub, "route-deny"); err == nil {
			return errors.New("route deniedCIDRs not enforced yet")
		}
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, `sshgw_proxy_auth_total{result="route_cidr_denied"} 0`) {
			return errors.New("waiting for route_cidr_denied metric")
		}
		return nil
	})

	eventually(t, func() error {
		cur := &v1.SSHGateway{}
		if err := sharedClient.Get(ctx, types.NamespacedName{Namespace: fsGatewayNS, Name: gwName}, cur); err != nil {
			return err
		}
		cur.Spec.DeniedCIDRs = []string{fsLoopbackCIDR}
		return sharedClient.Update(ctx, cur)
	})
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		if _, _, err := execSSH(t, srv.Addr(), "xns-user", clientKey.signer, gwHostPub, "gw-deny"); err == nil {
			return errors.New("gateway deniedCIDRs not enforced yet")
		}
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, `sshgw_proxy_connections_total{result="gateway_cidr_denied"} 0`) {
			return errors.New("waiting for gateway_cidr_denied metric")
		}
		return nil
	})
}

func TestFullStack_AutoWakeEndToEndAndTokenRotation(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("wake")
	tenantNS := uniqueName("wakens")
	createNamespace(t, tenantNS)

	// Create auto-wake token Secret (unlabeled Opaque, matching production contract).
	tokSecName := uniqueName("wake-tok")
	tokSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: tokSecName},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{fsTokenKey: []byte("wake-tok-v1")},
	}
	if err := sharedClient.Create(ctx, tokSec); err != nil {
		t.Fatalf("create wake token secret: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), tokSec)) })

	// Create backend, capture its port, then STOP it to simulate suspended devbox.
	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	backendAddr := backend.address()
	backend.stop()

	var wakeCalls atomic.Int32
	var lastAuth atomic.Value
	wakeEntered := make(chan struct{})
	releaseWake := make(chan struct{})
	var firstOnce sync.Once
	var expectedWakePath = "/wake/" + tenantNS + "/mybox"

	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != expectedWakePath {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		n := wakeCalls.Add(1)
		lastAuth.Store(r.Header.Get("Authorization"))
		if n == 1 {
			firstOnce.Do(func() { close(wakeEntered) })
			<-releaseWake
		}
		if err := backend.startAt(backendAddr); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	// Use a valid cluster-DNS URL on the SSHGateway CR (to satisfy SSRF host checks),
	// and point the in-process proxy directly at wakeSrv.URL.
	wakeTimeout := metav1.Duration{Duration: 30 * time.Second}
	createStandardGateway(t, gwName, func(g *v1.SSHGateway) {
		g.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
		g.Spec.AutoWake = &v1.SSHGatewayAutoWakeSpec{
			Enabled:             true,
			URL:                 "http://devbox-wake.devbox-system.svc:8082",
			AuthTokenSecretName: tokSecName,
			Timeout:             &wakeTimeout,
		}
	})
	assertGatewayHardening(t, gwName)
	syncTrustedKeysFromConfigMap(t, backend)

	// Verify Deployment uses --auto-wake-token-file (zero Env!) and NetworkPolicy permits devbox-system:8082.
	dep := &appsv1.Deployment{}
	if err := sharedClient.Get(ctx, types.NamespacedName{
		Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
	}, dep); err != nil {
		t.Fatalf("get gateway Deployment: %v", err)
	}
	if !slices.Contains(dep.Spec.Template.Spec.Containers[0].Args, "--auto-wake-token-file") {
		t.Fatalf("proxy args missing --auto-wake-token-file: %v", dep.Spec.Template.Spec.Containers[0].Args)
	}

	svcAddr := createBackendService(t, tenantNS, "mybox")
	sharedHarness.setDNAT(svcAddr, backendAddr)
	t.Cleanup(func() { sharedHarness.setDNAT(svcAddr, "") })

	clientKey := genEd25519Key(t)
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   tenantNS,
			Name:        "mybox-route",
			Annotations: map[string]string{naming.AnnotationAutoWake: fsTrueVal},
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "wake-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name:     "mybox",
					Port:     22,
					Username: fsBackendUser,
					HostKey:  backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route); err != nil {
		t.Fatalf("create auto-wake SSHRoute: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), route)) })
	waitRouteAccepted(t, tenantNS, "mybox-route")
	waitGatewayShardUsers(t, gwName, "wake-user")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.autoWakeSecret = tokSecName
	pfs.syncAll(t)

	srv, _, _ := startInProcessProxy(t, pfs, func(cfg *proxy.ServerConfig) {
		cfg.UpstreamDialTimeout = 400 * time.Millisecond
		cfg.AutoWakeURL = wakeSrv.URL
		cfg.AutoWakeTokenFile = pfs.autoWakeTokenPath()
		cfg.AutoWakeTimeout = 10 * time.Second
	})
	gwHostPub := getGatewayHostPublicKey(t, gwName)

	// Launch 2 concurrent SSH sessions against the stopped backend:
	// - Session 1 (interactive PTY) verifies stderr status messages + keepalive@openssh.com during wake
	// - Session 2 (exec) coalesces via singleflight into the SAME single HTTP wake request!
	cli1, err := dialSSHClient(t, srv.Addr(), "wake-user", clientKey.signer, gwHostPub)
	if err != nil {
		t.Fatalf("dial cli1: %v", err)
	}
	defer func() { _ = cli1.Close() }()

	cli2, err := dialSSHClient(t, srv.Addr(), "wake-user", clientKey.signer, gwHostPub)
	if err != nil {
		t.Fatalf("dial cli2: %v", err)
	}
	defer func() { _ = cli2.Close() }()

	var stderr1, stdout1, stdout2 bytes.Buffer
	errCh1 := make(chan error, 1)
	errCh2 := make(chan error, 1)

	go func() {
		sess, sErr := cli1.NewSession()
		if sErr != nil {
			errCh1 <- sErr
			return
		}
		defer func() { _ = sess.Close() }()
		sess.Stdout = &stdout1
		sess.Stderr = &stderr1
		if pErr := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); pErr != nil {
			errCh1 <- pErr
			return
		}
		stdinP, pErr := sess.StdinPipe()
		if pErr != nil {
			errCh1 <- pErr
			return
		}
		if shErr := sess.Shell(); shErr != nil {
			errCh1 <- shErr
			return
		}
		_, _ = io.WriteString(stdinP, "woken\n")
		errCh1 <- sess.Wait()
	}()

	<-wakeEntered

	// Start second concurrent client while wake #1 is still in flight.
	go func() {
		sess, sErr := cli2.NewSession()
		if sErr != nil {
			errCh2 <- sErr
			return
		}
		defer func() { _ = sess.Close() }()
		sess.Stdout = &stdout2
		errCh2 <- sess.Run("coalesced")
	}()

	// Verify keepalive@openssh.com succeeds immediately while wake is in flight.
	if _, _, kErr := cli1.SendRequest("keepalive@openssh.com", true, nil); kErr != nil {
		t.Fatalf("keepalive@openssh.com during wake failed: %v", kErr)
	}
	time.Sleep(150 * time.Millisecond)
	close(releaseWake)

	if err := <-errCh1; err != nil {
		t.Fatalf("interactive wake session failed: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("coalesced exec wake session failed: %v", err)
	}
	if wakeCalls.Load() != 1 {
		t.Fatalf("singleflight wake HTTP calls = %d, want 1", wakeCalls.Load())
	}
	if lastAuth.Load() != "Bearer wake-tok-v1" {
		t.Fatalf("wake Authorization = %v, want Bearer wake-tok-v1", lastAuth.Load())
	}
	if !strings.Contains(stderr1.String(), "[devbox] Instance "+tenantNS+"/mybox is stopped, waking up...\r\n") ||
		!strings.Contains(stderr1.String(), "[devbox] Instance is ready, connecting...\r\n") {
		t.Fatalf("unexpected interactive wake stderr: %q", stderr1.String())
	}
	if stdout2.String() != "ok:coalesced\n" {
		t.Fatalf("coalesced exec stdout = %q, want ok:coalesced\\n", stdout2.String())
	}

	// Rotate auto-wake token Secret on disk without restarting proxy and verify next wake uses v2!
	eventually(t, func() error {
		cur := &corev1.Secret{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(tokSec), cur); err != nil {
			return err
		}
		cur.Data[fsTokenKey] = []byte("wake-tok-v2")
		return sharedClient.Update(ctx, cur)
	})
	pfs.syncAll(t)
	backend.stop()

	out, _, err := execSSH(t, srv.Addr(), "wake-user", clientKey.signer, gwHostPub, "after-rot")
	if err != nil || out != "ok:after-rot\n" {
		t.Fatalf("wake after token rotation = (%q, %v)", out, err)
	}
	if lastAuth.Load() != "Bearer wake-tok-v2" {
		t.Fatalf("wake Authorization after rotation = %v, want Bearer wake-tok-v2", lastAuth.Load())
	}
}

func TestFullStack_KeyRotationAndHyperscaleSnapshot(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("rot")
	tenantNS := uniqueName("rotns")
	createNamespace(t, tenantNS)

	// Create labeled ECDSA extraHostKey Secret.
	extraECDSA := genECDSAKey(t)
	extraSecName := uniqueName("extra-hk")
	extraSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS,
			Name:      extraSecName,
			Labels:    map[string]string{naming.LabelHostKey: fsTrueVal},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"ssh_host_ecdsa_key": extraECDSA.privPEM},
	}
	if err := sharedClient.Create(ctx, extraSec); err != nil {
		t.Fatalf("create extra hostkey secret: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), extraSec)) })

	createStandardGateway(t, gwName, func(g *v1.SSHGateway) {
		g.Spec.ScaleProfile = v1.SSHScaleProfileHyperscale
		g.Spec.ExtraHostKeySecretName = extraSecName
	})

	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	svcAddr := createBackendService(t, tenantNS, "rot-sshd")
	sharedHarness.setDNAT(svcAddr, backend.address())
	t.Cleanup(func() { sharedHarness.setDNAT(svcAddr, "") })

	clientKey := genEd25519Key(t)
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "rot-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "rot-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name:     "rot-sshd",
					Port:     22,
					Username: fsBackendUser,
					HostKey:  backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route); err != nil {
		t.Fatalf("create rot SSHRoute: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), route)) })
	waitRouteAccepted(t, tenantNS, "rot-route")
	waitGatewayShardUsers(t, gwName, "rot-user")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.extraHostKey = extraSecName
	pfs.syncAll(t)

	// Start proxy in Hyperscale mode pulling Ed25519-signed snapshots from real SnapshotServer!
	snapSrv := sharedHarness.snapshotServer()
	snapManifestURL := fmt.Sprintf("http://%s/v1/gateways/%s/manifest", sharedHarness.snapAddr, gwName)
	srv, _, _ := startInProcessProxy(t, pfs, func(cfg *proxy.ServerConfig) {
		cfg.SnapshotURL = snapManifestURL
		cfg.SnapshotVerifyPubKey = snapSrv.PublicKeyBase64()
		cfg.SnapshotCacheDir = pfs.snapshotCache
		cfg.SnapshotAuthToken = "snap-token-v1"
		cfg.SnapshotPollInterval = 100 * time.Millisecond
	})

	// 1. Verify dual-algorithm hostkey (ECDSA extra host key) + Hyperscale snapshot routing.
	cliECDSA, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:              "rot-user",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(clientKey.signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoECDSA256},
		HostKeyCallback:   ssh.FixedHostKey(extraECDSA.pub),
		Timeout:           5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ECDSA dual hostkey dial over Hyperscale snapshot failed: %v", err)
	}
	_ = cliECDSA.Close()

	// 2. Verify 3-phase sshgw-identity rotation (prepare -> promote -> finalize) with zero proxy restart!
	gwHostPub := getGatewayHostPublicKey(t, gwName)
	idBefore := &corev1.Secret{}
	if err := sharedClient.Get(ctx, types.NamespacedName{
		Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
	}, idBefore); err != nil {
		t.Fatalf("get initial identity secret: %v", err)
	}
	origPub := string(idBefore.Data[sshgateway.SSHIdentityPublicKeyKey])

	annotateIdentity := func(action, wantPhase string) {
		t.Helper()
		eventually(t, func() error {
			cur := &corev1.Secret{}
			if err := sharedClient.Get(ctx, types.NamespacedName{
				Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
			}, cur); err != nil {
				return err
			}
			if cur.Annotations == nil {
				cur.Annotations = make(map[string]string)
			}
			cur.Annotations[naming.AnnotationRotateIdentity] = action
			return sharedClient.Update(ctx, cur)
		})
		eventually(t, func() error {
			cur := &corev1.Secret{}
			if err := sharedClient.Get(ctx, types.NamespacedName{
				Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
			}, cur); err != nil {
				return err
			}
			if cur.Annotations[naming.AnnotationRotateIdentity] != "" {
				return errors.New("rotate-identity annotation not yet cleared")
			}
			if cur.Annotations[naming.AnnotationIdentityRotationPhase] != wantPhase {
				return fmt.Errorf("phase = %q, want %q",
					cur.Annotations[naming.AnnotationIdentityRotationPhase], wantPhase)
			}
			return nil
		})
	}

	annotateIdentity("prepare", "prepared")
	syncTrustedKeysFromConfigMap(t, backend) // Backend now trusts both K1 and K2.
	if out, _, err := execSSH(t, srv.Addr(), "rot-user", clientKey.signer, gwHostPub, "prep"); err != nil ||
		out != "ok:prep\n" {
		t.Fatalf("SSH during prepare failed: out=%q err=%v", out, err)
	}

	// Premature promote before the 2m propagation window must be rejected safely (phase stays "prepared").
	annotateIdentity("promote", "prepared")

	// Backdate identity-prepared-at past the 2m propagation window, then promote -> finalize.
	eventually(t, func() error {
		cur := &corev1.Secret{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
		}, cur); err != nil {
			return err
		}
		if cur.Annotations == nil {
			cur.Annotations = make(map[string]string)
		}
		cur.Annotations[naming.AnnotationIdentityPreparedAt] = time.Now().Add(-3 * time.Minute).UTC().Format(time.RFC3339)
		return sharedClient.Update(ctx, cur)
	})
	annotateIdentity("promote", "promoted")
	pfs.syncAll(t) // Proxy hot-reloads K2 with zero restart.
	eventually(t, func() error {
		out, _, err := execSSH(t, srv.Addr(), "rot-user", clientKey.signer, gwHostPub, "prom")
		if err != nil || out != "ok:prom\n" {
			return fmt.Errorf("SSH after promote failed: out=%q err=%v", out, err)
		}
		return nil
	})

	annotateIdentity("finalize", "")
	syncTrustedKeysFromConfigMap(t, backend) // Backend drops K1, trusts only K2!
	idAfter := &corev1.Secret{}
	if err := sharedClient.Get(ctx, types.NamespacedName{
		Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
	}, idAfter); err != nil {
		t.Fatalf("get finalized identity secret: %v", err)
	}
	if string(idAfter.Data[sshgateway.SSHIdentityPublicKeyKey]) == origPub {
		t.Fatal("identity public key did not rotate after prepare->promote->finalize")
	}
	if out, _, err := execSSH(t, srv.Addr(), "rot-user", clientKey.signer, gwHostPub, "final"); err != nil ||
		out != "ok:final\n" {
		t.Fatalf("SSH after finalize (K2-only backend) failed: out=%q err=%v", out, err)
	}
}
