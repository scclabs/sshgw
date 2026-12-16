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
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/internal/proxy"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	fsSecBackendSvc = "sec-sshd"
	fsSecUserOK     = "sec-ok"
)

func assertAdmissionRejectsInvalidSpecs(t *testing.T, ctx context.Context) {
	t.Helper()
	assertReject := func(name string, obj client.Object) {
		t.Helper()
		err := sharedClient.Create(ctx, obj)
		if err == nil {
			_ = sharedClient.Delete(ctx, obj)
			t.Fatalf("%s: expected kube-apiserver CEL/OpenAPI rejection, got nil", name)
		}
		if !apierrors.IsInvalid(err) {
			t.Fatalf("%s: expected Invalid error, got %v", name, err)
		}
	}

	assertReject("autoWake enabled without url", &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: uniqueName("cel-aw")},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{Name: fsSSHPortName, Port: 2222}},
			AutoWake:  &v1.SSHGatewayAutoWakeSpec{Enabled: true},
		},
	})
	badTimeout := metav1.Duration{Duration: 400 * time.Second}
	assertReject("autoWake timeout > 300s", &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: uniqueName("cel-awt")},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{Name: fsSSHPortName, Port: 2222}},
			AutoWake: &v1.SSHGatewayAutoWakeSpec{
				Enabled: true,
				URL:     "http://wake.devbox.svc:8082",
				Timeout: &badTimeout,
			},
		},
	})
	assertReject("connectionLimits maxUnauth > maxConnections", &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: uniqueName("cel-cl")},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{Name: fsSSHPortName, Port: 2222}},
			ConnectionLimits: &v1.SSHGatewayConnectionLimitsSpec{
				MaxConnections:       100,
				MaxUnauthConnections: 200,
			},
		},
	})
	assertReject("audit enabled without storage", &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: uniqueName("cel-aud")},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{Name: fsSSHPortName, Port: 2222}},
			Audit:     &v1.SSHGatewayAuditSpec{Enabled: true},
		},
	})
}

func assertControllerRejectsInvalidGateways(t *testing.T, ctx context.Context, tenantNS string) {
	t.Helper()
	outGW := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: uniqueName("outgw")},
		Spec:       v1.SSHGatewaySpec{Listeners: []v1.SSHListener{{Name: fsSSHPortName, Port: 2222}}},
	}
	if err := sharedClient.Create(ctx, outGW); err != nil {
		t.Fatalf("create out-of-namespace gateway: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), outGW)) })
	eventually(t, func() error {
		got := &v1.SSHGateway{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(outGW), got); err != nil {
			return err
		}
		c := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
		if c == nil || c.Status != metav1.ConditionFalse || c.Reason != v1.SSHReasonNotGatewayNamespace {
			return fmt.Errorf("outGW Accepted = %+v, want NotGatewayNamespace", c)
		}
		return nil
	})

	ssrfGW := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: uniqueName("ssrfgw")},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{Name: fsSSHPortName, Port: 2222}},
			AutoWake:  &v1.SSHGatewayAutoWakeSpec{Enabled: true, URL: "http://169.254.169.254/latest"},
		},
	}
	if err := sharedClient.Create(ctx, ssrfGW); err != nil {
		t.Fatalf("create SSRF gateway: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), ssrfGW)) })
	eventually(t, func() error {
		got := &v1.SSHGateway{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(ssrfGW), got); err != nil {
			return err
		}
		c := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
		if c == nil || c.Status != metav1.ConditionFalse || c.Reason != v1.SSHReasonInvalid {
			return fmt.Errorf("ssrfGW Accepted = %+v, want Invalid", c)
		}
		return nil
	})
}

func TestFullStack_InvalidInputsAndSecurityRejections(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("sec")
	tenantNS := uniqueName("secns")
	createNamespace(t, tenantNS)

	assertAdmissionRejectsInvalidSpecs(t, ctx)
	assertControllerRejectsInvalidGateways(t, ctx, tenantNS)

	// 3. Valid gateway + route-level rejections (key options, PEM private key in hostKey, selectorless Service).
	createStandardGateway(t, gwName, nil)
	backendHost := genEd25519Key(t)
	wrongHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	svcAddr := createBackendService(t, tenantNS, fsSecBackendSvc)
	sharedHarness.setDNAT(svcAddr, backend.address())
	t.Cleanup(func() { sharedHarness.setDNAT(svcAddr, "") })

	selectorlessSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "no-sel-sshd"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 22}}},
	}
	if err := sharedClient.Create(ctx, selectorlessSvc); err != nil {
		t.Fatalf("create selectorless Service: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), selectorlessSvc)) })

	clientKey := genEd25519Key(t)
	wrongClientKey := genEd25519Key(t)

	badRoutes := []struct {
		name       string
		route      *v1.SSHRoute
		condType   string
		wantReason string
	}{
		{
			name:     "key-with-options",
			condType: v1.SSHConditionAccepted,
			route: &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "bad-opts"},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gwName}},
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: "badopts"}},
						AuthorizedKeys: []string{`command="id" ` + clientKey.pubLine},
						BackendRefs: []v1.SSHBackendRef{{
							Name: fsSecBackendSvc, Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
						}},
					}},
				},
			},
			wantReason: v1.SSHReasonInvalidAuthorizedKeys,
		},
		{
			name:     "private-pem-hostkey",
			condType: v1.SSHConditionResolvedRefs,
			route: &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "bad-pem"},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gwName}},
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: "badpem"}},
						AuthorizedKeys: []string{clientKey.pubLine},
						BackendRefs: []v1.SSHBackendRef{{
							Name: fsSecBackendSvc, Port: 22, Username: fsBackendUser, HostKey: string(backendHost.privPEM),
						}},
					}},
				},
			},
			wantReason: v1.SSHReasonHostKeyNotFound,
		},
		{
			name:     "selectorless-backend",
			condType: v1.SSHConditionResolvedRefs,
			route: &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "bad-nosel"},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gwName}},
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: "badnosel"}},
						AuthorizedKeys: []string{clientKey.pubLine},
						BackendRefs: []v1.SSHBackendRef{{
							Name: "no-sel-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
						}},
					}},
				},
			},
			wantReason: v1.SSHReasonBackendNotFound,
		},
	}
	for _, br := range badRoutes {
		if err := sharedClient.Create(ctx, br.route); err != nil {
			t.Fatalf("create %s: %v", br.name, err)
		}
		t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), br.route)) })
		waitRouteConditionReason(t, tenantNS, br.route.Name, br.condType, br.wantReason)
	}

	// 4. Data-plane rejections: password, SSH cert, wrong key, non-session channels, hostkey mismatch,
	// FailToBan, and audit maxSessionSize overflow fail-closed termination!
	goodRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "good-sec"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{
				{
					Matches:        []v1.SSHRouteMatch{{Username: fsSecUserOK}},
					AuthorizedKeys: []string{clientKey.pubLine},
					BackendRefs: []v1.SSHBackendRef{{
						Name: fsSecBackendSvc, Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
					}},
				},
				{
					Matches:        []v1.SSHRouteMatch{{Username: "sec-badhk"}},
					AuthorizedKeys: []string{clientKey.pubLine},
					BackendRefs: []v1.SSHBackendRef{{
						Name: fsSecBackendSvc, Port: 22, Username: fsBackendUser, HostKey: wrongHost.pubLine,
					}},
				},
			},
		},
	}
	if err := sharedClient.Create(ctx, goodRoute); err != nil {
		t.Fatalf("create good-sec route: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), goodRoute)) })
	waitRouteAccepted(t, tenantNS, "good-sec")
	waitGatewayShardUsers(t, gwName, fsSecUserOK, "sec-badhk")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.syncAll(t)
	srv, _, metricsAddr := startInProcessProxy(t, pfs, func(cfg *proxy.ServerConfig) {
		cfg.FailToBan = proxy.FailToBanConfig{
			Enabled:     true,
			MaxFailures: 6,
			BanDuration: time.Minute,
		}
		cfg.Audit = proxy.AuditConfig{
			Enabled:         true,
			Dir:             pfs.auditDir,
			Format:          proxy.AuditFormatTypescript,
			GatewaySubdir:   gwName,
			MaxSessionBytes: 2048,
		}
	})
	gwHostPub := getGatewayHostPublicKey(t, gwName)
	assertDataPlaneSecurityRejections(t, srv.Addr(), metricsAddr, clientKey, wrongClientKey, gwHostPub)
}

func assertDataPlaneSecurityRejections(
	t *testing.T,
	proxyAddr, metricsAddr string,
	clientKey, wrongClientKey keyMaterial,
	gwHostPub ssh.PublicKey,
) {
	t.Helper()
	if cli, err := ssh.Dial("tcp", proxyAddr, &ssh.ClientConfig{
		User:              fsSecUserOK,
		Auth:              []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyAlgorithms: []string{gwHostPub.Type()},
		HostKeyCallback:   ssh.FixedHostKey(gwHostPub),
		Timeout:           3 * time.Second,
	}); err == nil {
		_ = cli.Close()
		t.Fatal("password authentication unexpectedly succeeded")
	}

	cert := &ssh.Certificate{
		Key:             clientKey.pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{fsSecUserOK},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, wrongClientKey.signer); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, clientKey.signer)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}
	if cli, err := dialSSHClient(t, proxyAddr, fsSecUserOK, certSigner, gwHostPub); err == nil {
		_ = cli.Close()
		t.Fatal("SSH certificate auth unexpectedly succeeded")
	}

	cli, err := dialSSHClient(t, proxyAddr, fsSecUserOK, clientKey.signer, gwHostPub)
	if err != nil {
		t.Fatalf("valid dial before channel checks: %v", err)
	}
	for _, chType := range []string{"direct-tcpip", "x11", "auth-agent@openssh.com"} {
		if ch, _, oErr := cli.OpenChannel(chType, nil); oErr == nil {
			_ = ch.Close()
			t.Fatalf("channel type %q unexpectedly accepted", chType)
		}
	}
	if ok, _, rErr := cli.SendRequest("tcpip-forward", true, nil); rErr == nil && ok {
		t.Fatal("tcpip-forward global request unexpectedly accepted")
	}

	floodSess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession for audit overflow: %v", err)
	}
	_ = floodSess.Run("flood 16384")
	_ = floodSess.Close()
	_ = cli.Close()
	eventually(t, func() error {
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, "sshgw_proxy_audit_write_errors_total 0") {
			return errors.New("waiting for audit_write_errors_total > 0")
		}
		return nil
	})

	if _, _, err := execSSH(t, proxyAddr, "sec-badhk", clientKey.signer, gwHostPub, "hi"); err == nil {
		t.Fatal("backend hostkey mismatch unexpectedly succeeded")
	}
	eventually(t, func() error {
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, `sshgw_proxy_upstream_errors_total{reason="hostkey_mismatch"} 0`) {
			return errors.New("waiting for hostkey_mismatch metric")
		}
		return nil
	})

	for range 8 {
		c, dErr := dialSSHClient(t, proxyAddr, fsSecUserOK, wrongClientKey.signer, gwHostPub)
		if dErr == nil {
			_ = c.Close()
			t.Fatal("wrong key unexpectedly succeeded")
		}
	}
	eventually(t, func() error {
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, `sshgw_proxy_connections_total{result="failtoban_denied"} 0`) {
			return errors.New("waiting for failtoban_denied metric > 0")
		}
		return nil
	})
}

func TestFullStack_ConcurrentConflictsAndLiveRevocation(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("conf")
	nsA := uniqueName("confa")
	nsB := uniqueName("confb")
	createNamespace(t, nsA)
	createNamespace(t, nsB)
	createStandardGateway(t, gwName, nil)

	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	svcAddrA := createBackendService(t, nsA, "sshd-a")
	svcAddrB := createBackendService(t, nsB, "sshd-b")
	sharedHarness.setDNAT(svcAddrA, backend.address())
	sharedHarness.setDNAT(svcAddrB, backend.address())
	t.Cleanup(func() {
		sharedHarness.setDNAT(svcAddrA, "")
		sharedHarness.setDNAT(svcAddrB, "")
	})

	keyA := genEd25519Key(t)
	keyB := genEd25519Key(t)

	// Create winner first (no expiry), then attacker claiming same username with short expiresAt.
	routeA := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: nsA, Name: "winner"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "shared-login"}},
				AuthorizedKeys: []string{keyA.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "sshd-a", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, routeA); err != nil {
		t.Fatalf("create winner route: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), routeA)) })
	waitRouteAccepted(t, nsA, "winner")

	// Wait >=1s so creationTimestamp is strictly newer than winner.
	time.Sleep(1100 * time.Millisecond)
	earlyExp := metav1.NewTime(time.Now().Add(4 * time.Second).Truncate(time.Second))
	routeB := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: nsB, Name: "loser"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			ExpiresAt:  &earlyExp,
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "shared-login"}},
				AuthorizedKeys: []string{keyB.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "sshd-b", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, routeB); err != nil {
		t.Fatalf("create conflicting route: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), routeB)) })
	waitRouteConditionReason(t, nsB, "loser", v1.SSHConditionAccepted, v1.SSHReasonUsernameConflict)
	waitGatewayShardUsers(t, gwName, "shared-login")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.syncAll(t)
	srv, _, metricsAddr := startInProcessProxy(t, pfs, nil)
	gwHostPub := getGatewayHostPublicKey(t, gwName)

	// Open a long-running session as winner; verify loser's early expiresAt did NOT poison winner!
	if out, _, err := execSSH(t, srv.Addr(), "shared-login", keyA.signer, gwHostPub, "win"); err != nil ||
		out != "ok:win\n" {
		t.Fatalf("winner SSH failed: out=%q err=%v", out, err)
	}
	if _, _, err := execSSH(t, srv.Addr(), "shared-login", keyB.signer, gwHostPub, "lose"); err == nil {
		t.Fatal("conflicting loser key unexpectedly succeeded")
	}

	// Remove expiry on loser so it can be promoted cleanly, then delete winner -> loser promoted!
	eventually(t, func() error {
		cur := &v1.SSHRoute{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(routeB), cur); err != nil {
			return err
		}
		cur.Spec.ExpiresAt = nil
		return sharedClient.Update(ctx, cur)
	})
	if err := sharedClient.Delete(ctx, routeA); err != nil {
		t.Fatalf("delete winner: %v", err)
	}
	waitRouteAccepted(t, nsB, "loser")
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		out, _, err := execSSH(t, srv.Addr(), "shared-login", keyB.signer, gwHostPub, "promoted")
		if err != nil || out != "ok:promoted\n" {
			return fmt.Errorf("promoted routeB SSH not yet active: out=%q err=%v", out, err)
		}
		return nil
	})

	// Live revocation: keep an active SSH session open on loser, then set short spec.expiresAt!
	liveCli, err := dialSSHClient(t, srv.Addr(), "shared-login", keyB.signer, gwHostPub)
	if err != nil {
		t.Fatalf("dial live session: %v", err)
	}
	defer func() { _ = liveCli.Close() }()
	liveSess, err := liveCli.NewSession()
	if err != nil {
		t.Fatalf("NewSession live: %v", err)
	}
	sessDone := make(chan error, 1)
	go func() {
		sessDone <- liveSess.Run("sleep 15s")
	}()
	time.Sleep(150 * time.Millisecond)

	shortExp := metav1.NewTime(time.Now().Add(2 * time.Second).Truncate(time.Second))
	eventually(t, func() error {
		cur := &v1.SSHRoute{}
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(routeB), cur); err != nil {
			return err
		}
		cur.Spec.ExpiresAt = &shortExp
		return sharedClient.Update(ctx, cur)
	})
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		select {
		case <-sessDone:
			return nil
		default:
			return errors.New("waiting for active session to be revoked on route expiry")
		}
	})
	_ = liveSess.Close()

	waitRouteConditionReason(t, nsB, "loser", v1.SSHConditionAccepted, v1.SSHReasonExpired)
	eventually(t, func() error {
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, "sshgw_proxy_revoked_sessions_total 0") {
			return errors.New("waiting for revoked_sessions_total > 0")
		}
		return nil
	})
}

func TestFullStack_DependencyTimeoutsAndClientDisconnects(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("tout")
	tenantNS := uniqueName("toutns")
	createNamespace(t, tenantNS)
	createStandardGateway(t, gwName, nil)

	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	// Closed local port for fast TCP connection refused (unreachable backend / wake trigger).
	closedAddr, err := reserveLocalAddr()
	if err != nil {
		t.Fatalf("reserve closed addr: %v", err)
	}

	svcUnreach := createBackendService(t, tenantNS, "dead-sshd")
	sharedHarness.setDNAT(svcUnreach, closedAddr)
	t.Cleanup(func() { sharedHarness.setDNAT(svcUnreach, "") })

	svcLive := createBackendService(t, tenantNS, "live-sshd")
	sharedHarness.setDNAT(svcLive, backend.address())
	t.Cleanup(func() { sharedHarness.setDNAT(svcLive, "") })

	clientKey := genEd25519Key(t)
	rDead := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "dead-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "dead-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "dead-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	rWakeFail := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   tenantNS,
			Name:        "wake-fail-route",
			Annotations: map[string]string{naming.AnnotationAutoWake: fsTrueVal},
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "wakefail-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "dead-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	rLive := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "live-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "live-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "live-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	for _, r := range []*v1.SSHRoute{rDead, rWakeFail, rLive} {
		if err := sharedClient.Create(ctx, r); err != nil {
			t.Fatalf("create %s: %v", r.Name, err)
		}
		t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), r)) })
		waitRouteAccepted(t, tenantNS, r.Name)
	}

	var wakeMode atomic.Int32 // 0 = 409 Stopped, 1 = block until client disconnects
	wakeEntered := make(chan struct{})
	wakeCanceled := make(chan struct{})
	var enterOnce, cancelOnce sync.Once
	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wakeMode.Load() == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"phase":"Stopped","message":"instance manually stopped"}`))
			return
		}
		enterOnce.Do(func() { close(wakeEntered) })
		<-r.Context().Done()
		cancelOnce.Do(func() { close(wakeCanceled) })
	}))
	defer wakeSrv.Close()
	waitGatewayShardUsers(t, gwName, "dead-user", "wakefail-user", "live-user")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.syncAll(t)
	srv, _, metricsAddr := startInProcessProxy(t, pfs, func(cfg *proxy.ServerConfig) {
		cfg.UpstreamDialTimeout = 400 * time.Millisecond
		cfg.AutoWakeURL = wakeSrv.URL
		cfg.AutoWakeTimeout = 5 * time.Second
	})
	gwHostPub := getGatewayHostPublicKey(t, gwName)

	// 1. Unreachable non-wake backend -> dial_failed metric increments.
	if _, _, err := execSSH(t, srv.Addr(), "dead-user", clientKey.signer, gwHostPub, "hi"); err == nil {
		t.Fatal("dial to dead backend unexpectedly succeeded")
	}
	eventually(t, func() error {
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if strings.Contains(body, `sshgw_proxy_upstream_errors_total{reason="dial_failed"} 0`) {
			return errors.New("waiting for dial_failed metric > 0")
		}
		return nil
	})

	// 2. Auto-wake 409 error -> sanitized stderr message, exit status 1, zero URL leakage.
	_, stderr, err := execSSH(t, srv.Addr(), "wakefail-user", clientKey.signer, gwHostPub, "hi")
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 1 {
		t.Fatalf("wake 409 err = %v, want ExitError(1)", err)
	}
	if !strings.Contains(stderr, "[devbox] instance manually stopped") ||
		strings.Contains(stderr, wakeSrv.URL) {
		t.Fatalf("unexpected wake 409 stderr: %q", stderr)
	}

	// 3. Abrupt client TCP disconnect mid-wake cancels orphaned wake HTTP call!
	wakeMode.Store(1)
	cliWake, err := dialSSHClient(t, srv.Addr(), "wakefail-user", clientKey.signer, gwHostPub)
	if err != nil {
		t.Fatalf("dial wakefail-user: %v", err)
	}
	go func() {
		sess, sErr := cliWake.NewSession()
		if sErr == nil {
			_ = sess.Run("hi")
			_ = sess.Close()
		}
	}()
	select {
	case <-wakeEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("wake handler never entered")
	}
	_ = cliWake.Close()
	select {
	case <-wakeCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("abrupt client disconnect mid-wake did not cancel shared HTTP wake request")
	}

	// 4. Abrupt client disconnect mid-session closes upstream & resets active gauges to 0.
	cliLive, err := dialSSHClient(t, srv.Addr(), "live-user", clientKey.signer, gwHostPub)
	if err != nil {
		t.Fatalf("dial live-user: %v", err)
	}
	go func() {
		sess, sErr := cliLive.NewSession()
		if sErr == nil {
			_ = sess.Run("sleep 10s")
			_ = sess.Close()
		}
	}()
	time.Sleep(150 * time.Millisecond)
	_ = cliLive.Close()

	eventually(t, func() error {
		_, body, _ := httpGetBody("http://" + metricsAddr + "/metrics")
		if !strings.Contains(body, "sshgw_proxy_active_connections 0\n") ||
			!strings.Contains(body, "sshgw_proxy_active_sessions 0\n") {
			return fmt.Errorf("active gauges did not return to 0 after disconnect")
		}
		return nil
	})
}

func TestFullStack_ProcessRestartsAndTamperSelfHealing(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("rst")
	tenantNS := uniqueName("rstns")
	createNamespace(t, tenantNS)
	gw := createStandardGateway(t, gwName, nil)
	origHostFP := gw.Status.HostKeyFingerprint
	origIDFP := gw.Status.IdentityPublicKeyFingerprint

	backendHost := genEd25519Key(t)
	backend := newMockSSHBackend(t, backendHost)
	syncTrustedKeysFromConfigMap(t, backend)

	svcAddr := createBackendService(t, tenantNS, "rst-sshd")
	sharedHarness.setDNAT(svcAddr, backend.address())
	t.Cleanup(func() { sharedHarness.setDNAT(svcAddr, "") })

	clientKey := genEd25519Key(t)
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "rst-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "rst-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "rst-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route); err != nil {
		t.Fatalf("create rst route: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), route)) })
	waitRouteAccepted(t, tenantNS, "rst-route")
	waitGatewayShardUsers(t, gwName, "rst-user")

	pfs := newProjectedGatewayFS(t, gwName)
	pfs.syncAll(t)
	srv, _, _ := startInProcessProxy(t, pfs, nil)
	gwHostPub := getGatewayHostPublicKey(t, gwName)

	// 1. Controller Manager STOP -> data plane keeps serving autonomously -> RESTART!
	sharedHarness.stopManager()
	if out, _, err := execSSH(t, srv.Addr(), "rst-user", clientKey.signer, gwHostPub, "while-ctrl-down"); err != nil ||
		out != "ok:while-ctrl-down\n" {
		t.Fatalf("data plane failed while controller was stopped: out=%q err=%v", out, err)
	}
	if err := sharedHarness.startManager(); err != nil {
		t.Fatalf("restart controller manager: %v", err)
	}
	gwAfterRestart := waitGatewayReadyConditions(t, gwName)
	if gwAfterRestart.Status.HostKeyFingerprint != origHostFP ||
		gwAfterRestart.Status.IdentityPublicKeyFingerprint != origIDFP {
		t.Fatalf("fingerprints changed after controller restart: host=%s->%s id=%s->%s",
			origHostFP, gwAfterRestart.Status.HostKeyFingerprint,
			origIDFP, gwAfterRestart.Status.IdentityPublicKeyFingerprint)
	}

	assertTamperHealAndSuspension(t, ctx, gwName)
	assertProxySubprocessLifecycle(t, ctx, gwName, tenantNS, pfs, clientKey, backendHost)
}

func assertTamperHealAndSuspension(t *testing.T, ctx context.Context, gwName string) {
	t.Helper()
	eventually(t, func() error {
		dep := &appsv1.Deployment{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}, dep); err != nil {
			return err
		}
		dep.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "ROGUE_ENV", Value: "1"}}
		return sharedClient.Update(ctx, dep)
	})
	eventually(t, func() error {
		dep := &appsv1.Deployment{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}, dep); err != nil {
			return err
		}
		if len(dep.Spec.Template.Spec.Containers[0].Env) != 0 {
			return fmt.Errorf("tampered Deployment Env not yet healed: %+v", dep.Spec.Template.Spec.Containers[0].Env)
		}
		return nil
	})

	if err := sharedClient.Delete(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: naming.SSHIdentityTrustedKeysConfigMapName},
	}); err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("delete trusted keys ConfigMap: %v", err)
	}
	eventually(t, func() error {
		cm := &corev1.ConfigMap{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHIdentityTrustedKeysConfigMapName,
		}, cm); err != nil {
			return err
		}
		if strings.TrimSpace(cm.Data[sshgateway.SSHIdentityPublicKeyKey]) == "" {
			return errors.New("recreated trusted keys ConfigMap missing public key")
		}
		return nil
	})

	eventually(t, func() error {
		cur := &v1.SSHGateway{}
		if err := sharedClient.Get(ctx, types.NamespacedName{Namespace: fsGatewayNS, Name: gwName}, cur); err != nil {
			return err
		}
		cur.Spec.DeniedCIDRs = []string{"not-a-cidr"}
		return sharedClient.Update(ctx, cur)
	})
	eventually(t, func() error {
		dep := &appsv1.Deployment{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}, dep); err != nil {
			return err
		}
		if dep.Spec.Replicas == nil || *dep.Spec.Replicas != 0 {
			return fmt.Errorf("expected suspended replicas=0, got %v", dep.Spec.Replicas)
		}
		return nil
	})
	eventually(t, func() error {
		cur := &v1.SSHGateway{}
		if err := sharedClient.Get(ctx, types.NamespacedName{Namespace: fsGatewayNS, Name: gwName}, cur); err != nil {
			return err
		}
		cur.Spec.DeniedCIDRs = nil
		return sharedClient.Update(ctx, cur)
	})
	eventually(t, func() error {
		dep := &appsv1.Deployment{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}, dep); err != nil {
			return err
		}
		if dep.Spec.Replicas == nil || *dep.Spec.Replicas != 1 {
			return fmt.Errorf("expected recovered replicas=1, got %v", dep.Spec.Replicas)
		}
		return nil
	})
}

func assertProxySubprocessLifecycle(
	t *testing.T,
	ctx context.Context,
	gwName, tenantNS string,
	pfs *projectedGatewayFS,
	clientKey, backendHost keyMaterial,
) {
	t.Helper()
	sub1 := startProxySubprocess(t, pfs)
	if code, body, err := httpGetBody("http://" + sub1.metricsAddr + "/metrics"); err != nil ||
		code != http.StatusOK || !strings.Contains(body, "sshgw_proxy_config_routes 1") {
		t.Fatalf("subprocess /metrics unexpected: code=%d err=%v", code, err)
	}
	route2 := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "rst-route-2"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "rst-user-2"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "rst-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route2); err != nil {
		t.Fatalf("create rst-route-2: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), route2)) })
	waitRouteAccepted(t, tenantNS, "rst-route-2")
	eventually(t, func() error {
		if err := pfs.trySyncAll(); err != nil {
			return err
		}
		_, body, gErr := httpGetBody("http://" + sub1.metricsAddr + "/metrics")
		if gErr != nil || !strings.Contains(body, "sshgw_proxy_config_routes 2") {
			return fmt.Errorf("subprocess hot reload waiting for 2 routes: err=%v", gErr)
		}
		return nil
	})
	if err := sub1.signalAndWait(syscall.SIGTERM, 5*time.Second); err != nil {
		t.Fatalf("subprocess graceful SIGTERM failed: %v\nlogs:\n%s", err, sub1.logs())
	}

	sub2 := startProxySubprocess(t, pfs)
	_ = sub2.signalAndWait(syscall.SIGKILL, 5*time.Second)

	sub3 := startProxySubprocess(t, pfs)
	if code, _, err := httpGetBody("http://" + sub3.probeAddr + "/readyz"); err != nil || code != http.StatusOK {
		t.Fatalf("subprocess recovery after SIGKILL failed: code=%d err=%v", code, err)
	}
	if err := sub3.signalAndWait(syscall.SIGTERM, 5*time.Second); err != nil {
		t.Fatalf("sub3 graceful shutdown failed: %v", err)
	}
}

func TestFullStack_CleanupAndZeroOrphanResources(t *testing.T) {
	ctx := context.Background()
	gwName := uniqueName("cln")
	tenantNS := uniqueName("clnns")
	createNamespace(t, tenantNS)

	tokSecName := uniqueName("cln-tok")
	tokSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: fsGatewayNS, Name: tokSecName},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{fsTokenKey: []byte("cleanup-tok")},
	}
	if err := sharedClient.Create(ctx, tokSec); err != nil {
		t.Fatalf("create wake token secret: %v", err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(sharedClient.Delete(context.Background(), tokSec)) })

	maxSize := resource.MustParse("1Mi")
	gw := createStandardGateway(t, gwName, func(g *v1.SSHGateway) {
		replicas := int32(2)
		g.Spec.Replicas = &replicas
		g.Spec.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true, Port: 9000}
		g.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
		g.Spec.Audit = &v1.SSHGatewayAuditSpec{
			Enabled:        true,
			EmptyDir:       true,
			MaxSessionSize: &maxSize,
		}
		g.Spec.AutoWake = &v1.SSHGatewayAutoWakeSpec{
			Enabled:             true,
			URL:                 "http://devbox-wake.devbox-system.svc:8082",
			AuthTokenSecretName: tokSecName,
		}
	})

	backendHost := genEd25519Key(t)
	clientKey := genEd25519Key(t)
	_ = createBackendService(t, tenantNS, "cln-sshd")

	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "cln-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "cln-user"}},
				AuthorizedKeys: []string{clientKey.pubLine},
				BackendRefs: []v1.SSHBackendRef{{
					Name: "cln-sshd", Port: 22, Username: fsBackendUser, HostKey: backendHost.pubLine,
				}},
			}},
		},
	}
	if err := sharedClient.Create(ctx, route); err != nil {
		t.Fatalf("create cln route: %v", err)
	}
	waitRouteAccepted(t, tenantNS, "cln-route")

	// 1. Verify EVERY gateway-owned child carries a ControllerReference to gw.UID (guaranteeing GC with 0 orphans).
	ownedObjs := []struct {
		label string
		obj   client.Object
	}{
		{"Deployment", &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
		{"Service", &corev1.Service{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
		{"metrics Service", &corev1.Service{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayMetricsServiceName(gwName),
		}}},
		{"ConfigMap shard-0", &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayConfigShardName(gwName, 0),
		}}},
		{"HostKey Secret", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHHostKeySecret(naming.SSHGatewayName(gwName)),
		}}},
		{"PDB", &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
		{"NetworkPolicy", &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayName(gwName),
		}}},
	}
	for _, item := range ownedObjs {
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(item.obj), item.obj); err != nil {
			t.Fatalf("get owned %s: %v", item.label, err)
		}
		ctrlRef := metav1.GetControllerOf(item.obj)
		if ctrlRef == nil || ctrlRef.UID != gw.UID || ctrlRef.Kind != "SSHGateway" {
			t.Fatalf("owned %s missing controller OwnerReference to gateway %s (%s): got %+v",
				item.label, gwName, gw.UID, ctrlRef)
		}
	}

	// 2. Verify shared/user-owned resources do NOT have gateway OwnerReferences (never accidentally deleted).
	unownedObjs := []struct {
		label string
		obj   client.Object
	}{
		{"sshgw-identity", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
		}}},
		{"sshgw-trusted-keys", &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: naming.SSHIdentityTrustedKeysConfigMapName,
		}}},
		{"user auto-wake secret", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: fsGatewayNS, Name: tokSecName,
		}}},
	}
	for _, item := range unownedObjs {
		if err := sharedClient.Get(ctx, client.ObjectKeyFromObject(item.obj), item.obj); err != nil {
			t.Fatalf("get unowned %s: %v", item.label, err)
		}
		if len(item.obj.GetOwnerReferences()) != 0 {
			t.Fatalf("%s must not have gateway OwnerReferences, got %+v",
				item.label, item.obj.GetOwnerReferences())
		}
	}

	// 3. Delete SSHRoute -> verify username is immediately purged from BinaryShard & attachedRoutes == 0.
	if err := sharedClient.Delete(ctx, route); err != nil {
		t.Fatalf("delete cln-route: %v", err)
	}
	eventually(t, func() error {
		cm := &corev1.ConfigMap{}
		if err := sharedClient.Get(ctx, types.NamespacedName{
			Namespace: fsGatewayNS, Name: naming.SSHGatewayConfigShardName(gwName, 0),
		}, cm); err != nil {
			return err
		}
		uncomp, err := sshgateway.DecompressShardEnvelope(cm.BinaryData[sshgateway.RouteShardFileName(0)])
		if err != nil {
			return err
		}
		bs, err := sshgateway.OpenBinaryShard(uncomp)
		if err != nil {
			return err
		}
		if _, exists := bs.LookupUser("cln-user"); exists {
			return errors.New("deleted route username still present in BinaryShard")
		}
		curGW := &v1.SSHGateway{}
		if err := sharedClient.Get(ctx, types.NamespacedName{Namespace: fsGatewayNS, Name: gwName}, curGW); err != nil {
			return err
		}
		if len(curGW.Status.Listeners) == 0 || curGW.Status.Listeners[0].AttachedRoutes != 0 {
			return fmt.Errorf("attachedRoutes = %+v, want 0", curGW.Status.Listeners)
		}
		return nil
	})

	// 4. Delete SSHGateway -> verify gateway disappears cleanly while shared identity remains intact.
	if err := sharedClient.Delete(ctx, gw); err != nil {
		t.Fatalf("delete gateway %s: %v", gwName, err)
	}
	eventually(t, func() error {
		got := &v1.SSHGateway{}
		err := sharedClient.Get(ctx, types.NamespacedName{Namespace: fsGatewayNS, Name: gwName}, got)
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("gateway %s still exists: err=%v", gwName, err)
		}
		return nil
	})
	if err := sharedClient.Get(ctx, types.NamespacedName{
		Namespace: fsGatewayNS, Name: naming.SSHIdentitySecretName,
	}, &corev1.Secret{}); err != nil {
		t.Fatalf("shared sshgw-identity missing after gateway deletion: %v", err)
	}
}
