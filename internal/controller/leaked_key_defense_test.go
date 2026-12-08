package controller

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func syntheticControllerSKEd25519KeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	wire := ssh.Marshal(struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{
		Name:        ssh.KeyAlgoSKED25519,
		KeyBytes:    []byte(pub),
		Application: "ssh:",
	})
	return ssh.KeyAlgoSKED25519 + " " + base64.StdEncoding.EncodeToString(wire)
}

func TestGatewaySpecValidationAndProxyArgsLeakedKeyDefense(t *testing.T) {
	gw := makeUnitGateway("hardened-defense")
	gw.Spec.MaxSessionDuration = new(metav1.Duration{Duration: 8 * time.Hour})
	gw.Spec.MaxConcurrentSessionsPerUser = new(int32(4))
	gw.Spec.RequireHardwareKey = true

	cl := newTestFakeClient(t, gw)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	vcfg, reason, msg, err := r.validateGatewaySpec(t.Context(), gw)
	if err != nil || reason != "" {
		t.Fatalf("validateGatewaySpec() = (%q, %q, %v), want valid", reason, msg, err)
	}
	gwResName := naming.SSHGatewayName(gw.Name)
	deploy := proxyDeployment(
		gw, gwResName, testGatewayImage, vcfg,
		naming.SSHHostKeySecret(gwResName), testHostKeyHash,
	)
	args := deploy.Spec.Template.Spec.Containers[0].Args
	for _, want := range []string{"--max-session-duration", "8h0m0s", "--max-concurrent-sessions-per-user", "4"} {
		if !slices.Contains(args, want) {
			t.Fatalf("proxy args %v missing %q", args, want)
		}
	}

	// Out-of-range values are rejected.
	for name, mutate := range map[string]func(*v1.SSHGateway){
		"maxSessionDuration too short": func(g *v1.SSHGateway) {
			g.Spec.MaxSessionDuration = new(metav1.Duration{Duration: 30 * time.Second})
		},
		"maxSessionDuration too long": func(g *v1.SSHGateway) {
			g.Spec.MaxSessionDuration = new(metav1.Duration{Duration: 200 * time.Hour})
		},
		"maxConcurrentSessionsPerUser zero": func(g *v1.SSHGateway) {
			g.Spec.MaxConcurrentSessionsPerUser = new(int32(0))
		},
		"maxConcurrentSessionsPerUser too large": func(g *v1.SSHGateway) {
			g.Spec.MaxConcurrentSessionsPerUser = new(int32(5000))
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := makeUnitGateway("bad-defense")
			mutate(bad)
			bcl := newTestFakeClient(t, bad)
			br := &SSHGatewayReconciler{Client: bcl, Scheme: bcl.Scheme(), GatewayNamespace: configNamespace}
			_, badReason, _, badErr := br.validateGatewaySpec(t.Context(), bad)
			if badErr != nil || badReason != v1.SSHReasonInvalid {
				t.Fatalf("validateGatewaySpec(%s) = (%q, %v), want Invalid", name, badReason, badErr)
			}
		})
	}
}

func TestGatewayAndRouteRequireHardwareKey(t *testing.T) {
	_, softKeyLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	hwKeyLine := syntheticControllerSKEd25519KeyLine(t)
	_, hkLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519 host key: %v", err)
	}
	hk, err := sshgateway.ParsePublicKey(hkLine)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}

	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r-hw", Namespace: "prod"},
		Spec:       v1.SSHRouteSpec{Rules: []v1.SSHRouteRule{{}}},
	}
	softRule := sshgateway.Rule{
		Usernames:      []string{testAliceUser},
		AuthorizedKeys: []string{softKeyLine},
		Backend:        "app.prod.svc.cluster.local:22",
		BackendUser:    "app",
		HostKey:        hk,
	}
	hwRule := sshgateway.Rule{
		Usernames:      []string{testAliceUser},
		AuthorizedKeys: []string{hwKeyLine},
		Backend:        "app.prod.svc.cluster.local:22",
		BackendUser:    "app",
		HostKey:        hk,
	}

	// Gateway-level requireHardwareKey rejects software key and accepts FIDO2 sk-* key.
	if p, _ := evaluateRouteProblemsWithGateway(route, []sshgateway.Rule{softRule}, true); p.Reason != sshgateway.ReasonInvalidAuthorizedKeys {
		t.Fatalf("gw requireHardwareKey with soft key = %+v, want InvalidAuthorizedKeys", p)
	}
	if p, refP := evaluateRouteProblemsWithGateway(route, []sshgateway.Rule{hwRule}, true); p.Reason != "" || refP.Reason != "" {
		t.Fatalf("gw requireHardwareKey with hw key = (%+v, %+v), want accepted", p, refP)
	}

	// Rule-level requireHardwareKey rejects software key even when gateway does not require it.
	softRule.RequireHardwareKey = true
	if p, _ := evaluateRouteProblemsWithGateway(route, []sshgateway.Rule{softRule}, false); p.Reason != sshgateway.ReasonInvalidAuthorizedKeys {
		t.Fatalf("rule requireHardwareKey with soft key = %+v, want InvalidAuthorizedKeys", p)
	}
}
