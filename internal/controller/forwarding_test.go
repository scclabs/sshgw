/*
Copyright 2026 scclabs.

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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func TestValidateGatewayForwardingAndConnectionLimits(t *testing.T) {
	t.Parallel()

	listener := v1.SSHListener{Name: sshPortName, Port: defaultSSHListenerPort}
	cases := []struct {
		name       string
		mutate     func(*v1.SSHGateway)
		wantReason string
	}{
		{
			name:   "omitted forwarding valid",
			mutate: func(gw *v1.SSHGateway) {},
		},
		{
			name: "loopback local remote and agent valid",
			mutate: func(gw *v1.SSHGateway) {
				gw.Spec.Forwarding = &v1.SSHForwardingSpec{
					Local:  v1.SSHPortForwardingLoopbackOnly,
					Remote: v1.SSHPortForwardingLoopbackOnly,
					Agent:  true,
				}
				gw.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{
					MaxForwardsPerConnection:        64,
					MaxReverseForwardsPerConnection: 32,
				}
			},
		},
		{
			name: "invalid local forwarding mode",
			mutate: func(gw *v1.SSHGateway) {
				gw.Spec.Forwarding = &v1.SSHForwardingSpec{
					Local: v1.SSHPortForwardingMode("Any"),
				}
			},
			wantReason: v1.SSHReasonInvalid,
		},
		{
			name: "invalid remote forwarding mode",
			mutate: func(gw *v1.SSHGateway) {
				gw.Spec.Forwarding = &v1.SSHForwardingSpec{
					Remote: v1.SSHPortForwardingMode("Wildcard"),
				}
			},
			wantReason: v1.SSHReasonInvalid,
		},
		{
			name: "maxForwardsPerConnection out of range",
			mutate: func(gw *v1.SSHGateway) {
				gw.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{
					MaxForwardsPerConnection: 257,
				}
			},
			wantReason: v1.SSHReasonInvalid,
		},
		{
			name: "maxReverseForwardsPerConnection out of range",
			mutate: func(gw *v1.SSHGateway) {
				gw.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{
					MaxReverseForwardsPerConnection: 65,
				}
			},
			wantReason: v1.SSHReasonInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gw := testGatewayWithListener()
			tc.mutate(gw)
			_, _, _, reason, msg := validateGatewayOptions(gw, listener)
			if reason != tc.wantReason {
				t.Fatalf("validateGatewayOptions reason = %q, want %q (msg=%q)", reason, tc.wantReason, msg)
			}
		})
	}
}

func TestProxyArgsForwardingFlags(t *testing.T) {
	t.Parallel()

	cfg := validatedGatewayConfig{
		listener: v1.SSHListener{Name: sshPortName, Port: defaultSSHListenerPort},
	}

	// Default gateway omits forwarding flags (fail-closed).
	gwDefault := testGatewayWithListener()
	argsDefault := proxyArgs(gwDefault, cfg, defaultTerminationGracePeriodSeconds, defaultProbePort)
	for _, flag := range []string{
		"--forwarding-local",
		"--forwarding-remote",
		"--forwarding-agent",
		"--max-forwards-per-connection",
		"--max-reverse-forwards-per-connection",
	} {
		if slices.Contains(argsDefault, flag) {
			t.Fatalf("default proxyArgs unexpectedly emitted %s: %v", flag, argsDefault)
		}
	}

	// Enabled gateway emits explicit flags.
	gwEnabled := testGatewayWithListener()
	gwEnabled.Spec.Forwarding = &v1.SSHForwardingSpec{
		Local:  v1.SSHPortForwardingLoopbackOnly,
		Remote: v1.SSHPortForwardingLoopbackOnly,
		Agent:  true,
	}
	gwEnabled.Spec.ConnectionLimits = &v1.SSHGatewayConnectionLimitsSpec{
		MaxForwardsPerConnection:        48,
		MaxReverseForwardsPerConnection: 12,
	}
	args := proxyArgs(gwEnabled, cfg, defaultTerminationGracePeriodSeconds, defaultProbePort)
	if !hasFlagValue(args, "--forwarding-local", "loopback-only") {
		t.Fatalf("missing --forwarding-local loopback-only in %v", args)
	}
	if !hasFlagValue(args, "--forwarding-remote", "loopback-only") {
		t.Fatalf("missing --forwarding-remote loopback-only in %v", args)
	}
	if !slices.Contains(args, "--forwarding-agent") {
		t.Fatalf("missing --forwarding-agent in %v", args)
	}
	if !hasFlagValue(args, "--max-forwards-per-connection", "48") {
		t.Fatalf("missing --max-forwards-per-connection 48 in %v", args)
	}
	if !hasFlagValue(args, "--max-reverse-forwards-per-connection", "12") {
		t.Fatalf("missing --max-reverse-forwards-per-connection 12 in %v", args)
	}
}

func TestGatewayPlanSignatureTracksForwarding(t *testing.T) {
	t.Parallel()

	listener := v1.SSHListener{Name: sshPortName, Port: defaultSSHListenerPort}
	gw1 := testGatewayWithListener()
	gw2 := testGatewayWithListener()
	gw2.Spec.Forwarding = &v1.SSHForwardingSpec{Local: v1.SSHPortForwardingLoopbackOnly}

	sig1 := gatewayPlanSignature(gw1.Namespace, listener, 0, false, forwardingPolicyFromSpec(gw1.Spec.Forwarding))
	sig2 := gatewayPlanSignature(gw2.Namespace, listener, 0, false, forwardingPolicyFromSpec(gw2.Spec.Forwarding))
	if sig1 == sig2 {
		t.Fatalf("gatewayPlanSignature did not change when spec.forwarding changed: %q", sig1)
	}

	if got := forwardingPolicyFromSpec(gw2.Spec.Forwarding); got != (sshgateway.ForwardingPolicy{LocalLoopback: true}) {
		t.Fatalf("forwardingPolicyFromSpec = %+v, want LocalLoopback=true", got)
	}
	if got := forwardingPolicyFromSpec(nil); got != (sshgateway.ForwardingPolicy{}) {
		t.Fatalf("forwardingPolicyFromSpec(nil) = %+v, want zero", got)
	}

	// Ensure DeepCopy of SSHRouteRule.Forwarding preserves values without aliasing.
	orig := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "team-a"},
		Spec: v1.SSHRouteSpec{
			Rules: []v1.SSHRouteRule{{
				Forwarding: &v1.SSHForwardingSpec{
					Local:  v1.SSHPortForwardingLoopbackOnly,
					Remote: v1.SSHPortForwardingLoopbackOnly,
					Agent:  true,
				},
			}},
		},
	}
	copied := orig.DeepCopy()
	copied.Spec.Rules[0].Forwarding.Agent = false
	if !orig.Spec.Rules[0].Forwarding.Agent {
		t.Fatal("DeepCopy aliased SSHRouteRule.Forwarding")
	}
}
