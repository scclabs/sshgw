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

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
)

const (
	testFlagIdleTimeout   = "--idle-timeout"
	testFlagAuditMaxBytes = "--audit-max-session-bytes"
	testAuditSize64Mi     = "64Mi"
	errMsgInvalidIdle     = "idleTimeout must be between 10s and 24h"
	errMsgPositiveAudit   = "audit.maxSessionSize must be positive"
	errMsgOverflowAudit   = "audit.maxSessionSize exceeds maximum supported int64 byte size"
)

func testGatewayWithListener() *v1.SSHGateway {
	return &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "unit-gw",
			Namespace: configNamespace,
		},
		Spec: v1.SSHGatewaySpec{
			Listeners: []v1.SSHListener{{
				Name: sshPortName,
				Port: defaultSSHListenerPort,
			}},
		},
	}
}

func hasFlagValue(args []string, flag, want string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == want {
			return true
		}
	}
	return false
}

func TestValidateIdleTimeout(t *testing.T) {
	t.Parallel()

	listener := v1.SSHListener{Name: sshPortName, Port: defaultSSHListenerPort}
	cases := []struct {
		name       string
		timeout    *metav1.Duration
		wantReason string
		wantMsg    string
	}{
		{name: "omitted"},
		{name: "min boundary 10s", timeout: &metav1.Duration{Duration: 10 * time.Second}},
		{name: "typical 15m", timeout: &metav1.Duration{Duration: 15 * time.Minute}},
		{name: "max boundary 24h", timeout: &metav1.Duration{Duration: 24 * time.Hour}},
		{
			name:       "below minimum 9s",
			timeout:    &metav1.Duration{Duration: 9 * time.Second},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgInvalidIdle,
		},
		{
			name:       "zero duration",
			timeout:    &metav1.Duration{Duration: 0},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgInvalidIdle,
		},
		{
			name:       "negative duration",
			timeout:    &metav1.Duration{Duration: -5 * time.Second},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgInvalidIdle,
		},
		{
			name:       "above maximum 24h1s",
			timeout:    &metav1.Duration{Duration: 24*time.Hour + time.Second},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgInvalidIdle,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gw := testGatewayWithListener()
			gw.Spec.IdleTimeout = tc.timeout
			_, _, _, reason, msg := validateGatewayOptions(gw, listener)
			if reason != tc.wantReason {
				t.Fatalf("validateGatewayOptions reason = %q, want %q (msg=%q)", reason, tc.wantReason, msg)
			}
			if msg != tc.wantMsg {
				t.Fatalf("validateGatewayOptions msg = %q, want %q", msg, tc.wantMsg)
			}
		})
	}
}

func TestValidateAuditMaxSessionSize(t *testing.T) {
	t.Parallel()

	qZero := resource.MustParse("0")
	qNeg := resource.MustParse("-1Mi")
	qFrac := resource.MustParse("250m")
	qOverflow := resource.MustParse("100Ei")
	qValid := resource.MustParse(testAuditSize64Mi)
	qSmall := resource.MustParse("8Mi")

	cases := []struct {
		name       string
		audit      *v1.SSHGatewayAuditSpec
		wantReason string
		wantMsg    string
	}{
		{
			name:  "audit disabled ignores maxSessionSize",
			audit: &v1.SSHGatewayAuditSpec{Enabled: false, MaxSessionSize: &qZero},
		},
		{
			name:  "audit enabled with nil maxSessionSize",
			audit: &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true},
		},
		{
			name:  "valid 64Mi",
			audit: &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true, MaxSessionSize: &qValid},
		},
		{
			name:  "valid 8Mi",
			audit: &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true, MaxSessionSize: &qSmall},
		},
		{
			name:       "zero quantity",
			audit:      &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true, MaxSessionSize: &qZero},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgPositiveAudit,
		},
		{
			name:       "negative quantity",
			audit:      &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true, MaxSessionSize: &qNeg},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgPositiveAudit,
		},
		{
			name:       "fractional byte quantity",
			audit:      &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true, MaxSessionSize: &qFrac},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgOverflowAudit,
		},
		{
			name:       "int64 overflow quantity",
			audit:      &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true, MaxSessionSize: &qOverflow},
			wantReason: v1.SSHReasonInvalid,
			wantMsg:    errMsgOverflowAudit,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gw := testGatewayWithListener()
			gw.Spec.Audit = tc.audit
			reason, msg := validateAuditAndPDB(gw)
			if reason != tc.wantReason {
				t.Fatalf("validateAuditAndPDB reason = %q, want %q (msg=%q)", reason, tc.wantReason, msg)
			}
			if msg != tc.wantMsg {
				t.Fatalf("validateAuditAndPDB msg = %q, want %q", msg, tc.wantMsg)
			}
		})
	}
}

func TestProxyArgsIdleTimeoutAndAuditMaxSessionSize(t *testing.T) {
	t.Parallel()

	cfg := validatedGatewayConfig{
		listener: v1.SSHListener{Name: sshPortName, Port: defaultSSHListenerPort},
	}

	gwDefault := testGatewayWithListener()
	argsDefault := proxyArgs(gwDefault, cfg, defaultTerminationGracePeriodSeconds, defaultProbePort)
	if slices.Contains(argsDefault, testFlagIdleTimeout) {
		t.Fatalf("unexpected %s in default proxyArgs: %v", testFlagIdleTimeout, argsDefault)
	}
	if slices.Contains(argsDefault, testFlagAuditMaxBytes) {
		t.Fatalf("unexpected %s in default proxyArgs: %v", testFlagAuditMaxBytes, argsDefault)
	}

	gwAuditDisabled := testGatewayWithListener()
	q64Mi := resource.MustParse(testAuditSize64Mi)
	gwAuditDisabled.Spec.Audit = &v1.SSHGatewayAuditSpec{
		Enabled:        false,
		MaxSessionSize: &q64Mi,
	}
	argsAuditDisabled := proxyArgs(gwAuditDisabled, cfg, defaultTerminationGracePeriodSeconds, defaultProbePort)
	if slices.Contains(argsAuditDisabled, testFlagAuditMaxBytes) {
		t.Fatalf("unexpected %s when audit is disabled: %v", testFlagAuditMaxBytes, argsAuditDisabled)
	}

	gwAuditNoSize := testGatewayWithListener()
	gwAuditNoSize.Spec.Audit = &v1.SSHGatewayAuditSpec{
		Enabled:  true,
		EmptyDir: true,
	}
	argsAuditNoSize := proxyArgs(gwAuditNoSize, cfg, defaultTerminationGracePeriodSeconds, defaultProbePort)
	if slices.Contains(argsAuditNoSize, testFlagAuditMaxBytes) {
		t.Fatalf("unexpected %s when maxSessionSize is nil: %v", testFlagAuditMaxBytes, argsAuditNoSize)
	}

	gwConfigured := testGatewayWithListener()
	gwConfigured.Spec.IdleTimeout = &metav1.Duration{Duration: 15 * time.Minute}
	gwConfigured.Spec.Audit = &v1.SSHGatewayAuditSpec{
		Enabled:        true,
		EmptyDir:       true,
		MaxSessionSize: &q64Mi,
	}
	argsConfigured := proxyArgs(gwConfigured, cfg, defaultTerminationGracePeriodSeconds, defaultProbePort)
	if !hasFlagValue(argsConfigured, testFlagIdleTimeout, "15m0s") {
		t.Fatalf("expected %s 15m0s in proxyArgs, got %v", testFlagIdleTimeout, argsConfigured)
	}
	if !hasFlagValue(argsConfigured, testFlagAuditMaxBytes, "67108864") {
		t.Fatalf("expected %s 67108864 in proxyArgs, got %v", testFlagAuditMaxBytes, argsConfigured)
	}
}
