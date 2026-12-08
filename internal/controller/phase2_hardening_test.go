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
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	testPhase2GWNameA       = "alpha"
	testPhase2GWNameB       = "alpha-metrics"
	testPhase2NSOther       = "tenant-other"
	testPhase2User          = "deploy"
	testPhase2LabelEnv      = "env"
	testPhase2EnvProd       = "prod"
	testPhase2EnvDev        = "dev"
	testPhase2SecretPassKey = "password"
	testPhase2SecretKeysKey = "keys"
)

func TestPhase2_CrossGatewayOwnershipRejection(t *testing.T) {
	gwA := makeUnitGateway(testPhase2GWNameA)
	gwB := makeUnitGateway(testPhase2GWNameB)
	gwB.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
	gwBName := naming.SSHGatewayName(gwB.Name) // "sshgw-alpha-metrics" == metrics Service of gwA!

	// gwB already owns Deployment/Service/PDB/NetPol/ConfigMap "sshgw-alpha-metrics".
	existingSvc := proxyService(gwB, gwBName, 2222, nil)
	setControllerOwner(gwB, existingSvc)
	existingDeploy := proxyDeployment(gwB, gwBName, testGatewayImage, validatedGatewayConfig{listener: gwB.Spec.Listeners[0]}, "hk", "h")
	setControllerOwner(gwB, existingDeploy)
	existingPDB := proxyPDB(gwB, gwBName)
	setControllerOwner(gwB, existingPDB)
	existingNP := proxyNetworkPolicy(gwB, gwBName, gwB.Spec.Listeners[0], nil)
	setControllerOwner(gwB, existingNP)
	existingShard := plannedShard{
		Index:      0,
		FileName:   sshgateway.RouteShardFileName(0),
		ConfigHash: hashSingleConfigMapEntry(sshgateway.RouteShardFileName(0), []byte("abc")),
		DataDigest: configMapDataDigestBytes([]byte("abc")),
		SizeBytes:  3,
		Data:       []byte("abc"),
	}
	existingCM := proxyPlannedConfigShardMap(gwB, gwBName, &existingShard, existingShard.Data)
	setControllerOwner(gwB, existingCM)

	// Unmanaged Service without LabelManagedBy must also be rejected.
	unmanagedSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: naming.SSHGatewayName("unmanaged"), Namespace: configNamespace},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP},
	}

	cl := newTestFakeClient(t, gwA, gwB, existingSvc, existingDeploy, existingPDB, existingNP, existingCM, unmanagedSvc)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	testCtx := t.Context()

	// gwA attempting to reconcile its metrics Service ("sshgw-alpha-metrics") must fail without overwriting gwB's Service.
	gwA.Spec.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true, Port: 9100}
	if err := r.reconcileMetricsService(testCtx, gwA); err == nil {
		t.Fatal("reconcileMetricsService() hijacked Service owned by another SSHGateway")
	}

	// Direct reconcilers must refuse resources controlled by gwB.
	if _, err := r.reconcileService(testCtx, gwA, proxyService(gwA, gwBName, 2222, nil)); err == nil {
		t.Fatal("reconcileService() hijacked foreign-owned Service")
	}
	if _, err := r.reconcileDeployment(testCtx, gwA, proxyDeployment(gwA, gwBName, testGatewayImage, validatedGatewayConfig{listener: gwA.Spec.Listeners[0]}, "hk", "h")); err == nil {
		t.Fatal("reconcileDeployment() hijacked foreign-owned Deployment")
	}
	gwA.Spec.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{Enabled: true}
	if err := r.reconcilePDB(testCtx, gwA, gwBName); err == nil {
		t.Fatal("reconcilePDB() hijacked foreign-owned PodDisruptionBudget")
	}
	gwA.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
	if err := r.reconcileNetworkPolicy(testCtx, gwA, gwBName, gwA.Spec.Listeners[0], nil, ""); err == nil {
		t.Fatal("reconcileNetworkPolicy() hijacked foreign-owned NetworkPolicy")
	}
	attemptShard := plannedShard{
		Index:      0,
		FileName:   sshgateway.RouteShardFileName(0),
		ConfigHash: hashSingleConfigMapEntry(sshgateway.RouteShardFileName(0), []byte("xyz")),
		DataDigest: configMapDataDigestBytes([]byte("xyz")),
		SizeBytes:  3,
		Data:       []byte("xyz"),
	}
	if err := r.reconcilePlannedConfigShard(testCtx, gwA, gwBName, &attemptShard); err == nil {
		t.Fatal("reconcilePlannedConfigShard() hijacked foreign-owned ConfigMap")
	}

	// Unmanaged pre-existing Service must also be rejected.
	gwUnmanaged := makeUnitGateway("unmanaged")
	if _, err := r.reconcileService(testCtx, gwUnmanaged, proxyService(gwUnmanaged, unmanagedSvc.Name, 2222, nil)); err == nil {
		t.Fatal("reconcileService() hijacked unmanaged pre-existing Service")
	}

	// Sanity-check plannedConfigMapMatches and configMapBinaryDataMatchesDigest.
	rawPayload := []byte("0123456789abcdef\nG\t1\t\t\n")
	if !configMapBinaryDataMatchesDigest([]byte(configMapDataDigestBytes(rawPayload)), configMapDataDigestBytes(rawPayload)) {
		t.Fatal("configMapBinaryDataMatchesDigest(digest, digest) = false, want true")
	}
	if !plannedConfigMapMatches(gwB, existingCM.DeepCopy(), &existingShard) {
		t.Fatal("plannedConfigMapMatches() = false for identical ConfigMap")
	}
}

func TestPhase2_ExtraHostKeyCrossGatewayRejected(t *testing.T) {
	ecdsaPriv, _ := mustGenECDSAP256(t)
	gwA := makeUnitGateway(testPhase2GWNameA)
	gwB := makeUnitGateway(testPhase2GWNameB)

	otherPrimaryName := naming.SSHHostKeySecret(naming.SSHGatewayName(gwB.Name))
	ownedByB := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "custom-sec-b",
			Namespace: configNamespace,
			Labels:    map[string]string{naming.LabelHostKey: testAuthorizedKeysVal},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{sshHostECDSAKey: ecdsaPriv},
	}
	setControllerOwner(gwB, ownedByB)

	labeledForB := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "labeled-sec-b",
			Namespace: configNamespace,
			Labels: map[string]string{
				naming.LabelHostKey:    testAuthorizedKeysVal,
				naming.LabelSSHGateway: gwB.Name,
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{sshHostECDSAKey: ecdsaPriv},
	}

	base := newTestFakeClient(t, ownedByB, labeledForB)
	spy := &spyTargetGetClient{Client: base, watchNS: configNamespace}
	r := &SSHGatewayReconciler{Client: spy, Scheme: base.Scheme(), GatewayNamespace: configNamespace}

	// Name matching another gateway's primary hostkey is rejected BEFORE fetching the Secret.
	gwOtherPrimary := gwA.DeepCopy()
	gwOtherPrimary.Spec.ExtraHostKeySecretName = otherPrimaryName
	if _, _, reason, _, err := r.validateExtraHostKey(t.Context(), gwOtherPrimary); err != nil || reason != v1.SSHReasonInvalid {
		t.Fatalf("validateExtraHostKey(other primary) = (%q, %v), want Invalid", reason, err)
	}
	if spy.targetGets != 0 {
		t.Fatalf("validateExtraHostKey probed Secret %d times for other primary hostkey name", spy.targetGets)
	}

	for _, name := range []string{ownedByB.Name, labeledForB.Name} {
		cand := gwA.DeepCopy()
		cand.Spec.ExtraHostKeySecretName = name
		if _, _, reason, _, err := r.validateExtraHostKey(t.Context(), cand); err != nil || reason != v1.SSHReasonInvalid {
			t.Fatalf("validateExtraHostKey(%q) = (%q, %v), want Invalid", name, reason, err)
		}
	}
}

func TestPhase2_HostKeySecretExternalControllerNotHijacked(t *testing.T) {
	priv, _ := mustGenEd25519(t)
	gwA := makeUnitGateway(testPhase2GWNameA)
	gwB := makeUnitGateway(testPhase2GWNameB)
	hostKeyName := naming.SSHHostKeySecret(naming.SSHGatewayName(gwA.Name))

	// Externally controlled Secret (e.g. ExternalSecrets) must NOT have its ownerRef or labels mutated.
	extOwnerRef := metav1.OwnerReference{
		APIVersion: "external-secrets.io/v1beta1",
		Kind:       "ExternalSecret",
		Name:       "gw-hostkey",
		UID:        "ext-uid-1",
		Controller: new(true),
	}
	extSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:            hostKeyName,
			Namespace:       configNamespace,
			OwnerReferences: []metav1.OwnerReference{extOwnerRef},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{sshgateway.SSHHostKeyKey: priv},
	}

	cl := newTestFakeClient(t, gwA, gwB, extSec)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	gotSec, pub, created, err := r.ensureHostKey(t.Context(), gwA, hostKeyName)
	if err != nil || created || pub == nil {
		t.Fatalf("ensureHostKey(external owner) = (%v, %v, %v), want existing key without error", pub != nil, created, err)
	}
	if !bytes.Equal(gotSec.Data[sshgateway.SSHHostKeyKey], priv) {
		t.Fatal("ensureHostKey regenerated externally managed host key")
	}
	if len(gotSec.OwnerReferences) != 1 || gotSec.OwnerReferences[0].UID != extOwnerRef.UID {
		t.Fatalf("external controller OwnerReference was mutated: %+v", gotSec.OwnerReferences)
	}

	// gatewaySecretRequests routes externally-managed sshgw-<gw>-hostkey to gwA,
	// while skipping gateway-owned primary hostkeys (handled by Owns(&Secret)).
	reqs := gatewaySecretRequests(t.Context(), cl, configNamespace, extSec)
	wantReq := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: configNamespace, Name: gwA.Name}}
	if !slices.Equal(reqs, []ctrl.Request{wantReq}) {
		t.Fatalf("gatewaySecretRequests(external hostkey) = %v, want [%v]", reqs, wantReq)
	}

	// Secret owned by another SSHGateway must be rejected with *invalidSecretKeyError.
	foreignGWSec := extSec.DeepCopy()
	setControllerOwner(gwB, foreignGWSec)
	if reqs := gatewaySecretRequests(t.Context(), cl, configNamespace, foreignGWSec); len(reqs) != 0 {
		t.Fatalf("gatewaySecretRequests(gw-owned hostkey) = %v, want empty (handled by Owns)", reqs)
	}
	cl2 := newTestFakeClient(t, gwA, gwB, foreignGWSec)
	r2 := &SSHGatewayReconciler{Client: cl2, Scheme: cl2.Scheme(), GatewayNamespace: configNamespace}
	_, _, _, err = r2.ensureHostKey(t.Context(), gwA, hostKeyName)
	if _, ok := errors.AsType[*invalidSecretKeyError](err); !ok {
		t.Fatalf("ensureHostKey(foreign SSHGateway owner) err = %v, want *invalidSecretKeyError", err)
	}
}

func TestPhase2_CacheTransformHostKeyBoundAndConfigMapLabelCheck(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	secTransform := transformSecret(configNamespace)
	cmTransform := transformConfigMap(configNamespace)

	// Private key PEM in *-hostkey is strictly rejected (replaced with invalid sentinel).
	outPrivObj, err := secTransform(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:            testSSHDHostKeyName,
			Namespace:       testTenantNS,
			Labels:          map[string]string{"unrelated": testDropValue, naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
			OwnerReferences: []metav1.OwnerReference{{Name: "parent-owner"}},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{sshgateway.SSHHostKeyKey: priv},
	})
	if err != nil {
		t.Fatal(err)
	}
	outPrivSec := outPrivObj.(*corev1.Secret)
	if gotKey := string(outPrivSec.Data[sshgateway.SSHHostKeyKey]); gotKey != invalidCachedHostKeySentinel {
		t.Fatalf("private PEM hostkey = %q, want sentinel %q", gotKey, invalidCachedHostKeySentinel)
	}
	if outPrivSec.OwnerReferences != nil || len(outPrivSec.Labels) != 1 || outPrivSec.Labels[naming.LabelAuthorizedKeys] != testAuthorizedKeysVal {
		t.Fatalf("hostkey Secret metadata not trimmed: labels=%v owners=%v", outPrivSec.Labels, outPrivSec.OwnerReferences)
	}

	// Public key in *-hostkey ConfigMap is preserved cleanly.
	outPubObj, err := cmTransform(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testSSHDHostKeyName,
			Namespace: testTenantNS,
			Labels:    map[string]string{naming.LabelHostKeys: boolTrueString},
		},
		Data: map[string]string{naming.HostPublicKeysDataKey: pub},
	})
	if err != nil {
		t.Fatal(err)
	}
	outPubCM := outPubObj.(*corev1.ConfigMap)
	if gotKey := outPubCM.Data[naming.HostPublicKeysDataKey]; gotKey != pub {
		t.Fatalf("public hostkey ConfigMap = %q, want %q", gotKey, pub)
	}
	if parsed, err := sshgateway.ParseHostKey([]byte(outPubCM.Data[naming.HostPublicKeysDataKey])); err != nil || sshgateway.AuthorizedKeyLine(parsed) != pub {
		t.Fatalf("ParseHostKey(cached) = (%v, %v), want %q", parsed, err, pub)
	}

	// Oversized (>64 KiB) or corrupt PEM hostkey is replaced with short invalid sentinel.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"oversized", bytes.Repeat([]byte("A"), sshgateway.MaxPrivateKeyPEMBytes+1)},
		{"corrupt-pem", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----\n")},
	} {
		o, err := secTransform(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "big-hostkey", Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: tc.raw},
		})
		if err != nil {
			t.Fatal(err)
		}
		got := string(o.(*corev1.Secret).Data[sshgateway.SSHHostKeyKey])
		if got != invalidCachedHostKeySentinel {
			t.Fatalf("%s hostkey = %q, want sentinel %q", tc.name, got, invalidCachedHostKeySentinel)
		}
	}

	// ConfigMap in gwNS with LabelManagedBy=sshgw but WITHOUT LabelSSHGateway is NOT treated as a gateway shard CM.
	spoofCMObj, err := cmTransform(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sshgw-spoof",
			Namespace: configNamespace,
			Labels:    map[string]string{naming.LabelManagedBy: naming.ManagedBy},
		},
		Data: map[string]string{sshgateway.DefaultAuthorizedKeysDataKey: pub},
	})
	if err != nil {
		t.Fatal(err)
	}
	spoofCM := spoofCMObj.(*corev1.ConfigMap)
	if spoofCM.Data[sshgateway.DefaultAuthorizedKeysDataKey] != pub {
		t.Fatalf("non-gateway ConfigMap without LabelSSHGateway was hashed: %v", spoofCM.Data)
	}
	if isGatewayConfigMap(spoofCM, configNamespace) {
		t.Fatal("isGatewayConfigMap() = true without LabelSSHGateway")
	}

	// Zero-alloc digest equivalence.
	sample := "routes-00.dat-sample-payload"
	if d1, d2 := configMapDataDigest(sample), configMapDataDigestBytes([]byte(sample)); d1 != d2 {
		t.Fatalf("digest mismatch: %q vs %q", d1, d2)
	}
	if !configMapDataMatchesDigest(sample, configMapDataDigest(sample)) {
		t.Fatal("configMapDataMatchesDigest(raw, digest) = false, want true")
	}
}

func TestPhase2_DisabledRouteAndRuleLocalAndGrantValidation(t *testing.T) {
	_, pub := mustGenEd25519(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Disabled cross-namespace route without SSHReferenceGrant must set RefNotPermitted=true
	// AND must NOT probe target namespace Service or Secret.
	xnsDisabled := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "dis-xns", Namespace: testCallerNS},
		Spec: v1.SSHRouteSpec{
			Disabled:   true,
			ParentRefs: []v1.ParentReference{{Name: testPhase2GWNameA}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testPhase2User}},
				AuthorizedKeys: []string{pub},
				BackendRefs: []v1.SSHBackendRef{{
					Name:      testTargetSvcName,
					Namespace: new(testTargetNS),
					Username:  testBackendUser,
				}},
			}},
		},
	}

	// Active route with a disabled rule having an invalid inline hostKey and same-ns backend.
	ruleDisabled := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "rule-dis-bad", Namespace: testCallerNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: testPhase2GWNameA}},
			Rules: []v1.SSHRouteRule{{
				Disabled:       true,
				Matches:        []v1.SSHRouteMatch{{Username: "ruleuser"}},
				AuthorizedKeys: []string{pub},
				AllowedCIDRs:   []string{testCIDR10},
				BackendRefs: []v1.SSHBackendRef{{
					Name:     testBackendSvc,
					Username: testBackendUser,
					HostKey:  "not-a-public-key",
				}},
			}},
		},
	}

	base := newTestFakeClient(t,
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testTargetSvcName, Namespace: testTargetNS}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testCallerNS}},
	)
	spyTarget := &spyTargetGetClient{Client: base, watchNS: testTargetNS}
	spySame := &spyTargetGetClient{Client: spyTarget, watchNS: testCallerNS}

	gwRoute1, _, err := buildGatewayRoute(
		t.Context(), spySame, configNamespace, "", false, xnsDisabled, false, time.Time{}, now,
		nil, nil, nil, nil, nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if spyTarget.targetGets != 0 || spySame.targetGets != 0 {
		t.Fatalf("disabled route probed backend Services/Secrets: target=%d same=%d", spyTarget.targetGets, spySame.targetGets)
	}
	if len(gwRoute1.Rules) != 1 || !gwRoute1.Rules[0].RefNotPermitted ||
		gwRoute1.Rules[0].Backend != "" || gwRoute1.Rules[0].HostKey != nil ||
		gwRoute1.Rules[0].BackendRef != backendKey(testTargetNS, testTargetSvcName) ||
		gwRoute1.Rules[0].BackendUser != testBackendUser ||
		!slices.Equal(gwRoute1.Rules[0].AuthorizedKeys, []string{pub}) {
		t.Fatalf("disabled xns route rule = %+v, want RefNotPermitted=true + local fields without backend probe", gwRoute1.Rules)
	}

	gwRoute2, _, err := buildGatewayRoute(
		t.Context(), spySame, configNamespace, "", false, ruleDisabled, false, time.Time{}, now,
		nil, nil, nil, nil, nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if spySame.targetGets != 0 {
		t.Fatalf("disabled rule probed same-ns Service/Secret %d times", spySame.targetGets)
	}
	if len(gwRoute2.Rules) != 1 || !gwRoute2.Rules[0].Disabled || !gwRoute2.Rules[0].HostKeyInlineInvalid ||
		gwRoute2.Rules[0].Backend != "" || gwRoute2.Rules[0].HostKey != nil ||
		!slices.Equal(gwRoute2.Rules[0].AllowedCIDRs, []string{testCIDR10}) {
		t.Fatalf("disabled rule = %+v, want HostKeyInlineInvalid=true + local fields without probe", gwRoute2.Rules)
	}
}

func TestPhase2_UnlabeledAuthorizedKeysSecretNoOracle(t *testing.T) {
	_, pub := mustGenEd25519(t)
	unlabeledBad := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "app-db-secret", Namespace: testTenantNS},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{testPhase2SecretPassKey: []byte("super-secret-db-pass")},
	}
	unlabeledGood := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "unlabeled-pub", Namespace: testTenantNS},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{sshgateway.DefaultAuthorizedKeysDataKey: []byte(pub + "\n")},
	}
	labeledBad := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "labeled-bad",
			Namespace: testTenantNS,
			Labels:    map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{testPhase2SecretKeysKey: []byte("not-a-valid-key")},
	}
	labeledGood := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "labeled-pub",
			Namespace: testTenantNS,
			Labels:    map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{sshgateway.DefaultAuthorizedKeysDataKey: []byte(pub + "\n")},
	}
	cl := newTestFakeClient(t, unlabeledBad, unlabeledGood, labeledBad, labeledGood)

	// Missing Secret, unlabeled Secret missing key, unlabeled Secret with non-key data,
	// and unlabeled Secret with valid public keys MUST return identical sourceErr
	// (secretAuthKeysNotFoundMsg) and empty parseErr.
	for _, tc := range []struct {
		name string
		ref  v1.SSHObjectKeySelector
	}{
		{"missing secret", v1.SSHObjectKeySelector{Name: "does-not-exist", Key: testPhase2SecretPassKey}},
		{"unlabeled missing key", v1.SSHObjectKeySelector{Name: unlabeledBad.Name, Key: "other-key"}},
		{"unlabeled existing non-key data", v1.SSHObjectKeySelector{Name: unlabeledBad.Name, Key: testPhase2SecretPassKey}},
		{"unlabeled existing valid pubkey", v1.SSHObjectKeySelector{Name: unlabeledGood.Name}},
	} {
		res, err := loadAuthorizedKeysSource(
			t.Context(), cl, configNamespace, true, testTenantNS,
			v1.SSHAuthorizedKeysSource{SecretRef: &tc.ref}, nil, nil, nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		if res.sourceErr != secretAuthKeysNotFoundMsg || res.parseErr != "" {
			t.Fatalf("%s: got (sourceErr=%q, parseErr=%q), want (%q, '')",
				tc.name, res.sourceErr, res.parseErr, secretAuthKeysNotFoundMsg)
		}
	}

	// Labeled Secret with invalid key still reports parseErr (InvalidAuthorizedKeys) when legacy read is enabled.
	resLabeled, err := loadAuthorizedKeysSource(
		t.Context(), cl, configNamespace, true, testTenantNS,
		v1.SSHAuthorizedKeysSource{SecretRef: &v1.SSHObjectKeySelector{Name: labeledBad.Name, Key: testPhase2SecretKeysKey}},
		nil, nil, nil,
	)
	if err != nil || resLabeled.sourceErr != "" || resLabeled.parseErr == "" {
		t.Fatalf("labeled bad secret = (%q, %q, %v), want parseErr", resLabeled.sourceErr, resLabeled.parseErr, err)
	}

	// Labeled Secret containing valid public keys succeeds when legacy read is enabled.
	resGood, err := loadAuthorizedKeysSource(
		t.Context(), cl, configNamespace, true, testTenantNS,
		v1.SSHAuthorizedKeysSource{SecretRef: &v1.SSHObjectKeySelector{Name: labeledGood.Name}},
		nil, nil, nil,
	)
	if err != nil || resGood.sourceErr != "" || resGood.parseErr != "" || resGood.keySet.Len() != 1 {
		t.Fatalf("labeled valid secret = (%+v, %v), want 1 key", resGood, err)
	}

	// When legacyClusterSecretRead is false (default), cross-namespace SecretRef fails closed.
	resBlocked, err := loadAuthorizedKeysSource(
		t.Context(), cl, configNamespace, false, testTenantNS,
		v1.SSHAuthorizedKeysSource{SecretRef: &v1.SSHObjectKeySelector{Name: labeledGood.Name}},
		nil, nil, nil,
	)
	if err != nil || resBlocked.sourceErr != secretAuthKeysNotFoundMsg {
		t.Fatalf("cross-ns secret without legacy flag = (%+v, %v), want sourceErr", resBlocked, err)
	}

	// Malformed inline AuthorizedKeys must NOT be masked when AuthorizedKeysFrom is missing.
	badInlineRule := sshgateway.Rule{
		Usernames:           []string{testPhase2User},
		BackendUser:         testBackendUser,
		AuthorizedKeys:      []string{"not-a-valid-inline-key"},
		AuthKeysSourceError: secretAuthKeysNotFoundMsg,
	}
	dummyRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r-bad", Namespace: testTenantNS},
		Spec:       v1.SSHRouteSpec{Rules: []v1.SSHRouteRule{{}}},
	}
	if p, _ := evaluateRouteProblems(dummyRoute, []sshgateway.Rule{badInlineRule}); p.Reason != sshgateway.ReasonInvalidAuthorizedKeys {
		t.Fatalf("evaluateRouteProblems(bad inline + missing source) = %+v, want InvalidAuthorizedKeys", p)
	}
}

func TestPhase2_DeploymentHardeningProbesAndHostKeyItems(t *testing.T) {
	gw := makeUnitGateway("hardened-gw")
	gwResName := naming.SSHGatewayName(gw.Name)
	deploy := proxyDeployment(
		gw, gwResName, testGatewayImage,
		validatedGatewayConfig{listener: gw.Spec.Listeners[0]},
		naming.SSHHostKeySecret(gwResName), testHostKeyHash,
	)
	setControllerOwner(gw, deploy)

	c := deploy.Spec.Template.Spec.Containers[0]
	if c.ReadinessProbe.HTTPGet.Scheme != corev1.URISchemeHTTP || c.LivenessProbe.HTTPGet.Scheme != corev1.URISchemeHTTP {
		t.Fatalf("probe HTTPGet.Scheme = (%q, %q), want HTTP", c.ReadinessProbe.HTTPGet.Scheme, c.LivenessProbe.HTTPGet.Scheme)
	}

	// Host key volume without extraHostKeySecretName must project ONLY ssh_host_ed25519_key.
	hkVol := deploy.Spec.Template.Spec.Volumes[0]
	if hkVol.Secret == nil || len(hkVol.Secret.Items) != 1 ||
		hkVol.Secret.Items[0].Key != sshgateway.SSHHostKeyKey ||
		hkVol.Secret.Items[0].Path != sshgateway.SSHHostKeyKey {
		t.Fatalf("host key volume items = %+v, want only %s", hkVol.Secret, sshgateway.SSHHostKeyKey)
	}

	// New security invariant checks in podSecurityInvariantsMatch.
	for _, tc := range []struct {
		name   string
		mutate func(*appsv1.Deployment)
	}{
		{"HostUsers", func(d *appsv1.Deployment) { d.Spec.Template.Spec.HostUsers = new(true) }},
		{"ShareProcessNamespace", func(d *appsv1.Deployment) { d.Spec.Template.Spec.ShareProcessNamespace = new(true) }},
		{"HostAliases", func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.HostAliases = []corev1.HostAlias{{IP: "127.0.0.2", Hostnames: []string{"spoof"}}}
		}},
		{"DeprecatedServiceAccount", func(d *appsv1.Deployment) { d.Spec.Template.Spec.DeprecatedServiceAccount = "admin" }},
	} {
		drifted := deploy.DeepCopy()
		tc.mutate(drifted)
		if deploymentMatches(gw, drifted, deploy) {
			t.Fatalf("deploymentMatches() missed out-of-band %s drift", tc.name)
		}
	}
}

type conflictOnServicePatchClient struct {
	client.Client
}

func (c *conflictOnServicePatchClient) Patch(
	ctx context.Context,
	obj client.Object,
	patch client.Patch,
	opts ...client.PatchOption,
) error {
	if _, isSvc := obj.(*corev1.Service); isSvc {
		return apierrors.NewConflict(schema.GroupResource{Resource: string(corev1.ResourceServices)}, obj.GetName(), errors.New("optimistic lock"))
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func TestPhase2_IdentityNonOpaqueAndConflictRetry(t *testing.T) {
	priv, _ := mustGenEd25519(t)
	tlsIdentity := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: naming.SSHIdentitySecretName, Namespace: configNamespace},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{sshgateway.SSHIdentityPrivateKeyKey: priv},
	}
	clTLS := newTestFakeClient(t, tlsIdentity)
	_, err := ensureSSHIdentity(t.Context(), clTLS, nil, configNamespace)
	if !errors.Is(err, ErrCorruptIdentity) || !isCorruptIdentityError(err) {
		t.Fatalf("ensureSSHIdentity(TLS type) err = %v, want ErrCorruptIdentity", err)
	}

	// Retryable 409 Conflict during reconcileGatewayResources must NOT flip Programmed=False.
	gw := makeUnitGateway("conflict-gw")
	defer clearGatewayMetrics(gw.Name)
	gw.Status.Conditions = []metav1.Condition{
		{Type: v1.SSHConditionAccepted, Status: metav1.ConditionTrue, Reason: v1.SSHReasonAccepted},
		{Type: v1.SSHConditionProgrammed, Status: metav1.ConditionTrue, Reason: v1.SSHReasonProgrammed},
		{Type: v1.SSHConditionReady, Status: metav1.ConditionTrue, Reason: v1.SSHReasonReady},
	}
	base := newTestFakeClient(t, gw)
	rec := events.NewFakeRecorder(16)
	r := &SSHGatewayReconciler{
		Client:           &conflictOnServicePatchClient{Client: base},
		Scheme:           base.Scheme(),
		GatewayNamespace: configNamespace,
		GatewayImage:     testGatewayImage,
		Recorder:         rec,
	}
	_, err = r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
	if !apierrors.IsConflict(err) {
		t.Fatalf("Reconcile() err = %v, want Conflict", err)
	}
	got := &v1.SSHGateway{}
	if getErr := base.Get(t.Context(), client.ObjectKeyFromObject(gw), got); getErr != nil {
		t.Fatal(getErr)
	}
	prog := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionProgrammed)
	if prog == nil || prog.Status != metav1.ConditionTrue {
		t.Fatalf("Conflict flipped Programmed condition to %+v, want preserved True", prog)
	}
	if evs := drainEvents(rec); hasEvent(evs, corev1.EventTypeWarning, v1.SSHReasonInvalid) {
		t.Fatalf("Conflict emitted spurious Warning Invalid event: %v", evs)
	}
}

func TestPhase2_ServiceTypeTransitionMergePatch(t *testing.T) {
	gw := makeUnitGateway("trans-gw")
	svcName := naming.SSHGatewayName(gw.Name)
	existingLB := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: svcName, Namespace: configNamespace},
		Spec: corev1.ServiceSpec{
			Type:                          corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy:         corev1.ServiceExternalTrafficPolicyLocal,
			HealthCheckNodePort:           31099,
			AllocateLoadBalancerNodePorts: new(true),
			LoadBalancerSourceRanges:      []string{testCIDR10},
			LoadBalancerClass:             new(testCustomLBClass),
			LoadBalancerIP:                testCustomLBIP,
			Ports: []corev1.ServicePort{{
				Name: sshPortName, Port: 2222, Protocol: corev1.ProtocolTCP, NodePort: 30123,
			}},
		},
	}
	cl := newTestFakeClient(t, existingLB)
	gw.Spec.ServiceType = corev1.ServiceTypeClusterIP
	desiredCIP := proxyService(gw, svcName, 2222, nil)
	if err := prepareServiceTypeTransition(t.Context(), cl, existingLB, desiredCIP); err != nil {
		t.Fatal(err)
	}
	got := &corev1.Service{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(existingLB), got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Type != corev1.ServiceTypeClusterIP ||
		got.Spec.ExternalTrafficPolicy != "" ||
		got.Spec.HealthCheckNodePort != 0 ||
		got.Spec.AllocateLoadBalancerNodePorts != nil ||
		len(got.Spec.LoadBalancerSourceRanges) != 0 ||
		got.Spec.LoadBalancerClass != nil ||
		got.Spec.LoadBalancerIP != "" ||
		len(got.Spec.Ports) != 1 || got.Spec.Ports[0].NodePort != 0 {
		t.Fatalf("Service after LB->ClusterIP transition = %+v", got.Spec)
	}
}

func TestPhase2_ConfigTooLargeRouteStatusSync(t *testing.T) {
	_, pub := mustGenEd25519(t)
	gw := makeUnitGateway("cap-gw")
	gw.Status.Addresses = []string{testExtHostAddr}
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "overflow-route", Namespace: testTenantNS, Generation: 1},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testPhase2User}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		gw, route,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
	)

	stateCache := NewGatewayStateCache()
	r := &SSHRouteReconciler{
		Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace, StateCache: stateCache,
	}
	routeKey := client.ObjectKeyFromObject(route)

	stateCache.SetConfigTooLarge(gw.Name, map[string]sshgateway.Problem{
		testTenantNS + "/" + route.Name: {
			Reason:  sshgateway.ReasonConfigTooLarge,
			Message: "gateway config exceeds maximum total size",
		},
	})
	select {
	case ev := <-stateCache.RouteEvents():
		if ev.Object.GetName() != route.Name || ev.Object.GetNamespace() != testTenantNS {
			t.Fatalf("unexpected generic event object: %+v", ev.Object)
		}
	default:
		t.Fatal("expected GenericEvent on RouteEvents() when route entered ConfigTooLarge")
	}

	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: routeKey}); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHRoute{}
	if err := cl.Get(t.Context(), routeKey, got); err != nil {
		t.Fatal(err)
	}
	acc := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionAccepted)
	if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonConfigTooLarge || got.Status.Endpoint != "" {
		t.Fatalf("overflow route status = (acc=%+v, endpoint=%q), want False/ConfigTooLarge + empty endpoint", acc, got.Status.Endpoint)
	}

	// Clearing ConfigTooLarge emits recovery event and restores Accepted=True + Endpoint.
	stateCache.SetConfigTooLarge(gw.Name, nil)
	select {
	case <-stateCache.RouteEvents():
	default:
		t.Fatal("expected GenericEvent on RouteEvents() when route left ConfigTooLarge")
	}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: routeKey}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(t.Context(), routeKey, got); err != nil {
		t.Fatal(err)
	}
	acc = meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionAccepted)
	if acc == nil || acc.Status != metav1.ConditionTrue || got.Status.Endpoint == "" {
		t.Fatalf("recovered route status = (acc=%+v, endpoint=%q), want True + endpoint", acc, got.Status.Endpoint)
	}
}

func TestPhase2_StateCacheGenerationKeyingZeroRetentionAndWatchEpochs(t *testing.T) {
	_, pub := mustGenEd25519(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	gw := makeUnitGateway("cache-gw")
	pol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "pol-1", Namespace: testTenantNS, UID: "pol-uid-1", Generation: 1, ResourceVersion: "10"},
		Spec: v1.SSHAccessPolicySpec{
			Mode:         v1.SSHAccessPolicyModeAllowList,
			AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{CIDR: testCIDR10}},
		},
	}
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "r-gen",
			Namespace:         testTenantNS,
			UID:               "route-uid-1",
			Generation:        1,
			ResourceVersion:   "20",
			CreationTimestamp: metav1.NewTime(now),
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testPhase2User}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	base := newTestFakeClient(t,
		gw, pol, route,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS, ResourceVersion: "1"}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS, ResourceVersion: "2"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testBackendSvc}},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS, ResourceVersion: "3"},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
	)
	spy := &spyTargetGetClient{Client: base, watchNS: testTenantNS}
	stateCache := NewGatewayStateCache()
	stateCache.EnableWatchEpochs()

	res1, err := planSSHGatewayWithCache(t.Context(), spy, configNamespace, "", false, gw, now, stateCache)
	if err != nil || res1.plan.AcceptedRoutes != 1 {
		t.Fatalf("initial plan = (%d, %v), want 1", res1.plan.AcceptedRoutes, err)
	}
	initialGets := spy.targetGets

	gotRoute := &v1.SSHRoute{}
	if err := base.Get(t.Context(), client.ObjectKeyFromObject(route), gotRoute); err != nil {
		t.Fatal(err)
	}
	gotRoute.Status.Endpoint = "ssh://deploy@example.com:2222"
	if err := base.Status().Update(t.Context(), gotRoute); err != nil {
		t.Fatal(err)
	}
	gotPol := &v1.SSHAccessPolicy{}
	if err := base.Get(t.Context(), client.ObjectKeyFromObject(pol), gotPol); err != nil {
		t.Fatal(err)
	}
	gotPol.Status.ActiveAllowedCIDRs = 1
	if err := base.Status().Update(t.Context(), gotPol); err != nil {
		t.Fatal(err)
	}

	res2, err := planSSHGatewayWithCache(t.Context(), spy, configNamespace, "", false, gw, now, stateCache)
	if err != nil || res2.plan.AcceptedRoutes != 1 {
		t.Fatalf("status-bump plan = (%d, %v), want 1", res2.plan.AcceptedRoutes, err)
	}
	if spy.targetGets != initialGets {
		t.Fatalf("watch-epoch cache hit triggered %d extra backend Gets, want 0", spy.targetGets-initialGets)
	}

	assertZeroRetentionShardCache(t, base, stateCache, gw, res1.plan)
}

func assertZeroRetentionShardCache(
	t *testing.T,
	base client.Client,
	stateCache *GatewayStateCache,
	gw *v1.SSHGateway,
	plan sshgateway.Plan,
) {
	t.Helper()
	shards1, err := stateCache.planShardsHinted(gw.Name, plan, shardPlanHint{}, sshgateway.DefaultMaxShardBytes)
	if err != nil || len(shards1) != 1 || len(shards1[0].Data) == 0 {
		t.Fatalf("first planShardsHinted = (%+v, %v), want materialized shard 0", shards1, err)
	}
	r := &SSHGatewayReconciler{Client: base, Scheme: base.Scheme(), GatewayNamespace: configNamespace, StateCache: stateCache}
	if err := r.reconcilePlannedConfigShards(t.Context(), gw, shards1); err != nil {
		t.Fatal(err)
	}
	if !stateCache.CanSkipOrphanShardList(gw.Name, 1) {
		t.Fatal("CanSkipOrphanShardList() = false after clean shard apply")
	}

	shards2, err := stateCache.planShardsHinted(gw.Name, plan, shardPlanHint{}, sshgateway.DefaultMaxShardBytes)
	if err != nil || len(shards2) != 1 || shards2[0].Data != nil {
		t.Fatalf("second planShardsHinted = (%+v, %v), want nil Data (zero-retention cache hit)", shards2, err)
	}
	if err := r.reconcilePlannedConfigShards(t.Context(), gw, shards2); err != nil {
		t.Fatal(err)
	}
	if shards2[0].Data != nil {
		t.Fatal("unchanged ConfigMap unnecessarily materialized plannedShard.Data")
	}

	cmKey := types.NamespacedName{Namespace: configNamespace, Name: naming.SSHGatewayConfigShardName(gw.Name, 0)}
	if err := base.Delete(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: cmKey.Namespace, Name: cmKey.Name}}); err != nil {
		t.Fatal(err)
	}
	stateCache.MarkShardsDirty(gw.Name)
	if stateCache.CanSkipOrphanShardList(gw.Name, 1) {
		t.Fatal("CanSkipOrphanShardList() = true after MarkShardsDirty")
	}
	if err := r.reconcilePlannedConfigShards(t.Context(), gw, shards2); err != nil {
		t.Fatal(err)
	}
	if len(shards2[0].Data) == 0 {
		t.Fatal("missing shard ConfigMap did not materialize plannedShard.Data on demand")
	}
	healed := &corev1.ConfigMap{}
	if err := base.Get(t.Context(), cmKey, healed); err != nil {
		t.Fatalf("shard ConfigMap was not self-healed: %v", err)
	}

	assertOrphanShardScaleCleanup(t, base, r, stateCache, gw, shards1)
}

func assertOrphanShardScaleCleanup(
	t *testing.T,
	base client.Client,
	r *SSHGatewayReconciler,
	stateCache *GatewayStateCache,
	gw *v1.SSHGateway,
	oneShard []plannedShard,
) {
	t.Helper()
	shard1File := sshgateway.RouteShardFileName(1)
	s1Bytes := []byte("shard1\n")
	twoShards := []plannedShard{
		oneShard[0],
		{
			Index:      1,
			FileName:   shard1File,
			ConfigHash: hashSingleConfigMapEntry(shard1File, s1Bytes),
			DataDigest: configMapDataDigestBytes(s1Bytes),
			SizeBytes:  len(s1Bytes),
			Data:       s1Bytes,
		},
	}
	if stateCache.CanSkipOrphanShardList(gw.Name, 2) {
		t.Fatal("CanSkipOrphanShardList(2) = true while appliedShardCount is 1")
	}
	if err := r.reconcilePlannedConfigShards(t.Context(), gw, twoShards); err != nil {
		t.Fatalf("scale-up reconcilePlannedConfigShards() err = %v", err)
	}
	if !stateCache.CanSkipOrphanShardList(gw.Name, 2) {
		t.Fatal("CanSkipOrphanShardList(2) = false after clean 2-shard apply")
	}
	if err := r.reconcilePlannedConfigShards(t.Context(), gw, oneShard); err != nil {
		t.Fatalf("scale-down reconcilePlannedConfigShards() err = %v", err)
	}
	shard1Key := types.NamespacedName{Namespace: configNamespace, Name: naming.SSHGatewayConfigShardName(gw.Name, 1)}
	if err := base.Get(t.Context(), shard1Key, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("orphan shard-1 after scale-down err = %v, want NotFound", err)
	}

	const partialBody = "partial\n"
	partialBytes := []byte(partialBody)
	partialShard := plannedShard{
		Index:      1,
		FileName:   shard1File,
		ConfigHash: hashSingleConfigMapEntry(shard1File, partialBytes),
		DataDigest: configMapDataDigest(partialBody),
		SizeBytes:  len(partialBytes),
		Data:       partialBytes,
	}
	if err := r.reconcilePlannedConfigShard(t.Context(), gw, shard1Key.Name, &partialShard); err != nil {
		t.Fatalf("reconcilePlannedConfigShard(partial) err = %v", err)
	}
	if stateCache.CanSkipOrphanShardList(gw.Name, 1) {
		t.Fatal("CanSkipOrphanShardList(1) = true after creating new shard-1")
	}
	if err := r.reconcilePlannedConfigShards(t.Context(), gw, oneShard); err != nil {
		t.Fatalf("cleanup reconcilePlannedConfigShards() err = %v", err)
	}
	if err := base.Get(t.Context(), shard1Key, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("orphan shard-1 after partial scale-up err = %v, want NotFound", err)
	}
}

func TestPhase2_TightenedWatchFanOut(t *testing.T) {
	// 1. Gateway-scoped username conflicts: same username on different gateways must NOT wake each other.
	rA1 := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "ra-1", Namespace: testTenantNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: testPhase2GWNameA}},
			Rules: []v1.SSHRouteRule{{
				Matches:     []v1.SSHRouteMatch{{Username: testPhase2User}},
				BackendRefs: []v1.SSHBackendRef{{Name: testTargetSvcName, Namespace: new(testTargetNS), Username: testBackendUser}},
			}},
		},
	}
	rA2 := rA1.DeepCopy()
	rA2.Name = "ra-2"
	rB1 := rA1.DeepCopy()
	rB1.Name = "rb-1"
	rB1.Spec.ParentRefs = []v1.ParentReference{{Name: testPhase2GWNameB}}
	rOther := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "rother", Namespace: testPhase2NSOther},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: testPhase2GWNameA}},
			Rules: []v1.SSHRouteRule{{
				Matches:     []v1.SSHRouteMatch{{Username: "otheruser"}},
				BackendRefs: []v1.SSHBackendRef{{Name: testOtherSvcName, Namespace: new(testTargetNS), Username: testBackendUser}},
			}},
		},
	}

	gwSel := makeUnitGateway("sel-gw")
	gwSel.Spec.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
		Namespaces: &v1.RouteNamespaces{
			From:     v1.RouteNamespacesSelector,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{testPhase2LabelEnv: testPhase2EnvProd}},
		},
	}

	cl := newTestFakeClient(t, gwSel, rA1, rA2, rB1, rOther)
	testCtx := t.Context()

	confReqs := conflictingRoutesForGatewayNS(testCtx, cl, configNamespace, rA1)
	wantA2 := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rA2)}
	if !slices.Equal(confReqs, []ctrl.Request{wantA2}) {
		t.Fatalf("conflictingRoutesForGatewayNS(rA1) = %v, want only [%v] (not rB1 on another gateway)", confReqs, wantA2)
	}

	// 2. SSHReferenceGrant old+new union filters by from.namespace and to.name.
	oldGrant := &v1.SSHReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "g1", Namespace: testTargetNS},
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: testTenantNS}},
			To:   []v1.SSHReferenceGrantTo{{Kind: kindService, Name: new(testTargetSvcName)}},
		},
	}
	newGrant := oldGrant.DeepCopy()
	newGrant.Spec.From[0].Namespace = testPhase2NSOther
	newGrant.Spec.To[0].Name = new(testOtherSvcName)
	grantRoutes := routesForReferenceGrantObjects(testCtx, cl, oldGrant, newGrant)
	if len(grantRoutes) != 4 {
		t.Fatalf("routesForReferenceGrantObjects(old, new) = %d, want 4 (union of both namespaces/services)", len(grantRoutes))
	}
	singleGrantRoutes := routesForReferenceGrantObjects(testCtx, cl, newGrant)
	if len(singleGrantRoutes) != 1 || singleGrantRoutes[0].Name != rOther.Name {
		t.Fatalf("routesForReferenceGrantObjects(new only) = %+v, want only %s", singleGrantRoutes, rOther.Name)
	}

	// 3. Service-scoped SSHAccessPolicy narrows lookups via indexRouteBackend.
	svcPol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "p-svc", Namespace: testTargetNS},
		Spec: v1.SSHAccessPolicySpec{
			TargetServiceNames: []string{testOtherSvcName},
		},
	}
	polRoutes := routesForAccessPolicyObjects(testCtx, cl, svcPol)
	if len(polRoutes) != 1 || polRoutes[0].Name != rOther.Name {
		t.Fatalf("routesForAccessPolicyObjects(service-scoped) = %+v, want only %s", polRoutes, rOther.Name)
	}

	// 4. Namespace update ignores namespaces with 0 routes or non-flipping labels; fires when selector flips.
	emptyNSOld := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "empty-ns"}}
	emptyNSNew := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "empty-ns", Labels: map[string]string{testPhase2LabelEnv: testPhase2EnvProd}}}
	if reqs := gatewayRequestsForNamespaceUpdate(testCtx, cl, configNamespace, emptyNSOld, emptyNSNew); len(reqs) != 0 {
		t.Fatalf("namespace with 0 routes enqueued gateways: %v", reqs)
	}

	noFlipOld := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS, Labels: map[string]string{testPhase2LabelEnv: testPhase2EnvDev}}}
	noFlipNew := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS, Labels: map[string]string{testPhase2LabelEnv: testPhase2EnvDev, "cost": "a"}}}
	if reqs := gatewayRequestsForNamespaceUpdate(testCtx, cl, configNamespace, noFlipOld, noFlipNew); len(reqs) != 0 {
		t.Fatalf("non-flipping label update enqueued gateways: %v", reqs)
	}
	if reqs := routesForNamespaceUpdate(testCtx, cl, configNamespace, noFlipOld, noFlipNew); len(reqs) != 0 {
		t.Fatalf("non-flipping label update enqueued routes: %v", reqs)
	}

	flipNew := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS, Labels: map[string]string{testPhase2LabelEnv: testPhase2EnvProd}}}
	if reqs := gatewayRequestsForNamespaceUpdate(testCtx, cl, configNamespace, noFlipOld, flipNew); len(reqs) != 1 || reqs[0].Name != gwSel.Name {
		t.Fatalf("flipping label update enqueued gateways %v, want [%s]", reqs, gwSel.Name)
	}
	if reqs := routesForNamespaceUpdate(testCtx, cl, configNamespace, noFlipOld, flipNew); len(reqs) != 3 {
		t.Fatalf("flipping label update enqueued %d routes, want 3 (ra-1, ra-2, rb-1)", len(reqs))
	}
}
