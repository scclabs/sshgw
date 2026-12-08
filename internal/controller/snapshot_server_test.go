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
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const testHyperscaleSnapURL = "http://sshgw-controller-manager-snapshot.sshgw-system.svc.cluster.local:9443/v1/gateways/hyper-gw/manifest"

func TestSnapshotServerPublishVerifyAndServe(t *testing.T) {
	srv, err := NewSnapshotServer(":9443", nil)
	if err != nil {
		t.Fatalf("NewSnapshotServer: %v", err)
	}
	if srv.PublicKeyBase64() == "" {
		t.Fatalf("expected non-empty PublicKeyBase64")
	}
	if got := srv.AdvertiseURL("sshgw-system", "gw-1"); got != "http://sshgw-controller-manager-snapshot.sshgw-system.svc.cluster.local:9443/v1/gateways/gw-1/manifest" {
		t.Fatalf("AdvertiseURL = %q", got)
	}

	payload0 := []byte("shard-0-envelope-bytes")
	payload1 := []byte("shard-1-envelope-bytes")
	manifest, err := srv.Publish("gw-1", 42, 0, 2, 2, map[int][]byte{
		0: payload0,
		1: payload1,
	}, map[int]int{0: 10, 1: 20})
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := manifest.Verify(srv.PublicKey()); err != nil {
		t.Fatalf("Verify published manifest: %v", err)
	}

	h := srv.Handler()

	// Healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}

	// Manifest endpoint
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, want 200", rec.Code)
	}
	decoded, err := sshgateway.DecodeSnapshotManifest(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("DecodeSnapshotManifest: %v", err)
	}
	if err := decoded.Verify(srv.PublicKey()); err != nil {
		t.Fatalf("Verify served manifest: %v", err)
	}
	if decoded.Generation != 42 || decoded.PartitionIndex != 0 || decoded.PartitionCount != 2 || len(decoded.Shards) != 2 {
		t.Fatalf("unexpected decoded manifest: %+v", decoded)
	}

	// Shard endpoint
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/shards/1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("shard 1 status = %d, want 200", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), payload1) {
		t.Fatalf("shard 1 payload mismatch")
	}
	if err := decoded.VerifyShardData(1, rec.Body.Bytes()); err != nil {
		t.Fatalf("VerifyShardData: %v", err)
	}

	// Method not allowed & not found
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/gateways/gw-1/manifest", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST manifest status = %d, want 405", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/shards/99", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing shard status = %d, want 404", rec.Code)
	}

	srv.Delete("gw-1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted gateway manifest status = %d, want 404", rec.Code)
	}
}

func TestHyperscaleDeploymentSnapshotCacheAndNetworkPolicy(t *testing.T) {
	gw := makeUnitGateway("hyper-gw")
	gw.Spec.ScaleProfile = v1.SSHScaleProfileHyperscale
	gw.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}

	cfg := validatedGatewayConfig{
		listener:             gw.Spec.Listeners[0],
		snapshotURL:          testHyperscaleSnapURL,
		snapshotVerifyPubKey: "dGVzdC1wdWJrZXk=",
	}

	dep := proxyDeployment(gw, naming.SSHGatewayName(gw.Name), testGatewayImage, cfg, "sshgw-hyper-gw-hostkey", testHostKeyHash)
	assertHyperscaleProxyDeploymentHardening(t, dep)
	assertHyperscaleSnapshotCacheVolume(t, dep)
	assertHyperscaleSnapshotNetworkPolicy(t, gw)
}

func assertHyperscaleProxyDeploymentHardening(t *testing.T, dep *appsv1.Deployment) {
	t.Helper()
	c := dep.Spec.Template.Spec.Containers[0]
	if !slices.Contains(c.Args, "--snapshot-cache-dir") || !slices.Contains(c.Args, proxySnapshotCacheDir) {
		t.Fatalf("Hyperscale proxy args missing --snapshot-cache-dir %s: %v", proxySnapshotCacheDir, c.Args)
	}
	if !slices.Contains(c.Args, "--snapshot-url") || !slices.Contains(c.Args, testHyperscaleSnapURL) {
		t.Fatalf("Hyperscale proxy args missing --snapshot-url: %v", c.Args)
	}
	if c.SecurityContext == nil || c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatalf("expected ReadOnlyRootFilesystem=true, got %+v", c.SecurityContext)
	}
	if dep.Spec.Template.Spec.AutomountServiceAccountToken == nil || *dep.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatalf("expected AutomountServiceAccountToken=false")
	}
}

func assertHyperscaleSnapshotCacheVolume(t *testing.T, dep *appsv1.Deployment) {
	t.Helper()
	c := dep.Spec.Template.Spec.Containers[0]
	var hasMount, hasVol bool
	for _, m := range c.VolumeMounts {
		if m.Name == proxySnapshotCacheVolume && m.MountPath == proxySnapshotCacheDir && !m.ReadOnly {
			hasMount = true
		}
	}
	for _, v := range dep.Spec.Template.Spec.Volumes {
		if v.Name == proxySnapshotCacheVolume && v.EmptyDir != nil && v.EmptyDir.SizeLimit != nil &&
			v.EmptyDir.SizeLimit.String() == defaultSnapshotCacheEmptyDirSize {
			hasVol = true
		}
	}
	if !hasMount || !hasVol {
		t.Fatalf("Hyperscale snapshot cache mount/volume missing: hasMount=%v hasVol=%v", hasMount, hasVol)
	}
}

func assertHyperscaleSnapshotNetworkPolicy(t *testing.T, gw *v1.SSHGateway) {
	t.Helper()
	np := proxyNetworkPolicyWithSnapshot(
		gw, naming.SSHGatewayName(gw.Name), gw.Spec.Listeners[0], []string{testTenantNS}, testHyperscaleSnapURL,
	)
	var hasSnapEgress bool
	for _, rule := range np.Spec.Egress {
		for _, p := range rule.Ports {
			if p.Protocol != nil && *p.Protocol == corev1.ProtocolTCP && p.Port != nil && p.Port.IntVal == 9443 {
				if len(rule.To) == 1 && rule.To[0].NamespaceSelector != nil &&
					rule.To[0].NamespaceSelector.MatchLabels[labelNamespaceMetadataName] == "sshgw-system" {
					hasSnapEgress = true
				}
			}
		}
	}
	if !hasSnapEgress {
		t.Fatalf("Hyperscale NetworkPolicy missing TCP:9443 egress to sshgw-system: %+v", np.Spec.Egress)
	}
}

func TestCacheOptionsLegacyClusterSecretRead(t *testing.T) {
	optsDefault := CacheOptions(configNamespace, "", false)
	var secDefault cache.ByObject
	for obj, byObj := range optsDefault.ByObject {
		if _, ok := obj.(*corev1.Secret); ok {
			secDefault = byObj
		}
	}
	if len(secDefault.Namespaces) != 1 {
		t.Fatalf("default Secret cache namespaces = %v, want only %s", secDefault.Namespaces, configNamespace)
	}
	if _, ok := secDefault.Namespaces[configNamespace]; !ok {
		t.Fatalf("default Secret cache missing %s", configNamespace)
	}

	optsLegacy := CacheOptions(configNamespace, "", true)
	var secLegacy cache.ByObject
	for obj, byObj := range optsLegacy.ByObject {
		if _, ok := obj.(*corev1.Secret); ok {
			secLegacy = byObj
		}
	}
	gwCfg, hasGW := secLegacy.Namespaces[configNamespace]
	allCfg, hasAll := secLegacy.Namespaces[cache.AllNamespaces]
	if !hasGW || !hasAll {
		t.Fatalf("legacy Secret cache namespaces = %v, want %s and AllNamespaces", secLegacy.Namespaces, configNamespace)
	}
	if gwCfg.LabelSelector == nil || gwCfg.LabelSelector.String() != labels.Everything().String() {
		t.Fatalf("legacy gatewayNamespace Secret LabelSelector = %v, want Everything", gwCfg.LabelSelector)
	}
	wantAll := naming.LabelAuthorizedKeys + "=true"
	if allCfg.LabelSelector == nil || allCfg.LabelSelector.String() != wantAll {
		t.Fatalf("legacy AllNamespaces Secret LabelSelector = %v, want %q", allCfg.LabelSelector, wantAll)
	}
}
