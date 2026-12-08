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
	"fmt"
	"net/netip"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	sshNS            = "route-tests"
	routeTestBackend = "route-agent"
)

func createSSHService(t *testing.T, name string) *corev1.Service {
	t.Helper()
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: sshNS, Name: name},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{testLabelApp: name},
			Ports: []corev1.ServicePort{{
				Name: sshPortName, Port: 22, TargetPort: intstr.FromInt32(22), Protocol: corev1.ProtocolTCP,
			}},
		},
	}
	if err := k8sClient.Create(ctx, svc); err != nil {
		t.Fatalf("create Service %s: %v", name, err)
	}
	return svc
}

// createSSHBackend creates a backend Service and its <service>-hostkey ConfigMap
// holding the sshd Ed25519 public key.
func createSSHBackend(t *testing.T, name string) (*corev1.Service, string) {
	t.Helper()
	svc := createSSHService(t, name)

	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: sshNS,
			Name:      naming.SSHHostKeySecret(svc.Name),
			Labels:    map[string]string{naming.LabelHostKeys: boolTrueString},
		},
		Data: map[string]string{naming.HostPublicKeysDataKey: pub + "\n"},
	}
	if err := k8sClient.Create(ctx, cm); err != nil {
		t.Fatalf("create hostkey ConfigMap %s: %v", cm.Name, err)
	}
	return svc, pub
}

func newSSHRoute(name, username, backend string, keys ...string) *v1.SSHRoute {
	return &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: sshNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: username}},
				AuthorizedKeys: keys,
				BackendRefs:    []v1.SSHBackendRef{{Name: backend, Username: testBackendUser}},
			}},
		},
	}
}

func routeCondition(name, typ string) *metav1.Condition {
	route := &v1.SSHRoute{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: sshNS, Name: name}, route); err != nil {
		return nil
	}
	for _, p := range route.Status.Parents {
		if p.ControllerName == v1.SSHGatewayControllerName {
			return meta.FindStatusCondition(p.Conditions, typ)
		}
	}
	return nil
}

func waitRouteReason(t *testing.T, name, typ, want string) {
	t.Helper()
	eventually(t, func() error {
		c := routeCondition(name, typ)
		if c == nil || c.Reason != want {
			var got string
			if c != nil {
				got = c.Reason
			}
			return fmt.Errorf("route %s %s reason = %q, want %q", name, typ, got, want)
		}
		return nil
	})
}

func lookupGatewayUser(username string) (*sshgateway.BinaryShard, sshgateway.BinaryRouteRef, bool, error) {
	list := &corev1.ConfigMapList{}
	if err := k8sClient.List(ctx, list,
		client.InNamespace(configNamespace),
		client.MatchingLabels{
			naming.LabelManagedBy:  naming.ManagedBy,
			naming.LabelComponent:  naming.ComponentSSHGateway,
			naming.LabelSSHGateway: sshGatewayName,
		},
	); err != nil {
		return nil, sshgateway.BinaryRouteRef{}, false, err
	}
	for i := range list.Items {
		cm := &list.Items[i]
		for fileName, raw := range cm.BinaryData {
			_ = fileName
			uncomp, err := sshgateway.DecompressShardEnvelope(raw)
			if err != nil {
				return nil, sshgateway.BinaryRouteRef{}, false, err
			}
			bs, err := sshgateway.OpenBinaryShard(uncomp)
			if err != nil {
				return nil, sshgateway.BinaryRouteRef{}, false, err
			}
			if ref, ok := bs.LookupUser(username); ok {
				return bs, ref, true, nil
			}
		}
	}
	return nil, sshgateway.BinaryRouteRef{}, false, nil
}

func TestSSHRouteController(t *testing.T) {
	ensureSSHGateway(t)
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: sshNS},
	})); err != nil {
		t.Fatalf("create namespace %s: %v", sshNS, err)
	}

	backendSvc, hostPubLine := createSSHBackend(t, routeTestBackend)
	_, keys, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}

	t.Run("attaches a route and writes BinaryShard entry with ClusterIP", func(t *testing.T) {
		testRouteAttachAndBinaryShard(t, backendSvc, hostPubLine, keys)
	})
	t.Run("rejects a route whose authorized key carries options", func(t *testing.T) {
		testRouteRejectsAuthorizedKeyOptions(t, keys)
	})
	t.Run("reports a backend that does not exist", func(t *testing.T) {
		testRouteMissingBackend(t, keys)
	})
	t.Run("gives a username claimed by an older route to the older route", func(t *testing.T) {
		testRouteUsernameConflictOlderWins(t, keys)
	})
	t.Run("renders source CIDR ACL rules into BinaryShard", func(t *testing.T) {
		testRouteSourceCIDRACL(t, keys)
	})
	t.Run("rejects a route with an invalid source CIDR", func(t *testing.T) {
		testRouteInvalidSourceCIDR(t, keys)
	})
	t.Run("publishes ssh endpoint when accepted on a gateway with an address", func(t *testing.T) {
		testRoutePublishesEndpoint(t, keys)
	})
	t.Run("supports inline hostKey, public-key ConfigMap, and rejects private key PEMs", func(t *testing.T) {
		testRouteInlineHostKey(t, keys)
	})
}

func testRouteAttachAndBinaryShard(t *testing.T, backendSvc *corev1.Service, hostPubLine, keys string) {
	t.Helper()
	hostPub, err := sshgateway.ParsePublicKey(hostPubLine)
	if err != nil {
		t.Fatalf("ParsePublicKey(hostPub): %v", err)
	}
	clientPub, err := sshgateway.ParsePublicKey(keys)
	if err != nil {
		t.Fatalf("ParsePublicKey(client): %v", err)
	}

	route := newSSHRoute("agent-login", "route-alice", routeTestBackend, keys)
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create route: %v", err)
	}

	waitRouteReason(t, "agent-login", v1.SSHConditionAccepted, v1.SSHReasonAccepted)
	waitRouteReason(t, "agent-login", v1.SSHConditionResolvedRefs, v1.SSHReasonResolvedRefs)

	var shard *sshgateway.BinaryShard
	var slot sshgateway.BinaryRouteRef
	eventually(t, func() error {
		var found bool
		var lookupErr error
		shard, slot, found, lookupErr = lookupGatewayUser("route-alice")
		if lookupErr != nil {
			return lookupErr
		}
		if !found {
			return fmt.Errorf("route-alice not yet in gateway binary shard")
		}
		return nil
	})
	wantBackend := backendSvc.Spec.ClusterIP + ":22"
	if shard.Backend(slot) != wantBackend {
		t.Fatalf("Backend = %q, want %q", shard.Backend(slot), wantBackend)
	}
	if !shard.ResolvedClusterIP(slot) {
		t.Fatalf("expected ResolvedClusterIP=true")
	}
	if shard.BackendUser(slot) != testBackendUser {
		t.Fatalf("BackendUser = %q, want %q", shard.BackendUser(slot), testBackendUser)
	}
	if !shard.AuthorizeKey(slot, clientPub.Marshal()) {
		t.Fatalf("expected client key to be authorized")
	}
	if !shard.MatchHostKey(slot, hostPub.Marshal()) {
		t.Fatalf("expected backend host key to match")
	}
}

func testRouteRejectsAuthorizedKeyOptions(t *testing.T, keys string) {
	t.Helper()
	route := newSSHRoute("bad-key", "bad-key-user", routeTestBackend, `command="true" `+keys)
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create bad-key route: %v", err)
	}

	waitRouteReason(t, "bad-key", v1.SSHConditionAccepted, v1.SSHReasonInvalidAuthorizedKeys)
	consistently(t, 2*time.Second, func() error {
		_, _, found, err := lookupGatewayUser("bad-key-user")
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("bad-key-user must not be programmed")
		}
		return nil
	})
}

func testRouteMissingBackend(t *testing.T, keys string) {
	t.Helper()
	route := newSSHRoute("no-backend", "missing-user", "absent", keys)
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create no-backend route: %v", err)
	}
	waitRouteReason(t, "no-backend", v1.SSHConditionResolvedRefs, v1.SSHReasonBackendNotFound)
}

func testRouteUsernameConflictOlderWins(t *testing.T, keys string) {
	t.Helper()
	route := newSSHRoute("claim-again", "route-alice", routeTestBackend, keys)
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create claim-again: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, route))
		_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			older := &v1.SSHRoute{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: sshNS, Name: "agent-login"}, older); err != nil {
				return client.IgnoreNotFound(err)
			}
			older.Spec.Rules[0].Matches[0].Username = "route-alice"
			return k8sClient.Update(ctx, older)
		})
	})

	waitRouteReason(t, "claim-again", v1.SSHConditionAccepted, v1.SSHReasonUsernameConflict)
	waitRouteReason(t, "agent-login", v1.SSHConditionAccepted, v1.SSHReasonAccepted)

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		older := &v1.SSHRoute{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: sshNS, Name: "agent-login"}, older); err != nil {
			return err
		}
		older.Spec.Rules[0].Matches[0].Username = "route-alice-v2"
		return k8sClient.Update(ctx, older)
	}); err != nil {
		t.Fatalf("rename older route: %v", err)
	}
	waitRouteReason(t, "claim-again", v1.SSHConditionAccepted, v1.SSHReasonAccepted)
}

func testRouteSourceCIDRACL(t *testing.T, keys string) {
	t.Helper()
	route := newSSHRoute("cidr-route", "cidr-alice", routeTestBackend, keys)
	route.Spec.Rules[0].AllowedCIDRs = []string{"10.0.0.5/8"}
	route.Spec.Rules[0].DeniedCIDRs = []string{"10.1.0.9/16"}
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create cidr-route: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, route))
	})

	waitRouteReason(t, "cidr-route", v1.SSHConditionAccepted, v1.SSHReasonAccepted)
	eventually(t, func() error {
		shard, slot, found, err := lookupGatewayUser("cidr-alice")
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("cidr-alice not found yet")
		}
		nowUnix := time.Now().Unix()
		if allowed, _ := shard.CheckACL(slot, netip.MustParseAddr("10.2.0.1"), nowUnix); !allowed {
			return fmt.Errorf("expected 10.2.0.1 allowed")
		}
		if allowed, _ := shard.CheckACL(slot, netip.MustParseAddr("10.1.0.1"), nowUnix); allowed {
			return fmt.Errorf("expected 10.1.0.1 denied")
		}
		return nil
	})
}

func testRouteInvalidSourceCIDR(t *testing.T, keys string) {
	t.Helper()
	route := newSSHRoute("bad-cidr", "bad-cidr-user", routeTestBackend, keys)
	route.Spec.Rules[0].AllowedCIDRs = []string{"invalid-cidr"}
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create bad-cidr: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, route))
	})
	waitRouteReason(t, "bad-cidr", v1.SSHConditionAccepted, v1.SSHReasonInvalidCIDR)
}

func testRoutePublishesEndpoint(t *testing.T, keys string) {
	t.Helper()
	gw := &v1.SSHGateway{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, gw); err != nil {
		t.Fatalf("get gw: %v", err)
	}
	origSpec := gw.Spec.DeepCopy()
	t.Cleanup(func() {
		_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return client.IgnoreNotFound(err)
			}
			latest.Spec = *origSpec
			return k8sClient.Update(ctx, latest)
		})
	})
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
			return err
		}
		latest.Spec.ExternalHost = testExtHost
		return k8sClient.Update(ctx, latest)
	}); err != nil {
		t.Fatalf("set externalHost: %v", err)
	}

	route := newSSHRoute("endpoint-route", "endpoint-alice", routeTestBackend, keys)
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatalf("create endpoint-route: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, route))
	})

	eventually(t, func() error {
		latest := &v1.SSHRoute{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(route), latest); err != nil {
			return err
		}
		want := "ssh://endpoint-alice@" + testExtHostAddr
		if latest.Status.Endpoint != want {
			return fmt.Errorf("endpoint = %q, want %q", latest.Status.Endpoint, want)
		}
		return nil
	})
}

func testRouteInlineHostKey(t *testing.T, keys string) {
	t.Helper()
	inlineSvc := createSSHService(t, "inline-hostkey-svc")
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, inlineSvc))
	})

	_, inlineHostPub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	inlineRoute := newSSHRoute("inline-hostkey-route", "inline-alice", inlineSvc.Name, keys)
	inlineRoute.Spec.Rules[0].BackendRefs[0].HostKey = inlineHostPub
	if err := k8sClient.Create(ctx, inlineRoute); err != nil {
		t.Fatalf("create inlineRoute: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, inlineRoute))
	})
	waitRouteReason(t, "inline-hostkey-route", v1.SSHConditionAccepted, v1.SSHReasonAccepted)
	waitRouteReason(t, "inline-hostkey-route", v1.SSHConditionResolvedRefs, v1.SSHReasonResolvedRefs)

	// Inline hostKey must reject private PEM keys (report HostKeyNotFound).
	privPEM, _, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	badInline := newSSHRoute("bad-inline-hostkey", "bad-inline-alice", inlineSvc.Name, keys)
	badInline.Spec.Rules[0].BackendRefs[0].HostKey = string(privPEM)
	if err := k8sClient.Create(ctx, badInline); err != nil {
		t.Fatalf("create badInline: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, badInline))
	})
	waitRouteReason(t, "bad-inline-hostkey", v1.SSHConditionResolvedRefs, v1.SSHReasonHostKeyNotFound)
}
