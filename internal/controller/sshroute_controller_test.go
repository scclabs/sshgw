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
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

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

// The route specs use their own project namespace: the project reconciler owns
// the namespaces of the projects it reconciles, and this one is not a project.
const (
	sshProject = "ssh"
	sshNS      = "project-" + sshProject
)

// createSSHService creates a Service exposing sshd on port 22 in sshNS.
func createSSHService(name string) *corev1.Service {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: sshNS, Name: name},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{testLabelApp: name},
			Ports: []corev1.ServicePort{{
				Name: sshPortName, Port: 22, TargetPort: intstr.FromInt32(22), Protocol: corev1.ProtocolTCP,
			}},
		},
	}
	ExpectWithOffset(1, k8sClient.Create(ctx, svc)).To(Succeed())
	return svc
}

// createSSHBackend creates a backend the way a platform does: a Service that
// exposes an sshd on port 22, and the Secret with the sshd host key. The Service
// selects no pod; the gateway only reads the Service and its Secret.
func createSSHBackend(name string) {
	svc := createSSHService(name)

	priv, _, err := sshgateway.GenerateEd25519()
	Expect(err).NotTo(HaveOccurred())
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: sshNS, Name: naming.SSHHostKeySecret(svc.Name),
		},
		Data: map[string][]byte{sshgateway.SSHHostKeyKey: priv},
	}
	Expect(k8sClient.Create(ctx, sec)).To(Succeed())
}

// newSSHRoute is a route in the route specs' namespace that logs username in to the
// backend Service, with the given authorized keys, through the platform gateway.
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

// routeCondition is the condition of the route named name on the platform
// gateway, or nil.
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

// routeReason is the reason of a route condition, or "" while it is missing.
func routeReason(name, typ string) func() string {
	return func() string {
		c := routeCondition(name, typ)
		if c == nil {
			return ""
		}
		return c.Reason
	}
}

var _ = Describe("SSH route controller", Ordered, func() {
	const backend = "route-agent"
	var keys string

	BeforeAll(func() {
		ensureSSHGateway()
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: sshNS},
		}))).To(Succeed())
		createSSHBackend(backend)

		_, pub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		keys = pub
	})

	It("attaches a route and writes one pipe per rule", func() {
		route := newSSHRoute("agent-login", "route-alice", backend, keys)
		Expect(k8sClient.Create(ctx, route)).To(Succeed())

		Eventually(routeReason("agent-login", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonAccepted))
		Eventually(routeReason("agent-login", v1.SSHConditionResolvedRefs), timeout, interval).Should(Equal(v1.SSHReasonResolvedRefs))

		var matched []sshgateway.LuaRouteEntry
		Eventually(func() []sshgateway.LuaRouteEntry {
			entries, err := gatewayLuaRoutes()
			if err != nil {
				return nil
			}
			matched = luaRoutesAdmitting(entries, "route-alice")
			return matched
		}, timeout, interval).Should(HaveLen(1))
		Expect(matched[0].Backend).To(Equal("route-agent.project-ssh.svc:22"))
		Expect(matched[0].BackendUser).To(Equal(testBackendUser))
		Expect(matched[0].Usernames).To(Equal([]string{"route-alice"}))
		Expect(matched[0].WireKeysHex).To(Equal([]string{wireKeyHexOf(keys)}))
		Expect(matched[0].KnownHostsLine).To(HavePrefix("route-agent.project-ssh.svc "))
	})

	It("rejects a route whose authorized key carries options", func() {
		route := newSSHRoute("bad-key", "bad-key-user", backend, `command="true" `+keys)
		Expect(k8sClient.Create(ctx, route)).To(Succeed())

		Eventually(routeReason("bad-key", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonInvalidAuthorizedKeys))
		// An unreadable configuration counts as served, so the spec cannot pass on it.
		Consistently(func() bool {
			entries, err := gatewayLuaRoutes()
			if err != nil {
				return true
			}
			return len(luaRoutesAdmitting(entries, "bad-key-user")) > 0
		}, 2*time.Second, interval).Should(BeFalse())
	})

	It("reports a backend that does not exist", func() {
		route := newSSHRoute("no-backend", "missing-user", "absent", keys)
		Expect(k8sClient.Create(ctx, route)).To(Succeed())

		Eventually(routeReason("no-backend", v1.SSHConditionResolvedRefs), timeout, interval).Should(Equal(v1.SSHReasonBackendNotFound))
	})

	It("gives a username claimed by an older route to the older route", func() {
		route := newSSHRoute("claim-again", "route-alice", backend, keys)
		Expect(k8sClient.Create(ctx, route)).To(Succeed())

		Eventually(routeReason("claim-again", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonUsernameConflict))
		Eventually(routeReason("agent-login", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonAccepted))

		// Renaming the older route's username must re-enqueue and unblock the contending route.
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			older := &v1.SSHRoute{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: sshNS, Name: "agent-login"}, older); err != nil {
				return err
			}
			older.Spec.Rules[0].Matches[0].Username = "route-alice-v2"
			return k8sClient.Update(ctx, older)
		})).To(Succeed())

		Eventually(routeReason("claim-again", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonAccepted))
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route))).To(Succeed())
			_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
				older := &v1.SSHRoute{}
				if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: sshNS, Name: "agent-login"}, older); err != nil {
					return client.IgnoreNotFound(err)
				}
				older.Spec.Rules[0].Matches[0].Username = "route-alice"
				return k8sClient.Update(ctx, older)
			})
		})
	})

	It("renders source CIDR ACL rules into the Lua router ConfigMap", func() {
		route := newSSHRoute("cidr-route", "cidr-alice", backend, keys)
		route.Spec.Rules[0].AllowedCIDRs = []string{"10.0.0.5/8"}
		route.Spec.Rules[0].DeniedCIDRs = []string{"10.1.0.9/16"}
		Expect(k8sClient.Create(ctx, route)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route))).To(Succeed())
		})

		Eventually(routeReason("cidr-route", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonAccepted))

		gwCMKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayName(sshGatewayName)}
		Eventually(func(g Gomega) {
			entries, err := gatewayLuaRoutes()
			g.Expect(err).NotTo(HaveOccurred())
			matched := luaRoutesAdmitting(entries, "cidr-alice")
			g.Expect(matched).To(HaveLen(1))
			g.Expect(matched[0].WireKeysHex).To(Equal([]string{wireKeyHexOf(keys)}))
			g.Expect(matched[0].AllowedCIDRs).To(Equal([]string{testCIDR10}))
			g.Expect(matched[0].DeniedCIDRs).To(Equal([]string{"10.1.0.0/16"}))

			cm := &corev1.ConfigMap{}
			g.Expect(k8sClient.Get(ctx, gwCMKey, cm)).To(Succeed())
			script := cm.Data[sshgateway.RouterScriptFileName]
			g.Expect(script).To(ContainSubstring("sshpiper_on_new_connection"))
			g.Expect(script).To(ContainSubstring("sshpiper_on_next_auth_methods"))
			g.Expect(script).To(ContainSubstring("sshpiper_on_publickey"))
			g.Expect(script).NotTo(ContainSubstring("sshpiper_on_password"))
		}, timeout, interval).Should(Succeed())
	})

	It("rejects a route with an invalid source CIDR", func() {
		route := newSSHRoute("bad-cidr", "bad-cidr-user", backend, keys)
		route.Spec.Rules[0].AllowedCIDRs = []string{"invalid-cidr"}
		Expect(k8sClient.Create(ctx, route)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route))).To(Succeed())
		})

		Eventually(routeReason("bad-cidr", v1.SSHConditionAccepted), timeout, interval).Should(Equal(v1.SSHReasonInvalidCIDR))
		Consistently(func() bool {
			entries, err := gatewayLuaRoutes()
			if err != nil {
				return true
			}
			return len(luaRoutesAdmitting(entries, "bad-cidr-user")) > 0
		}, 2*time.Second, interval).Should(BeFalse())
	})

	It("publishes a copy-pasteable ssh endpoint when accepted on a gateway with an address", func() {
		gw := &v1.SSHGateway{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, gw)).To(Succeed())
		origSpec := gw.Spec.DeepCopy()
		DeferCleanup(func() {
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				latest := &v1.SSHGateway{}
				if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
					return client.IgnoreNotFound(err)
				}
				latest.Spec = *origSpec
				return k8sClient.Update(ctx, latest)
			})).To(Succeed())
		})
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return err
			}
			latest.Spec.ExternalHost = testExtHost
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		route := newSSHRoute("endpoint-route", "endpoint-alice", backend, keys)
		Expect(k8sClient.Create(ctx, route)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route))).To(Succeed())
		})

		Eventually(func() string {
			latest := &v1.SSHRoute{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(route), latest); err != nil {
				return ""
			}
			return latest.Status.Endpoint
		}, timeout, interval).Should(Equal("ssh://endpoint-alice@" + testExtHostAddr))

		Expect(formatSSHEndpoint(testAliceUser, []string{"ssh.example.com:22"})).To(Equal("ssh://alice@ssh.example.com"))
		Expect(formatSSHEndpoint(testAliceUser, []string{testExtHostAddr})).To(Equal("ssh://alice@" + testExtHostAddr))
		Expect(formatSSHEndpoint("", []string{testExtHostAddr})).To(BeEmpty())
		Expect(formatSSHEndpoint(testAliceUser, nil)).To(BeEmpty())

		// A route whose backend cannot be resolved must NOT publish an endpoint.
		missing := newSSHRoute("missing-endpoint-route", "missing-ep-alice", "absent-svc", keys)
		Expect(k8sClient.Create(ctx, missing)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, missing))).To(Succeed())
		})
		Eventually(routeReason("missing-endpoint-route", v1.SSHConditionResolvedRefs), timeout, interval).
			Should(Equal(v1.SSHReasonBackendNotFound))
		Consistently(func() string {
			latest := &v1.SSHRoute{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(missing), latest); err != nil {
				return "err"
			}
			return latest.Status.Endpoint
		}, 2*time.Second, interval).Should(BeEmpty())
	})

	It("supports inline backend hostKey and public-key-only hostkey Secrets", func() {
		// Service without any <service>-hostkey Secret, pinned directly via inline hostKey.
		inlineSvc := createSSHService("inline-hostkey-svc")
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, inlineSvc))).To(Succeed())
		})

		_, inlineHostPub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		inlineRoute := newSSHRoute("inline-hostkey-route", "inline-alice", inlineSvc.Name, keys)
		inlineRoute.Spec.Rules[0].BackendRefs[0].HostKey = inlineHostPub
		Expect(k8sClient.Create(ctx, inlineRoute)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, inlineRoute))).To(Succeed())
		})

		Eventually(routeReason("inline-hostkey-route", v1.SSHConditionAccepted), timeout, interval).
			Should(Equal(v1.SSHReasonAccepted))
		Eventually(routeReason("inline-hostkey-route", v1.SSHConditionResolvedRefs), timeout, interval).
			Should(Equal(v1.SSHReasonResolvedRefs))

		// Service whose <service>-hostkey Secret holds a public key line instead of a private PEM.
		pubSecSvc := createSSHService("pubsec-svc")
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pubSecSvc))).To(Succeed())
		})
		_, secHostPub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		pubSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: sshNS, Name: naming.SSHHostKeySecret(pubSecSvc.Name),
			},
			Data: map[string][]byte{sshgateway.SSHHostKeyKey: []byte(secHostPub + "\n")},
		}
		Expect(k8sClient.Create(ctx, pubSec)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pubSec))).To(Succeed())
		})

		pubSecRoute := newSSHRoute("pubsec-route", "pubsec-alice", pubSecSvc.Name, keys)
		Expect(k8sClient.Create(ctx, pubSecRoute)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pubSecRoute))).To(Succeed())
		})
		Eventually(routeReason("pubsec-route", v1.SSHConditionResolvedRefs), timeout, interval).
			Should(Equal(v1.SSHReasonResolvedRefs))

		// Inline hostKey must reject private PEM keys (report HostKeyNotFound).
		privPEM, _, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		badInline := newSSHRoute("bad-inline-hostkey", "bad-inline-alice", inlineSvc.Name, keys)
		badInline.Spec.Rules[0].BackendRefs[0].HostKey = string(privPEM)
		Expect(k8sClient.Create(ctx, badInline)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, badInline))).To(Succeed())
		})
		Eventually(routeReason("bad-inline-hostkey", v1.SSHConditionResolvedRefs), timeout, interval).
			Should(Equal(v1.SSHReasonHostKeyNotFound))
	})
})

func wireKeyHexOf(pubLine string) string {
	pub, err := sshgateway.ParsePublicKey(pubLine)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	return hex.EncodeToString(pub.Marshal())
}

func splitCSVNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// parseLuaRouteShard parses a compact routes-NN.dat shard payload into entries.
func parseLuaRouteShard(raw string) ([]sshgateway.LuaRouteEntry, error) {
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 || len(strings.TrimSpace(lines[0])) != 64 {
		return nil, fmt.Errorf("missing or malformed 64-hex shard revision header")
	}
	keysets := make(map[string][]string)
	hostKeys := make(map[string]string)
	var entries []sshgateway.LuaRouteEntry
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		switch parts[0] {
		case "G":
			if len(parts) < 4 {
				return nil, fmt.Errorf("malformed G record: %q", line)
			}
		case "K":
			if len(parts) < 3 {
				return nil, fmt.Errorf("malformed K record: %q", line)
			}
			keysets[parts[1]] = splitCSVNonEmpty(parts[2])
		case "H":
			if len(parts) < 3 {
				return nil, fmt.Errorf("malformed H record: %q", line)
			}
			hostKeys[parts[1]] = parts[2]
		case "R":
			if len(parts) < 8 {
				return nil, fmt.Errorf("malformed R record: %q", line)
			}
			entries = append(entries, sshgateway.LuaRouteEntry{
				Usernames:      splitCSVNonEmpty(parts[1]),
				Backend:        parts[2],
				BackendUser:    parts[3],
				WireKeysHex:    slices.Clone(keysets[parts[4]]),
				KnownHostsLine: hostKeys[parts[5]],
				AllowedCIDRs:   splitCSVNonEmpty(parts[6]),
				DeniedCIDRs:    splitCSVNonEmpty(parts[7]),
			})
		default:
			return nil, fmt.Errorf("unexpected shard record type %q", parts[0])
		}
	}
	return entries, nil
}

// gatewayLuaRoutes reads all Lua route entries of the platform gateway across shards.
func gatewayLuaRoutes() ([]sshgateway.LuaRouteEntry, error) {
	entries, _, err := readAllGatewayLuaRoutes(sshGatewayName)
	return entries, err
}

// luaRoutesAdmitting returns the Lua route entries that admit username.
func luaRoutesAdmitting(entries []sshgateway.LuaRouteEntry, username string) []sshgateway.LuaRouteEntry {
	var out []sshgateway.LuaRouteEntry
	for _, entry := range entries {
		if slices.Contains(entry.Usernames, username) {
			out = append(out, entry)
		}
	}
	return out
}
