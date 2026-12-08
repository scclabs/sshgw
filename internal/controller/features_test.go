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
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func ensureTestNamespace(name string) {
	ExpectWithOffset(1, client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}))).To(Succeed())
}

func createBackendInNS(ns, name string) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{testLabelApp: name},
			Ports: []corev1.ServicePort{{
				Name: sshPortName, Port: 22, TargetPort: intstr.FromInt32(22), Protocol: corev1.ProtocolTCP,
			}},
		},
	}
	ExpectWithOffset(1, client.IgnoreAlreadyExists(k8sClient.Create(ctx, svc))).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, svc))).To(Succeed())
	})

	priv, _, err := sshgateway.GenerateEd25519()
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: naming.SSHHostKeySecret(name)},
		Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
	}
	ExpectWithOffset(1, client.IgnoreAlreadyExists(k8sClient.Create(ctx, sec))).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sec))).To(Succeed())
	})
}

func findRouteParentCondition(ns, name, typ string) *metav1.Condition {
	route := &v1.SSHRoute{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, route); err != nil {
		return nil
	}
	for _, p := range route.Status.Parents {
		if p.ControllerName == v1.SSHGatewayControllerName {
			return meta.FindStatusCondition(p.Conditions, typ)
		}
	}
	return nil
}

func updateGatewaySpec(gwName string, mutate func(*v1.SSHGatewaySpec)) {
	ExpectWithOffset(1, retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: gwName}, latest); err != nil {
			return err
		}
		mutate(&latest.Spec)
		return k8sClient.Update(ctx, latest)
	})).To(Succeed())
}

func readAllGatewayRouteEntries(gwName string) ([]sshgateway.RouteEntry, int, error) {
	list := &corev1.ConfigMapList{}
	if err := k8sClient.List(ctx, list,
		client.InNamespace(configNamespace),
		client.MatchingLabels{naming.LabelSSHGateway: gwName},
	); err != nil {
		return nil, 0, err
	}
	var entries []sshgateway.RouteEntry
	for i := range list.Items {
		for key, raw := range list.Items[i].Data {
			if !strings.HasPrefix(key, "routes-") || !strings.HasSuffix(key, ".dat") {
				continue
			}
			idxStr := strings.TrimSuffix(strings.TrimPrefix(key, "routes-"), ".dat")
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				return nil, len(list.Items), err
			}
			parsed, err := parseRouteShard(raw, idx)
			if err != nil {
				return nil, len(list.Items), err
			}
			entries = append(entries, parsed...)
		}
	}
	return entries, len(list.Items), nil
}

var _ = Describe("SSH gateway features", Ordered, func() {
	BeforeAll(func() {
		ensureSSHGateway()
	})

	It("enforces CRD CEL admission validation on SSHGateway and SSHRoute", func() {
		_, pub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())

		gwCases := []struct {
			name   string
			mutate func(*v1.SSHGatewaySpec)
		}{
			{
				name: "RouteNamespaces Selector without selector",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
						Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesSelector},
					}
				},
			},
			{
				name: "RouteNamespaces All with selector",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
						Namespaces: &v1.RouteNamespaces{
							From:     v1.RouteNamespacesAll,
							Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
						},
					}
				},
			},
			{
				name: "PDB with both minAvailable and maxUnavailable",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{
						Enabled:        true,
						MinAvailable:   new(intstr.FromInt32(1)),
						MaxUnavailable: new(intstr.FromInt32(1)),
					}
				},
			},
			{
				name: "ProxyProtocol enabled without allowedAddresses",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.ProxyProtocol = &v1.SSHGatewayProxyProtocolSpec{Enabled: true}
				},
			},
			{
				name: "Audit enabled with neither PVC nor emptyDir",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.Audit = &v1.SSHGatewayAuditSpec{Enabled: true}
				},
			},
			{
				name: "Audit enabled with both PVC and emptyDir",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.Audit = &v1.SSHGatewayAuditSpec{
						Enabled: true, PersistentVolumeClaimName: testAuditPVCName, EmptyDir: true,
					}
				},
			},
			{
				name: "loadBalancerSourceRanges on ClusterIP",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.ServiceType = corev1.ServiceTypeClusterIP
					s.LoadBalancerSourceRanges = []string{testCIDR10}
				},
			},
			{
				name: "loadBalancerClass on ClusterIP",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.ServiceType = corev1.ServiceTypeClusterIP
					s.LoadBalancerClass = new(testCustomLBClass)
				},
			},
			{
				name: "nodePort on ClusterIP",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.ServiceType = corev1.ServiceTypeClusterIP
					s.NodePort = new(int32(30022))
				},
			},
			{
				name: "externalTrafficPolicy on ClusterIP",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.ServiceType = corev1.ServiceTypeClusterIP
					s.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
				},
			},
			{
				name: "ipFamilies invalid value",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.IPFamilies = []corev1.IPFamily{"IPv5"}
				},
			},
			{
				name: "ipFamilies duplicate values",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.IPFamilyPolicy = new(corev1.IPFamilyPolicyPreferDualStack)
					s.IPFamilies = []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv4Protocol}
				},
			},
			{
				name: "two ipFamilies with SingleStack",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.IPFamilyPolicy = new(corev1.IPFamilyPolicySingleStack)
					s.IPFamilies = []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol}
				},
			},
			{
				name: "metrics port equals listener port",
				mutate: func(s *v1.SSHGatewaySpec) {
					s.Listeners[0].Port = 9000
					s.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true}
				},
			},
			{
				name:   "externalHost with space",
				mutate: func(s *v1.SSHGatewaySpec) { s.ExternalHost = "ssh example.com" },
			},
			{
				name:   "externalHost with userinfo",
				mutate: func(s *v1.SSHGatewaySpec) { s.ExternalHost = "user@ssh.example.com" },
			},
			{
				name:   "externalHost with path",
				mutate: func(s *v1.SSHGatewaySpec) { s.ExternalHost = "ssh.example.com/path" },
			},
		}

		for i, tc := range gwCases {
			cand := sshGatewayObject(fmt.Sprintf("cel-gw-%d", i))
			tc.mutate(&cand.Spec)
			createErr := k8sClient.Create(ctx, cand)
			if createErr == nil {
				_ = k8sClient.Delete(ctx, cand)
			}
			Expect(apierrors.IsInvalid(createErr)).To(BeTrue(), "expected CEL Invalid for %s, got: %v", tc.name, createErr)
		}

		const celNS = "feat-ns-cel"
		ensureTestNamespace(celNS)
		routeCases := []struct {
			name string
			rule v1.SSHRouteRule
		}{
			{
				name: "missing both authorizedKeys and authorizedKeysFrom",
				rule: v1.SSHRouteRule{
					Matches:     []v1.SSHRouteMatch{{Username: "cel-u1"}},
					BackendRefs: []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
				},
			},
			{
				name: "newline in authorizedKeys",
				rule: v1.SSHRouteRule{
					Matches:        []v1.SSHRouteMatch{{Username: "cel-u2"}},
					AuthorizedKeys: []string{pub + "\n" + pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
				},
			},
			{
				name: "duplicate usernames in single rule",
				rule: v1.SSHRouteRule{
					Matches:        []v1.SSHRouteMatch{{Username: "dup-u"}, {Username: "dup-u"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
				},
			},
			{
				name: "SSHAuthorizedKeysSource with both refs",
				rule: v1.SSHRouteRule{
					Matches: []v1.SSHRouteMatch{{Username: "cel-u3"}},
					AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{
						ConfigMapRef: &v1.SSHObjectKeySelector{Name: "cm"},
						SecretRef:    &v1.SSHObjectKeySelector{Name: "sec"},
					}},
					BackendRefs: []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
				},
			},
			{
				name: "SSHAuthorizedKeysSource with neither ref",
				rule: v1.SSHRouteRule{
					Matches:            []v1.SSHRouteMatch{{Username: "cel-u4"}},
					AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{}},
					BackendRefs:        []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
				},
			},
		}

		for i, tc := range routeCases {
			cand := &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cel-route-%d", i), Namespace: celNS},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
					Rules:      []v1.SSHRouteRule{tc.rule},
				},
			}
			createErr := k8sClient.Create(ctx, cand)
			if createErr == nil {
				_ = k8sClient.Delete(ctx, cand)
			}
			Expect(apierrors.IsInvalid(createErr)).To(BeTrue(), "expected CEL Invalid for %s, got: %v", tc.name, createErr)
		}
	})

	It("fixes attachedRoutes count, Service fast-path, and rejection status cleanup", func() {
		const (
			gwName  = "feat-bugfix"
			ns      = "feat-ns-bugfix"
			svcName = "bf-svc"
			annKeep = "custom.io/keep"
			annNext = "custom.io/next"
		)
		ensureTestNamespace(ns)
		createBackendInNS(ns, svcName)
		_, pub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())

		gw := sshGatewayObject(gwName)
		gw.Spec.ServiceType = corev1.ServiceTypeNodePort
		gw.Spec.ServiceAnnotations = map[string]string{annKeep: "v1"}
		gw.Spec.ExternalHost = testExtHost
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
		})

		mkRoute := func(name, user, backend string, disabled bool) {
			r := &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gwName}},
					Disabled:   disabled,
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: user}},
						AuthorizedKeys: []string{pub},
						BackendRefs:    []v1.SSHBackendRef{{Name: backend, Username: testBackendUser}},
					}},
				},
			}
			Expect(k8sClient.Create(ctx, r)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, r))).To(Succeed())
			})
		}

		// Bug Fix 1: only accepted routes count toward listeners[0].attachedRoutes.
		// Name the winning route lexicographically earlier so same-second K8s
		// CreationTimestamp tie-breaking stays deterministic.
		mkRoute("bf-a-ok", "bf-u1", svcName, false)
		Eventually(func() string {
			c := findRouteParentCondition(ns, "bf-a-ok", v1.SSHConditionAccepted)
			if c == nil {
				return ""
			}
			return c.Reason
		}, timeout, interval).Should(Equal(v1.SSHReasonAccepted))

		mkRoute("bf-z-conflict", "bf-u1", svcName, false)
		mkRoute("bf-missing", "bf-u-miss", "missing-svc", false)
		mkRoute("bf-disabled", "bf-u-dis", svcName, true)

		Eventually(func(g Gomega) {
			cConf := findRouteParentCondition(ns, "bf-z-conflict", v1.SSHConditionAccepted)
			cMiss := findRouteParentCondition(ns, "bf-missing", v1.SSHConditionResolvedRefs)
			cDis := findRouteParentCondition(ns, "bf-disabled", v1.SSHConditionAccepted)
			g.Expect(cConf).NotTo(BeNil())
			g.Expect(cConf.Reason).To(Equal(v1.SSHReasonUsernameConflict))
			g.Expect(cMiss).NotTo(BeNil())
			g.Expect(cMiss.Reason).To(Equal(v1.SSHReasonBackendNotFound))
			g.Expect(cDis).NotTo(BeNil())
			g.Expect(cDis.Reason).To(Equal(v1.SSHReasonDisabled))

			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.Listeners).To(HaveLen(1))
			g.Expect(gotGW.Status.Listeners[0].AttachedRoutes).To(Equal(int32(1)))
			g.Expect(gotGW.Status.Addresses).To(ContainElement(testExtHostAddr))
		}, timeout, interval).Should(Succeed())

		// Bug Fix 2: Service fast-path preserves foreign annotation, tolerates auto-assigned NodePort, skips writes.
		gwSvcKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayName(gwName)}
		svc := &corev1.Service{}
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, gwSvcKey, svc)).To(Succeed())
			g.Expect(svc.Spec.Ports[0].NodePort).To(BeNumerically(">", 0))
			g.Expect(svc.Annotations).To(HaveKeyWithValue(annKeep, "v1"))
		}, timeout, interval).Should(Succeed())

		origSvc := svc.DeepCopy()
		svc.Annotations[testForeignLBAnn] = testForeignLBPool
		Expect(k8sClient.Patch(ctx, svc, client.MergeFrom(origSvc))).To(Succeed())
		Expect(k8sClient.Get(ctx, gwSvcKey, svc)).To(Succeed())
		stableRV := svc.ResourceVersion

		deploy := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, gwSvcKey, deploy)).To(Succeed())
		stableDeployRV := deploy.ResourceVersion

		// Adding a second accepted route reconciles the gateway; neither Service
		// nor Deployment should be rewritten when only routing shards change.
		mkRoute("bf-ok-2", "bf-u2", svcName, false)
		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.Listeners).To(HaveLen(1))
			g.Expect(gotGW.Status.Listeners[0].AttachedRoutes).To(Equal(int32(2)))
		}, timeout, interval).Should(Succeed())

		Expect(k8sClient.Get(ctx, gwSvcKey, svc)).To(Succeed())
		Expect(svc.ResourceVersion).To(Equal(stableRV))
		Expect(svc.Annotations).To(HaveKeyWithValue(testForeignLBAnn, testForeignLBPool))
		Expect(k8sClient.Get(ctx, gwSvcKey, deploy)).To(Succeed())
		Expect(deploy.ResourceVersion).To(Equal(stableDeployRV))

		// Updating serviceAnnotations updates managed keys while still preserving foreign annotation.
		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.ServiceAnnotations = map[string]string{annNext: "v2"}
		})
		Eventually(func(g Gomega) {
			latest := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, gwSvcKey, latest)).To(Succeed())
			g.Expect(latest.Annotations).To(HaveKeyWithValue(annNext, "v2"))
			g.Expect(latest.Annotations).NotTo(HaveKey(annKeep))
			g.Expect(latest.Annotations).To(HaveKeyWithValue(testForeignLBAnn, testForeignLBPool))
		}, timeout, interval).Should(Succeed())

		// Bug Fix 3: invalid runtime externalHost clears stale Addresses/fingerprints/ConfigShards;
		// invalid allowedRoutes selector rejects with Accepted=False (Invalid).
		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.ExternalHost = testBadPortExtHost
		})
		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			acc := meta.FindStatusCondition(gotGW.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonInvalid))
			g.Expect(gotGW.Status.Addresses).To(BeEmpty())
			g.Expect(gotGW.Status.HostKeyFingerprint).To(BeEmpty())
			g.Expect(gotGW.Status.ConfigShards).To(Equal(int32(0)))
		}, timeout, interval).Should(Succeed())

		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.ExternalHost = ""
			s.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
				Namespaces: &v1.RouteNamespaces{
					From: v1.RouteNamespacesSelector,
					Selector: &metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{{
							Key:      "k",
							Operator: metav1.LabelSelectorOperator("InvalidOp"),
							Values:   []string{"v"},
						}},
					},
				},
			}
		})
		Eventually(func(g Gomega) {
			acc := gatewayCondition(gwName, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonInvalid))
		}, timeout, interval).Should(Succeed())
	})

	It("reconciles PDB, scheduling, metrics, failToBan, PROXY, Service extensions, NetworkPolicy, extraHostKey, and audit", func() {
		const (
			gwName        = "feat-full"
			extraSecKey   = "feat-extra-hostkey"
			ed25519SecKey = "feat-extra-ed25519"
		)
		gwResName := naming.SSHGatewayName(gwName)
		metricsSvcKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayMetricsServiceName(gwName)}
		gwObjKey := client.ObjectKey{Namespace: configNamespace, Name: gwResName}

		extraPriv, extraPubLine, err := generateECDSAP256()
		Expect(err).NotTo(HaveOccurred())
		extraPub, err := sshgateway.ParsePublicKey(extraPubLine)
		Expect(err).NotTo(HaveOccurred())
		extraFP := sshgateway.FingerprintSHA256(extraPub)

		extraSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: configNamespace,
				Name:      extraSecKey,
				Labels:    map[string]string{naming.LabelHostKey: testAuthorizedKeysVal},
			},
			Data: map[string][]byte{sshgateway.SSHHostKeyKey: extraPriv},
		}
		Expect(k8sClient.Create(ctx, extraSec)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, extraSec))).To(Succeed())
		})

		gw := sshGatewayObject(gwName)
		gw.Spec.Replicas = new(int32(2))
		gw.Spec.TerminationGracePeriodSeconds = new(int64(450))
		gw.Spec.PriorityClassName = testPriorityClass
		gw.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "pull-secret"}}
		gw.Spec.NodeSelector = map[string]string{"pool": testEdgePool}
		gw.Spec.Tolerations = []corev1.Toleration{{Key: testEdgePool, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}}
		gw.Spec.PodLabels = map[string]string{"custom-label": "yes"}
		gw.Spec.PodAnnotations = map[string]string{"custom.io/note": "ok"}
		gw.Spec.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{Enabled: true}
		gw.Spec.ServiceType = corev1.ServiceTypeLoadBalancer
		gw.Spec.NodePort = new(int32(30222))
		gw.Spec.LoadBalancerClass = new(testCustomLBClass)
		gw.Spec.LoadBalancerIP = testCustomLBIP
		gw.Spec.IPFamilyPolicy = new(corev1.IPFamilyPolicySingleStack)
		gw.Spec.IPFamilies = []corev1.IPFamily{corev1.IPv4Protocol}
		gw.Spec.Metrics = &v1.SSHGatewayMetricsSpec{
			Enabled: true,
			Port:    9105,
		}
		gw.Spec.FailToBan = &v1.SSHGatewayFailToBanSpec{
			Enabled:     true,
			MaxFailures: 4,
			BanDuration: new(metav1.Duration{Duration: 10 * time.Minute}),
			LogOnly:     true,
			IgnoreIPs:   []string{"10.20.0.1"},
		}
		gw.Spec.BannerText = "Welcome"
		gw.Spec.LoginGraceTime = new(metav1.Duration{Duration: 45 * time.Second})
		gw.Spec.LogLevel = v1.SSHLogLevelWarn
		gw.Spec.ProxyProtocol = &v1.SSHGatewayProxyProtocolSpec{
			Enabled:           true,
			AllowedAddresses:  []string{"10.30.0.0/16"},
			ReadHeaderTimeout: new(metav1.Duration{Duration: 3 * time.Second}),
		}
		gw.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{
			Enabled:     true,
			IngressFrom: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: testCIDR10}}},
		}
		gw.Spec.ExtraHostKeySecretName = extraSecKey
		gw.Spec.Audit = &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true}

		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: configNamespace, Name: gwResName},
			}))).To(Succeed())
		})

		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			acc := meta.FindStatusCondition(gotGW.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(gotGW.Status.HostKeyFingerprint).To(HavePrefix(testSHA256Prefix))
			g.Expect(gotGW.Status.ExtraHostKeyFingerprint).To(Equal(extraFP))
			g.Expect(gotGW.Status.IdentityPublicKeyFingerprint).To(HavePrefix(testSHA256Prefix))

			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Template.Spec.TerminationGracePeriodSeconds).To(HaveValue(Equal(int64(450))))
			g.Expect(deploy.Spec.Template.Spec.PriorityClassName).To(Equal(testPriorityClass))
			g.Expect(deploy.Spec.Template.Annotations).To(HaveKeyWithValue(testAnnPromScrape, testAuthorizedKeysVal))
			g.Expect(deploy.Spec.Template.Annotations).To(HaveKeyWithValue(testAnnPromPort, "9105"))
			c := deploy.Spec.Template.Spec.Containers[0]
			g.Expect(c.Name).To(Equal(proxyContainerName))
			g.Expect(c.SecurityContext.ReadOnlyRootFilesystem).To(HaveValue(BeTrue()))
			g.Expect(c.Env).To(BeEmpty())
			g.Expect(deploy.Spec.Template.Spec.EnableServiceLinks).To(HaveValue(BeFalse()))
			g.Expect(deploy.Spec.Template.Spec.SecurityContext.RunAsGroup).To(HaveValue(Equal(proxyUID)))
			g.Expect(c.Args).NotTo(BeEmpty())
			g.Expect(c.Args[0]).To(Equal(testSubcmdProxy))
			g.Expect(c.Args).To(ContainElements(
				testFlagHostKeyDir, proxyHostKeyDir,
				testFlagConfigDir, proxyConfigDir,
				testFlagAuditDir, proxyRecordingsDir,
				"--audit-gateway-subdir", gwName,
				testFlagProxyAllowed, "10.30.0.0/16",
				testFlagMetricsAddr, ":9105",
				testFlagFailToBan,
				testFlagBannerText, "Welcome",
				testFlagLoginGrace, "45s",
				testFlagLogLevel, "warn",
			))

			svc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, svc)).To(Succeed())
			g.Expect(svc.Spec.Ports).To(HaveLen(1))
			g.Expect(svc.Spec.Ports[0].NodePort).To(Equal(int32(30222)))
			g.Expect(svc.Spec.LoadBalancerClass).To(HaveValue(Equal(testCustomLBClass)))
			g.Expect(svc.Spec.LoadBalancerIP).To(Equal(testCustomLBIP))

			mSvc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, metricsSvcKey, mSvc)).To(Succeed())
			g.Expect(mSvc.Spec.Type).To(Equal(corev1.ServiceTypeClusterIP))
			g.Expect(mSvc.Spec.Ports[0].Port).To(Equal(int32(9105)))

			pdb := &policyv1.PodDisruptionBudget{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, pdb)).To(Succeed())
			g.Expect(pdb.Spec.MinAvailable).To(HaveValue(Equal(intstr.FromInt32(1))))

			np := &networkingv1.NetworkPolicy{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, np)).To(Succeed())
			g.Expect(np.Spec.Ingress).To(HaveLen(3))
			g.Expect(np.Spec.Ingress[1].Ports[0].Port).To(HaveValue(Equal(intstr.FromInt32(defaultProbePort))))
			g.Expect(np.Spec.Ingress[2].From).To(HaveLen(1))
			g.Expect(np.Spec.Ingress[2].From[0].NamespaceSelector).NotTo(BeNil())
			g.Expect(np.Spec.Ingress[2].From[0].NamespaceSelector.MatchLabels).To(
				HaveKeyWithValue(labelNamespaceMetadataName, configNamespace),
			)
			// With no attached routes and no explicit egressTo, only port-scoped DNS egress (53/5353) is rendered.
			g.Expect(np.Spec.Egress).To(HaveLen(1))
			g.Expect(np.Spec.Egress[0].To).To(BeEmpty())
			g.Expect(np.Spec.Egress[0].Ports).To(ConsistOf(
				networkingv1.NetworkPolicyPort{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt32(53))},
				networkingv1.NetworkPolicyPort{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(53))},
				networkingv1.NetworkPolicyPort{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt32(5353))},
				networkingv1.NetworkPolicyPort{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(5353))},
			))

			bytesVal, ok := gatherGatewayGauge(testMetricConfigBytes, gwName, nil)
			g.Expect(ok).To(BeTrue())
			g.Expect(bytesVal).To(BeNumerically(">", 0))
		}, timeout, interval).Should(Succeed())

		// Marking Deployment available flips Ready=True and sshgw_gateway_ready=1.
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			deploy := &appsv1.Deployment{}
			if err := k8sClient.Get(ctx, gwObjKey, deploy); err != nil {
				return err
			}
			deploy.Status.Replicas = 1
			deploy.Status.ReadyReplicas = 1
			deploy.Status.AvailableReplicas = 1
			return k8sClient.Status().Update(ctx, deploy)
		})).To(Succeed())
		Eventually(func(g Gomega) {
			readyCond := gatewayCondition(gwName, v1.SSHConditionReady)
			g.Expect(readyCond).NotTo(BeNil())
			g.Expect(readyCond.Status).To(Equal(metav1.ConditionTrue))
			val, ok := gatherGatewayGauge(testMetricReady, gwName, nil)
			g.Expect(ok).To(BeTrue())
			g.Expect(val).To(Equal(float64(1)))
		}, timeout, interval).Should(Succeed())

		// Update PDB to maxUnavailable, then disable PDB, metrics, and NetworkPolicy -> verify cleanup.
		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{
				Enabled:        true,
				MaxUnavailable: new(intstr.FromInt32(1)),
			}
		})
		Eventually(func(g Gomega) {
			pdb := &policyv1.PodDisruptionBudget{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, pdb)).To(Succeed())
			g.Expect(pdb.Spec.MaxUnavailable).To(HaveValue(Equal(intstr.FromInt32(1))))
		}, timeout, interval).Should(Succeed())

		// Clearing spec.podDisruptionBudget while replicas > 1 retains the default minAvailable=1 PDB.
		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.PodDisruptionBudget = nil
		})
		Eventually(func(g Gomega) {
			pdb := &policyv1.PodDisruptionBudget{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, pdb)).To(Succeed())
			g.Expect(pdb.Spec.MinAvailable).To(HaveValue(Equal(intstr.FromInt32(1))))
			g.Expect(pdb.Spec.MaxUnavailable).To(BeNil())
		}, timeout, interval).Should(Succeed())

		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{Enabled: false}
			s.Metrics = nil
			s.NetworkPolicy = nil
		})
		Eventually(func(g Gomega) {
			g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, gwObjKey, &policyv1.PodDisruptionBudget{}))).To(BeTrue())
			g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, metricsSvcKey, &corev1.Service{}))).To(BeTrue())
			g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, gwObjKey, &networkingv1.NetworkPolicy{}))).To(BeTrue())
		}, timeout, interval).Should(Succeed())

		// Out-of-band tampering with fields the controller never sets (owned by
		// another field manager) must be removed, not just detected.
		tampered := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, gwObjKey, tampered)).To(Succeed())
		tamperPatch := client.MergeFrom(tampered.DeepCopy())
		tampered.Spec.Template.Spec.HostNetwork = true
		tampered.Spec.Template.Spec.Containers[0].Command = []string{"/bin/sh"}
		Expect(k8sClient.Patch(ctx, tampered, tamperPatch, client.FieldOwner("intruder"))).To(Succeed())
		Eventually(func(g Gomega) {
			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Template.Spec.HostNetwork).To(BeFalse())
			g.Expect(deploy.Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
		}, timeout, interval).Should(Succeed())

		// Supplying an Ed25519 key in extraHostKeySecretName must be rejected (Accepted=False, Invalid).
		edPriv, _, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		edSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: configNamespace,
				Name:      ed25519SecKey,
				Labels:    map[string]string{naming.LabelHostKey: testAuthorizedKeysVal},
			},
			Data: map[string][]byte{sshgateway.SSHHostKeyKey: edPriv},
		}
		Expect(k8sClient.Create(ctx, edSec)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, edSec))).To(Succeed())
		})
		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.ExtraHostKeySecretName = ed25519SecKey
		})
		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			acc := meta.FindStatusCondition(gotGW.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonInvalid))
			g.Expect(gotGW.Status.ExtraHostKeyFingerprint).To(BeEmpty())
		}, timeout, interval).Should(Succeed())
		// A rejected gateway must stop serving its last routing table (fail closed)
		// while keeping its Service and host key for re-acceptance.
		Eventually(func(g Gomega) {
			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Replicas).To(HaveValue(BeZero()))
			g.Expect(k8sClient.Get(ctx, gwObjKey, &corev1.Service{})).To(Succeed())
		}, timeout, interval).Should(Succeed())
		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.ExtraHostKeySecretName = ""
		})
		Eventually(func(g Gomega) {
			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, gwObjKey, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Replicas).To(HaveValue(BeNumerically(">", 0)))
		}, timeout, interval).Should(Succeed())

		// Deleting the gateway cleans up its Prometheus control-plane metrics.
		Expect(k8sClient.Delete(ctx, gw)).To(Succeed())
		Eventually(func() bool {
			_, ok := gatherGatewayGauge(testMetricReady, gwName, nil)
			return ok
		}, timeout, interval).Should(BeFalse())
	})

	It("supports authorizedKeysFrom, route/rule disabled, and real-time expiresAt auto-unblock", func() {
		const (
			gwName  = "feat-routes"
			ns      = "feat-ns-routes"
			svc1    = "rt-svc-1"
			svc2    = "rt-svc-2"
			cmName  = "team-keys-cm"
			secKey  = "team-keys-sec"
			expUser = "exp-live-user"
		)
		ensureTestNamespace(ns)
		createBackendInNS(ns, svc1)
		createBackendInNS(ns, svc2)
		_, pub1, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		_, pub2, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())

		gw := sshGatewayObject(gwName)
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
		})

		// authorizedKeysFrom: missing -> AuthorizedKeysSourceNotFound -> bad options -> InvalidAuthorizedKeys -> valid -> Accepted.
		akfRoute := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "akf-route", Namespace: ns},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwName}},
				Rules: []v1.SSHRouteRule{{
					Matches: []v1.SSHRouteMatch{{Username: "akf-user"}},
					AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{
						{ConfigMapRef: &v1.SSHObjectKeySelector{Name: cmName}},
						{SecretRef: &v1.SSHObjectKeySelector{Name: secKey, Key: "ops.pub"}},
					},
					BackendRefs: []v1.SSHBackendRef{{Name: svc1, Username: testBackendUser}},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, akfRoute)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, akfRoute))).To(Succeed())
		})
		Eventually(func() string {
			c := findRouteParentCondition(ns, akfRoute.Name, v1.SSHConditionResolvedRefs)
			if c == nil {
				return ""
			}
			return c.Reason
		}, timeout, interval).Should(Equal(v1.SSHReasonAuthorizedKeysSourceNotFound))

		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: secKey,
				Labels: map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
			},
			Data: map[string][]byte{"ops.pub": []byte("# ops\n" + pub2 + "\n")},
		}
		Expect(k8sClient.Create(ctx, sec)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sec))).To(Succeed())
		})
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: cmName,
				Labels: map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
			},
			Data: map[string]string{sshgateway.DefaultAuthorizedKeysDataKey: `command="id" ` + pub1},
		}
		Expect(k8sClient.Create(ctx, cm)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cm))).To(Succeed())
		})
		Eventually(func() string {
			c := findRouteParentCondition(ns, akfRoute.Name, v1.SSHConditionAccepted)
			if c == nil {
				return ""
			}
			return c.Reason
		}, timeout, interval).Should(Equal(v1.SSHReasonInvalidAuthorizedKeys))

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &corev1.ConfigMap{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(cm), latest); err != nil {
				return err
			}
			latest.Data[sshgateway.DefaultAuthorizedKeysDataKey] = "# team\n" + pub1 + "\n"
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			acc := findRouteParentCondition(ns, akfRoute.Name, v1.SSHConditionAccepted)
			ref := findRouteParentCondition(ns, akfRoute.Name, v1.SSHConditionResolvedRefs)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(ref).NotTo(BeNil())
			g.Expect(ref.Status).To(Equal(metav1.ConditionTrue))

			routes, _, err := readAllGatewayRouteEntries(gwName)
			g.Expect(err).NotTo(HaveOccurred())
			matched := routeEntriesAdmitting(routes, "akf-user")
			g.Expect(matched).To(HaveLen(1))
			g.Expect(matched[0].WireKeysB64).To(ConsistOf(wireKeyB64Of(pub1), wireKeyB64Of(pub2)))
		}, timeout, interval).Should(Succeed())

		// Rule-level and route-level disabled.
		disRoute := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "dis-route", Namespace: ns},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwName}},
				Rules: []v1.SSHRouteRule{
					{
						Disabled:       true,
						Matches:        []v1.SSHRouteMatch{{Username: "rule-off"}},
						AuthorizedKeys: []string{pub1},
						BackendRefs:    []v1.SSHBackendRef{{Name: svc1, Username: testBackendUser}},
					},
					{
						Matches:        []v1.SSHRouteMatch{{Username: "rule-on"}},
						AuthorizedKeys: []string{pub1},
						BackendRefs:    []v1.SSHBackendRef{{Name: svc1, Username: testBackendUser}},
					},
				},
			},
		}
		Expect(k8sClient.Create(ctx, disRoute)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, disRoute))).To(Succeed())
		})
		Eventually(func(g Gomega) {
			routes, _, err := readAllGatewayRouteEntries(gwName)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(routeEntriesAdmitting(routes, "rule-on")).To(HaveLen(1))
			g.Expect(routeEntriesAdmitting(routes, "rule-off")).To(BeEmpty())
		}, timeout, interval).Should(Succeed())

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHRoute{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(disRoute), latest); err != nil {
				return err
			}
			latest.Spec.Disabled = true
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())
		Eventually(func() string {
			c := findRouteParentCondition(ns, disRoute.Name, v1.SSHConditionAccepted)
			if c == nil {
				return ""
			}
			return c.Reason
		}, timeout, interval).Should(Equal(v1.SSHReasonDisabled))

		// Real-time expiresAt: older route expires after ~4s and automatically unblocks younger contending route.
		expOlder := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "exp-older", Namespace: ns},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwName}},
				ExpiresAt:  new(metav1.NewTime(time.Now().Add(4 * time.Second))),
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: expUser}},
					AuthorizedKeys: []string{pub1},
					BackendRefs:    []v1.SSHBackendRef{{Name: svc1, Username: testBackendUser}},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, expOlder)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, expOlder))).To(Succeed())
		})
		Eventually(func(g Gomega) {
			acc := findRouteParentCondition(ns, expOlder.Name, v1.SSHConditionAccepted)
			exp := findRouteParentCondition(ns, expOlder.Name, v1.SSHConditionExpired)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(exp).NotTo(BeNil())
			g.Expect(exp.Reason).To(Equal(v1.SSHReasonNotExpired))
		}, timeout, interval).Should(Succeed())

		expNewer := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "exp-newer", Namespace: ns},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: expUser}},
					AuthorizedKeys: []string{pub2},
					BackendRefs:    []v1.SSHBackendRef{{Name: svc2, Username: testBackendUser}},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, expNewer)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, expNewer))).To(Succeed())
		})

		Eventually(func(g Gomega) {
			oldExp := findRouteParentCondition(ns, expOlder.Name, v1.SSHConditionExpired)
			newAcc := findRouteParentCondition(ns, expNewer.Name, v1.SSHConditionAccepted)
			g.Expect(oldExp).NotTo(BeNil())
			g.Expect(oldExp.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(oldExp.Reason).To(Equal(v1.SSHReasonExpired))
			g.Expect(newAcc).NotTo(BeNil())
			g.Expect(newAcc.Status).To(Equal(metav1.ConditionTrue))

			routes, _, err := readAllGatewayRouteEntries(gwName)
			g.Expect(err).NotTo(HaveOccurred())
			matched := routeEntriesAdmitting(routes, expUser)
			g.Expect(matched).To(HaveLen(1))
			g.Expect(matched[0].Backend).To(Equal(svc2 + "." + ns + ".svc:22"))
		}, timeout, interval).Should(Succeed())
	})

	It("shards large routing tables across ConfigMaps with Projected Volume and prunes stale shards", func() {
		const (
			gwName = "feat-shard"
			ns     = "feat-ns-shard"
			svc    = "shard-svc"
			cmName = "shard-keys"
		)
		ensureTestNamespace(ns)
		createBackendInNS(ns, svc)

		var block strings.Builder
		for range sshgateway.MaxAuthorizedKeysPerRule - 1 {
			_, pub, err := sshgateway.GenerateEd25519()
			Expect(err).NotTo(HaveOccurred())
			block.WriteString(pub)
			block.WriteByte('\n')
		}
		keyCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: cmName,
				Labels: map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
			},
			Data: map[string]string{sshgateway.DefaultAuthorizedKeysDataKey: block.String()},
		}
		Expect(k8sClient.Create(ctx, keyCM)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, keyCM))).To(Succeed())
		})

		gw := sshGatewayObject(gwName)
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
		})

		buildShardRoute := func(routeName, userPrefix string) *v1.SSHRoute {
			const rulesPerRoute = 12
			rules := make([]v1.SSHRouteRule, rulesPerRoute)
			for i := range rules {
				_, uniqPub, err := sshgateway.GenerateEd25519()
				Expect(err).NotTo(HaveOccurred())
				rules[i] = v1.SSHRouteRule{
					Matches:        []v1.SSHRouteMatch{{Username: fmt.Sprintf("%s_%02d", userPrefix, i)}},
					AuthorizedKeys: []string{uniqPub},
					AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{
						ConfigMapRef: &v1.SSHObjectKeySelector{Name: cmName},
					}},
					BackendRefs: []v1.SSHBackendRef{{Name: svc, Username: testBackendUser}},
				}
			}
			return &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{Name: routeName, Namespace: ns},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gwName}},
					Rules:      rules,
				},
			}
		}

		// 48 distinct 256-key rules (~17.8 KiB each in compact Base64 routes-NN.dat) total ~855 KiB > 768 KiB shard limit.
		route1 := buildShardRoute("shard-route-0", "s0")
		route2 := buildShardRoute("shard-route-1", "s1")
		route3 := buildShardRoute("shard-route-2", "s2")
		route4 := buildShardRoute("shard-route-3", "s3")
		for _, r := range []*v1.SSHRoute{route1, route2, route3, route4} {
			Expect(k8sClient.Create(ctx, r)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, r))).To(Succeed())
			})
		}

		deployKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayName(gwName)}
		var deployGen int64
		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.ConfigShards).To(BeNumerically(">=", 2))
			g.Expect(gotGW.Status.ConfigSizeBytes).To(BeNumerically(">", sshgateway.DefaultMaxShardBytes))

			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, deployKey, deploy)).To(Succeed())
			deployGen = deploy.Generation
			g.Expect(deploy.Spec.Template.Spec.Containers[0].Args).To(
				ContainElements(testSubcmdProxy, testFlagConfigDir, proxyConfigDir),
			)
			var cfgVol *corev1.Volume
			for i := range deploy.Spec.Template.Spec.Volumes {
				if deploy.Spec.Template.Spec.Volumes[i].Name == proxyConfigVolume {
					cfgVol = &deploy.Spec.Template.Spec.Volumes[i]
					break
				}
			}
			g.Expect(cfgVol).NotTo(BeNil())
			g.Expect(cfgVol.Projected).NotTo(BeNil())
			g.Expect(cfgVol.Projected.Sources).To(HaveLen(sshgateway.MaxConfigShards))
			g.Expect(cfgVol.Projected.Sources[0].ConfigMap.Optional).To(BeNil())
			g.Expect(cfgVol.Projected.Sources[1].ConfigMap.Optional).To(HaveValue(BeTrue()))
			g.Expect(cfgVol.Projected.Sources[1].ConfigMap.Items[0].Path).To(Equal(sshgateway.RouteShardFileName(1)))

			routes, shardCMs, err := readAllGatewayRouteEntries(gwName)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(shardCMs).To(Equal(int(gotGW.Status.ConfigShards)))
			g.Expect(routes).To(HaveLen(48))
		}, timeout, interval).Should(Succeed())

		// Shrink back to 1 rule: stale shard ConfigMaps are pruned while the Deployment
		// keeps its pre-projected shard slots without mutating the PodTemplate.
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route2))).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route3))).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route4))).To(Succeed())
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHRoute{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(route1), latest); err != nil {
				return err
			}
			latest.Spec.Rules = latest.Spec.Rules[:1]
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.ConfigShards).To(Equal(int32(1)))

			shard1Key := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayConfigShardName(gwName, 1)}
			g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, shard1Key, &corev1.ConfigMap{}))).To(BeTrue())

			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, deployKey, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Template.Spec.Containers[0].Args).To(
				ContainElements(testSubcmdProxy, testFlagConfigDir, proxyConfigDir),
			)
			g.Expect(deploy.Generation).To(Equal(deployGen))
		}, timeout, interval).Should(Succeed())
	})

	It("coexists multiple gateways independently and enforces SSHReferenceGrant cross-namespace", func() {
		const (
			gwA     = "feat-mgw-a"
			gwB     = "feat-mgw-b"
			nsFrom  = "feat-ns-from"
			nsTo    = "feat-ns-to"
			svcA    = "svc-a"
			svcB    = "svc-b"
			xnsUser = "xns-live-user"
		)
		ensureTestNamespace(nsFrom)
		ensureTestNamespace(nsTo)
		createBackendInNS(nsFrom, svcA)
		createBackendInNS(nsTo, svcB)
		_, pub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())

		for _, item := range []struct {
			name string
			port int32
		}{{gwA, 2231}, {gwB, 2232}} {
			g := sshGatewayObject(item.name)
			g.Spec.Listeners[0].Port = item.port
			Expect(k8sClient.Create(ctx, g)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, g))).To(Succeed())
			})
		}

		// Identical username on two different gateways must coexist without conflict.
		rA := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "mgw-r1", Namespace: nsFrom},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwA}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: "shared-mgw-user"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: svcA, Username: testBackendUser}},
				}},
			},
		}
		rB := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "mgw-r2", Namespace: nsTo},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwB}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: "shared-mgw-user"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: svcB, Username: testBackendUser}},
				}},
			},
		}
		for _, r := range []*v1.SSHRoute{rA, rB} {
			Expect(k8sClient.Create(ctx, r)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, r))).To(Succeed())
			})
		}
		Eventually(func(g Gomega) {
			cA := findRouteParentCondition(nsFrom, rA.Name, v1.SSHConditionAccepted)
			cB := findRouteParentCondition(nsTo, rB.Name, v1.SSHConditionAccepted)
			g.Expect(cA).NotTo(BeNil())
			g.Expect(cA.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(cB).NotTo(BeNil())
			g.Expect(cB.Status).To(Equal(metav1.ConditionTrue))
		}, timeout, interval).Should(Succeed())

		// Cross-namespace backend reference requires matching SSHReferenceGrant in nsTo.
		xnsRoute := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "xns-live-route", Namespace: nsFrom},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwA}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: xnsUser}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: svcB, Namespace: new(nsTo), Username: testBackendUser}},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, xnsRoute)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, xnsRoute))).To(Succeed())
		})

		expectXNSAdmitted := func() {
			Eventually(func(g Gomega) {
				ref := findRouteParentCondition(nsFrom, xnsRoute.Name, v1.SSHConditionResolvedRefs)
				g.Expect(ref).NotTo(BeNil())
				g.Expect(ref.Status).To(Equal(metav1.ConditionTrue))
				routes, _, err := readAllGatewayRouteEntries(gwA)
				g.Expect(err).NotTo(HaveOccurred())
				matched := routeEntriesAdmitting(routes, xnsUser)
				g.Expect(matched).To(HaveLen(1))
				g.Expect(matched[0].Backend).To(Equal(svcB + "." + nsTo + ".svc:22"))
			}, timeout, interval).Should(Succeed())
		}
		expectXNSRevoked := func() {
			Eventually(func(g Gomega) {
				ref := findRouteParentCondition(nsFrom, xnsRoute.Name, v1.SSHConditionResolvedRefs)
				g.Expect(ref).NotTo(BeNil())
				g.Expect(ref.Status).To(Equal(metav1.ConditionFalse))
				g.Expect(ref.Reason).To(Equal(v1.SSHReasonRefNotPermitted))
				routes, _, err := readAllGatewayRouteEntries(gwA)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(routeEntriesAdmitting(routes, xnsUser)).To(BeEmpty())
			}, timeout, interval).Should(Succeed())
		}

		expectXNSRevoked()

		// Create grant targeting a different Service, then exercise in-place Updates (expand & revoke).
		grant := &v1.SSHReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-from", Namespace: nsTo},
			Spec: v1.SSHReferenceGrantSpec{
				From: []v1.SSHReferenceGrantFrom{{Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: nsFrom}},
				To:   []v1.SSHReferenceGrantTo{{Kind: kindService, Name: new(testOtherSvcName)}},
			},
		}
		Expect(k8sClient.Create(ctx, grant)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, grant))).To(Succeed())
		})
		updateGrant := func(mutate func(*v1.SSHReferenceGrantSpec)) {
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				latest := &v1.SSHReferenceGrant{}
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(grant), latest); err != nil {
					return err
				}
				mutate(&latest.Spec)
				return k8sClient.Update(ctx, latest)
			})).To(Succeed())
		}

		// In-place Update: expand target Service from other-svc -> svcB admits route & programs gateway ConfigMap.
		updateGrant(func(s *v1.SSHReferenceGrantSpec) { s.To[0].Name = new(svcB) })
		expectXNSAdmitted()

		// In-place Update: change target Service back to other-svc revokes route & removes pipe from ConfigMap.
		updateGrant(func(s *v1.SSHReferenceGrantSpec) { s.To[0].Name = new(testOtherSvcName) })
		expectXNSRevoked()

		// In-place Update: wildcard Service admits route; changing caller namespace revokes it.
		updateGrant(func(s *v1.SSHReferenceGrantSpec) { s.To[0].Name = nil })
		expectXNSAdmitted()
		updateGrant(func(s *v1.SSHReferenceGrantSpec) { s.From[0].Namespace = "other-caller-ns" })
		expectXNSRevoked()

		// Restore caller namespace, then delete grant to confirm delete revocation too.
		updateGrant(func(s *v1.SSHReferenceGrantSpec) { s.From[0].Namespace = nsFrom })
		expectXNSAdmitted()
		Expect(k8sClient.Delete(ctx, grant)).To(Succeed())
		expectXNSRevoked()
	})

	It("rotates sshgw-identity via prepare -> promote -> finalize and updates gateway fingerprints", func() {
		const gwName = "feat-rot"
		gw := sshGatewayObject(gwName)
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
		})

		idKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHIdentitySecretName}
		var origPubLine, origFP string
		Eventually(func(g Gomega) {
			sec := &corev1.Secret{}
			g.Expect(k8sClient.Get(ctx, idKey, sec)).To(Succeed())
			pub, err := sshgateway.ParsePublicKey(string(sec.Data[sshgateway.SSHIdentityPublicKeyKey]))
			g.Expect(err).NotTo(HaveOccurred())
			origPubLine = sshgateway.AuthorizedKeyLine(pub)
			origFP = sshgateway.FingerprintSHA256(pub)

			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.IdentityPublicKeyFingerprint).To(Equal(origFP))
		}, timeout, interval).Should(Succeed())

		triggerRotation := func(action string) {
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				sec := &corev1.Secret{}
				if err := k8sClient.Get(ctx, idKey, sec); err != nil {
					return err
				}
				if sec.Annotations == nil {
					sec.Annotations = map[string]string{}
				}
				sec.Annotations[naming.AnnotationRotateIdentity] = action
				return k8sClient.Update(ctx, sec)
			})).To(Succeed())
		}

		// Step 1: prepare.
		triggerRotation(rotateActionPrepare)
		var nextPubLine, nextFP string
		Eventually(func(g Gomega) {
			sec := &corev1.Secret{}
			g.Expect(k8sClient.Get(ctx, idKey, sec)).To(Succeed())
			g.Expect(sec.Annotations).NotTo(HaveKey(naming.AnnotationRotateIdentity))
			g.Expect(sec.Annotations).To(HaveKeyWithValue(naming.AnnotationIdentityRotationPhase, rotationPhasePrepared))
			nextPub, err := sshgateway.ParsePublicKey(string(sec.Data[sshgateway.SSHIdentityNextPublicKeyKey]))
			g.Expect(err).NotTo(HaveOccurred())
			nextPubLine = sshgateway.AuthorizedKeyLine(nextPub)
			nextFP = sshgateway.FingerprintSHA256(nextPub)
			g.Expect(string(sec.Data[sshgateway.SSHIdentityAuthorizedKeysKey])).To(Equal(origPubLine + "\n" + nextPubLine + "\n"))

			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.IdentityPublicKeyFingerprint).To(Equal(origFP))
			g.Expect(gotGW.Status.NextIdentityPublicKeyFingerprint).To(Equal(nextFP))
		}, timeout, interval).Should(Succeed())

		// Step 2: promote.
		triggerRotation(rotateActionPromote)
		Eventually(func(g Gomega) {
			sec := &corev1.Secret{}
			g.Expect(k8sClient.Get(ctx, idKey, sec)).To(Succeed())
			g.Expect(sec.Annotations).To(HaveKeyWithValue(naming.AnnotationIdentityRotationPhase, rotationPhasePromoted))
			g.Expect(sec.Data).To(HaveKey(sshgateway.SSHIdentityPrevPrivateKeyKey))
			g.Expect(sec.Data).NotTo(HaveKey(sshgateway.SSHIdentityNextPrivateKeyKey))
			g.Expect(string(sec.Data[sshgateway.SSHIdentityAuthorizedKeysKey])).To(Equal(nextPubLine + "\n" + origPubLine + "\n"))

			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW)).To(Succeed())
			g.Expect(gotGW.Status.IdentityPublicKeyFingerprint).To(Equal(nextFP))
			g.Expect(gotGW.Status.NextIdentityPublicKeyFingerprint).To(BeEmpty())
		}, timeout, interval).Should(Succeed())

		// Step 3: finalize.
		triggerRotation(rotateActionFinalize)
		Eventually(func(g Gomega) {
			sec := &corev1.Secret{}
			g.Expect(k8sClient.Get(ctx, idKey, sec)).To(Succeed())
			g.Expect(sec.Annotations).NotTo(HaveKey(naming.AnnotationIdentityRotationPhase))
			g.Expect(sec.Data).NotTo(HaveKey(sshgateway.SSHIdentityPrevPrivateKeyKey))
			g.Expect(string(sec.Data[sshgateway.SSHIdentityAuthorizedKeysKey])).To(Equal(nextPubLine + "\n"))
		}, timeout, interval).Should(Succeed())
	})

	It("transitions gateway Service cleanly from LoadBalancer (Local) to ClusterIP", func() {
		const gwName = "feat-lb-to-cip"
		gw := sshGatewayObject(gwName)
		gw.Spec.ServiceType = corev1.ServiceTypeLoadBalancer
		gw.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
		})

		svcKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayName(gwName)}
		Eventually(func(g Gomega) {
			svc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, svcKey, svc)).To(Succeed())
			g.Expect(svc.Spec.Type).To(Equal(corev1.ServiceTypeLoadBalancer))
			g.Expect(svc.Spec.ExternalTrafficPolicy).To(Equal(corev1.ServiceExternalTrafficPolicyLocal))
			g.Expect(svc.Spec.Ports[0].NodePort).To(BeNumerically(">", 0))
			g.Expect(svc.Spec.HealthCheckNodePort).To(BeNumerically(">", 0))
		}, timeout, interval).Should(Succeed())

		updateGatewaySpec(gwName, func(s *v1.SSHGatewaySpec) {
			s.ServiceType = corev1.ServiceTypeClusterIP
			s.ExternalTrafficPolicy = ""
		})

		Eventually(func(g Gomega) {
			svc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, svcKey, svc)).To(Succeed())
			g.Expect(svc.Spec.Type).To(Equal(corev1.ServiceTypeClusterIP))
			g.Expect(svc.Spec.ExternalTrafficPolicy).To(BeEmpty())
			g.Expect(svc.Spec.HealthCheckNodePort).To(Equal(int32(0)))
			g.Expect(svc.Spec.Ports[0].NodePort).To(Equal(int32(0)))
			prog := gatewayCondition(gwName, v1.SSHConditionProgrammed)
			g.Expect(prog).NotTo(BeNil())
			g.Expect(prog.Status).To(Equal(metav1.ConditionTrue))
		}, timeout, interval).Should(Succeed())
	})

	It("suspends leftover owned Deployments outside GatewayNamespace via scale subresource without touching unowned ones", func() {
		const (
			oldNS        = "old-gw-ns"
			foreignClass = "foreign-leftover-class"
			leftoverName = "leftover"
			unownedName  = "unowned"
		)
		ensureTestNamespace(oldNS)

		leftoverGW := sshGatewayObject(leftoverName)
		leftoverGW.Namespace = oldNS
		leftoverGW.Spec.GatewayClassName = foreignClass
		Expect(k8sClient.Create(ctx, leftoverGW)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, leftoverGW))).To(Succeed())
		})

		leftoverResName := naming.SSHGatewayName(leftoverName)
		leftoverDep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      leftoverResName,
				Labels:    proxyLabels(leftoverGW),
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: new(int32(2)),
				Selector: &metav1.LabelSelector{MatchLabels: proxyLabels(leftoverGW)},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: proxyLabels(leftoverGW)},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:  proxyContainerName,
							Image: testGatewayImage,
						}},
					},
				},
			},
		}
		setControllerOwner(leftoverGW, leftoverDep)
		Expect(k8sClient.Create(ctx, leftoverDep)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, leftoverDep))).To(Succeed())
		})

		leftoverSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      leftoverResName,
				Labels:    proxyLabels(leftoverGW),
			},
			Spec: corev1.ServiceSpec{
				Selector: proxyLabels(leftoverGW),
				Ports: []corev1.ServicePort{{
					Name: sshPortName, Port: 2222, TargetPort: intstr.FromInt32(2222), Protocol: corev1.ProtocolTCP,
				}},
			},
		}
		setControllerOwner(leftoverGW, leftoverSvc)
		Expect(k8sClient.Create(ctx, leftoverSvc)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, leftoverSvc))).To(Succeed())
		})

		priv, _, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())
		leftoverSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      naming.SSHHostKeySecret(leftoverResName),
				Labels:    proxyLabels(leftoverGW),
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		}
		setControllerOwner(leftoverGW, leftoverSec)
		Expect(k8sClient.Create(ctx, leftoverSec)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, leftoverSec))).To(Succeed())
		})

		unownedGW := sshGatewayObject(unownedName)
		unownedGW.Namespace = oldNS
		unownedGW.Spec.GatewayClassName = foreignClass
		Expect(k8sClient.Create(ctx, unownedGW)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, unownedGW))).To(Succeed())
		})

		unownedResName := naming.SSHGatewayName(unownedName)
		unownedLabels := map[string]string{testLabelApp: unownedResName}
		unownedDep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      unownedResName,
				Labels:    unownedLabels,
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: new(int32(1)),
				Selector: &metav1.LabelSelector{MatchLabels: unownedLabels},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: unownedLabels},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:  proxyContainerName,
							Image: testGatewayImage,
						}},
					},
				},
			},
		}
		Expect(k8sClient.Create(ctx, unownedDep)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, unownedDep))).To(Succeed())
		})

		for _, gwName := range []string{leftoverName, unownedName} {
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				latest := &v1.SSHGateway{}
				if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: oldNS, Name: gwName}, latest); err != nil {
					return err
				}
				latest.Spec.GatewayClassName = sshClassName
				return k8sClient.Update(ctx, latest)
			})).To(Succeed())
		}

		Eventually(func(g Gomega) {
			gotGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(leftoverGW), gotGW)).To(Succeed())
			acc := meta.FindStatusCondition(gotGW.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonNotGatewayNamespace))
			prog := meta.FindStatusCondition(gotGW.Status.Conditions, v1.SSHConditionProgrammed)
			g.Expect(prog).NotTo(BeNil())
			g.Expect(prog.Status).To(Equal(metav1.ConditionFalse))
			ready := meta.FindStatusCondition(gotGW.Status.Conditions, v1.SSHConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))

			dep := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(leftoverDep), dep)).To(Succeed())
			g.Expect(dep.Spec.Replicas).To(HaveValue(BeZero()))

			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(leftoverSvc), &corev1.Service{})).To(Succeed())
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(leftoverSec), &corev1.Secret{})).To(Succeed())

			gotUnownedGW := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(unownedGW), gotUnownedGW)).To(Succeed())
			uAcc := meta.FindStatusCondition(gotUnownedGW.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(uAcc).NotTo(BeNil())
			g.Expect(uAcc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(uAcc.Reason).To(Equal(v1.SSHReasonNotGatewayNamespace))

			uDep := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(unownedDep), uDep)).To(Succeed())
			g.Expect(uDep.Spec.Replicas).To(HaveValue(Equal(int32(1))))
		}, timeout, interval).Should(Succeed())
	})
})
