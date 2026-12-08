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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	sshClassName        = "sshgateway"
	sshGatewayName      = "main"
	testExtHost         = "ssh.example.com"
	testExtHostPort     = "ssh.example.com:2200"
	testExtHostAddr     = "ssh.example.com:2222"
	testTenantNS        = "tenant-a"
	testBackendUser     = "agent"
	testSHA256Prefix    = "SHA256:"
	awsNLBTargetTypeAnn = "service.beta.kubernetes.io/aws-load-balancer-nlb-target-type"
)

// ensureSSHGateway creates the gateway class and the default platform gateway
// that route specs attach to. Additional gateways may coexist independently in
// the gateway namespace.
func ensureSSHGateway() {
	class := &v1.SSHGatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
		Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
	}
	ExpectWithOffset(1, client.IgnoreAlreadyExists(k8sClient.Create(ctx, class))).To(Succeed())

	gw := sshGatewayObject(sshGatewayName)
	ExpectWithOffset(1, client.IgnoreAlreadyExists(k8sClient.Create(ctx, gw))).To(Succeed())
}

// sshGatewayObject is a gateway of the gateway namespace that admits routes
// from every namespace, as a platform operator would configure it.
func sshGatewayObject(name string) *v1.SSHGateway {
	return &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: configNamespace},
		Spec: v1.SSHGatewaySpec{
			GatewayClassName: sshClassName,
			Listeners: []v1.SSHListener{{
				Name: sshPortName, Port: 2222,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			}},
			ServiceType: corev1.ServiceTypeClusterIP,
		},
	}
}

// gatewayCondition is the condition of the platform gateway named name, or nil.
func gatewayCondition(name, typ string) *metav1.Condition {
	gw := &v1.SSHGateway{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, gw); err != nil {
		return nil
	}
	return meta.FindStatusCondition(gw.Status.Conditions, typ)
}

var _ = Describe("SSH gateway controller", Ordered, func() {
	It("serves the platform gateway with a native sshgw proxy Deployment and a host key", func() {
		ensureSSHGateway()
		name := naming.SSHGatewayName(sshGatewayName)

		deploy := &appsv1.Deployment{}
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, deploy)
		}, timeout, interval).Should(Succeed())
		c := deploy.Spec.Template.Spec.Containers[0]
		Expect(c.Name).To(Equal(proxyContainerName))
		Expect(c.Args).NotTo(BeEmpty())
		Expect(c.Args[0]).To(Equal(testSubcmdProxy))
		Expect(c.Args).To(ContainElements(
			"--listen-addr", ":2222",
			"--probe-addr", ":18081",
			"--config-dir", proxyConfigDir,
			"--host-key-dir", proxyHostKeyDir,
			"--identity-key", proxyIdentityDir+"/"+proxyIdentityFile,
		))
		Expect(c.Env).To(BeEmpty())
		Expect(deploy.Spec.Template.Spec.EnableServiceLinks).To(HaveValue(BeFalse()))
		Expect(deploy.Spec.Template.Spec.SecurityContext.RunAsNonRoot).To(HaveValue(BeTrue()))
		Expect(deploy.Spec.Template.Spec.SecurityContext.RunAsGroup).To(HaveValue(Equal(proxyUID)))
		Expect(deploy.Spec.Template.Annotations).To(HaveKey(naming.AnnotationHostKeyHash))
		Expect(deploy.Spec.Template.Spec.TerminationGracePeriodSeconds).To(
			HaveValue(Equal(defaultTerminationGracePeriodSeconds)),
		)
		Expect(deploy.Spec.Replicas).To(HaveValue(BeEquivalentTo(1)))
		Expect(c.ReadinessProbe).NotTo(BeNil())
		Expect(c.ReadinessProbe.HTTPGet).NotTo(BeNil())
		Expect(c.ReadinessProbe.HTTPGet.Path).To(Equal("/readyz"))
		Expect(c.LivenessProbe).NotTo(BeNil())
		Expect(c.LivenessProbe.HTTPGet).NotTo(BeNil())
		Expect(c.LivenessProbe.HTTPGet.Path).To(Equal("/healthz"))
		Expect(c.Resources.Requests).To(HaveKey(corev1.ResourceCPU))

		Eventually(func() metav1.ConditionStatus {
			sc := &v1.SSHGatewayClass{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: sshClassName}, sc); err != nil {
				return ""
			}
			cond := meta.FindStatusCondition(sc.Status.Conditions, v1.SSHConditionAccepted)
			if cond == nil {
				return ""
			}
			return cond.Status
		}, timeout, interval).Should(Equal(metav1.ConditionTrue))

		cm := &corev1.ConfigMap{}
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, cm)
		}, timeout, interval).Should(Succeed())
		shard0File := sshgateway.RouteShardFileName(0)
		Expect(cm.Data).To(HaveKey(shard0File))
		Expect(cm.Data).To(HaveLen(1))
		_, err := sshgateway.ParseShard([]byte(cm.Data[shard0File]), 0)
		Expect(err).NotTo(HaveOccurred())

		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc)).To(Succeed())
		Expect(svc.Spec.Ports).To(HaveLen(1))
		Expect(svc.Spec.Ports[0].Port).To(BeEquivalentTo(2222))
		Expect(svc.Spec.ExternalTrafficPolicy).To(BeEmpty())

		sec := &corev1.Secret{}
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{
				Namespace: configNamespace, Name: naming.SSHHostKeySecret(name),
			}, sec)
		}, timeout, interval).Should(Succeed())
		Expect(sec.Data).To(HaveKey(sshgateway.SSHHostKeyKey))

		Eventually(func(g Gomega) {
			gw := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, gw)).To(Succeed())
			c := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionProgrammed)).NotTo(BeNil())
			g.Expect(gw.Status.HostKeyFingerprint).To(HavePrefix(testSHA256Prefix))
			g.Expect(gw.Status.IdentityPublicKeyFingerprint).To(HavePrefix(testSHA256Prefix))
			g.Expect(gw.Status.ConfigShards).To(Equal(int32(1)))
			g.Expect(gw.Status.ConfigSizeBytes).To(BeNumerically(">", 0))
		}, timeout, interval).Should(Succeed())
	})

	It("serves multiple gateways independently in the gateway namespace and rejects gateways outside it", func() {
		const (
			secondGWName  = "second"
			outsideNS     = "outside-gw-ns"
			outsideGWName = "foreign-ns"
		)
		ensureSSHGateway()

		second := sshGatewayObject(secondGWName)
		second.Spec.Listeners[0].Port = 2223
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, second))).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, second))).To(Succeed())
		})

		secondResName := naming.SSHGatewayName(secondGWName)
		Eventually(func(g Gomega) {
			gw := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondGWName}, gw)).To(Succeed())
			acc := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted)
			prog := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionProgrammed)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(prog).NotTo(BeNil())
			g.Expect(prog.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(gw.Status.HostKeyFingerprint).To(HavePrefix(testSHA256Prefix))
		}, timeout, interval).Should(Succeed())

		mainGW := &v1.SSHGateway{}
		secondGW := &v1.SSHGateway{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, mainGW)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondGWName}, secondGW)).To(Succeed())
		Expect(secondGW.Status.HostKeyFingerprint).NotTo(Equal(mainGW.Status.HostKeyFingerprint))
		Expect(secondGW.Status.IdentityPublicKeyFingerprint).To(Equal(mainGW.Status.IdentityPublicKeyFingerprint))

		deploy := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondResName}, deploy)).To(Succeed())
		Expect(deploy.Spec.Template.Spec.Containers[0].Args).To(ContainElements("--listen-addr", ":2223"))

		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondResName}, svc)).To(Succeed())
		Expect(svc.Spec.Ports).To(HaveLen(1))
		Expect(svc.Spec.Ports[0].Port).To(Equal(int32(2223)))

		cm := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondResName}, cm)).To(Succeed())
		Expect(cm.Data).To(HaveKey(sshgateway.RouteShardFileName(0)))
		Expect(cm.Data).To(HaveLen(1))

		sec := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{
			Namespace: configNamespace, Name: naming.SSHHostKeySecret(secondResName),
		}, sec)).To(Succeed())
		Expect(sec.Data).To(HaveKey(sshgateway.SSHHostKeyKey))

		// A gateway outside GatewayNamespace must still be rejected with NotGatewayNamespace.
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: outsideNS},
		}))).To(Succeed())
		outsideGW := sshGatewayObject(outsideGWName)
		outsideGW.Namespace = outsideNS
		Expect(k8sClient.Create(ctx, outsideGW)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, outsideGW))).To(Succeed())
		})

		Eventually(func(g Gomega) {
			got := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(outsideGW), got)).To(Succeed())
			acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonNotGatewayNamespace))
			ready := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		}, timeout, interval).Should(Succeed())

		err := k8sClient.Get(ctx, client.ObjectKey{
			Namespace: outsideNS, Name: naming.SSHGatewayName(outsideGWName),
		}, &appsv1.Deployment{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
	})

	It("configures LoadBalancer source ranges, annotations, and Local traffic policy", func() {
		ensureSSHGateway()
		name := naming.SSHGatewayName(sshGatewayName)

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
			Eventually(func() metav1.ConditionStatus {
				c := gatewayCondition(sshGatewayName, v1.SSHConditionAccepted)
				if c == nil {
					return ""
				}
				return c.Status
			}, timeout, interval).Should(Equal(metav1.ConditionTrue))
		})

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return err
			}
			latest.Spec.ServiceType = corev1.ServiceTypeLoadBalancer
			latest.Spec.LoadBalancerSourceRanges = []string{" 10.0.0.5/8 ", "192.168.1.42/24"}
			latest.Spec.ServiceAnnotations = map[string]string{
				awsNLBTargetTypeAnn: "ip",
			}
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			svc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc)).To(Succeed())
			g.Expect(svc.Spec.Type).To(Equal(corev1.ServiceTypeLoadBalancer))
			g.Expect(svc.Spec.ExternalTrafficPolicy).To(Equal(corev1.ServiceExternalTrafficPolicyLocal))
			g.Expect(svc.Spec.LoadBalancerSourceRanges).To(Equal([]string{testCIDR10, "192.168.1.0/24"}))
			g.Expect(svc.Annotations).To(HaveKeyWithValue(awsNLBTargetTypeAnn, "ip"))
		}, timeout, interval).Should(Succeed())

		// Removing an annotation from spec.serviceAnnotations must remove it from the Service.
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return err
			}
			latest.Spec.ServiceAnnotations = nil
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			svc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc)).To(Succeed())
			g.Expect(svc.Annotations).NotTo(HaveKey(awsNLBTargetTypeAnn))
		}, timeout, interval).Should(Succeed())

		// Direct Service.Spec drift (which leaves Service.Generation at 0) must self-heal.
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			svc := &corev1.Service{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc); err != nil {
				return err
			}
			svc.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyCluster
			return k8sClient.Update(ctx, svc)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			svc := &corev1.Service{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc)).To(Succeed())
			g.Expect(svc.Spec.ExternalTrafficPolicy).To(Equal(corev1.ServiceExternalTrafficPolicyLocal))
		}, timeout, interval).Should(Succeed())

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return err
			}
			latest.Spec.LoadBalancerSourceRanges = []string{"not-a-cidr"}
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func() string {
			c := gatewayCondition(sshGatewayName, v1.SSHConditionAccepted)
			if c == nil {
				return ""
			}
			return c.Reason
		}, timeout, interval).Should(Equal(v1.SSHReasonInvalidCIDR))
	})

	It("publishes spec.externalHost first in status.addresses", func() {
		ensureSSHGateway()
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
		Eventually(func() []string {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return nil
			}
			return latest.Status.Addresses
		}, timeout, interval).Should(ContainElement(testExtHostAddr))

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return err
			}
			latest.Spec.ExternalHost = testExtHostPort
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())
		Eventually(func() []string {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return nil
			}
			return latest.Status.Addresses
		}, timeout, interval).Should(ContainElement(testExtHostPort))
	})

	It("reconciles custom spec.replicas and spec.resources onto the gateway proxy Deployment", func() {
		ensureSSHGateway()
		name := naming.SSHGatewayName(sshGatewayName)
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

		customCPU := resource.MustParse("50m")
		customMem := resource.MustParse("64Mi")
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
				return err
			}
			latest.Spec.Replicas = new(int32(2))
			latest.Spec.Resources = &corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    customCPU,
					corev1.ResourceMemory: customMem,
				},
			}
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Replicas).To(HaveValue(BeEquivalentTo(2)))
			g.Expect(deploy.Spec.Strategy.Type).To(Equal(appsv1.RollingUpdateDeploymentStrategyType))
			g.Expect(deploy.Spec.Strategy.RollingUpdate).NotTo(BeNil())
			g.Expect(deploy.Spec.Strategy.RollingUpdate.MaxUnavailable).To(HaveValue(Equal(intstr.FromInt32(0))))
			req := deploy.Spec.Template.Spec.Containers[0].Resources.Requests
			g.Expect(req.Cpu().Cmp(customCPU)).To(Equal(0))
			g.Expect(req.Memory().Cmp(customMem)).To(Equal(0))
		}, timeout, interval).Should(Succeed())
	})

	It("reconciles spec.idleTimeout and spec.audit.maxSessionSize and rejects out-of-range idleTimeout", func() {
		const optGWName = "options-gw"
		ensureSSHGateway()

		gw := sshGatewayObject(optGWName)
		gw.Spec.Listeners[0].Port = 2224
		gw.Spec.IdleTimeout = &metav1.Duration{Duration: 15 * time.Minute}
		gw.Spec.Audit = &v1.SSHGatewayAuditSpec{
			Enabled:  true,
			EmptyDir: true,
		}
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gw))).To(Succeed())
		})

		resName := naming.SSHGatewayName(optGWName)
		Eventually(func(g Gomega) {
			got := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), got)).To(Succeed())
			acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionTrue))

			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: resName}, deploy)).To(Succeed())
			args := deploy.Spec.Template.Spec.Containers[0].Args
			g.Expect(args).To(ContainElements(testFlagIdleTimeout, "15m0s", testFlagAuditMaxBytes, "67108864"))
		}, timeout, interval).Should(Succeed())

		customMax := resource.MustParse("12Mi")
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), latest); err != nil {
				return err
			}
			latest.Spec.Audit.MaxSessionSize = &customMax
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: resName}, deploy)).To(Succeed())
			args := deploy.Spec.Template.Spec.Containers[0].Args
			g.Expect(args).To(ContainElements(testFlagAuditMaxBytes, "12582912"))
		}, timeout, interval).Should(Succeed())

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), latest); err != nil {
				return err
			}
			zeroMax := resource.MustParse("0")
			latest.Spec.Audit.MaxSessionSize = &zeroMax
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			got := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), got)).To(Succeed())
			acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonInvalid))
			g.Expect(acc.Message).To(ContainSubstring(errMsgPositiveAudit))
		}, timeout, interval).Should(Succeed())

		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &v1.SSHGateway{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), latest); err != nil {
				return err
			}
			latest.Spec.Audit.MaxSessionSize = &customMax
			latest.Spec.IdleTimeout = &metav1.Duration{Duration: 5 * time.Second}
			return k8sClient.Update(ctx, latest)
		})).To(Succeed())

		Eventually(func(g Gomega) {
			got := &v1.SSHGateway{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), got)).To(Succeed())
			acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(acc).NotTo(BeNil())
			g.Expect(acc.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(acc.Reason).To(Equal(v1.SSHReasonInvalid))
			g.Expect(acc.Message).To(ContainSubstring(errMsgInvalidIdle))

			deploy := &appsv1.Deployment{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: resName}, deploy)).To(Succeed())
			g.Expect(deploy.Spec.Replicas).To(HaveValue(BeEquivalentTo(0)))
		}, timeout, interval).Should(Succeed())
	})
})
