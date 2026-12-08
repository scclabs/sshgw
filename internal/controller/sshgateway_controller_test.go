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
	"slices"
	"strings"
	"testing"
	"time"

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
// that route specs attach to.
func ensureSSHGateway(t *testing.T) {
	t.Helper()
	ensureEnvTest(t)
	class := &v1.SSHGatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
		Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
	}
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, class)); err != nil {
		t.Fatalf("create SSHGatewayClass: %v", err)
	}
	gw := sshGatewayObject(sshGatewayName)
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, gw)); err != nil {
		t.Fatalf("create SSHGateway: %v", err)
	}
}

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

func gatewayCondition(name, typ string) *metav1.Condition {
	gw := &v1.SSHGateway{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, gw); err != nil {
		return nil
	}
	return meta.FindStatusCondition(gw.Status.Conditions, typ)
}

func TestSSHGatewayController(t *testing.T) {
	ensureSSHGateway(t)

	t.Run("serves platform gateway with native proxy Deployment and BinaryData shard", testGatewayMainPlatformServing)
	t.Run("serves multiple gateways independently and rejects gateways outside gateway namespace",
		testGatewayMultiGatewayAndNamespaceIsolation)
	t.Run("configures LoadBalancer source ranges, annotations, and Local traffic policy", testGatewayLoadBalancerConfig)
	t.Run("publishes spec.externalHost and custom replicas/resources", testGatewayExternalHostAndResources)
	t.Run("reconciles idleTimeout, audit.maxSessionSize, and rejects out-of-range idleTimeout",
		testGatewayIdleTimeoutAndAudit)
}

func testGatewayMainPlatformServing(t *testing.T) {
	assertMainGatewayDeployment(t)
	assertMainGatewayClassAndArtifacts(t)
	assertMainGatewayStatus(t)
}

func assertMainGatewayDeployment(t *testing.T) {
	t.Helper()
	name := naming.SSHGatewayName(sshGatewayName)
	deploy := &appsv1.Deployment{}
	eventually(t, func() error {
		return k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, deploy)
	})
	assertMainGatewayProxyContainer(t, deploy.Spec.Template.Spec.Containers[0])
	if deploy.Spec.Template.Spec.EnableServiceLinks == nil || *deploy.Spec.Template.Spec.EnableServiceLinks {
		t.Fatalf("expected EnableServiceLinks=false")
	}
	if deploy.Spec.Template.Spec.SecurityContext.RunAsNonRoot == nil || !*deploy.Spec.Template.Spec.SecurityContext.RunAsNonRoot {
		t.Fatalf("expected RunAsNonRoot=true")
	}
	if deploy.Spec.Template.Spec.SecurityContext.RunAsGroup == nil || *deploy.Spec.Template.Spec.SecurityContext.RunAsGroup != proxyUID {
		t.Fatalf("expected RunAsGroup=%d", proxyUID)
	}
	if _, ok := deploy.Spec.Template.Annotations[naming.AnnotationHostKeyHash]; !ok {
		t.Fatalf("missing host key hash annotation")
	}
	if deploy.Spec.Template.Spec.TerminationGracePeriodSeconds == nil || *deploy.Spec.Template.Spec.TerminationGracePeriodSeconds != defaultTerminationGracePeriodSeconds {
		t.Fatalf("unexpected terminationGracePeriodSeconds")
	}
	if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas != 1 {
		t.Fatalf("expected replicas=1")
	}
}

func assertMainGatewayProxyContainer(t *testing.T, c corev1.Container) {
	t.Helper()
	if c.Name != proxyContainerName {
		t.Fatalf("container name = %q, want %q", c.Name, proxyContainerName)
	}
	if len(c.Args) == 0 || c.Args[0] != testSubcmdProxy {
		t.Fatalf("container args = %v, want leading %q", c.Args, testSubcmdProxy)
	}
	if !containsAllStrings(c.Args,
		"--listen-addr", ":2222",
		"--probe-addr", ":18081",
		"--config-dir", proxyConfigDir,
		"--host-key-dir", proxyHostKeyDir,
		"--identity-key", proxyIdentityDir+"/"+proxyIdentityFile,
	) {
		t.Fatalf("missing expected proxy args in %v", c.Args)
	}
	if len(c.Env) != 0 {
		t.Fatalf("expected empty env, got %v", c.Env)
	}
	if c.ReadinessProbe == nil || c.ReadinessProbe.HTTPGet == nil || c.ReadinessProbe.HTTPGet.Path != "/readyz" {
		t.Fatalf("unexpected readiness probe: %+v", c.ReadinessProbe)
	}
	if c.LivenessProbe == nil || c.LivenessProbe.HTTPGet == nil || c.LivenessProbe.HTTPGet.Path != "/healthz" {
		t.Fatalf("unexpected liveness probe: %+v", c.LivenessProbe)
	}
}

func assertMainGatewayClassAndArtifacts(t *testing.T) {
	t.Helper()
	name := naming.SSHGatewayName(sshGatewayName)
	eventually(t, func() error {
		sc := &v1.SSHGatewayClass{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: sshClassName}, sc); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(sc.Status.Conditions, v1.SSHConditionAccepted)
		if cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("class not accepted yet: %+v", cond)
		}
		return nil
	})

	cm := &corev1.ConfigMap{}
	eventually(t, func() error {
		return k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, cm)
	})
	shard0File := sshgateway.RouteShardFileName(0)
	if len(cm.BinaryData) != 1 || len(cm.BinaryData[shard0File]) == 0 {
		t.Fatalf("expected BinaryData[%q], got BinaryData keys=%d Data keys=%d", shard0File, len(cm.BinaryData), len(cm.Data))
	}
	if _, err := openBinaryShardFromConfigMap(cm); err != nil {
		t.Fatalf("openBinaryShardFromConfigMap: %v", err)
	}

	svc := &corev1.Service{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc); err != nil {
		t.Fatalf("get Service: %v", err)
	}
	if len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Port != 2222 || svc.Spec.ExternalTrafficPolicy != "" {
		t.Fatalf("unexpected Service spec: %+v", svc.Spec)
	}

	sec := &corev1.Secret{}
	eventually(t, func() error {
		return k8sClient.Get(ctx, client.ObjectKey{
			Namespace: configNamespace, Name: naming.SSHHostKeySecret(name),
		}, sec)
	})
	if len(sec.Data[sshgateway.SSHHostKeyKey]) == 0 {
		t.Fatalf("expected host key in Secret")
	}
}

func assertMainGatewayStatus(t *testing.T) {
	t.Helper()
	eventually(t, func() error {
		gw := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, gw); err != nil {
			return err
		}
		c := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted)
		if c == nil || c.Status != metav1.ConditionTrue {
			return fmt.Errorf("Accepted=%+v", c)
		}
		if meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionProgrammed) == nil {
			return fmt.Errorf("Programmed condition missing")
		}
		if !strings.HasPrefix(gw.Status.HostKeyFingerprint, testSHA256Prefix) ||
			!strings.HasPrefix(gw.Status.IdentityPublicKeyFingerprint, testSHA256Prefix) ||
			gw.Status.ConfigShards != 1 || gw.Status.ConfigSizeBytes <= 0 {
			return fmt.Errorf("status not populated: %+v", gw.Status)
		}
		return nil
	})
}

func testGatewayMultiGatewayAndNamespaceIsolation(t *testing.T) {
	testSecondGatewayIndependentHostKeyAndShard(t)
	testForeignNamespaceGatewayRejected(t)
}

func testSecondGatewayIndependentHostKeyAndShard(t *testing.T) {
	t.Helper()
	const secondGWName = "second"

	second := sshGatewayObject(secondGWName)
	second.Spec.Listeners[0].Port = 2223
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, second)); err != nil {
		t.Fatalf("create second gateway: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, second))
	})

	secondResName := naming.SSHGatewayName(secondGWName)
	eventually(t, func() error {
		gw := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondGWName}, gw); err != nil {
			return err
		}
		acc := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted)
		prog := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionProgrammed)
		if acc == nil || acc.Status != metav1.ConditionTrue || prog == nil || prog.Status != metav1.ConditionTrue {
			return fmt.Errorf("second gw not programmed yet")
		}
		if !strings.HasPrefix(gw.Status.HostKeyFingerprint, testSHA256Prefix) {
			return fmt.Errorf("missing fingerprint")
		}
		return nil
	})

	mainGW, secondGW := &v1.SSHGateway{}, &v1.SSHGateway{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, mainGW); err != nil {
		t.Fatalf("get main gw: %v", err)
	}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondGWName}, secondGW); err != nil {
		t.Fatalf("get second gw: %v", err)
	}
	if secondGW.Status.HostKeyFingerprint == mainGW.Status.HostKeyFingerprint {
		t.Fatalf("expected distinct host key fingerprints per gateway")
	}
	if secondGW.Status.IdentityPublicKeyFingerprint != mainGW.Status.IdentityPublicKeyFingerprint {
		t.Fatalf("expected shared identity fingerprint")
	}

	cm := &corev1.ConfigMap{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: secondResName}, cm); err != nil {
		t.Fatalf("get second ConfigMap: %v", err)
	}
	if _, err := openBinaryShardFromConfigMap(cm); err != nil {
		t.Fatalf("second gateway shard invalid: %v", err)
	}
}

func testForeignNamespaceGatewayRejected(t *testing.T) {
	t.Helper()
	const (
		outsideNS     = "outside-gw-ns"
		outsideGWName = "foreign-ns"
	)
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: outsideNS},
	})); err != nil {
		t.Fatalf("create outsideNS: %v", err)
	}
	outsideGW := sshGatewayObject(outsideGWName)
	outsideGW.Namespace = outsideNS
	if err := k8sClient.Create(ctx, outsideGW); err != nil {
		t.Fatalf("create outsideGW: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, outsideGW))
	})

	eventually(t, func() error {
		got := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(outsideGW), got); err != nil {
			return err
		}
		acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonNotGatewayNamespace {
			return fmt.Errorf("outsideGW Accepted=%+v", acc)
		}
		return nil
	})
	if err := k8sClient.Get(ctx, client.ObjectKey{
		Namespace: outsideNS, Name: naming.SSHGatewayName(outsideGWName),
	}, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no Deployment for outsideGW, err=%v", err)
	}
}

func restoreMainGatewaySpec(origSpec *v1.SSHGatewaySpec) {
	_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
			return client.IgnoreNotFound(err)
		}
		latest.Spec = *origSpec
		return k8sClient.Update(ctx, latest)
	})
}

func testGatewayLoadBalancerConfig(t *testing.T) {
	name := naming.SSHGatewayName(sshGatewayName)
	gw := &v1.SSHGateway{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, gw); err != nil {
		t.Fatalf("get gw: %v", err)
	}
	origSpec := gw.Spec.DeepCopy()
	t.Cleanup(func() {
		restoreMainGatewaySpec(origSpec)
		eventually(t, func() error {
			c := gatewayCondition(sshGatewayName, v1.SSHConditionAccepted)
			if c == nil || c.Status != metav1.ConditionTrue {
				return fmt.Errorf("restore Accepted=%+v", c)
			}
			return nil
		})
	})

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
			return err
		}
		latest.Spec.ServiceType = corev1.ServiceTypeLoadBalancer
		latest.Spec.LoadBalancerSourceRanges = []string{" 10.0.0.5/8 ", "192.168.1.42/24"}
		latest.Spec.ServiceAnnotations = map[string]string{awsNLBTargetTypeAnn: "ip"}
		return k8sClient.Update(ctx, latest)
	}); err != nil {
		t.Fatalf("update gw: %v", err)
	}

	eventually(t, func() error {
		svc := &corev1.Service{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, svc); err != nil {
			return err
		}
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer ||
			svc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal ||
			!slices.Equal(svc.Spec.LoadBalancerSourceRanges, []string{testCIDR10, "192.168.1.0/24"}) ||
			svc.Annotations[awsNLBTargetTypeAnn] != "ip" {
			return fmt.Errorf("service not updated yet: %+v", svc.Spec)
		}
		return nil
	})

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
			return err
		}
		latest.Spec.LoadBalancerSourceRanges = []string{"not-a-cidr"}
		return k8sClient.Update(ctx, latest)
	}); err != nil {
		t.Fatalf("update invalid cidr: %v", err)
	}
	eventually(t, func() error {
		c := gatewayCondition(sshGatewayName, v1.SSHConditionAccepted)
		if c == nil || c.Reason != v1.SSHReasonInvalidCIDR {
			return fmt.Errorf("Accepted=%+v", c)
		}
		return nil
	})
}

func testGatewayExternalHostAndResources(t *testing.T) {
	name := naming.SSHGatewayName(sshGatewayName)
	gw := &v1.SSHGateway{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, gw); err != nil {
		t.Fatalf("get gw: %v", err)
	}
	origSpec := gw.Spec.DeepCopy()
	t.Cleanup(func() {
		restoreMainGatewaySpec(origSpec)
	})

	customCPU := resource.MustParse("50m")
	customMem := resource.MustParse("64Mi")
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
			return err
		}
		latest.Spec.ExternalHost = testExtHost
		latest.Spec.Replicas = new(int32(2))
		latest.Spec.Resources = &corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    customCPU,
				corev1.ResourceMemory: customMem,
			},
		}
		return k8sClient.Update(ctx, latest)
	}); err != nil {
		t.Fatalf("update gw: %v", err)
	}

	eventually(t, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: sshGatewayName}, latest); err != nil {
			return err
		}
		if !slices.Contains(latest.Status.Addresses, testExtHostAddr) {
			return fmt.Errorf("addresses=%v", latest.Status.Addresses)
		}
		deploy := &appsv1.Deployment{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: name}, deploy); err != nil {
			return err
		}
		if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas != 2 ||
			deploy.Spec.Strategy.RollingUpdate == nil ||
			*deploy.Spec.Strategy.RollingUpdate.MaxUnavailable != intstr.FromInt32(0) {
			return fmt.Errorf("deployment not updated yet")
		}
		req := deploy.Spec.Template.Spec.Containers[0].Resources.Requests
		if req.Cpu().Cmp(customCPU) != 0 || req.Memory().Cmp(customMem) != 0 {
			return fmt.Errorf("resources not updated yet")
		}
		return nil
	})
}

func testGatewayIdleTimeoutAndAudit(t *testing.T) {
	const optGWName = "options-gw"
	gw := sshGatewayObject(optGWName)
	gw.Spec.Listeners[0].Port = 2224
	gw.Spec.IdleTimeout = &metav1.Duration{Duration: 15 * time.Minute}
	gw.Spec.Audit = &v1.SSHGatewayAuditSpec{Enabled: true, EmptyDir: true}
	if err := k8sClient.Create(ctx, gw); err != nil {
		t.Fatalf("create options-gw: %v", err)
	}
	t.Cleanup(func() {
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, gw))
	})

	resName := naming.SSHGatewayName(optGWName)
	eventually(t, func() error {
		deploy := &appsv1.Deployment{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: resName}, deploy); err != nil {
			return err
		}
		args := deploy.Spec.Template.Spec.Containers[0].Args
		if !containsAllStrings(args, testFlagIdleTimeout, "15m0s", testFlagAuditMaxBytes, "67108864") {
			return fmt.Errorf("args=%v", args)
		}
		return nil
	})

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), latest); err != nil {
			return err
		}
		latest.Spec.IdleTimeout = &metav1.Duration{Duration: 5 * time.Second}
		return k8sClient.Update(ctx, latest)
	}); err != nil {
		t.Fatalf("update invalid idleTimeout: %v", err)
	}

	eventually(t, func() error {
		got := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), got); err != nil {
			return err
		}
		acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
		if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonInvalid || !strings.Contains(acc.Message, errMsgInvalidIdle) {
			return fmt.Errorf("Accepted=%+v", acc)
		}
		deploy := &appsv1.Deployment{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: resName}, deploy); err != nil {
			return err
		}
		if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas != 0 {
			return fmt.Errorf("expected replicas=0 on rejected gateway")
		}
		return nil
	})
}
