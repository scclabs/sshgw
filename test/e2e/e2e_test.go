//go:build e2e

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

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/scclabs/sshgw/pkg/sshgateway"
	"github.com/scclabs/sshgw/test/utils"
)

const (
	namespace              = "sshgw-system"
	serviceAccountName     = "sshgw-controller-manager"
	metricsServiceName     = "sshgw-controller-manager-metrics-service"
	metricsRoleBindingName = "sshgw-metrics-binding"
	metricsClusterRoleName = "sshgw-metrics-reader"
	e2eBackendNS           = "e2e-backend"
	conditionTrue          = "True"
)

var _ = Describe("Manager", Ordered, func() {
	var controllerPodName string

	BeforeAll(func() {
		verifyKindContext()

		By("creating manager namespace")
		cmd := kubectlCmd("create", "ns", namespace)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to create namespace")

		By("labeling the namespace to enforce the restricted security policy")
		cmd = kubectlCmd("label", "--overwrite", "ns", namespace,
			"pod-security.kubernetes.io/enforce=restricted")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to label namespace with restricted policy")

		By("installing CRDs")
		cmd = exec.Command("make", "install", makeKubeContextArg())
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to install CRDs")

		By("deploying the controller-manager")
		cmd = exec.Command("make", "deploy", fmt.Sprintf("IMG=%s", managerImage), makeKubeContextArg())
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to deploy the controller-manager")
	})

	AfterAll(func() {
		By("cleaning up e2e backend namespace and gateway class")
		_, _ = utils.Run(kubectlCmd("delete", "ns", e2eBackendNS, "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "sshgateway", "--all", "-n", namespace, "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "sshgatewayclass", "e2e-class", "--ignore-not-found"))

		By("cleaning up the curl pod and metrics rolebinding")
		_, _ = utils.Run(kubectlCmd("delete", "pod", "curl-metrics", "-n", namespace, "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "clusterrolebinding",
			metricsRoleBindingName, "--ignore-not-found"))

		By("undeploying the controller-manager")
		_, _ = utils.Run(exec.Command("make", "undeploy", makeKubeContextArg()))

		By("uninstalling CRDs")
		_, _ = utils.Run(exec.Command("make", "uninstall", makeKubeContextArg()))

		By("removing manager namespace")
		_, _ = utils.Run(kubectlCmd("delete", "ns", namespace, "--ignore-not-found"))
	})

	AfterEach(func() {
		specReport := CurrentSpecReport()
		if specReport.Failed() {
			By("Fetching controller manager pod logs")
			cmd := kubectlCmd("logs", controllerPodName, "-n", namespace)
			controllerLogs, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Controller logs:\n %s", controllerLogs)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Controller logs: %s", err)
			}

			By("Fetching Kubernetes events")
			cmd = kubectlCmd("get", "events", "-n", namespace, "--sort-by=.lastTimestamp")
			eventsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Kubernetes events:\n%s", eventsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Kubernetes events: %s", err)
			}

			By("Fetching controller manager pod description")
			cmd = kubectlCmd("describe", "pod", controllerPodName, "-n", namespace)
			podDescription, err := utils.Run(cmd)
			if err == nil {
				fmt.Println("Pod description:\n", podDescription)
			} else {
				fmt.Println("Failed to describe controller pod")
			}
		}
	})

	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	Context("Manager", func() {
		It("should run successfully", func() {
			By("validating that the controller-manager pod is running as expected")
			verifyControllerUp := func(g Gomega) {
				cmd := kubectlCmd("get",
					"pods", "-l", "control-plane=controller-manager",
					"-o", "go-template={{ range .items }}"+
						"{{ if not .metadata.deletionTimestamp }}"+
						"{{ .metadata.name }}"+
						"{{ \"\\n\" }}{{ end }}{{ end }}",
					"-n", namespace,
				)

				podOutput, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve controller-manager pod information")
				podNames := utils.GetNonEmptyLines(podOutput)
				g.Expect(podNames).To(HaveLen(1), "expected 1 controller pod running")
				controllerPodName = podNames[0]
				g.Expect(controllerPodName).To(ContainSubstring("controller-manager"))

				cmd = kubectlCmd("get",
					"pods", controllerPodName, "-o", "jsonpath={.status.phase}",
					"-n", namespace,
				)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Running"), "Incorrect controller-manager pod status")
			}
			Eventually(verifyControllerUp).Should(Succeed())
		})

		It("should ensure the metrics endpoint is serving metrics", func() {
			By("creating a ClusterRoleBinding for the service account to allow access to metrics")
			cmd := kubectlCmd("create", "clusterrolebinding", metricsRoleBindingName,
				"--clusterrole="+metricsClusterRoleName,
				fmt.Sprintf("--serviceaccount=%s:%s", namespace, serviceAccountName),
			)
			_, err := utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create ClusterRoleBinding")

			By("validating that the metrics service is available")
			cmd = kubectlCmd("get", "service", metricsServiceName, "-n", namespace)
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Metrics service should exist")

			By("getting the service account token")
			token, err := serviceAccountToken()
			Expect(err).NotTo(HaveOccurred())
			Expect(token).NotTo(BeEmpty())

			By("ensuring the controller pod is ready")
			verifyControllerPodReady := func(g Gomega) {
				cmd := kubectlCmd("get", "pod", controllerPodName, "-n", namespace,
					"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal(conditionTrue), "Controller pod not ready")
			}
			Eventually(verifyControllerPodReady, 3*time.Minute, time.Second).Should(Succeed())

			By("verifying that the controller manager is serving the metrics server")
			verifyMetricsServerStarted := func(g Gomega) {
				cmd := kubectlCmd("logs", controllerPodName, "-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(ContainSubstring("Serving metrics server"),
					"Metrics server not yet started")
			}
			Eventually(verifyMetricsServerStarted, 3*time.Minute, time.Second).Should(Succeed())

			By("creating the curl-metrics pod to access the metrics endpoint")
			curlCmd := fmt.Sprintf(
				"for i in $(seq 1 30); do curl -v -k -H 'Authorization: Bearer %s' "+
					"https://%s.%s.svc.cluster.local:8443/metrics && exit 0 || sleep 2; done; exit 1",
				token, metricsServiceName, namespace,
			)
			cmd = kubectlCmd("run", "curl-metrics", "--restart=Never",
				"--namespace", namespace,
				"--image=curlimages/curl:latest",
				"--overrides",
				fmt.Sprintf(`{
					"spec": {
						"containers": [{
							"name": "curl",
							"image": "curlimages/curl:latest",
							"command": ["/bin/sh", "-c"],
							"args": [%q],
							"securityContext": {
								"readOnlyRootFilesystem": true,
								"allowPrivilegeEscalation": false,
								"capabilities": {
									"drop": ["ALL"]
								},
								"runAsNonRoot": true,
								"runAsUser": 1000,
								"seccompProfile": {
									"type": "RuntimeDefault"
								}
							}
						}],
						"serviceAccountName": "%s"
					}
				}`, curlCmd, serviceAccountName))
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create curl-metrics pod")

			By("waiting for the curl-metrics pod to complete")
			verifyCurlUp := func(g Gomega) {
				cmd := kubectlCmd("get", "pods", "curl-metrics",
					"-o", "jsonpath={.status.phase}",
					"-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Succeeded"), "curl pod in wrong status")
			}
			Eventually(verifyCurlUp, 5*time.Minute).Should(Succeed())

			By("getting the metrics by checking curl-metrics logs")
			verifyMetricsAvailable := func(g Gomega) {
				metricsOutput, err := getMetricsOutput()
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve logs from curl pod")
				g.Expect(metricsOutput).NotTo(BeEmpty())
				g.Expect(metricsOutput).To(ContainSubstring("< HTTP/1.1 200 OK"))
			}
			Eventually(verifyMetricsAvailable, 2*time.Minute).Should(Succeed())
		})

		It("should reconcile SSHGatewayClass, SSHGateway, and SSHRoute end-to-end", func() {
			_, clientPub, err := sshgateway.GenerateEd25519()
			Expect(err).NotTo(HaveOccurred())
			_, hostPub, err := sshgateway.GenerateEd25519()
			Expect(err).NotTo(HaveOccurred())

			manifests := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGatewayClass
metadata:
  name: e2e-class
spec:
  controllerName: sshgw.scclabs.dev/ssh-gateway
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: main
  namespace: %s
spec:
  gatewayClassName: e2e-class
  replicas: 1
  externalHost: ssh.e2e.local:2222
  serviceType: ClusterIP
  listeners:
    - name: ssh
      port: 2222
      allowedRoutes:
        namespaces:
          from: All
---
apiVersion: v1
kind: Namespace
metadata:
  name: %s
---
apiVersion: v1
kind: Service
metadata:
  name: sshd
  namespace: %s
spec:
  ports:
    - name: ssh
      port: 22
      targetPort: 22
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: inline-login
  namespace: %s
spec:
  parentRefs:
    - name: main
  rules:
    - matches:
        - username: e2e-alice
      authorizedKeys:
        - %q
      backendRefs:
        - name: sshd
          username: backend
          hostKey: %q
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: missing-backend
  namespace: %s
spec:
  parentRefs:
    - name: main
  rules:
    - matches:
        - username: e2e-missing
      authorizedKeys:
        - %q
      backendRefs:
        - name: does-not-exist
          username: backend
`, namespace, e2eBackendNS, e2eBackendNS, e2eBackendNS, clientPub, hostPub, e2eBackendNS, clientPub)

			By("applying SSHGatewayClass, SSHGateway, backend Service, and SSHRoutes")
			manifestFile, err := os.CreateTemp("", "sshgw-e2e-manifests-*.yaml")
			Expect(err).NotTo(HaveOccurred())
			applyFile := manifestFile.Name()
			DeferCleanup(func() { _ = os.Remove(applyFile) })
			_, err = manifestFile.WriteString(manifests)
			Expect(err).NotTo(HaveOccurred())
			Expect(manifestFile.Close()).To(Succeed())

			_, err = utils.Run(kubectlCmd("apply", "-f", applyFile))
			Expect(err).NotTo(HaveOccurred(), "Failed to apply e2e manifests")

			By("verifying SSHGatewayClass is Accepted=True")
			Eventually(func(g Gomega) {
				out, cmdErr := utils.Run(kubectlCmd("get", "sshgatewayclass", "e2e-class",
					"-o", "jsonpath={.status.conditions[?(@.type=='Accepted')].status}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(out).To(Equal(conditionTrue))
			}).Should(Succeed())

			By("verifying SSHGateway data plane becomes Ready=True under restricted PSS")
			Eventually(func(g Gomega) {
				out, cmdErr := utils.Run(kubectlCmd("get", "sshgateway", "main", "-n", namespace,
					"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(out).To(Equal(conditionTrue))
			}, 3*time.Minute, 2*time.Second).Should(Succeed())

			By("verifying sshgw-identity and sshgw-main-hostkey Secrets exist")
			_, err = utils.Run(kubectlCmd("get", "secret", "sshgw-identity", "-n", namespace))
			Expect(err).NotTo(HaveOccurred())
			_, err = utils.Run(kubectlCmd("get", "secret", "sshgw-main-hostkey", "-n", namespace))
			Expect(err).NotTo(HaveOccurred())

			By("verifying inline hostKey SSHRoute is accepted, publishes endpoint, and renders ConfigMap")
			Eventually(func(g Gomega) {
				ep, cmdErr := utils.Run(kubectlCmd("get", "sshroute", "inline-login", "-n", e2eBackendNS,
					"-o", "jsonpath={.status.endpoint}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(ep).To(Equal("ssh://e2e-alice@ssh.e2e.local:2222"))

				containerName, cmdErr := utils.Run(kubectlCmd("get", "deployment", "sshgw-main", "-n", namespace,
					"-o", "jsonpath={.spec.template.spec.containers[0].name}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(containerName).To(Equal("sshgw-proxy"))

				probePath, cmdErr := utils.Run(kubectlCmd("get", "deployment", "sshgw-main", "-n", namespace,
					"-o", "jsonpath={.spec.template.spec.containers[0].readinessProbe.httpGet.path}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(probePath).To(Equal("/readyz"))

				routesDat, cmdErr := utils.Run(kubectlCmd("get", "configmap", "sshgw-main", "-n", namespace,
					"-o", `go-template={{ index .data "routes-00.dat" }}`))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(routesDat).To(ContainSubstring("e2e-alice"))
				g.Expect(routesDat).To(ContainSubstring("sshd." + e2eBackendNS + ".svc:22"))
			}).Should(Succeed())

			By("verifying unresolved SSHRoute leaves status.endpoint empty")
			Eventually(func(g Gomega) {
				reason, cmdErr := utils.Run(kubectlCmd("get", "sshroute", "missing-backend", "-n", e2eBackendNS,
					"-o", "jsonpath={.status.parents[0].conditions[?(@.type=='ResolvedRefs')].reason}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(reason).To(Equal("BackendNotFound"))

				ep, cmdErr := utils.Run(kubectlCmd("get", "sshroute", "missing-backend", "-n", e2eBackendNS,
					"-o", "jsonpath={.status.endpoint}"))
				g.Expect(cmdErr).NotTo(HaveOccurred())
				g.Expect(strings.TrimSpace(ep)).To(BeEmpty())
			}).Should(Succeed())
		})
	})
})

func serviceAccountToken() (string, error) {
	const tokenRequestRawString = `{
		"apiVersion": "authentication.k8s.io/v1",
		"kind": "TokenRequest"
	}`

	By("creating temporary file to store the token request")
	f, err := os.CreateTemp("", "sshgw-token-request-*.json")
	if err != nil {
		return "", err
	}
	tokenRequestFile := f.Name()
	defer func() { _ = os.Remove(tokenRequestFile) }()
	if _, err = f.WriteString(tokenRequestRawString); err != nil {
		_ = f.Close()
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}

	var out string
	verifyTokenCreation := func(g Gomega) {
		cmd := kubectlCmd("create", "--raw", fmt.Sprintf(
			"/api/v1/namespaces/%s/serviceaccounts/%s/token",
			namespace,
			serviceAccountName,
		), "-f", tokenRequestFile)

		output, cmdErr := cmd.CombinedOutput()
		g.Expect(cmdErr).NotTo(HaveOccurred())

		var token tokenRequest
		unmarshalErr := json.Unmarshal(output, &token)
		g.Expect(unmarshalErr).NotTo(HaveOccurred())

		out = token.Status.Token
	}
	Eventually(verifyTokenCreation).Should(Succeed())

	return out, nil
}

func getMetricsOutput() (string, error) {
	cmd := kubectlCmd("logs", "curl-metrics", "-n", namespace)
	return utils.Run(cmd)
}

type tokenRequest struct {
	Status struct {
		Token string `json:"token"`
	} `json:"status"`
}
