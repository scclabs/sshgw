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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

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

func TestE2EManager(t *testing.T) {
	ensureE2ESuite(t)

	if err := verifyKindContext(); err != nil {
		t.Fatal(err)
	}

	if _, err := utils.Run(kubectlCmd("create", "ns", namespace)); err != nil {
		t.Fatalf("create namespace %s: %v", namespace, err)
	}
	t.Cleanup(func() {
		_, _ = utils.Run(kubectlCmd("delete", "ns", e2eBackendNS, "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "sshgateway", "--all", "-n", namespace, "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "sshgatewayclass", "e2e-class", "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "pod", "curl-metrics", "-n", namespace, "--ignore-not-found"))
		_, _ = utils.Run(kubectlCmd("delete", "clusterrolebinding", metricsRoleBindingName, "--ignore-not-found"))
		_, _ = utils.Run(exec.Command("make", "undeploy", makeKubeContextArg()))
		_, _ = utils.Run(exec.Command("make", "uninstall", makeKubeContextArg()))
		_, _ = utils.Run(kubectlCmd("delete", "ns", namespace, "--ignore-not-found"))
	})

	if _, err := utils.Run(kubectlCmd("label", "--overwrite", "ns", namespace,
		"pod-security.kubernetes.io/enforce=restricted")); err != nil {
		t.Fatalf("label namespace restricted: %v", err)
	}
	if _, err := utils.Run(exec.Command("make", "install", makeKubeContextArg())); err != nil {
		t.Fatalf("install CRDs: %v", err)
	}
	if _, err := utils.Run(exec.Command("make", "deploy", fmt.Sprintf("IMG=%s", managerImage), makeKubeContextArg())); err != nil {
		t.Fatalf("deploy controller-manager: %v", err)
	}

	var controllerPodName string

	t.Run("controller-manager runs successfully", func(t *testing.T) {
		eventuallyE2E(t, 2*time.Minute, time.Second, func() error {
			podOutput, err := utils.Run(kubectlCmd("get",
				"pods", "-l", "control-plane=controller-manager",
				"-o", "go-template={{ range .items }}"+
					"{{ if not .metadata.deletionTimestamp }}"+
					"{{ .metadata.name }}"+
					"{{ \"\\n\" }}{{ end }}{{ end }}",
				"-n", namespace,
			))
			if err != nil {
				return err
			}
			podNames := utils.GetNonEmptyLines(podOutput)
			if len(podNames) != 1 {
				return fmt.Errorf("expected 1 controller pod, got %v", podNames)
			}
			controllerPodName = podNames[0]
			phase, err := utils.Run(kubectlCmd("get", "pods", controllerPodName, "-o", "jsonpath={.status.phase}", "-n", namespace))
			if err != nil {
				return err
			}
			if phase != "Running" {
				return fmt.Errorf("pod phase = %q, want Running", phase)
			}
			return nil
		})
	})

	t.Run("metrics endpoint serves authenticated metrics", func(t *testing.T) {
		if _, err := utils.Run(kubectlCmd("create", "clusterrolebinding", metricsRoleBindingName,
			"--clusterrole="+metricsClusterRoleName,
			fmt.Sprintf("--serviceaccount=%s:%s", namespace, serviceAccountName),
		)); err != nil {
			t.Fatalf("create ClusterRoleBinding: %v", err)
		}
		if _, err := utils.Run(kubectlCmd("get", "service", metricsServiceName, "-n", namespace)); err != nil {
			t.Fatalf("metrics service missing: %v", err)
		}
		token, err := serviceAccountToken(t)
		if err != nil || token == "" {
			t.Fatalf("serviceAccountToken: %v", err)
		}

		eventuallyE2E(t, 3*time.Minute, time.Second, func() error {
			out, err := utils.Run(kubectlCmd("get", "pod", controllerPodName, "-n", namespace,
				"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}"))
			if err != nil || out != conditionTrue {
				return fmt.Errorf("controller pod ready = %q err=%v", out, err)
			}
			return nil
		})

		curlCmd := fmt.Sprintf(
			"for i in $(seq 1 30); do curl -v -k -H 'Authorization: Bearer %s' "+
				"https://%s.%s.svc.cluster.local:8443/metrics && exit 0 || sleep 2; done; exit 1",
			token, metricsServiceName, namespace,
		)
		if _, err := utils.Run(kubectlCmd("run", "curl-metrics", "--restart=Never",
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
							"capabilities": {"drop": ["ALL"]},
							"runAsNonRoot": true,
							"runAsUser": 1000,
							"seccompProfile": {"type": "RuntimeDefault"}
						}
					}],
					"serviceAccountName": "%s"
				}
			}`, curlCmd, serviceAccountName))); err != nil {
			t.Fatalf("create curl-metrics pod: %v", err)
		}

		eventuallyE2E(t, 5*time.Minute, time.Second, func() error {
			phase, err := utils.Run(kubectlCmd("get", "pods", "curl-metrics", "-o", "jsonpath={.status.phase}", "-n", namespace))
			if err != nil || phase != "Succeeded" {
				return fmt.Errorf("curl-metrics phase = %q err=%v", phase, err)
			}
			return nil
		})

		eventuallyE2E(t, 2*time.Minute, time.Second, func() error {
			out, err := getMetricsOutput()
			if err != nil || !strings.Contains(out, "< HTTP/1.1 200 OK") {
				return fmt.Errorf("metrics response not 200 OK: err=%v", err)
			}
			return nil
		})
	})

	t.Run("reconciles SSHGatewayClass, SSHGateway, and SSHRoutes end-to-end", func(t *testing.T) {
		_, clientPub, err := sshgateway.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		_, hostPub, err := sshgateway.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}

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
  selector:
    app: sshd
  ports:
    - name: ssh
      port: 22
      targetPort: 22
---
apiVersion: v1
kind: Service
metadata:
  name: selectorless-sshd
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
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: selectorless-backend
  namespace: %s
spec:
  parentRefs:
    - name: main
  rules:
    - matches:
        - username: e2e-selectorless
      authorizedKeys:
        - %q
      backendRefs:
        - name: selectorless-sshd
          username: backend
          hostKey: %q
`, namespace, e2eBackendNS, e2eBackendNS, e2eBackendNS, e2eBackendNS, clientPub, hostPub, e2eBackendNS, clientPub, e2eBackendNS, clientPub, hostPub)

		manifestFile, err := os.CreateTemp("", "sshgw-e2e-manifests-*.yaml")
		if err != nil {
			t.Fatal(err)
		}
		applyFile := manifestFile.Name()
		t.Cleanup(func() { _ = os.Remove(applyFile) })
		if _, err := manifestFile.WriteString(manifests); err != nil {
			t.Fatal(err)
		}
		if err := manifestFile.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := utils.Run(kubectlCmd("apply", "-f", applyFile)); err != nil {
			t.Fatalf("apply e2e manifests: %v", err)
		}

		eventuallyE2E(t, 2*time.Minute, time.Second, func() error {
			out, err := utils.Run(kubectlCmd("get", "sshgatewayclass", "e2e-class",
				"-o", "jsonpath={.status.conditions[?(@.type=='Accepted')].status}"))
			if err != nil || out != conditionTrue {
				return fmt.Errorf("SSHGatewayClass Accepted=%q err=%v", out, err)
			}
			return nil
		})

		eventuallyE2E(t, 3*time.Minute, 2*time.Second, func() error {
			out, err := utils.Run(kubectlCmd("get", "sshgateway", "main", "-n", namespace,
				"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}"))
			if err != nil || out != conditionTrue {
				return fmt.Errorf("SSHGateway Ready=%q err=%v", out, err)
			}
			return nil
		})

		if _, err := utils.Run(kubectlCmd("get", "secret", "sshgw-identity", "-n", namespace)); err != nil {
			t.Fatalf("sshgw-identity missing: %v", err)
		}
		if _, err := utils.Run(kubectlCmd("get", "configmap", "sshgw-trusted-keys", "-n", namespace)); err != nil {
			t.Fatalf("sshgw-trusted-keys ConfigMap missing: %v", err)
		}
		if _, err := utils.Run(kubectlCmd("get", "secret", "sshgw-main-hostkey", "-n", namespace)); err != nil {
			t.Fatalf("sshgw-main-hostkey missing: %v", err)
		}
		if envOut, err := utils.Run(kubectlCmd("get", "deploy", "sshgw-main", "-n", namespace,
			"-o", "jsonpath={.spec.template.spec.containers[0].env}")); err != nil || strings.TrimSpace(envOut) != "" {
			t.Fatalf("sshgw-main Deployment container Env must be empty, got %q err=%v", envOut, err)
		}
		if saOut, err := utils.Run(kubectlCmd("get", "deploy", "sshgw-main", "-n", namespace,
			"-o", "jsonpath={.spec.template.spec.automountServiceAccountToken}")); err != nil || strings.TrimSpace(saOut) != "false" {
			t.Fatalf("sshgw-main automountServiceAccountToken = %q err=%v, want false", saOut, err)
		}

		eventuallyE2E(t, 2*time.Minute, time.Second, func() error {
			ep, err := utils.Run(kubectlCmd("get", "sshroute", "inline-login", "-n", e2eBackendNS,
				"-o", "jsonpath={.status.endpoint}"))
			if err != nil || ep != "ssh://e2e-alice@ssh.e2e.local:2222" {
				return fmt.Errorf("inline-login endpoint=%q err=%v", ep, err)
			}
			b64, err := utils.Run(kubectlCmd("get", "configmap", "sshgw-main", "-n", namespace,
				"-o", `go-template={{ index .binaryData "routes-00.dat" }}`))
			if err != nil || strings.TrimSpace(b64) == "" {
				return fmt.Errorf("missing binaryData[routes-00.dat]: err=%v", err)
			}
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil {
				return fmt.Errorf("base64 decode shard: %w", err)
			}
			uncomp, err := sshgateway.DecompressShardEnvelope(raw)
			if err != nil {
				return fmt.Errorf("DecompressShardEnvelope: %w", err)
			}
			bs, err := sshgateway.OpenBinaryShard(uncomp)
			if err != nil {
				return fmt.Errorf("OpenBinaryShard: %w", err)
			}
			if _, ok := bs.LookupUser("e2e-alice"); !ok {
				return fmt.Errorf("e2e-alice not found in BinaryShard")
			}
			return nil
		})

		// Both missing-backend and selectorless-backend must fail closed with BackendNotFound and empty endpoint.
		for _, routeName := range []string{"missing-backend", "selectorless-backend"} {
			eventuallyE2E(t, 2*time.Minute, time.Second, func() error {
				reason, err := utils.Run(kubectlCmd("get", "sshroute", routeName, "-n", e2eBackendNS,
					"-o", "jsonpath={.status.parents[0].conditions[?(@.type=='ResolvedRefs')].reason}"))
				if err != nil || reason != "BackendNotFound" {
					return fmt.Errorf("%s ResolvedRefs reason=%q err=%v", routeName, reason, err)
				}
				ep, err := utils.Run(kubectlCmd("get", "sshroute", routeName, "-n", e2eBackendNS,
					"-o", "jsonpath={.status.endpoint}"))
				if err != nil || strings.TrimSpace(ep) != "" {
					return fmt.Errorf("%s endpoint=%q err=%v, want empty", routeName, ep, err)
				}
				return nil
			})
		}
	})
}

func serviceAccountToken(t *testing.T) (string, error) {
	t.Helper()
	const tokenRequestRawString = `{
		"apiVersion": "authentication.k8s.io/v1",
		"kind": "TokenRequest"
	}`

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
	eventuallyE2E(t, 2*time.Minute, time.Second, func() error {
		cmd := kubectlCmd("create", "--raw", fmt.Sprintf(
			"/api/v1/namespaces/%s/serviceaccounts/%s/token",
			namespace,
			serviceAccountName,
		), "-f", tokenRequestFile)
		output, cmdErr := cmd.CombinedOutput()
		if cmdErr != nil {
			return fmt.Errorf("token request failed: %w: %s", cmdErr, string(output))
		}
		var token tokenRequest
		if unmarshalErr := json.Unmarshal(output, &token); unmarshalErr != nil {
			return unmarshalErr
		}
		if token.Status.Token == "" {
			return fmt.Errorf("empty token returned")
		}
		out = token.Status.Token
		return nil
	})
	return out, nil
}

func getMetricsOutput() (string, error) {
	return utils.Run(kubectlCmd("logs", "curl-metrics", "-n", namespace))
}

type tokenRequest struct {
	Status struct {
		Token string `json:"token"`
	} `json:"status"`
}
