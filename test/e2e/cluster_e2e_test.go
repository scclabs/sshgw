//go:build cluster_e2e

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
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
	"github.com/scclabs/sshgw/test/utils"
)

const (
	defaultClusterContext = "bz1-dev1"
	defaultClusterGWNS    = "sshgw-system"
	clusterCondTrue       = "True"
	clusterTimeout        = 2 * time.Minute
	clusterInterval       = 1 * time.Second
)

type clusterRunner struct {
	kubeCtx string
	gwNS    string
}

func newClusterRunner() *clusterRunner {
	kubeCtx := strings.TrimSpace(os.Getenv("E2E_KUBECONTEXT"))
	if kubeCtx == "" {
		kubeCtx = defaultClusterContext
	}
	gwNS := strings.TrimSpace(os.Getenv("E2E_GATEWAY_NAMESPACE"))
	if gwNS == "" {
		gwNS = defaultClusterGWNS
	}
	return &clusterRunner{kubeCtx: kubeCtx, gwNS: gwNS}
}

func (c *clusterRunner) kubectl(args ...string) (string, error) {
	full := make([]string, 0, len(args)+2)
	full = append(full, "--context", c.kubeCtx)
	full = append(full, args...)
	return utils.Run(exec.Command("kubectl", full...))
}

func (c *clusterRunner) applyYAML(t *testing.T, yamlBody string) (string, error) {
	t.Helper()
	f, err := os.CreateTemp("", "sshgw-cluster-e2e-*.yaml")
	if err != nil {
		return "", err
	}
	path := f.Name()
	defer func() { _ = os.Remove(path) }()
	if _, err := f.WriteString(yamlBody); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return c.kubectl("apply", "-f", path)
}

func (c *clusterRunner) applyDryRunServer(t *testing.T, yamlBody string) (string, error) {
	t.Helper()
	f, err := os.CreateTemp("", "sshgw-cluster-dryrun-*.yaml")
	if err != nil {
		return "", err
	}
	path := f.Name()
	defer func() { _ = os.Remove(path) }()
	if _, err := f.WriteString(yamlBody); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return c.kubectl("apply", "--dry-run=server", "-f", path)
}

func eventuallyCluster(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		lastErr = fn()
		if lastErr == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("cluster condition not met within %s: %v", timeout, lastErr)
		}
		time.Sleep(clusterInterval)
	}
}

func randomRunID(t *testing.T) string {
	t.Helper()
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b[:])
}

func (c *clusterRunner) reloadCount(gwName string) int {
	out, err := c.kubectl("-n", c.gwNS, "logs", "deploy/sshgw-"+gwName)
	if err != nil {
		return 0
	}
	return strings.Count(out, "Reloaded gateway route snapshot")
}

func (c *clusterRunner) waitHotReload(t *testing.T, gwName string, prevCount int) {
	t.Helper()
	eventuallyCluster(t, 2*time.Minute, func() error {
		cur := c.reloadCount(gwName)
		if cur <= prevCount {
			return fmt.Errorf("waiting for inotify reload > %d (cur=%d)", prevCount, cur)
		}
		return nil
	})
}

func (c *clusterRunner) waitRouteCond(t *testing.T, ns, name, condType, wantStatus, wantReason string) {
	t.Helper()
	eventuallyCluster(t, clusterTimeout, func() error {
		st, err := c.kubectl("-n", ns, "get", "sshroute", name,
			"-o", fmt.Sprintf("jsonpath={.status.parents[0].conditions[?(@.type==%q)].status}", condType))
		if err != nil {
			return err
		}
		rs, err := c.kubectl("-n", ns, "get", "sshroute", name,
			"-o", fmt.Sprintf("jsonpath={.status.parents[0].conditions[?(@.type==%q)].reason}", condType))
		if err != nil {
			return err
		}
		if strings.TrimSpace(st) != wantStatus || (wantReason != "" && strings.TrimSpace(rs) != wantReason) {
			return fmt.Errorf("route %s/%s %s=(%q,%q) want (%q,%q)",
				ns, name, condType, st, rs, wantStatus, wantReason)
		}
		return nil
	})
}

func (c *clusterRunner) sshFromClient(
	nsA, gwHost, keyPath, user, cmd string,
	extraOpts ...string,
) (string, error) {
	args := []string{
		"-n", nsA, "exec", "ssh-client", "--",
		"ssh", "-n",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=/tmp/known_hosts",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=5",
		"-i", keyPath,
		"-p", "2222",
	}
	args = append(args, extraOpts...)
	args = append(args, fmt.Sprintf("%s@%s", user, gwHost))
	if cmd != "" {
		args = append(args, cmd)
	}
	return c.kubectl(args...)
}

func TestClusterE2E(t *testing.T) {
	cr := newClusterRunner()
	runID := randomRunID(t)
	gwName := "e2e-" + runID
	nsA := "sshgw-e2e-a-" + runID
	nsB := "sshgw-e2e-b-" + runID
	wakeSecName := "e2e-wake-tok-" + runID
	wakeToken := "e2e-wake-secret-" + runID
	gwSvcHost := fmt.Sprintf("sshgw-%s.%s.svc", gwName, cr.gwNS)
	metricsURL := fmt.Sprintf("http://sshgw-%s-metrics.%s.svc:9000/metrics", gwName, cr.gwNS)

	// Record baseline of existing cluster resources to prove zero side effects.
	baselineMainFP, _ := cr.kubectl("-n", cr.gwNS, "get", "sshgateway", "main",
		"-o", "jsonpath={.status.hostKeyFingerprint}:{.status.identityPublicKeyFingerprint}")
	trustedKeys, err := cr.kubectl("-n", cr.gwNS, "get", "configmap", "sshgw-trusted-keys",
		"-o", "jsonpath={.data.authorized-publickeys}")
	if err != nil || strings.TrimSpace(trustedKeys) == "" {
		t.Fatalf("read sshgw-trusted-keys ConfigMap from %s: %v", cr.kubeCtx, err)
	}

	// Ensure fail-safe cleanup even if any subtest panics or aborts early.
	t.Cleanup(func() {
		_, _ = cr.kubectl("-n", cr.gwNS, "delete", "sshgateway", gwName, "--ignore-not-found")
		_, _ = cr.kubectl("-n", cr.gwNS, "delete", "secret", wakeSecName, "--ignore-not-found")
		_, _ = cr.kubectl("delete", "namespace", nsA, nsB, "--ignore-not-found", "--wait=false")
	})

	// Generate backend SSH host keys for nsA & nsB sshd pods.
	hostPrivA, hostPubA, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519 hostA: %v", err)
	}
	hostPrivB, hostPubB, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519 hostB: %v", err)
	}

	// Provision ephemeral namespaces, sshd backends, wake-mock, ssh-client, and isolated SSHGateway.
	bootstrapYAML := buildClusterBootstrapYAML(
		cr.gwNS, gwName, nsA, nsB, wakeSecName, wakeToken,
		strings.TrimSpace(trustedKeys),
		string(hostPrivA), hostPubA,
		string(hostPrivB), hostPubB,
	)
	if out, err := cr.applyYAML(t, bootstrapYAML); err != nil {
		t.Fatalf("apply bootstrap manifests: %v\n%s", err, out)
	}

	// Wait for dedicated SSHGateway, backend sshd pods, wake-mock, and ssh-client to become Ready.
	eventuallyCluster(t, 3*time.Minute, func() error {
		st, err := cr.kubectl("-n", cr.gwNS, "get", "sshgateway", gwName,
			"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")
		if err != nil || strings.TrimSpace(st) != clusterCondTrue {
			return fmt.Errorf("SSHGateway %s Ready=%q err=%v", gwName, st, err)
		}
		return nil
	})
	for _, podRef := range [][2]string{
		{nsA, "sshd-a"}, {nsA, "ssh-client"}, {nsA, "wake-mock"}, {nsB, "sshd-b"},
	} {
		if out, err := cr.kubectl("-n", podRef[0], "wait", "--for=condition=Ready",
			"pod/"+podRef[1], "--timeout=180s"); err != nil {
			t.Fatalf("wait pod %s/%s ready: %v\n%s", podRef[0], podRef[1], err, out)
		}
	}

	// Prepare client keys & strict known_hosts inside ssh-client pod.
	gwHostPrivRaw, err := cr.kubectl("-n", cr.gwNS, "get", "secret", "sshgw-"+gwName+"-hostkey",
		"-o", "jsonpath={.data.ssh_host_ed25519_key}")
	if err != nil {
		t.Fatalf("read gateway hostkey secret: %v", err)
	}
	gwHostPub := decodeGatewayHostPubFromB64(t, gwHostPrivRaw)

	if out, err := cr.kubectl("-n", nsA, "exec", "ssh-client", "--", "sh", "-c", fmt.Sprintf(
		`ssh-keygen -q -t ed25519 -N "" -f /tmp/id_main && `+
			`ssh-keygen -q -t ed25519 -N "" -f /tmp/id_cm && `+
			`ssh-keygen -q -t ed25519 -N "" -f /tmp/id_wrong && `+
			`printf '[%s]:2222 %s\n' > /tmp/known_hosts`,
		gwSvcHost, gwHostPub,
	)); err != nil {
		t.Fatalf("prepare client keys: %v\n%s", err, out)
	}
	pubMain, err := cr.kubectl("-n", nsA, "exec", "ssh-client", "--", "cat", "/tmp/id_main.pub")
	if err != nil {
		t.Fatalf("read id_main.pub: %v", err)
	}
	pubCM, err := cr.kubectl("-n", nsA, "exec", "ssh-client", "--", "cat", "/tmp/id_cm.pub")
	if err != nil {
		t.Fatalf("read id_cm.pub: %v", err)
	}
	pubMain = strings.TrimSpace(pubMain)
	pubCM = strings.TrimSpace(pubCM)
	clientPodIP, err := cr.kubectl("-n", nsA, "get", "pod", "ssh-client", "-o", "jsonpath={.status.podIP}")
	if err != nil {
		t.Fatalf("get ssh-client podIP: %v", err)
	}
	clientPodIP = strings.TrimSpace(clientPodIP)

	t.Run("positive_gateway_hardening_and_ssh_routing", func(t *testing.T) {
		assertClusterGatewayHardening(t, cr, gwName)

		reloads := cr.reloadCount(gwName)
		routeYAML := fmt.Sprintf(`
apiVersion: v1
kind: ConfigMap
metadata:
  name: e2e-cm-keys
  namespace: %s
  labels:
    sshgw.scclabs.dev/authorized-keys: "true"
data:
  authorized_keys: |
    %s
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: route-main
  namespace: %s
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2emain
      authorizedKeys:
        - %q
      authorizedKeysFrom:
        - configMapRef:
            name: e2e-cm-keys
      backendRefs:
        - name: sshd-a
          port: 22
          username: dev
          hostKey: %q
`, nsA, pubCM, nsA, gwName, cr.gwNS, pubMain, hostPubA)
		if out, err := cr.applyYAML(t, routeYAML); err != nil {
			t.Fatalf("apply route-main: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "route-main", "Accepted", clusterCondTrue, "Accepted")
		cr.waitRouteCond(t, nsA, "route-main", "ResolvedRefs", clusterCondTrue, "ResolvedRefs")
		cr.waitHotReload(t, gwName, reloads)

		// Inline key & ConfigMap key both succeed end-to-end.
		out1, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2emain", "id -un && echo CLUSTER_INLINE_OK")
		if err != nil || !strings.Contains(out1, "CLUSTER_INLINE_OK") {
			t.Fatalf("inline SSH exec failed: err=%v out=%s", err, out1)
		}
		out2, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_cm", "e2emain", "echo CLUSTER_CM_OK")
		if err != nil || !strings.Contains(out2, "CLUSTER_CM_OK") {
			t.Fatalf("ConfigMap key SSH exec failed: err=%v out=%s", err, out2)
		}

		// Verify default NetworkPolicy blocks metrics scraping from tenant namespace nsA,
		// then grant metricsIngressFrom for nsA and verify /metrics succeeds.
		if _, err := cr.kubectl("-n", nsA, "exec", "ssh-client", "--",
			"wget", "-T", "3", "-qO-", metricsURL); err == nil {
			t.Fatal("default NetworkPolicy unexpectedly permitted metrics scrape from tenant namespace")
		}
		npPatch := fmt.Sprintf(
			`{"spec":{"networkPolicy":{"enabled":true,"metricsIngressFrom":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":%q}}}]}}}`,
			nsA,
		)
		if out, err := cr.kubectl("-n", cr.gwNS, "patch", "sshgateway", gwName,
			"--type=merge", "-p", npPatch); err != nil {
			t.Fatalf("patch metricsIngressFrom: %v\n%s", err, out)
		}
		eventuallyCluster(t, 45*time.Second, func() error {
			metrics, err := cr.kubectl("-n", nsA, "exec", "ssh-client", "--",
				"wget", "-T", "3", "-qO-", metricsURL)
			if err != nil || !strings.Contains(metrics, "sshgw_proxy_config_ready 1") {
				return fmt.Errorf("metrics scrape after metricsIngressFrom grant failed: err=%v", err)
			}
			return nil
		})
	})

	t.Run("positive_cross_namespace_grant_and_access_policy", func(t *testing.T) {
		xnsRouteYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: route-xns
  namespace: %s
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2exns
      authorizedKeys:
        - %q
      backendRefs:
        - name: sshd-b
          namespace: %s
          port: 22
          username: dev
          hostKey: %q
`, nsA, gwName, cr.gwNS, pubMain, nsB, hostPubB)
		if out, err := cr.applyYAML(t, xnsRouteYAML); err != nil {
			t.Fatalf("apply route-xns: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "route-xns", "ResolvedRefs", "False", "RefNotPermitted")

		reloads := cr.reloadCount(gwName)
		grantYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHReferenceGrant
metadata:
  name: allow-nsa
  namespace: %s
spec:
  from:
    - group: sshgw.scclabs.dev
      kind: SSHRoute
      namespace: %s
  to:
    - group: ""
      kind: Service
      name: sshd-b
      usernames: [dev]
      ports: [22]
`, nsB, nsA)
		if out, err := cr.applyYAML(t, grantYAML); err != nil {
			t.Fatalf("apply SSHReferenceGrant: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "route-xns", "ResolvedRefs", clusterCondTrue, "ResolvedRefs")
		cr.waitHotReload(t, gwName, reloads)

		if out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2exns", "echo XNS_OK"); err != nil ||
			!strings.Contains(out, "XNS_OK") {
			t.Fatalf("cross-ns SSH failed: err=%v out=%s", err, out)
		}

		// Apply restrictive SSHAccessPolicy in nsB -> hot reload denies client IP.
		reloads = cr.reloadCount(gwName)
		polDenyYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHAccessPolicy
metadata:
  name: ns-b-acl
  namespace: %s
spec:
  mode: AllowList
  allowedCIDRs:
    - cidr: "198.51.100.0/24"
`, nsB)
		if out, err := cr.applyYAML(t, polDenyYAML); err != nil {
			t.Fatalf("apply SSHAccessPolicy deny: %v\n%s", err, out)
		}
		cr.waitHotReload(t, gwName, reloads)
		if out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2exns", "echo SHOULD_DENY"); err == nil {
			t.Fatalf("SSHAccessPolicy did not block clientIP=%s: out=%s", clientPodIP, out)
		}

		// Allow clientPodIP in SSHAccessPolicy -> hot reload restores access.
		reloads = cr.reloadCount(gwName)
		polAllowYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHAccessPolicy
metadata:
  name: ns-b-acl
  namespace: %s
spec:
  mode: AllowList
  allowedCIDRs:
    - cidr: "%s/32"
`, nsB, clientPodIP)
		if out, err := cr.applyYAML(t, polAllowYAML); err != nil {
			t.Fatalf("apply SSHAccessPolicy allow: %v\n%s", err, out)
		}
		cr.waitHotReload(t, gwName, reloads)
		if out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2exns", "echo ACL_ALLOW_OK"); err != nil ||
			!strings.Contains(out, "ACL_ALLOW_OK") {
			t.Fatalf("SSHAccessPolicy allow failed: err=%v out=%s", err, out)
		}
	})

	t.Run("positive_and_fault_auto_wake_over_cluster_network", func(t *testing.T) {
		reloads := cr.reloadCount(gwName)
		wakeRouteYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: route-wake
  namespace: %s
  annotations:
    sshgw.scclabs.dev/auto-wake: "true"
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2ewake
      authorizedKeys:
        - %q
      backendRefs:
        - name: stopped-sshd
          port: 22
          username: dev
          hostKey: %q
`, nsA, gwName, cr.gwNS, pubMain, hostPubA)
		if out, err := cr.applyYAML(t, wakeRouteYAML); err != nil {
			t.Fatalf("apply route-wake: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "route-wake", "Accepted", clusterCondTrue, "Accepted")
		cr.waitHotReload(t, gwName, reloads)

		// Connecting to stopped-sshd triggers real Pod-to-Pod POST to wake-mock.<nsA>.svc:8082
		// passing the read-only mounted Bearer token; wake-mock returns 409 JSON message.
		out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2ewake", "echo wake")
		if err == nil {
			t.Fatalf("expected exit 1 on 409 wake failure, got nil (out=%s)", out)
		}
		if !strings.Contains(out, "[devbox] instance manually stopped") {
			t.Fatalf("expected sanitized wake stderr message, got: %s", out)
		}
		if strings.Contains(out, "wake-mock.") {
			t.Fatalf("wake stderr leaked internal wake URL: %s", out)
		}
		mockLogs, err := cr.kubectl("-n", nsA, "logs", "pod/wake-mock")
		if err != nil || !strings.Contains(mockLogs, "AUTH_OK") {
			t.Fatalf("wake-mock did not verify Bearer token from --auto-wake-token-file: err=%v logs=%s",
				err, mockLogs)
		}
	})

	t.Run("fault_invalid_inputs_cel_and_security_enforcement", func(t *testing.T) {
		// 1. CRD CEL dry-run rejections.
		badCEL := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: cel-bad-%s
  namespace: %s
spec:
  listeners:
    - name: ssh
      port: 2222
  autoWake:
    enabled: true
`, runID, cr.gwNS)
		if out, err := cr.applyDryRunServer(t, badCEL); err == nil {
			t.Fatalf("CRD CEL allowed autoWake without url: %s", out)
		}

		// 2. Controller route rejections: key options, private PEM hostKey, selectorless Service.
		badRoutesYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: bad-opts
  namespace: %s
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2ebadopts
      authorizedKeys:
        - 'command="id" %s'
      backendRefs:
        - name: sshd-a
          port: 22
          username: dev
          hostKey: %q
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: bad-nosel
  namespace: %s
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2ebadnosel
      authorizedKeys:
        - %q
      backendRefs:
        - name: selectorless-sshd
          port: 22
          username: dev
          hostKey: %q
`, nsA, gwName, cr.gwNS, pubMain, hostPubA, nsA, gwName, cr.gwNS, pubMain, hostPubA)
		if out, err := cr.applyYAML(t, badRoutesYAML); err != nil {
			t.Fatalf("apply bad routes: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "bad-opts", "Accepted", "False", "InvalidAuthorizedKeys")
		cr.waitRouteCond(t, nsA, "bad-nosel", "ResolvedRefs", "False", "BackendNotFound")

		// 3. Data-plane rejections: wrong key & direct-tcpip (-W) blocked post-auth.
		if out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_wrong", "e2emain", "echo FAIL"); err == nil {
			t.Fatalf("wrong key unexpectedly succeeded: %s", out)
		}
		fwdOut, fwdErr := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2emain", "", "-W", "127.0.0.1:22")
		if fwdErr == nil || !strings.Contains(strings.ToLower(fwdOut), "only session channels are permitted") {
			t.Fatalf("direct-tcpip not rejected as expected: err=%v out=%s", fwdErr, fwdOut)
		}

		// 4. Route deniedCIDRs hot reload without Pod restart.
		podBefore, err := cr.kubectl("-n", cr.gwNS, "get", "pod",
			"-l", "sshgw.scclabs.dev/ssh-gateway="+gwName, "-o", "jsonpath={.items[0].metadata.name}")
		if err != nil {
			t.Fatalf("get gateway pod name: %v", err)
		}
		reloads := cr.reloadCount(gwName)
		patchJSON := fmt.Sprintf(
			`{"spec":{"rules":[{"matches":[{"username":"e2emain"}],"authorizedKeys":[%q],"deniedCIDRs":["%s/32"],"backendRefs":[{"name":"sshd-a","port":22,"username":"dev","hostKey":%q}]}]}}`,
			pubMain, clientPodIP, hostPubA,
		)
		if out, err := cr.kubectl("-n", nsA, "patch", "sshroute", "route-main",
			"--type=merge", "-p", patchJSON); err != nil {
			t.Fatalf("patch deniedCIDRs: %v\n%s", err, out)
		}
		cr.waitHotReload(t, gwName, reloads)
		if out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2emain", "echo DENY"); err == nil {
			t.Fatalf("deniedCIDRs did not reject client: %s", out)
		}
		podAfter, _ := cr.kubectl("-n", cr.gwNS, "get", "pod",
			"-l", "sshgw.scclabs.dev/ssh-gateway="+gwName, "-o", "jsonpath={.items[0].metadata.name}")
		if strings.TrimSpace(podBefore) != strings.TrimSpace(podAfter) {
			t.Fatalf("gateway pod restarted during hot reload: %s -> %s", podBefore, podAfter)
		}
		// Restore route-main without deniedCIDRs for subsequent restart test.
		reloads = cr.reloadCount(gwName)
		restoreJSON := fmt.Sprintf(
			`{"spec":{"rules":[{"matches":[{"username":"e2emain"}],"authorizedKeys":[%q],"backendRefs":[{"name":"sshd-a","port":22,"username":"dev","hostKey":%q}]}]}}`,
			pubMain, hostPubA,
		)
		if out, err := cr.kubectl("-n", nsA, "patch", "sshroute", "route-main",
			"--type=merge", "-p", restoreJSON); err != nil {
			t.Fatalf("restore route-main: %v\n%s", err, out)
		}
		cr.waitHotReload(t, gwName, reloads)
	})

	t.Run("fault_concurrent_username_conflict_and_promotion", func(t *testing.T) {
		winnerYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: conflict-win
  namespace: %s
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2econf
      authorizedKeys:
        - %q
      backendRefs:
        - name: sshd-a
          port: 22
          username: dev
          hostKey: %q
`, nsA, gwName, cr.gwNS, pubMain, hostPubA)
		if out, err := cr.applyYAML(t, winnerYAML); err != nil {
			t.Fatalf("apply conflict-win: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "conflict-win", "Accepted", clusterCondTrue, "Accepted")
		time.Sleep(1100 * time.Millisecond)

		loserYAML := fmt.Sprintf(`
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: conflict-lose
  namespace: %s
spec:
  parentRefs:
    - name: %s
      namespace: %s
  rules:
    - matches:
        - username: e2econf
      authorizedKeys:
        - %q
      backendRefs:
        - name: sshd-a
          port: 22
          username: dev
          hostKey: %q
`, nsA, gwName, cr.gwNS, pubCM, hostPubA)
		if out, err := cr.applyYAML(t, loserYAML); err != nil {
			t.Fatalf("apply conflict-lose: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "conflict-lose", "Accepted", "False", "UsernameConflict")

		reloads := cr.reloadCount(gwName)
		if out, err := cr.kubectl("-n", nsA, "delete", "sshroute", "conflict-win"); err != nil {
			t.Fatalf("delete conflict-win: %v\n%s", err, out)
		}
		cr.waitRouteCond(t, nsA, "conflict-lose", "Accepted", clusterCondTrue, "Accepted")
		cr.waitHotReload(t, gwName, reloads)

		if out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_cm", "e2econf", "echo PROMOTED_OK"); err != nil ||
			!strings.Contains(out, "PROMOTED_OK") {
			t.Fatalf("promoted route SSH failed: err=%v out=%s", err, out)
		}
	})

	t.Run("fault_tamper_self_heal_pod_kill_and_gateway_suspension", func(t *testing.T) {
		origFP, err := cr.kubectl("-n", cr.gwNS, "get", "sshgateway", gwName,
			"-o", "jsonpath={.status.hostKeyFingerprint}")
		if err != nil {
			t.Fatalf("get orig hostKeyFingerprint: %v", err)
		}

		// 1. Out-of-band Deployment tampering -> controller removes rogue env var automatically.
		if out, err := cr.kubectl("-n", cr.gwNS, "patch", "deploy", "sshgw-"+gwName, "--type=json",
			`-p=[{"op":"add","path":"/spec/template/spec/containers/0/env","value":[{"name":"ROGUE","value":"1"}]}]`,
		); err != nil {
			t.Fatalf("tamper deployment: %v\n%s", err, out)
		}
		eventuallyCluster(t, clusterTimeout, func() error {
			envOut, err := cr.kubectl("-n", cr.gwNS, "get", "deploy", "sshgw-"+gwName,
				"-o", "jsonpath={.spec.template.spec.containers[0].env}")
			if err != nil {
				return err
			}
			if strings.TrimSpace(envOut) != "" {
				return fmt.Errorf("tampered env still present: %s", envOut)
			}
			return nil
		})
		if out, err := cr.kubectl("-n", cr.gwNS, "rollout", "status",
			"deploy/sshgw-"+gwName, "--timeout=120s"); err != nil {
			t.Fatalf("wait rollout after tamper heal: %v\n%s", err, out)
		}

		// 2. Abrupt Pod kill -> Deployment recreates Pod with identical hostKeyFingerprint & SSH recovers.
		if out, err := cr.kubectl("-n", cr.gwNS, "delete", "pod",
			"-l", "sshgw.scclabs.dev/ssh-gateway="+gwName); err != nil {
			t.Fatalf("kill gateway pod: %v\n%s", err, out)
		}
		if out, err := cr.kubectl("-n", cr.gwNS, "rollout", "status",
			"deploy/sshgw-"+gwName, "--timeout=120s"); err != nil {
			t.Fatalf("rollout after pod kill: %v\n%s", err, out)
		}
		afterFP, _ := cr.kubectl("-n", cr.gwNS, "get", "sshgateway", gwName,
			"-o", "jsonpath={.status.hostKeyFingerprint}")
		if strings.TrimSpace(origFP) != strings.TrimSpace(afterFP) {
			t.Fatalf("hostKeyFingerprint changed across pod restart: %s -> %s", origFP, afterFP)
		}
		eventuallyCluster(t, 30*time.Second, func() error {
			out, err := cr.sshFromClient(nsA, gwSvcHost, "/tmp/id_main", "e2emain", "echo RECOVERED_OK")
			if err != nil || !strings.Contains(out, "RECOVERED_OK") {
				return fmt.Errorf("SSH after pod kill not ready: err=%v out=%s", err, out)
			}
			return nil
		})

		// 3. Gateway invalidation -> fail-closed replicas=0 suspension -> recovery restores replicas=1.
		if out, err := cr.kubectl("-n", cr.gwNS, "patch", "sshgateway", gwName, "--type=merge",
			`-p={"spec":{"deniedCIDRs":["not-a-cidr"]}}`); err != nil {
			t.Fatalf("patch invalid gateway deniedCIDRs: %v\n%s", err, out)
		}
		eventuallyCluster(t, clusterTimeout, func() error {
			rep, err := cr.kubectl("-n", cr.gwNS, "get", "deploy", "sshgw-"+gwName,
				"-o", "jsonpath={.spec.replicas}")
			if err != nil || strings.TrimSpace(rep) != "0" {
				return fmt.Errorf("expected suspended replicas=0, got %q err=%v", rep, err)
			}
			return nil
		})
		if out, err := cr.kubectl("-n", cr.gwNS, "patch", "sshgateway", gwName, "--type=merge",
			`-p={"spec":{"deniedCIDRs":null}}`); err != nil {
			t.Fatalf("restore gateway deniedCIDRs: %v\n%s", err, out)
		}
		if out, err := cr.kubectl("-n", cr.gwNS, "rollout", "status",
			"deploy/sshgw-"+gwName, "--timeout=120s"); err != nil {
			t.Fatalf("rollout after gateway recovery: %v\n%s", err, out)
		}
	})

	t.Run("cleanup_and_zero_orphan_verification", func(t *testing.T) {
		if out, err := cr.kubectl("-n", cr.gwNS, "delete", "sshgateway", gwName); err != nil {
			t.Fatalf("delete SSHGateway %s: %v\n%s", gwName, err, out)
		}
		if out, err := cr.kubectl("-n", cr.gwNS, "delete", "secret", wakeSecName); err != nil {
			t.Fatalf("delete wake token secret: %v\n%s", err, out)
		}
		if out, err := cr.kubectl("delete", "namespace", nsA, nsB, "--wait=true", "--timeout=120s"); err != nil {
			t.Fatalf("delete ephemeral namespaces: %v\n%s", err, out)
		}

		// Verify Kubernetes GC removed EVERY owned object in sshgw-system (zero orphans!).
		ownedChecks := [][2]string{
			{"deploy", "sshgw-" + gwName},
			{"svc", "sshgw-" + gwName},
			{"svc", "sshgw-" + gwName + "-metrics"},
			{"cm", "sshgw-" + gwName},
			{"secret", "sshgw-" + gwName + "-hostkey"},
			{"networkpolicy", "sshgw-" + gwName},
		}
		eventuallyCluster(t, clusterTimeout, func() error {
			for _, item := range ownedChecks {
				if _, err := cr.kubectl("-n", cr.gwNS, "get", item[0], item[1]); err == nil {
					return fmt.Errorf("orphan %s/%s still exists in %s", item[0], item[1], cr.gwNS)
				}
			}
			podsOut, err := cr.kubectl("-n", cr.gwNS, "get", "pods",
				"-l", "sshgw.scclabs.dev/ssh-gateway="+gwName, "-o", "name")
			if err != nil {
				return err
			}
			if strings.TrimSpace(podsOut) != "" {
				return fmt.Errorf("orphan pods still terminating: %s", podsOut)
			}
			return nil
		})

		// Verify existing SSHGateway/main & sshgw-identity fingerprints were 100% untouched.
		afterMainFP, _ := cr.kubectl("-n", cr.gwNS, "get", "sshgateway", "main",
			"-o", "jsonpath={.status.hostKeyFingerprint}:{.status.identityPublicKeyFingerprint}")
		if strings.TrimSpace(baselineMainFP) != strings.TrimSpace(afterMainFP) {
			t.Fatalf("SSHGateway/main fingerprints drifted: before=%q after=%q", baselineMainFP, afterMainFP)
		}
	})
}

func assertClusterGatewayHardening(t *testing.T, cr *clusterRunner, gwName string) {
	t.Helper()
	raw, err := cr.kubectl("-n", cr.gwNS, "get", "deploy", "sshgw-"+gwName, "-o", "json")
	if err != nil {
		t.Fatalf("get deployment json: %v", err)
	}
	var dep struct {
		Spec struct {
			Template struct {
				Spec struct {
					AutomountServiceAccountToken *bool `json:"automountServiceAccountToken"`
					SecurityContext              struct {
						RunAsUser  int64 `json:"runAsUser"`
						RunAsGroup int64 `json:"runAsGroup"`
					} `json:"securityContext"`
					Containers []struct {
						Args            []string `json:"args"`
						Env             []any    `json:"env"`
						SecurityContext struct {
							ReadOnlyRootFilesystem   bool `json:"readOnlyRootFilesystem"`
							AllowPrivilegeEscalation bool `json:"allowPrivilegeEscalation"`
						} `json:"securityContext"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(raw), &dep); err != nil {
		t.Fatalf("unmarshal deploy: %v", err)
	}
	ps := dep.Spec.Template.Spec
	if ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken {
		t.Fatal("gateway AutomountServiceAccountToken must be false")
	}
	if ps.SecurityContext.RunAsUser != 65532 || ps.SecurityContext.RunAsGroup != 65532 {
		t.Fatalf("gateway UID/GID = %d/%d, want 65532/65532",
			ps.SecurityContext.RunAsUser, ps.SecurityContext.RunAsGroup)
	}
	c := ps.Containers[0]
	if len(c.Env) != 0 {
		t.Fatalf("gateway container Env = %+v, want empty", c.Env)
	}
	if !c.SecurityContext.ReadOnlyRootFilesystem || c.SecurityContext.AllowPrivilegeEscalation {
		t.Fatalf("gateway container securityContext not hardened: %+v", c.SecurityContext)
	}
	joined := strings.Join(c.Args, " ")
	if !strings.Contains(joined, "--auto-wake-token-file /etc/sshgw/autowake/token") {
		t.Fatalf("gateway args missing --auto-wake-token-file: %s", joined)
	}
}

func decodeGatewayHostPubFromB64(t *testing.T, rawB64 string) string {
	t.Helper()
	pemBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rawB64))
	if err != nil {
		t.Fatalf("base64 decode hostkey: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("parse gateway host private key: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func indentMultiline(s string, spaces int) string {
	pad := strings.Repeat(" ", spaces)
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = pad + lines[i]
	}
	return strings.Join(lines, "\n")
}

func buildClusterBootstrapYAML(
	gwNS, gwName, nsA, nsB, wakeSecName, wakeToken, trustedKeys,
	hostPrivA, hostPubA, hostPrivB, hostPubB string,
) string {
	sshdScript := `set -eu
sed -i 's/dl-cdn.alpinelinux.org/mirrors.aliyun.com/g' /etc/apk/repositories
apk add --no-cache openssh-server >/dev/null
adduser -D -s /bin/ash dev 2>/dev/null || true
passwd -u dev >/dev/null 2>&1 || sed -i 's/^dev:!/dev:*/' /etc/shadow
mkdir -p /etc/ssh/authkeys /run/sshd
cp /mnt/keys/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
cp /mnt/keys/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub
cp /mnt/keys/authorized_keys /etc/ssh/authkeys/dev
chmod 0600 /etc/ssh/ssh_host_ed25519_key
chmod 0644 /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/authkeys/dev
cat <<'SSHD' > /etc/ssh/sshd_config
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
PubkeyAuthentication yes
AuthorizedKeysFile /etc/ssh/authkeys/%u
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowTcpForwarding no
X11Forwarding no
SSHD
exec /usr/sbin/sshd -D -e`

	wakeHandlerScript := fmt.Sprintf(`#!/bin/sh
auth_ok=0
while IFS= read -r line; do
  line="$(printf '%%s' "$line" | tr -d '\r')"
  [ -z "$line" ] && break
  case "$line" in
    Authorization:*"Bearer %s") auth_ok=1 ;;
    authorization:*"Bearer %s") auth_ok=1 ;;
  esac
done
if [ "$auth_ok" -eq 1 ]; then
  echo "AUTH_OK" >&2
  body='{"phase":"Stopped","message":"instance manually stopped"}'
  printf 'HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: %%d\r\nConnection: close\r\n\r\n%%s' "${#body}" "$body"
else
  echo "AUTH_MISSING" >&2
  body='{"message":"unauthorized"}'
  printf 'HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: %%d\r\nConnection: close\r\n\r\n%%s' "${#body}" "$body"
fi`, wakeToken, wakeToken)

	return fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %s
---
apiVersion: v1
kind: Namespace
metadata:
  name: %s
---
apiVersion: v1
kind: Secret
metadata:
  name: %s
  namespace: %s
type: Opaque
stringData:
  token: %q
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: %s
  namespace: %s
spec:
  replicas: 1
  serviceType: ClusterIP
  listeners:
    - name: ssh
      port: 2222
      allowedRoutes:
        namespaces:
          from: All
  metrics:
    enabled: true
    port: 9000
  networkPolicy:
    enabled: true
  audit:
    enabled: true
    format: asciicast
    emptyDir: true
    emptyDirSizeLimit: 32Mi
  upstreamDialTimeout: 2s
  autoWake:
    enabled: true
    url: http://wake-mock.%s.svc:8082
    authTokenSecretName: %s
    timeout: 15s
---
apiVersion: v1
kind: Secret
metadata:
  name: sshd-a-keys
  namespace: %s
type: Opaque
stringData:
  ssh_host_ed25519_key: |
%s
  ssh_host_ed25519_key.pub: %q
  authorized_keys: |
%s
---
apiVersion: v1
kind: Secret
metadata:
  name: sshd-b-keys
  namespace: %s
type: Opaque
stringData:
  ssh_host_ed25519_key: |
%s
  ssh_host_ed25519_key.pub: %q
  authorized_keys: |
%s
---
apiVersion: v1
kind: Pod
metadata:
  name: sshd-a
  namespace: %s
  labels:
    app: sshd-a
spec:
  containers:
    - name: sshd
      image: alpine:3.20
      command: ["/bin/sh", "-c"]
      args:
        - |
%s
      ports:
        - containerPort: 22
      readinessProbe:
        tcpSocket:
          port: 22
        initialDelaySeconds: 2
        periodSeconds: 2
      volumeMounts:
        - name: keys
          mountPath: /mnt/keys
          readOnly: true
  volumes:
    - name: keys
      secret:
        secretName: sshd-a-keys
---
apiVersion: v1
kind: Service
metadata:
  name: sshd-a
  namespace: %s
spec:
  selector:
    app: sshd-a
  ports:
    - name: ssh
      port: 22
      targetPort: 22
---
apiVersion: v1
kind: Service
metadata:
  name: stopped-sshd
  namespace: %s
spec:
  selector:
    app: does-not-match-any-pod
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
apiVersion: v1
kind: Pod
metadata:
  name: sshd-b
  namespace: %s
  labels:
    app: sshd-b
spec:
  containers:
    - name: sshd
      image: alpine:3.20
      command: ["/bin/sh", "-c"]
      args:
        - |
%s
      ports:
        - containerPort: 22
      readinessProbe:
        tcpSocket:
          port: 22
        initialDelaySeconds: 2
        periodSeconds: 2
      volumeMounts:
        - name: keys
          mountPath: /mnt/keys
          readOnly: true
  volumes:
    - name: keys
      secret:
        secretName: sshd-b-keys
---
apiVersion: v1
kind: Service
metadata:
  name: sshd-b
  namespace: %s
spec:
  selector:
    app: sshd-b
  ports:
    - name: ssh
      port: 22
      targetPort: 22
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: wake-mock-script
  namespace: %s
data:
  handler.sh: |
%s
---
apiVersion: v1
kind: Pod
metadata:
  name: wake-mock
  namespace: %s
  labels:
    app: wake-mock
spec:
  containers:
    - name: wake-mock
      image: alpine:3.20
      command: ["/bin/sh", "-c", "cp /mnt/script/handler.sh /tmp/handler.sh && chmod +x /tmp/handler.sh && exec nc -lk -p 8082 -e /tmp/handler.sh"]
      ports:
        - containerPort: 8082
      readinessProbe:
        tcpSocket:
          port: 8082
        initialDelaySeconds: 1
        periodSeconds: 2
      volumeMounts:
        - name: script
          mountPath: /mnt/script
          readOnly: true
  volumes:
    - name: script
      configMap:
        name: wake-mock-script
---
apiVersion: v1
kind: Service
metadata:
  name: wake-mock
  namespace: %s
spec:
  selector:
    app: wake-mock
  ports:
    - name: http
      port: 8082
      targetPort: 8082
---
apiVersion: v1
kind: Pod
metadata:
  name: ssh-client
  namespace: %s
spec:
  containers:
    - name: client
      image: alpine:3.20
      command: ["/bin/sh", "-c"]
      args:
        - |
          set -eu
          sed -i 's/dl-cdn.alpinelinux.org/mirrors.aliyun.com/g' /etc/apk/repositories
          apk add --no-cache openssh-client >/dev/null
          touch /tmp/client-ready
          exec sleep infinity
      readinessProbe:
        exec:
          command: ["test", "-f", "/tmp/client-ready"]
        initialDelaySeconds: 2
        periodSeconds: 2
`,
		nsA, nsB,
		wakeSecName, gwNS, wakeToken,
		gwName, gwNS, nsA, wakeSecName,
		nsA, indentMultiline(hostPrivA, 4), hostPubA, indentMultiline(trustedKeys, 4),
		nsB, indentMultiline(hostPrivB, 4), hostPubB, indentMultiline(trustedKeys, 4),
		nsA, indentMultiline(sshdScript, 10),
		nsA, nsA, nsA,
		nsB, indentMultiline(sshdScript, 10),
		nsB,
		nsA, indentMultiline(wakeHandlerScript, 4),
		nsA, nsA, nsA,
	)
}
