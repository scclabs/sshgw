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
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/scclabs/sshgw/test/utils"
)

// managerImage is the manager image built and loaded into Kind for e2e tests.
var managerImage = "example.com/sshgw:v0.0.1"

// TestE2E runs the e2e test suite to validate the solution in an isolated Kind cluster.
//
// To enable kubectl kuberc (use custom kubectl configurations), set: KUBECTL_KUBERC=true
// By default, kuberc is disabled to ensure consistent test behavior across environments.
func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting sshgw e2e test suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	configureKubectlKubeRC()
	verifyKindContext()

	By("building the manager image")
	cmd := exec.Command("make", "docker-build", fmt.Sprintf("IMG=%s", managerImage))
	_, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to build the manager image")

	By("loading the manager image on Kind")
	err = utils.LoadImageToKindClusterWithName(managerImage)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to load the manager image into Kind")
})

func kindBinary() string {
	if v := strings.TrimSpace(os.Getenv("KIND")); v != "" {
		return v
	}
	return "kind"
}

func kindClusterName() string {
	if v := strings.TrimSpace(os.Getenv("KIND_CLUSTER")); v != "" {
		return v
	}
	return "kind"
}

func kindKubeContext() string {
	return "kind-" + kindClusterName()
}

func kubectlCmd(args ...string) *exec.Cmd {
	full := make([]string, 0, len(args)+2)
	full = append(full, "--context", kindKubeContext())
	full = append(full, args...)
	return exec.Command("kubectl", full...)
}

func makeKubeContextArg() string {
	return fmt.Sprintf("KUBECONTEXT=%s", kindKubeContext())
}

// verifyKindContext refuses to run e2e tests unless the targeted context is a
// verified isolated Kind cluster (never a shared dev or production cluster).
func verifyKindContext() {
	cluster := kindClusterName()
	kubeCtx := kindKubeContext()
	ExpectWithOffset(1, kubeCtx).To(HavePrefix("kind-"),
		"e2e tests must only target a kind-* kubectl context")

	By(fmt.Sprintf("verifying isolated Kind cluster %q (context %q)", cluster, kubeCtx))
	clustersOut, err := utils.Run(exec.Command(kindBinary(), "get", "clusters"))
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to list Kind clusters")
	ExpectWithOffset(1, utils.GetNonEmptyLines(clustersOut)).To(ContainElement(cluster),
		fmt.Sprintf("Kind cluster %q not found; refusing to run e2e tests", cluster))

	contextsOut, err := utils.Run(exec.Command("kubectl", "config", "get-contexts", "-o", "name"))
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to list kubectl contexts")
	ExpectWithOffset(1, utils.GetNonEmptyLines(contextsOut)).To(ContainElement(kubeCtx),
		fmt.Sprintf("kubectl context %q not found; refusing to run e2e tests", kubeCtx))
}

// Disable kubectl kuberc by default for test isolation.
func configureKubectlKubeRC() {
	if os.Getenv("KUBECTL_KUBERC") != "true" {
		By("disabling kubectl kuberc for test isolation")
		err := os.Setenv("KUBECTL_KUBERC", "false")
		ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to disable kubectl kuberc")
		_, _ = fmt.Fprintf(GinkgoWriter,
			"kubectl kuberc disabled for consistent test behavior (override with KUBECTL_KUBERC=true)\n")
	} else {
		_, _ = fmt.Fprintf(GinkgoWriter, "kubectl kuberc enabled (KUBECTL_KUBERC=true)\n")
	}
}
