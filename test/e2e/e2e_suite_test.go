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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scclabs/sshgw/test/utils"
)

// managerImage is the manager image built and loaded into Kind for e2e tests.
var managerImage = "example.com/sshgw:v0.0.1"

var (
	setupOnce sync.Once
	setupErr  error
)

func ensureE2ESuite(t *testing.T) {
	t.Helper()
	setupOnce.Do(func() {
		if err := configureKubectlKubeRC(); err != nil {
			setupErr = err
			return
		}
		if err := verifyKindContext(); err != nil {
			setupErr = err
			return
		}
		cmd := exec.Command("make", "docker-build", fmt.Sprintf("IMG=%s", managerImage))
		if _, err := utils.Run(cmd); err != nil {
			setupErr = fmt.Errorf("build manager image: %w", err)
			return
		}
		if err := utils.LoadImageToKindClusterWithName(managerImage); err != nil {
			setupErr = fmt.Errorf("load manager image into Kind: %w", err)
			return
		}
	})
	if setupErr != nil {
		t.Fatalf("e2e suite setup failed: %v", setupErr)
	}
}

func eventuallyE2E(t *testing.T, timeout, interval time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := fn()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within %s: %v", timeout, err)
		}
		time.Sleep(interval)
	}
}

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
func verifyKindContext() error {
	cluster := kindClusterName()
	kubeCtx := kindKubeContext()
	if !strings.HasPrefix(kubeCtx, "kind-") {
		return fmt.Errorf("e2e tests must only target a kind-* kubectl context, got %q", kubeCtx)
	}

	clustersOut, err := utils.Run(exec.Command(kindBinary(), "get", "clusters"))
	if err != nil {
		return fmt.Errorf("list Kind clusters: %w", err)
	}
	if !slices.Contains(utils.GetNonEmptyLines(clustersOut), cluster) {
		return fmt.Errorf("Kind cluster %q not found; refusing to run e2e tests", cluster)
	}

	contextsOut, err := utils.Run(exec.Command("kubectl", "config", "get-contexts", "-o", "name"))
	if err != nil {
		return fmt.Errorf("list kubectl contexts: %w", err)
	}
	if !slices.Contains(utils.GetNonEmptyLines(contextsOut), kubeCtx) {
		return fmt.Errorf("kubectl context %q not found; refusing to run e2e tests", kubeCtx)
	}
	return nil
}

// Disable kubectl kuberc by default for test isolation.
func configureKubectlKubeRC() error {
	if os.Getenv("KUBECTL_KUBERC") != "true" {
		return os.Setenv("KUBECTL_KUBERC", "false")
	}
	return nil
}
