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
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

// configNamespace is the gateway namespace the gateway is served in.
const configNamespace = "sshgw-system"

const (
	timeout  = 30 * time.Second
	interval = 100 * time.Millisecond
	// testGatewayImage is the sshgw proxy image the specs' gateways run.
	testGatewayImage = "ghcr.io/scclabs/sshgw:test"
)

var (
	envOnce   sync.Once
	envErr    error
	ctx       context.Context
	cancel    context.CancelFunc
	testEnv   *envtest.Environment
	cfg       *rest.Config
	k8sClient client.Client
)

func TestMain(m *testing.M) {
	code := m.Run()
	if cancel != nil {
		cancel()
	}
	if testEnv != nil {
		if err := testEnv.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "failed to stop envtest: %v\n", err)
			if code == 0 {
				code = 1
			}
		}
	}
	os.Exit(code)
}

func ensureEnvTest(t *testing.T) {
	t.Helper()
	envOnce.Do(func() {
		logf.SetLogger(zap.New(zap.UseDevMode(true)))
		ctx, cancel = context.WithCancel(context.Background())

		if err := v1.AddToScheme(scheme.Scheme); err != nil {
			envErr = err
			return
		}
		testEnv = &envtest.Environment{
			CRDDirectoryPaths: []string{
				filepath.Join("..", "..", "config", "crd", "bases"),
			},
			ErrorIfCRDPathMissing: true,
		}
		if os.Getenv("KUBEBUILDER_ASSETS") == "" {
			if dir := getFirstFoundEnvTestBinaryDir(); dir != "" {
				testEnv.BinaryAssetsDirectory = dir
			}
		}

		var err error
		cfg, err = testEnv.Start()
		if err != nil {
			envErr = err
			return
		}
		k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
		if err != nil {
			envErr = err
			return
		}
		if err := k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: configNamespace},
		}); err != nil {
			envErr = err
			return
		}

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:  scheme.Scheme,
			Cache:   CacheOptions(configNamespace, "", false),
			Metrics: metricsserver.Options{BindAddress: "0"},
		})
		if err != nil {
			envErr = err
			return
		}
		if err := SetupIndexes(ctx, mgr.GetFieldIndexer(), configNamespace); err != nil {
			envErr = err
			return
		}

		recorder := mgr.GetEventRecorder("sshgw")
		stateCache := NewGatewayStateCache()
		for _, r := range []interface{ SetupWithManager(ctrl.Manager) error }{
			&SSHGatewayClassReconciler{
				Client:   mgr.GetClient(),
				Recorder: recorder,
			},
			&SSHGatewayReconciler{
				Client:           mgr.GetClient(),
				APIReader:        mgr.GetAPIReader(),
				Scheme:           mgr.GetScheme(),
				GatewayNamespace: configNamespace,
				GatewayImage:     testGatewayImage,
				StateCache:       stateCache,
				Recorder:         recorder,
			},
			&SSHRouteReconciler{
				Client:           mgr.GetClient(),
				Scheme:           mgr.GetScheme(),
				GatewayNamespace: configNamespace,
				StateCache:       stateCache,
				Recorder:         recorder,
			},
			&SSHAccessPolicyReconciler{
				Client:   mgr.GetClient(),
				Recorder: recorder,
			},
		} {
			if err := r.SetupWithManager(mgr); err != nil {
				envErr = err
				return
			}
		}

		go func() {
			_ = mgr.Start(ctx)
		}()
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			envErr = fmt.Errorf("manager cache failed to sync")
		}
	})
	if envErr != nil {
		t.Fatalf("envtest setup failed: %v", envErr)
	}
}

func eventually(t *testing.T, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		lastErr = fn()
		if lastErr == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within %s: %v", timeout, lastErr)
		}
		time.Sleep(interval)
	}
}

func consistently(t *testing.T, d time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if err := fn(); err != nil {
			t.Fatalf("consistently failed: %v", err)
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(interval)
	}
}

func openBinaryShardFromConfigMap(cm *corev1.ConfigMap, shardIdx int) (*sshgateway.BinaryShard, error) {
	fileName := sshgateway.RouteShardFileName(shardIdx)
	raw, ok := cm.BinaryData[fileName]
	if !ok {
		return nil, fmt.Errorf("ConfigMap %q missing BinaryData[%q]", cm.Name, fileName)
	}
	uncompressed, err := sshgateway.DecompressShardEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("decompress shard %q: %w", fileName, err)
	}
	return sshgateway.OpenBinaryShard(uncompressed)
}

func containsAllStrings(haystack []string, needles ...string) bool {
	for _, n := range needles {
		if !slices.Contains(haystack, n) {
			return false
		}
	}
	return true
}

// getFirstFoundEnvTestBinaryDir locates the first binary in the specified path.
// ENVTEST-based tests depend on specific binaries, usually located in paths set by
// controller-runtime. When running tests directly (e.g., via an IDE) without using
// Makefile targets, the 'BinaryAssetsDirectory' must be explicitly configured.
func getFirstFoundEnvTestBinaryDir() string {
	basePath := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(basePath)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			p := filepath.Join(basePath, entry.Name())
			if abs, err := filepath.Abs(p); err == nil {
				return abs
			}
			return p
		}
	}
	return ""
}
