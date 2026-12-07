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

package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"os"
	"strings"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/controller"
	"github.com/scclabs/sshgw/pkg/sshgateway"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(v1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	if len(os.Args) > 1 && os.Args[1] == "proxy" {
		runProxy(os.Args[2:])
		return
	}

	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var gatewayNamespace, gatewayImage, watchNamespace string
	var kubeAPIQPS float64
	var kubeAPIBurst int
	var gatewayMaxConcurrentReconciles int
	var maxConcurrentReconciles int
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics server.")
	flag.StringVar(&gatewayNamespace, "gateway-namespace", "sshgw-system",
		"The namespace SSHGateways are served in. It holds the SSH identity Secret.")
	defaultGatewayImage := strings.TrimSpace(os.Getenv("SSHGW_GATEWAY_IMAGE"))
	if defaultGatewayImage == "" {
		defaultGatewayImage = sshgateway.DefaultGatewayImage
	}
	flag.StringVar(&gatewayImage, "gateway-image", defaultGatewayImage,
		"The sshgw proxy image that serves an SSHGateway.")
	flag.StringVar(&watchNamespace, "watch-namespace", "",
		"If set, restricts watches and reconciles to this namespace (and --gateway-namespace) "+
			"and disables cluster-scoped SSHGatewayClass and Namespace watches.")
	flag.Float64Var(&kubeAPIQPS, "kube-api-qps", 50, "Kubernetes API client QPS limit.")
	flag.IntVar(&kubeAPIBurst, "kube-api-burst", 100, "Kubernetes API client burst limit.")
	flag.IntVar(&gatewayMaxConcurrentReconciles, "gateway-max-concurrent-reconciles", 4,
		"Maximum concurrent reconciles for the SSHGateway controller.")
	flag.IntVar(&maxConcurrentReconciles, "max-concurrent-reconciles", 8,
		"Maximum concurrent reconciles for the SSHRoute controller.")
	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	gatewayNamespace = strings.TrimSpace(gatewayNamespace)
	gatewayImage = strings.TrimSpace(gatewayImage)
	watchNamespace = strings.TrimSpace(watchNamespace)
	if gatewayNamespace == "" {
		setupLog.Error(errors.New("flag --gateway-namespace must not be empty"), "Invalid manager configuration")
		os.Exit(1)
	}
	if gatewayImage == "" {
		setupLog.Error(errors.New("flag --gateway-image must not be empty"), "Invalid manager configuration")
		os.Exit(1)
	}
	if watchNamespace != "" {
		setupLog.Info("Running in single-namespace mode; disabling cluster-scoped watches",
			"watchNamespace", watchNamespace, "gatewayNamespace", gatewayNamespace)
	}

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime generates a
	// self-signed certificate for the metrics server. Supply --metrics-cert-path
	// (or metrics.tlsSecretName in the Helm chart) in production.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	restCfg := ctrl.GetConfigOrDie()
	if restCfg.QPS == 0 && kubeAPIQPS > 0 {
		restCfg.QPS = float32(kubeAPIQPS)
	}
	if restCfg.Burst == 0 && kubeAPIBurst > 0 {
		restCfg.Burst = kubeAPIBurst
	}

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  controller.CacheOptions(gatewayNamespace, watchNamespace),
		Metrics:                metricsServerOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "sshgw.scclabs.dev",
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	signalCtx := ctrl.SetupSignalHandler()
	if err := controller.SetupIndexes(signalCtx, mgr.GetFieldIndexer(), gatewayNamespace); err != nil {
		setupLog.Error(err, "Failed to set up field indexes")
		os.Exit(1)
	}

	recorder := mgr.GetEventRecorder("sshgw")
	stateCache := controller.NewGatewayStateCache()
	if watchNamespace == "" {
		if err := (&controller.SSHGatewayClassReconciler{
			Client:   mgr.GetClient(),
			Recorder: recorder,
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create controller", "controller", "sshgatewayclass")
			os.Exit(1)
		}
	}
	if err := (&controller.SSHGatewayReconciler{
		Client:                  mgr.GetClient(),
		APIReader:               mgr.GetAPIReader(),
		Scheme:                  mgr.GetScheme(),
		GatewayNamespace:        gatewayNamespace,
		WatchNamespace:          watchNamespace,
		GatewayImage:            gatewayImage,
		MaxConcurrentReconciles: gatewayMaxConcurrentReconciles,
		StateCache:              stateCache,
		Recorder:                recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sshgateway")
		os.Exit(1)
	}
	if err := (&controller.SSHRouteReconciler{
		Client:                  mgr.GetClient(),
		Scheme:                  mgr.GetScheme(),
		GatewayNamespace:        gatewayNamespace,
		WatchNamespace:          watchNamespace,
		MaxConcurrentReconciles: maxConcurrentReconciles,
		Recorder:                recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sshroute")
		os.Exit(1)
	}
	if err := (&controller.SSHAccessPolicyReconciler{
		Client:   mgr.GetClient(),
		Recorder: recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sshaccesspolicy")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(signalCtx); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}
