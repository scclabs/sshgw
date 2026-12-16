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

	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/controller"
	"github.com/scclabs/sshgw/pkg/sshgateway"
	// +kubebuilder:scaffold:imports
)

var setupLog = ctrl.Log.WithName("setup")

func newManagerScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(s))
	utilruntime.Must(appsv1.AddToScheme(s))
	utilruntime.Must(autoscalingv1.AddToScheme(s))
	utilruntime.Must(networkingv1.AddToScheme(s))
	utilruntime.Must(policyv1.AddToScheme(s))
	utilruntime.Must(coordinationv1.AddToScheme(s))
	utilruntime.Must(eventsv1.AddToScheme(s))
	utilruntime.Must(authenticationv1.AddToScheme(s))
	utilruntime.Must(authorizationv1.AddToScheme(s))
	utilruntime.Must(v1alpha1.AddToScheme(s))
	// +kubebuilder:scaffold:scheme
	return s
}

type managerConfig struct {
	metricsAddr                    string
	metricsCertPath                string
	metricsCertName                string
	metricsCertKey                 string
	probeAddr                      string
	snapshotBindAddr               string
	snapshotTLSCertFile            string
	snapshotTLSKeyFile             string
	snapshotAuthTokenFile          string
	snapshotTokenReviewAuth        bool
	gatewayNamespace               string
	gatewayImage                   string
	watchNamespace                 string
	enableLeaderElection           bool
	secureMetrics                  bool
	enableHTTP2                    bool
	legacyClusterSecretRead        bool
	kubeAPIQPS                     float64
	kubeAPIBurst                   int
	gatewayMaxConcurrentReconciles int
	maxConcurrentReconciles        int
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "proxy" {
		runProxy(os.Args[2:])
		return
	}

	cfg, err := parseManagerFlags()
	if err != nil {
		setupLog.Error(err, "Invalid manager configuration")
		os.Exit(1)
	}
	if err := runManager(cfg); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}

func parseManagerFlags() (managerConfig, error) {
	var cfg managerConfig
	flag.StringVar(&cfg.metricsAddr, "metrics-bind-address", "0",
		"The address the metrics endpoint binds to. "+
			"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&cfg.probeAddr, "health-probe-bind-address", ":8081",
		"The address the probe endpoint binds to.")
	flag.BoolVar(&cfg.enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&cfg.secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. "+
			"Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&cfg.metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&cfg.metricsCertName, "metrics-cert-name", "tls.crt",
		"The name of the metrics server certificate file.")
	flag.StringVar(&cfg.metricsCertKey, "metrics-cert-key", "tls.key",
		"The name of the metrics server key file.")
	flag.BoolVar(&cfg.enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics server.")
	flag.StringVar(&cfg.gatewayNamespace, "gateway-namespace", "sshgw-system",
		"The namespace SSHGateways are served in. It holds the SSH identity Secret.")
	defaultGatewayImage := strings.TrimSpace(os.Getenv("SSHGW_GATEWAY_IMAGE"))
	if defaultGatewayImage == "" {
		defaultGatewayImage = sshgateway.DefaultGatewayImage
	}
	flag.StringVar(&cfg.gatewayImage, "gateway-image", defaultGatewayImage,
		"The sshgw proxy image that serves an SSHGateway.")
	flag.StringVar(&cfg.watchNamespace, "watch-namespace", "",
		"If set, restricts watches and reconciles to this namespace (and --gateway-namespace) "+
			"and disables cluster-scoped SSHGatewayClass and Namespace watches.")
	flag.BoolVar(&cfg.legacyClusterSecretRead, "legacy-cluster-secret-read", false,
		"If set, allows reading labeled cross-namespace Secrets for authorized_keys and legacy <service>-hostkey Secrets. "+
			"Disabled by default so Secrets are strictly watched inside --gateway-namespace.")
	flag.StringVar(&cfg.snapshotBindAddr, "snapshot-bind-address", "",
		"The address the Hyperscale snapshot HTTP(S) server binds to (e.g. :9443). Disabled when empty.")
	flag.StringVar(&cfg.snapshotTLSCertFile, "snapshot-tls-cert-file", "",
		"Optional TLS certificate file for the Hyperscale snapshot server.")
	flag.StringVar(&cfg.snapshotTLSKeyFile, "snapshot-tls-key-file", "",
		"Optional TLS private key file for the Hyperscale snapshot server.")
	flag.StringVar(&cfg.snapshotAuthTokenFile, "snapshot-auth-token-file", "",
		"Optional file containing a static Bearer token required for /v1/gateways/* snapshot requests.")
	flag.BoolVar(&cfg.snapshotTokenReviewAuth, "snapshot-token-review-auth", false,
		"If set, authenticates /v1/gateways/* snapshot requests via Kubernetes TokenReview scoped to --gateway-namespace.")
	flag.Float64Var(&cfg.kubeAPIQPS, "kube-api-qps", 50, "Kubernetes API client QPS limit.")
	flag.IntVar(&cfg.kubeAPIBurst, "kube-api-burst", 100, "Kubernetes API client burst limit.")
	flag.IntVar(&cfg.gatewayMaxConcurrentReconciles, "gateway-max-concurrent-reconciles", 4,
		"Maximum concurrent reconciles for the SSHGateway controller.")
	flag.IntVar(&cfg.maxConcurrentReconciles, "max-concurrent-reconciles", 8,
		"Maximum concurrent reconciles for the SSHRoute controller.")

	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	cfg.gatewayNamespace = strings.TrimSpace(cfg.gatewayNamespace)
	cfg.gatewayImage = strings.TrimSpace(cfg.gatewayImage)
	cfg.watchNamespace = strings.TrimSpace(cfg.watchNamespace)
	cfg.snapshotBindAddr = strings.TrimSpace(cfg.snapshotBindAddr)
	if cfg.gatewayNamespace == "" {
		return cfg, errors.New("flag --gateway-namespace must not be empty")
	}
	if cfg.gatewayImage == "" {
		return cfg, errors.New("flag --gateway-image must not be empty")
	}
	if isUnpinnedGatewayImage(cfg.gatewayImage) {
		setupLog.Info(
			"Gateway image uses mutable tag or omits tag or digest; pin an explicit release tag or digest",
			"gatewayImage", cfg.gatewayImage,
		)
	}
	if cfg.watchNamespace != "" {
		setupLog.Info("Running in single-namespace mode; disabling cluster-scoped watches",
			"watchNamespace", cfg.watchNamespace, "gatewayNamespace", cfg.gatewayNamespace)
	}
	return cfg, nil
}

func isUnpinnedGatewayImage(image string) bool {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return true
	}
	tail := trimmed
	if slash := strings.LastIndexByte(trimmed, '/'); slash >= 0 {
		tail = trimmed[slash+1:]
	}
	if name, digest, hasDigest := strings.Cut(tail, "@"); hasDigest {
		if digest == "" {
			return true
		}
		_, tag, hasTag := strings.Cut(name, ":")
		return hasTag && (tag == "" || tag == "latest")
	}
	_, tag, hasTag := strings.Cut(tail, ":")
	return !hasTag || tag == "" || tag == "latest"
}

func buildMetricsServerOptions(cfg managerConfig) metricsserver.Options {
	var tlsOpts []func(*tls.Config)
	// If the enable-http2 flag is false (the default), HTTP/2 should be disabled
	// to avoid HTTP/2 Stream Cancellation and Rapid Reset vulnerabilities:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	if !cfg.enableHTTP2 {
		tlsOpts = append(tlsOpts, func(c *tls.Config) {
			setupLog.Info("Disabling HTTP/2")
			c.NextProtos = []string{"http/1.1"}
		})
	}

	opts := metricsserver.Options{
		BindAddress:   cfg.metricsAddr,
		SecureServing: cfg.secureMetrics,
		TLSOpts:       tlsOpts,
	}
	if cfg.secureMetrics {
		opts.FilterProvider = controller.WithMetricsAuth
	}
	if len(cfg.metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metricsCertPath", cfg.metricsCertPath,
			"metricsCertName", cfg.metricsCertName,
			"metricsCertKey", cfg.metricsCertKey)
		opts.CertDir = cfg.metricsCertPath
		opts.CertName = cfg.metricsCertName
		opts.KeyName = cfg.metricsCertKey
	}
	return opts
}

func runManager(cfg managerConfig) error {
	restCfg := ctrl.GetConfigOrDie()
	// controller-runtime leaves QPS/Burst at -1 (client-go defaults) when unset,
	// so apply the flags whenever the kubeconfig did not set a positive value.
	if restCfg.QPS <= 0 && cfg.kubeAPIQPS > 0 {
		restCfg.QPS = float32(cfg.kubeAPIQPS)
	}
	if restCfg.Burst <= 0 && cfg.kubeAPIBurst > 0 {
		restCfg.Burst = cfg.kubeAPIBurst
	}

	cacheOpts := controller.CacheOptions(
		cfg.gatewayNamespace,
		cfg.watchNamespace,
		cfg.legacyClusterSecretRead,
	)
	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 newManagerScheme(),
		Cache:                  cacheOpts,
		Metrics:                buildMetricsServerOptions(cfg),
		HealthProbeBindAddress: cfg.probeAddr,
		LeaderElection:         cfg.enableLeaderElection,
		LeaderElectionID:       "sshgw.scclabs.dev",
	})
	if err != nil {
		return err
	}

	signalCtx := ctrl.SetupSignalHandler()
	if err := controller.SetupIndexes(signalCtx, mgr.GetFieldIndexer(), cfg.gatewayNamespace); err != nil {
		return err
	}
	if err := registerControllers(mgr, cfg); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}

	setupLog.Info("Starting manager")
	return mgr.Start(signalCtx)
}

func registerControllers(mgr ctrl.Manager, cfg managerConfig) error {
	recorder := mgr.GetEventRecorder("sshgw")
	stateCache := controller.NewGatewayStateCache()
	var snapshotServer *controller.SnapshotServer
	if cfg.snapshotBindAddr != "" {
		var authToken string
		tokenPath := strings.TrimSpace(cfg.snapshotAuthTokenFile)
		if tokenPath != "" {
			raw, readErr := os.ReadFile(tokenPath)
			if readErr != nil {
				setupLog.Error(readErr, "Failed to read snapshot auth token file", "path", tokenPath)
				return readErr
			}
			authToken = strings.TrimSpace(string(raw))
			if authToken == "" {
				emptyErr := errors.New("snapshot auth token file must not be empty")
				setupLog.Error(emptyErr, "Invalid snapshot auth token file", "path", tokenPath)
				return emptyErr
			}
		}
		var reviewer controller.SnapshotTokenReviewer
		if cfg.snapshotTokenReviewAuth {
			reviewer = controller.NewTokenReviewAuthenticator(mgr.GetClient(), cfg.gatewayNamespace)
		}
		var err error
		snapshotServer, err = controller.NewSnapshotServerWithOptions(controller.SnapshotServerOptions{
			BindAddr:      cfg.snapshotBindAddr,
			Client:        mgr.GetClient(),
			APIReader:     mgr.GetAPIReader(),
			Namespace:     cfg.gatewayNamespace,
			AuthToken:     authToken,
			AuthTokenFile: tokenPath,
			TokenReviewer: reviewer,
			TLSCertFile:   cfg.snapshotTLSCertFile,
			TLSKeyFile:    cfg.snapshotTLSKeyFile,
		})
		if err != nil {
			setupLog.Error(err, "Failed to create snapshot server", "bindAddress", cfg.snapshotBindAddr)
			return err
		}
		if err := mgr.Add(snapshotServer); err != nil {
			setupLog.Error(err, "Failed to register snapshot server", "bindAddress", cfg.snapshotBindAddr)
			return err
		}
	}
	if cfg.watchNamespace == "" {
		if err := (&controller.SSHGatewayClassReconciler{
			Client:   mgr.GetClient(),
			Recorder: recorder,
		}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create controller", "controller", "sshgatewayclass")
			return err
		}
	}
	if err := (&controller.SSHGatewayReconciler{
		Client:                  mgr.GetClient(),
		APIReader:               mgr.GetAPIReader(),
		Scheme:                  mgr.GetScheme(),
		GatewayNamespace:        cfg.gatewayNamespace,
		WatchNamespace:          cfg.watchNamespace,
		GatewayImage:            cfg.gatewayImage,
		LegacyClusterSecretRead: cfg.legacyClusterSecretRead,
		SnapshotServer:          snapshotServer,
		MaxConcurrentReconciles: cfg.gatewayMaxConcurrentReconciles,
		StateCache:              stateCache,
		Recorder:                recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sshgateway")
		return err
	}
	if err := (&controller.SSHRouteReconciler{
		Client:                  mgr.GetClient(),
		Scheme:                  mgr.GetScheme(),
		GatewayNamespace:        cfg.gatewayNamespace,
		WatchNamespace:          cfg.watchNamespace,
		LegacyClusterSecretRead: cfg.legacyClusterSecretRead,
		MaxConcurrentReconciles: cfg.maxConcurrentReconciles,
		StateCache:              stateCache,
		Recorder:                recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sshroute")
		return err
	}
	if err := (&controller.SSHAccessPolicyReconciler{
		Client:   mgr.GetClient(),
		Recorder: recorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sshaccesspolicy")
		return err
	}
	// +kubebuilder:scaffold:builder
	return nil
}
