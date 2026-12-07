package proxy

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds strictly low-cardinality Prometheus metrics for the native
// sshgw proxy engine (never labeling by client IP or ephemeral port).
type Metrics struct {
	Registry *prometheus.Registry

	ActiveConnections  prometheus.Gauge
	ActiveSessions     prometheus.Gauge
	ConnectionsTotal   *prometheus.CounterVec
	AuthTotal          *prometheus.CounterVec
	UpstreamErrors     *prometheus.CounterVec
	ConfigReady        prometheus.Gauge
	ConfigRoutes       prometheus.Gauge
	ConfigShards       prometheus.Gauge
	ConfigReloadErrors prometheus.Counter
	HandshakeDuration  prometheus.Histogram
}

// NewMetrics creates a standalone Prometheus registry and registers all proxy metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
		ActiveConnections: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sshgw_proxy_active_connections",
			Help: "Number of currently open downstream TCP connections.",
		}),
		ActiveSessions: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sshgw_proxy_active_sessions",
			Help: "Number of currently active authenticated SSH sessions.",
		}),
		ConnectionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sshgw_proxy_connections_total",
			Help: "Total downstream TCP connections partitioned by admission result.",
		}, []string{"result"}),
		AuthTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sshgw_proxy_auth_total",
			Help: "Total SSH public-key authentication evaluations partitioned by result.",
		}, []string{"result"}),
		UpstreamErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sshgw_proxy_upstream_errors_total",
			Help: "Total upstream SSH backend errors partitioned by reason.",
		}, []string{"reason"}),
		ConfigReady: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sshgw_proxy_config_ready",
			Help: "Whether the proxy has valid routes, host keys, and identity key loaded (1) or not (0).",
		}),
		ConfigRoutes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sshgw_proxy_config_routes",
			Help: "Number of compiled routes loaded in the active routing snapshot.",
		}),
		ConfigShards: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sshgw_proxy_config_shards",
			Help: "Number of route config shards in the active routing snapshot.",
		}),
		ConfigReloadErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sshgw_proxy_config_reload_errors_total",
			Help: "Total route shard reload failures or transient sync skew detections.",
		}),
		HandshakeDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "sshgw_proxy_handshake_duration_seconds",
			Help:    "Duration in seconds of downstream SSH handshake and public-key authentication.",
			Buckets: prometheus.DefBuckets,
		}),
	}
	reg.MustRegister(
		m.ActiveConnections,
		m.ActiveSessions,
		m.ConnectionsTotal,
		m.AuthTotal,
		m.UpstreamErrors,
		m.ConfigReady,
		m.ConfigRoutes,
		m.ConfigShards,
		m.ConfigReloadErrors,
		m.HandshakeDuration,
	)
	return m
}

// Handler returns the HTTP handler serving /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

func newProbeMux(readyFn func() (bool, string)) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		ok, reason := readyFn()
		if ok {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		http.Error(w, reason, http.StatusServiceUnavailable)
	})
	return mux
}
