package proxy

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	connResultDraining            = "draining"
	connResultMaxConnections      = "max_connections"
	connResultMaxUnauth           = "max_unauth_connections"
	connResultMaxUnauthPerIP      = "max_unauth_per_ip"
	connResultProxyProtoRejected  = "proxy_protocol_rejected"
	connResultInvalidRemoteAddr   = "invalid_remote_addr"
	connResultNotReady            = "not_ready"
	connResultGatewayCIDRDenied   = "gateway_cidr_denied"
	connResultFailToBanDenied     = "failtoban_denied"
	connResultRateLimited         = "rate_limited"
	connResultAccepted            = "accepted"
	authResultSuccess             = "success"
	authResultCertRejected        = "cert_rejected"
	authResultConfigNotReady      = "config_not_ready"
	authResultGatewayCIDRDenied   = "gateway_cidr_denied"
	authResultRouteNotFound       = "route_not_found"
	authResultPolicyDenied        = "policy_denied"
	authResultRouteCIDRDenied     = "route_cidr_denied"
	authResultKeyMismatch         = "key_mismatch"
	authResultHandshakeError      = "handshake_error"
	upstreamReasonIdentityMissing = "identity_missing"
	upstreamReasonHostKeyMissing  = "hostkey_missing"
	upstreamReasonDialFailed      = "dial_failed"
	upstreamReasonHandshakeFailed = "handshake_failed"
	upstreamReasonHostKeyMismatch = "hostkey_mismatch"
	upstreamReasonAuthFailed      = "auth_failed"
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
	AuditWriteErrors   prometheus.Counter
	IdleTimeouts       prometheus.Counter
	RevokedSessions    prometheus.Counter
	HandshakeDuration  prometheus.Histogram

	// UpstreamPoolConnections tracks shared upstream SSH connections held by the
	// optional upstream multiplexing pool.
	UpstreamPoolConnections prometheus.Gauge
	// UpstreamSessionOpens counts upstream session channel opens partitioned by
	// whether they reused a pooled upstream connection or dialed a new one.
	UpstreamSessionOpens *prometheus.CounterVec

	upstreamOpenReused prometheus.Counter
	upstreamOpenDialed prometheus.Counter

	// Pre-bound Counter handles avoid CounterVec map/mutex lookups on the hot path.
	connDraining           prometheus.Counter
	connMaxConnections     prometheus.Counter
	connMaxUnauth          prometheus.Counter
	connMaxUnauthPerIP     prometheus.Counter
	connProxyProtoRejected prometheus.Counter
	connInvalidRemoteAddr  prometheus.Counter
	connNotReady           prometheus.Counter
	connGatewayCIDRDenied  prometheus.Counter
	connFailToBanDenied    prometheus.Counter
	connRateLimited        prometheus.Counter
	connAccepted           prometheus.Counter

	authSuccess           prometheus.Counter
	authCertRejected      prometheus.Counter
	authConfigNotReady    prometheus.Counter
	authGatewayCIDRDenied prometheus.Counter
	authRouteNotFound     prometheus.Counter
	authPolicyDenied      prometheus.Counter
	authRouteCIDRDenied   prometheus.Counter
	authKeyMismatch       prometheus.Counter
	authHandshakeError    prometheus.Counter

	upstreamIdentityMissing prometheus.Counter
	upstreamHostKeyMissing  prometheus.Counter
	upstreamDialFailed      prometheus.Counter
	upstreamHandshakeFailed prometheus.Counter
	upstreamHostKeyMismatch prometheus.Counter
	upstreamAuthFailed      prometheus.Counter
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
		AuditWriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sshgw_proxy_audit_write_errors_total",
			Help: "Total session audit recording write errors triggering fail-closed termination.",
		}),
		IdleTimeouts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sshgw_proxy_idle_timeouts_total",
			Help: "Total authenticated SSH connections terminated after exceeding idle timeout.",
		}),
		RevokedSessions: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sshgw_proxy_revoked_sessions_total",
			Help: "Total active SSH connections closed after authorization or route change.",
		}),
		HandshakeDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "sshgw_proxy_handshake_duration_seconds",
			Help:    "Duration in seconds of downstream SSH handshake and public-key authentication.",
			Buckets: prometheus.DefBuckets,
		}),
		UpstreamPoolConnections: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sshgw_proxy_upstream_pool_connections",
			Help: "Number of shared upstream SSH connections held by the upstream multiplexing pool.",
		}),
		UpstreamSessionOpens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sshgw_proxy_upstream_session_opens_total",
			Help: "Total upstream session channel opens partitioned by upstream connection mode (dialed, reused).",
		}, []string{"mode"}),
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
		m.AuditWriteErrors,
		m.IdleTimeouts,
		m.RevokedSessions,
		m.HandshakeDuration,
		m.UpstreamPoolConnections,
		m.UpstreamSessionOpens,
	)
	m.upstreamOpenReused = m.UpstreamSessionOpens.WithLabelValues("reused")
	m.upstreamOpenDialed = m.UpstreamSessionOpens.WithLabelValues("dialed")

	m.connDraining = m.ConnectionsTotal.WithLabelValues(connResultDraining)
	m.connMaxConnections = m.ConnectionsTotal.WithLabelValues(connResultMaxConnections)
	m.connMaxUnauth = m.ConnectionsTotal.WithLabelValues(connResultMaxUnauth)
	m.connMaxUnauthPerIP = m.ConnectionsTotal.WithLabelValues(connResultMaxUnauthPerIP)
	m.connProxyProtoRejected = m.ConnectionsTotal.WithLabelValues(connResultProxyProtoRejected)
	m.connInvalidRemoteAddr = m.ConnectionsTotal.WithLabelValues(connResultInvalidRemoteAddr)
	m.connNotReady = m.ConnectionsTotal.WithLabelValues(connResultNotReady)
	m.connGatewayCIDRDenied = m.ConnectionsTotal.WithLabelValues(connResultGatewayCIDRDenied)
	m.connFailToBanDenied = m.ConnectionsTotal.WithLabelValues(connResultFailToBanDenied)
	m.connRateLimited = m.ConnectionsTotal.WithLabelValues(connResultRateLimited)
	m.connAccepted = m.ConnectionsTotal.WithLabelValues(connResultAccepted)

	m.authSuccess = m.AuthTotal.WithLabelValues(authResultSuccess)
	m.authCertRejected = m.AuthTotal.WithLabelValues(authResultCertRejected)
	m.authConfigNotReady = m.AuthTotal.WithLabelValues(authResultConfigNotReady)
	m.authGatewayCIDRDenied = m.AuthTotal.WithLabelValues(authResultGatewayCIDRDenied)
	m.authRouteNotFound = m.AuthTotal.WithLabelValues(authResultRouteNotFound)
	m.authPolicyDenied = m.AuthTotal.WithLabelValues(authResultPolicyDenied)
	m.authRouteCIDRDenied = m.AuthTotal.WithLabelValues(authResultRouteCIDRDenied)
	m.authKeyMismatch = m.AuthTotal.WithLabelValues(authResultKeyMismatch)
	m.authHandshakeError = m.AuthTotal.WithLabelValues(authResultHandshakeError)

	m.upstreamIdentityMissing = m.UpstreamErrors.WithLabelValues(upstreamReasonIdentityMissing)
	m.upstreamHostKeyMissing = m.UpstreamErrors.WithLabelValues(upstreamReasonHostKeyMissing)
	m.upstreamDialFailed = m.UpstreamErrors.WithLabelValues(upstreamReasonDialFailed)
	m.upstreamHandshakeFailed = m.UpstreamErrors.WithLabelValues(upstreamReasonHandshakeFailed)
	m.upstreamHostKeyMismatch = m.UpstreamErrors.WithLabelValues(upstreamReasonHostKeyMismatch)
	m.upstreamAuthFailed = m.UpstreamErrors.WithLabelValues(upstreamReasonAuthFailed)

	return m
}

func (m *Metrics) incAuth(reason string) {
	switch reason {
	case authResultSuccess:
		m.authSuccess.Inc()
	case authResultCertRejected:
		m.authCertRejected.Inc()
	case authResultConfigNotReady:
		m.authConfigNotReady.Inc()
	case authResultGatewayCIDRDenied:
		m.authGatewayCIDRDenied.Inc()
	case authResultRouteNotFound:
		m.authRouteNotFound.Inc()
	case authResultPolicyDenied:
		m.authPolicyDenied.Inc()
	case authResultRouteCIDRDenied:
		m.authRouteCIDRDenied.Inc()
	case authResultKeyMismatch:
		m.authKeyMismatch.Inc()
	case authResultHandshakeError:
		m.authHandshakeError.Inc()
	default:
		m.AuthTotal.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) incUpstreamError(reason string) {
	switch reason {
	case upstreamReasonIdentityMissing:
		m.upstreamIdentityMissing.Inc()
	case upstreamReasonHostKeyMissing:
		m.upstreamHostKeyMissing.Inc()
	case upstreamReasonDialFailed:
		m.upstreamDialFailed.Inc()
	case upstreamReasonHandshakeFailed:
		m.upstreamHandshakeFailed.Inc()
	case upstreamReasonHostKeyMismatch:
		m.upstreamHostKeyMismatch.Inc()
	case upstreamReasonAuthFailed:
		m.upstreamAuthFailed.Inc()
	default:
		m.UpstreamErrors.WithLabelValues(reason).Inc()
	}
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
		if ok, _ := readyFn(); ok {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		// Never expose raw internal filesystem paths or error details over unauthenticated HTTP.
		http.Error(w, "not ready", http.StatusServiceUnavailable)
	})
	return mux
}
