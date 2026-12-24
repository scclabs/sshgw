package proxy

import (
	"bufio"
	"cmp"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	authResultHardwareKeyRequired = "hardware_key_required"
	authResultHandshakeError      = "handshake_error"
	upstreamReasonIdentityMissing = "identity_missing"
	upstreamReasonHostKeyMissing  = "hostkey_missing"
	upstreamReasonDialFailed      = "dial_failed"
	upstreamReasonHandshakeFailed = "handshake_failed"
	upstreamReasonHostKeyMismatch = "hostkey_mismatch"
	upstreamReasonAuthFailed      = "auth_failed"

	fwdResultLocalAccepted  = "local_accepted"
	fwdResultRemoteAccepted = "remote_accepted"
	fwdResultAgentAccepted  = "agent_accepted"
	fwdResultLocalRejected  = "local_rejected"
	fwdResultRemoteRejected = "remote_rejected"
	fwdResultAgentRejected  = "agent_rejected"
	fwdResultLimitExceeded  = "limit_exceeded"
)

var handshakeBuckets = [11]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// AtomicGauge is a lock-free atomic integer gauge.
type AtomicGauge struct {
	v atomic.Int64
}

// Inc increments the gauge by 1.
func (g *AtomicGauge) Inc() { g.v.Add(1) }

// Dec decrements the gauge by 1.
func (g *AtomicGauge) Dec() { g.v.Add(-1) }

// Set sets the gauge value.
func (g *AtomicGauge) Set(val float64) { g.v.Store(int64(val)) }

// Value returns the current gauge value as float64.
func (g *AtomicGauge) Value() float64 { return float64(g.v.Load()) }

// AtomicCounter is a lock-free monotonic uint64 counter.
type AtomicCounter struct {
	v atomic.Uint64
}

// Inc increments the counter by 1.
func (c *AtomicCounter) Inc() { c.v.Add(1) }

// Add adds n to the counter.
func (c *AtomicCounter) Add(n uint64) { c.v.Add(n) }

// Value returns the current counter value as float64.
func (c *AtomicCounter) Value() float64 { return float64(c.v.Load()) }

// AtomicCounterVec holds a fixed low-cardinality set of labeled AtomicCounters.
type AtomicCounterVec struct {
	name    string
	help    string
	label   string
	mu      sync.RWMutex
	ordered []labeledCounter
	index   map[string]*AtomicCounter
}

type labeledCounter struct {
	val     string
	counter *AtomicCounter
}

func newAtomicCounterVec(name, help, label string, preset ...string) *AtomicCounterVec {
	v := &AtomicCounterVec{
		name:    name,
		help:    help,
		label:   label,
		ordered: make([]labeledCounter, 0, len(preset)),
		index:   make(map[string]*AtomicCounter, len(preset)),
	}
	for _, p := range preset {
		c := &AtomicCounter{}
		v.index[p] = c
		v.ordered = append(v.ordered, labeledCounter{val: p, counter: c})
	}
	slices.SortFunc(v.ordered, func(a, b labeledCounter) int {
		return cmp.Compare(a.val, b.val)
	})
	return v
}

// WithLabelValues returns the counter handle for labelVal, allocating on first
// use only for non-prebound label values.
func (v *AtomicCounterVec) WithLabelValues(labelVal string) *AtomicCounter {
	v.mu.RLock()
	c, ok := v.index[labelVal]
	v.mu.RUnlock()
	if ok {
		return c
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if existing, exists := v.index[labelVal]; exists {
		return existing
	}
	c = &AtomicCounter{}
	v.index[labelVal] = c
	v.ordered = append(v.ordered, labeledCounter{val: labelVal, counter: c})
	slices.SortFunc(v.ordered, func(a, b labeledCounter) int {
		return cmp.Compare(a.val, b.val)
	})
	return c
}

// AtomicHistogram is a lock-free fixed-bucket Prometheus histogram.
type AtomicHistogram struct {
	buckets [len(handshakeBuckets) + 1]atomic.Uint64
	sumBits atomic.Uint64
}

// Observe records one duration observation in seconds.
func (h *AtomicHistogram) Observe(val float64) {
	if math.IsNaN(val) {
		return
	}
	idx := len(handshakeBuckets)
	for i, bound := range handshakeBuckets {
		if val <= bound {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	for {
		oldBits := h.sumBits.Load()
		nextBits := math.Float64bits(math.Float64frombits(oldBits) + val)
		if h.sumBits.CompareAndSwap(oldBits, nextBits) {
			return
		}
	}
}

// Metrics holds strictly low-cardinality Prometheus metrics for the native
// sshgw proxy engine using pure Go stdlib atomic primitives and Prometheus
// Text Exposition Format 0.0.4 (never labeling by client IP or ephemeral port).
type Metrics struct {
	ActiveConnections          *AtomicGauge
	ActiveForwards             *AtomicGauge
	ActiveSessions             *AtomicGauge
	ConnectionsTotal           *AtomicCounterVec
	AuthTotal                  *AtomicCounterVec
	ForwardsTotal              *AtomicCounterVec
	UpstreamErrors             *AtomicCounterVec
	ConfigReady                *AtomicGauge
	ConfigRoutes               *AtomicGauge
	ConfigShards               *AtomicGauge
	ConfigReloadErrors         *AtomicCounter
	AuditWriteErrors           *AtomicCounter
	IdleTimeouts               *AtomicCounter
	MaxSessionDurationTimeouts *AtomicCounter
	RevokedSessions            *AtomicCounter
	UserSessionLimitRejects    *AtomicCounter
	HandshakeDuration          *AtomicHistogram
	UpstreamPoolConnections    *AtomicGauge
	UpstreamSessionOpens       *AtomicCounterVec

	upstreamOpenReused *AtomicCounter
	upstreamOpenDialed *AtomicCounter

	// Pre-bound Counter handles avoid map/mutex lookups on the hot path.
	connDraining           *AtomicCounter
	connMaxConnections     *AtomicCounter
	connMaxUnauth          *AtomicCounter
	connMaxUnauthPerIP     *AtomicCounter
	connProxyProtoRejected *AtomicCounter
	connInvalidRemoteAddr  *AtomicCounter
	connNotReady           *AtomicCounter
	connGatewayCIDRDenied  *AtomicCounter
	connFailToBanDenied    *AtomicCounter
	connRateLimited        *AtomicCounter
	connAccepted           *AtomicCounter

	authSuccess             *AtomicCounter
	authCertRejected        *AtomicCounter
	authConfigNotReady      *AtomicCounter
	authGatewayCIDRDenied   *AtomicCounter
	authRouteNotFound       *AtomicCounter
	authPolicyDenied        *AtomicCounter
	authRouteCIDRDenied     *AtomicCounter
	authKeyMismatch         *AtomicCounter
	authHardwareKeyRequired *AtomicCounter
	authHandshakeError      *AtomicCounter

	upstreamIdentityMissing *AtomicCounter
	upstreamHostKeyMissing  *AtomicCounter
	upstreamDialFailed      *AtomicCounter
	upstreamHandshakeFailed *AtomicCounter
	upstreamHostKeyMismatch *AtomicCounter
	upstreamAuthFailed      *AtomicCounter

	fwdLocalAccepted  *AtomicCounter
	fwdRemoteAccepted *AtomicCounter
	fwdAgentAccepted  *AtomicCounter
	fwdLocalRejected  *AtomicCounter
	fwdRemoteRejected *AtomicCounter
	fwdAgentRejected  *AtomicCounter
	fwdLimitExceeded  *AtomicCounter
}

// NewMetrics creates a lock-free proxy metrics collector set.
func NewMetrics() *Metrics {
	m := &Metrics{
		ActiveConnections: &AtomicGauge{},
		ActiveForwards:    &AtomicGauge{},
		ActiveSessions:    &AtomicGauge{},
		ConnectionsTotal: newAtomicCounterVec(
			"sshgw_proxy_connections_total",
			"Total downstream TCP connections partitioned by admission result.",
			"result",
			connResultAccepted,
			connResultDraining,
			connResultFailToBanDenied,
			connResultGatewayCIDRDenied,
			connResultInvalidRemoteAddr,
			connResultMaxConnections,
			connResultMaxUnauth,
			connResultMaxUnauthPerIP,
			connResultNotReady,
			connResultProxyProtoRejected,
			connResultRateLimited,
		),
		AuthTotal: newAtomicCounterVec(
			"sshgw_proxy_auth_total",
			"Total SSH public-key authentication evaluations partitioned by result.",
			"result",
			authResultCertRejected,
			authResultConfigNotReady,
			authResultGatewayCIDRDenied,
			authResultHandshakeError,
			authResultHardwareKeyRequired,
			authResultKeyMismatch,
			authResultPolicyDenied,
			authResultRouteCIDRDenied,
			authResultRouteNotFound,
			authResultSuccess,
		),
		ForwardsTotal: newAtomicCounterVec(
			"sshgw_proxy_forwards_total",
			"Total SSH port and agent forwarding evaluations partitioned by result.",
			"result",
			fwdResultAgentAccepted,
			fwdResultAgentRejected,
			fwdResultLimitExceeded,
			fwdResultLocalAccepted,
			fwdResultLocalRejected,
			fwdResultRemoteAccepted,
			fwdResultRemoteRejected,
		),
		UpstreamErrors: newAtomicCounterVec(
			"sshgw_proxy_upstream_errors_total",
			"Total upstream SSH backend errors partitioned by reason.",
			"reason",
			upstreamReasonAuthFailed,
			upstreamReasonDialFailed,
			upstreamReasonHandshakeFailed,
			upstreamReasonHostKeyMismatch,
			upstreamReasonHostKeyMissing,
			upstreamReasonIdentityMissing,
		),
		ConfigReady:                &AtomicGauge{},
		ConfigRoutes:               &AtomicGauge{},
		ConfigShards:               &AtomicGauge{},
		ConfigReloadErrors:         &AtomicCounter{},
		AuditWriteErrors:           &AtomicCounter{},
		IdleTimeouts:               &AtomicCounter{},
		MaxSessionDurationTimeouts: &AtomicCounter{},
		RevokedSessions:            &AtomicCounter{},
		UserSessionLimitRejects:    &AtomicCounter{},
		HandshakeDuration:          &AtomicHistogram{},
		UpstreamPoolConnections:    &AtomicGauge{},
		UpstreamSessionOpens: newAtomicCounterVec(
			"sshgw_proxy_upstream_session_opens_total",
			"Total upstream session channel opens partitioned by upstream connection mode (dialed, reused).",
			"mode",
			"dialed",
			"reused",
		),
	}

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
	m.authHardwareKeyRequired = m.AuthTotal.WithLabelValues(authResultHardwareKeyRequired)
	m.authHandshakeError = m.AuthTotal.WithLabelValues(authResultHandshakeError)

	m.upstreamIdentityMissing = m.UpstreamErrors.WithLabelValues(upstreamReasonIdentityMissing)
	m.upstreamHostKeyMissing = m.UpstreamErrors.WithLabelValues(upstreamReasonHostKeyMissing)
	m.upstreamDialFailed = m.UpstreamErrors.WithLabelValues(upstreamReasonDialFailed)
	m.upstreamHandshakeFailed = m.UpstreamErrors.WithLabelValues(upstreamReasonHandshakeFailed)
	m.upstreamHostKeyMismatch = m.UpstreamErrors.WithLabelValues(upstreamReasonHostKeyMismatch)
	m.upstreamAuthFailed = m.UpstreamErrors.WithLabelValues(upstreamReasonAuthFailed)

	m.fwdLocalAccepted = m.ForwardsTotal.WithLabelValues(fwdResultLocalAccepted)
	m.fwdRemoteAccepted = m.ForwardsTotal.WithLabelValues(fwdResultRemoteAccepted)
	m.fwdAgentAccepted = m.ForwardsTotal.WithLabelValues(fwdResultAgentAccepted)
	m.fwdLocalRejected = m.ForwardsTotal.WithLabelValues(fwdResultLocalRejected)
	m.fwdRemoteRejected = m.ForwardsTotal.WithLabelValues(fwdResultRemoteRejected)
	m.fwdAgentRejected = m.ForwardsTotal.WithLabelValues(fwdResultAgentRejected)
	m.fwdLimitExceeded = m.ForwardsTotal.WithLabelValues(fwdResultLimitExceeded)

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
	case authResultHardwareKeyRequired:
		m.authHardwareKeyRequired.Inc()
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

// Handler returns the HTTP handler serving /metrics in Prometheus Text Exposition Format 0.0.4.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		bw := bufio.NewWriterSize(w, 4096)
		m.writePrometheusText(bw)
		_ = bw.Flush()
	})
}

func (m *Metrics) writePrometheusText(bw *bufio.Writer) {
	writeIntGauge(bw, "sshgw_proxy_active_connections",
		"Number of currently open downstream TCP connections.", m.ActiveConnections.v.Load())
	writeIntGauge(bw, "sshgw_proxy_active_forwards",
		"Number of currently open forwarded SSH channels.", m.ActiveForwards.v.Load())
	writeIntGauge(bw, "sshgw_proxy_active_sessions",
		"Number of currently active authenticated SSH sessions.", m.ActiveSessions.v.Load())
	writeUintCounter(bw, "sshgw_proxy_audit_write_errors_total",
		"Total session audit recording write errors triggering fail-closed termination.", m.AuditWriteErrors.v.Load())
	writeCounterVec(bw, m.AuthTotal)
	writeIntGauge(bw, "sshgw_proxy_config_ready",
		"Whether the proxy has valid routes, host keys, and identity key loaded (1) or not (0).",
		m.ConfigReady.v.Load())
	writeUintCounter(bw, "sshgw_proxy_config_reload_errors_total",
		"Total route shard reload failures or transient sync skew detections.", m.ConfigReloadErrors.v.Load())
	writeIntGauge(bw, "sshgw_proxy_config_routes",
		"Number of compiled routes loaded in the active routing snapshot.", m.ConfigRoutes.v.Load())
	writeIntGauge(bw, "sshgw_proxy_config_shards",
		"Number of route config shards in the active routing snapshot.", m.ConfigShards.v.Load())
	writeCounterVec(bw, m.ConnectionsTotal)
	writeCounterVec(bw, m.ForwardsTotal)
	writeHistogram(bw, "sshgw_proxy_handshake_duration_seconds",
		"Duration in seconds of downstream SSH handshake and public-key authentication.", m.HandshakeDuration)
	writeUintCounter(bw, "sshgw_proxy_idle_timeouts_total",
		"Total authenticated SSH connections terminated after exceeding idle timeout.", m.IdleTimeouts.v.Load())
	writeUintCounter(bw, "sshgw_proxy_max_session_duration_timeouts_total",
		"Total authenticated SSH connections terminated after reaching maximum session duration.",
		m.MaxSessionDurationTimeouts.v.Load())
	writeUintCounter(bw, "sshgw_proxy_revoked_sessions_total",
		"Total active SSH connections closed after authorization or route change.", m.RevokedSessions.v.Load())
	writeCounterVec(bw, m.UpstreamErrors)
	writeIntGauge(bw, "sshgw_proxy_upstream_pool_connections",
		"Number of shared upstream SSH connections held by the upstream multiplexing pool.",
		m.UpstreamPoolConnections.v.Load())
	writeCounterVec(bw, m.UpstreamSessionOpens)
	writeUintCounter(bw, "sshgw_proxy_user_session_limit_rejects_total",
		"Total authenticated SSH connections rejected after exceeding per-user concurrency limit.",
		m.UserSessionLimitRejects.v.Load())
}

func writeMetricHeader(bw *bufio.Writer, name, help, typ string) {
	_, _ = bw.WriteString("# HELP ")
	_, _ = bw.WriteString(name)
	_ = bw.WriteByte(' ')
	_, _ = bw.WriteString(help)
	_, _ = bw.WriteString("\n# TYPE ")
	_, _ = bw.WriteString(name)
	_ = bw.WriteByte(' ')
	_, _ = bw.WriteString(typ)
	_ = bw.WriteByte('\n')
}

func writeIntGauge(bw *bufio.Writer, name, help string, val int64) {
	writeMetricHeader(bw, name, help, "gauge")
	var num [32]byte
	_, _ = bw.WriteString(name)
	_ = bw.WriteByte(' ')
	_, _ = bw.Write(strconv.AppendInt(num[:0], val, 10))
	_ = bw.WriteByte('\n')
}

func writeUintCounter(bw *bufio.Writer, name, help string, val uint64) {
	writeMetricHeader(bw, name, help, "counter")
	var num [32]byte
	_, _ = bw.WriteString(name)
	_ = bw.WriteByte(' ')
	_, _ = bw.Write(strconv.AppendUint(num[:0], val, 10))
	_ = bw.WriteByte('\n')
}

func writeCounterVec(bw *bufio.Writer, vec *AtomicCounterVec) {
	writeMetricHeader(bw, vec.name, vec.help, "counter")
	vec.mu.RLock()
	defer vec.mu.RUnlock()
	var num [32]byte
	for _, entry := range vec.ordered {
		_, _ = bw.WriteString(vec.name)
		_ = bw.WriteByte('{')
		_, _ = bw.WriteString(vec.label)
		_, _ = bw.WriteString(`="`)
		writeEscapedLabelValue(bw, entry.val)
		_, _ = bw.WriteString(`"} `)
		_, _ = bw.Write(strconv.AppendUint(num[:0], entry.counter.v.Load(), 10))
		_ = bw.WriteByte('\n')
	}
}

func writeHistogram(bw *bufio.Writer, name, help string, h *AtomicHistogram) {
	writeMetricHeader(bw, name, help, "histogram")
	var num [32]byte
	var cum uint64
	for i, bound := range handshakeBuckets {
		cum += h.buckets[i].Load()
		_, _ = bw.WriteString(name)
		_, _ = bw.WriteString(`_bucket{le="`)
		_, _ = bw.Write(strconv.AppendFloat(num[:0], bound, 'g', -1, 64))
		_, _ = bw.WriteString(`"} `)
		_, _ = bw.Write(strconv.AppendUint(num[:0], cum, 10))
		_ = bw.WriteByte('\n')
	}
	total := cum + h.buckets[len(handshakeBuckets)].Load()
	_, _ = bw.WriteString(name)
	_, _ = bw.WriteString(`_bucket{le="+Inf"} `)
	_, _ = bw.Write(strconv.AppendUint(num[:0], total, 10))
	_ = bw.WriteByte('\n')

	sum := math.Float64frombits(h.sumBits.Load())
	_, _ = bw.WriteString(name)
	_, _ = bw.WriteString("_sum ")
	_, _ = bw.Write(strconv.AppendFloat(num[:0], sum, 'g', -1, 64))
	_ = bw.WriteByte('\n')

	_, _ = bw.WriteString(name)
	_, _ = bw.WriteString("_count ")
	_, _ = bw.Write(strconv.AppendUint(num[:0], total, 10))
	_ = bw.WriteByte('\n')
}

func writeEscapedLabelValue(bw *bufio.Writer, s string) {
	if !strings.ContainsAny(s, "\\\"\n") {
		_, _ = bw.WriteString(s)
		return
	}
	for i := range len(s) {
		switch s[i] {
		case '\\':
			_, _ = bw.WriteString(`\\`)
		case '"':
			_, _ = bw.WriteString(`\"`)
		case '\n':
			_, _ = bw.WriteString(`\n`)
		default:
			_ = bw.WriteByte(s[i])
		}
	}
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
