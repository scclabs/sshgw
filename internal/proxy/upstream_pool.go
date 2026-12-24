package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultUpstreamMuxMaxSessions  = 8
	defaultUpstreamMuxIdleTimeout  = 60 * time.Second
	maxUpstreamMuxSessionsPerConn  = 64
	upstreamMuxOpenRetriesOnClosed = 1
)

var errUpstreamPoolClosed = errors.New("upstream connection pool closed")

// UpstreamMuxConfig configures the optional upstream SSH multiplexing pool.
// When enabled, session channels from different downstream connections that
// resolve to the same backend address, backend user, pinned host key, and
// gateway identity share authenticated upstream SSH connections (bounded by
// MaxSessionsPerConn) instead of paying a dedicated TCP + SSH handshake each.
type UpstreamMuxConfig struct {
	Enabled            bool
	MaxSessionsPerConn int
	IdleTimeout        time.Duration
}

func (c UpstreamMuxConfig) withDefaults() UpstreamMuxConfig {
	if c.MaxSessionsPerConn <= 0 {
		c.MaxSessionsPerConn = defaultUpstreamMuxMaxSessions
	}
	c.MaxSessionsPerConn = min(c.MaxSessionsPerConn, maxUpstreamMuxSessionsPerConn)
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = defaultUpstreamMuxIdleTimeout
	}
	return c
}

type resolvedRouteTarget struct {
	backend           string
	backendUser       string
	hostKeyWire       []byte
	hostKeyDigest     [32]byte
	hostKeyAlgos      []string
	resolvedClusterIP bool
	expiresAtUnix     int64
	wakeTarget        string
	forwarding        sshgateway.ForwardingPolicy

	binShard *sshgateway.BinaryShard
	binRef   sshgateway.BinaryRouteRef
}

func (t resolvedRouteTarget) valid() bool {
	return t.backend != "" && t.backendUser != "" && (len(t.hostKeyWire) > 0 || t.binShard != nil)
}

func (t resolvedRouteTarget) matchHostKey(wire []byte) bool {
	if len(t.hostKeyWire) > 0 {
		return subtle.ConstantTimeCompare(t.hostKeyWire, wire) == 1
	}
	if t.binShard != nil {
		return t.binShard.MatchHostKey(t.binRef, wire)
	}
	return false
}

func (t resolvedRouteTarget) matches(other resolvedRouteTarget) bool {
	if t.backend != other.backend || t.backendUser != other.backendUser {
		return false
	}
	if t.hostKeyDigest != other.hostKeyDigest {
		return false
	}
	if len(t.hostKeyWire) > 0 && len(other.hostKeyWire) > 0 {
		return subtle.ConstantTimeCompare(t.hostKeyWire, other.hostKeyWire) == 1
	}
	return true
}

func targetFromCompiledRoute(r *sshgateway.CompiledRoute) resolvedRouteTarget {
	if r == nil {
		return resolvedRouteTarget{}
	}
	var dig [32]byte
	if len(r.HostKeyWire) > 0 {
		dig = sha256.Sum256(r.HostKeyWire)
	}
	return resolvedRouteTarget{
		backend:       r.Backend,
		backendUser:   r.BackendUser,
		hostKeyWire:   r.HostKeyWire,
		hostKeyDigest: dig,
		hostKeyAlgos:  r.HostKeyAlgos,
		wakeTarget:    r.WakeTarget,
		forwarding:    r.Forwarding,
	}
}

func targetFromBinaryShard(sh *sshgateway.BinaryShard, ref sshgateway.BinaryRouteRef, username string) resolvedRouteTarget {
	if sh == nil {
		return resolvedRouteTarget{}
	}
	wire, dig, _ := binaryShardHostKeyWireForUser(sh, username)
	return resolvedRouteTarget{
		backend:           sh.Backend(ref),
		backendUser:       sh.BackendUser(ref),
		hostKeyWire:       wire,
		hostKeyDigest:     dig,
		hostKeyAlgos:      sh.HostKeyAlgorithms(ref),
		resolvedClusterIP: sh.ResolvedClusterIP(ref),
		expiresAtUnix:     sh.ExpiresAtUnix(ref),
		wakeTarget:        sh.WakeTarget(ref),
		forwarding:        sh.Forwarding(ref),
		binShard:          sh,
		binRef:            ref,
	}
}

// upstreamSessionOpener opens one upstream SSH channel ("session" or permitted
// "direct-tcpip") on behalf of a downstream channel. release must be called
// exactly once after the returned channel is no longer used.
type upstreamSessionOpener interface {
	openSession(target resolvedRouteTarget) (ssh.Channel, <-chan *ssh.Request, func(), error)
	openChannel(target resolvedRouteTarget, chanType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, func(), error)
}

// dedicatedUpstream is the default 1:1 downstream-to-upstream connection mode.
type dedicatedUpstream struct {
	conn ssh.Conn
}

func (d dedicatedUpstream) openSession(_ resolvedRouteTarget) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	ch, reqs, err := d.conn.OpenChannel(sshChannelSession, nil)
	return ch, reqs, func() {}, err
}

func (d dedicatedUpstream) openChannel(_ resolvedRouteTarget, chanType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	ch, reqs, err := d.conn.OpenChannel(chanType, extraData)
	return ch, reqs, func() {}, err
}

type upstreamKey struct {
	backend  string
	user     string
	hostKey  [32]byte
	identity [32]byte
}

type pooledUpstream struct {
	key      upstreamKey
	conn     ssh.Conn
	raw      net.Conn
	shardIdx uint64

	// Guarded by upstreamPool.mu.
	sessions      int
	dead          bool
	unlisted      bool
	evictWhenIdle bool
	idleTimer     *time.Timer
}

// upstreamPool holds shared authenticated upstream SSH connections. Upstream
// connections only ever carry gateway-initiated "session" channels; upstream
// initiated channels are rejected and hostkeys-00@openssh.com global requests
// are dropped exactly as in dedicated mode.
type upstreamPool struct {
	s   *Server
	cfg UpstreamMuxConfig

	mu     sync.Mutex
	conns  map[upstreamKey][]*pooledUpstream
	closed bool
}

func newUpstreamPool(s *Server, cfg UpstreamMuxConfig) *upstreamPool {
	return &upstreamPool{s: s, cfg: cfg.withDefaults(), conns: make(map[upstreamKey][]*pooledUpstream)}
}

// routeOpener delegates session channel opens to the pool using the freshly
// re-authorized route target rather than a captured stale route.
type routeOpener struct {
	pool *upstreamPool
}

func (r routeOpener) openSession(target resolvedRouteTarget) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	return r.openChannel(target, sshChannelSession, nil)
}

func (r routeOpener) openChannel(target resolvedRouteTarget, chanType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	if !target.valid() {
		return nil, nil, nil, errors.New("upstream route unavailable")
	}
	return r.pool.openChannel(target, chanType, extraData)
}

func (p *upstreamPool) keyFor(target resolvedRouteTarget) (upstreamKey, bool) {
	pubDigest, ok := p.s.store.IdentityPublicDigest()
	if !ok {
		return upstreamKey{}, false
	}
	return upstreamKey{
		backend:  target.backend,
		user:     target.backendUser,
		hostKey:  target.hostKeyDigest,
		identity: pubDigest,
	}, true
}

// Len returns the number of pooled upstream connections currently indexed in p.
func (p *upstreamPool) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	total := 0
	for _, list := range p.conns {
		total += len(list)
	}
	return total
}

func (p *upstreamPool) openSession(target resolvedRouteTarget) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	return p.openChannel(target, sshChannelSession, nil)
}

func (p *upstreamPool) openChannel(target resolvedRouteTarget, chanType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	key, ok := p.keyFor(target)
	if !ok {
		p.s.metrics.incUpstreamError(upstreamReasonIdentityMissing)
		return nil, nil, nil, errors.New("gateway identity key unavailable")
	}
	for attempt := 0; ; attempt++ {
		pu, reused, err := p.acquire(key, target)
		if err != nil {
			return nil, nil, nil, err
		}
		ch, reqs, err := pu.conn.OpenChannel(chanType, extraData)
		if err == nil {
			if chanType == sshChannelSession {
				if reused {
					p.s.metrics.upstreamOpenReused.Inc()
				} else {
					p.s.metrics.upstreamOpenDialed.Inc()
				}
			}
			var once sync.Once
			return ch, reqs, func() { once.Do(func() { p.release(pu) }) }, nil
		}
		p.release(pu)
		if _, isOpenErr := errors.AsType[*ssh.OpenChannelError](err); isOpenErr {
			// The backend refused this channel (e.g. sshd MaxSessions); the
			// connection itself is healthy, so surface the refusal.
			return nil, nil, nil, err
		}
		// Connection-level failure: evict the stale connection and retry on a
		// fresh one.
		p.evict(pu)
		if attempt >= upstreamMuxOpenRetriesOnClosed {
			return nil, nil, nil, err
		}
	}
}

// acquire reserves one session slot on a live pooled connection, dialing a new
// upstream connection when none has spare capacity.
func (p *upstreamPool) acquire(key upstreamKey, target resolvedRouteTarget) (*pooledUpstream, bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, errUpstreamPoolClosed
	}
	for _, pu := range p.conns[key] {
		if !pu.dead && !pu.evictWhenIdle && pu.sessions < p.cfg.MaxSessionsPerConn {
			pu.sessions++
			if pu.idleTimer != nil {
				pu.idleTimer.Stop()
				pu.idleTimer = nil
			}
			p.mu.Unlock()
			return pu, true, nil
		}
	}
	p.mu.Unlock()

	shardIdx := p.s.nextConnID.Add(1)
	attemptWake := p.s.cfg.AutoWakeURL != "" && target.wakeTarget != ""
	upConn, rawUpConn, upChans, upReqs, err := p.s.dialUpstreamOpt(target, shardIdx, attemptWake)
	if err != nil && p.s.shouldAttemptAutoWake(target, err) {
		if wakeErr := p.s.triggerAutoWake(target.wakeTarget); wakeErr != nil {
			p.s.metrics.incUpstreamError(upstreamReasonDialFailed)
			return nil, false, fmt.Errorf("auto-wake upstream %s (%s): %w", target.backend, target.wakeTarget, wakeErr)
		}
		upConn, rawUpConn, upChans, upReqs, err = p.s.dialUpstreamAfterWake(p.s.hardCtx, target, shardIdx)
	}
	if err != nil {
		return nil, false, err
	}
	pu := &pooledUpstream{key: key, conn: upConn, raw: rawUpConn, shardIdx: shardIdx, sessions: 1}

	p.mu.Lock()
	if p.closed {
		pu.dead = true
		p.mu.Unlock()
		p.closeConn(pu)
		return nil, false, errUpstreamPoolClosed
	}
	// If the identity rotated while dialing, tag this connection to close as
	// soon as its in-flight session finishes rather than keeping it pooled.
	if curPub, hasID := p.s.store.IdentityPublicDigest(); !hasID || curPub != key.identity {
		pu.unlisted = true
		pu.evictWhenIdle = true
	} else {
		p.conns[key] = append(p.conns[key], pu)
	}
	p.mu.Unlock()
	p.s.metrics.UpstreamPoolConnections.Inc()

	go func() {
		serveUpstreamControl(upChans, upReqs)
		p.evict(pu)
	}()
	return pu, false, nil
}

func (p *upstreamPool) release(pu *pooledUpstream) {
	p.mu.Lock()
	pu.sessions--
	if pu.sessions > 0 || pu.dead {
		p.mu.Unlock()
		return
	}
	if pu.evictWhenIdle || p.closed {
		pu.dead = true
		p.unlistLocked(pu)
		p.mu.Unlock()
		p.s.metrics.UpstreamPoolConnections.Dec()
		p.closeConn(pu)
		return
	}
	pu.idleTimer = time.AfterFunc(p.cfg.IdleTimeout, func() {
		p.mu.Lock()
		idle := !pu.dead && pu.sessions == 0
		p.mu.Unlock()
		if idle {
			p.evict(pu)
		}
	})
	p.mu.Unlock()
}

func (p *upstreamPool) unlistLocked(pu *pooledUpstream) {
	if pu.unlisted {
		return
	}
	pu.unlisted = true
	list := p.conns[pu.key]
	for i, c := range list {
		if c == pu {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(p.conns, pu.key)
	} else {
		p.conns[pu.key] = list
	}
}

// evict removes pu from the pool (idempotent) and closes its connection.
func (p *upstreamPool) evict(pu *pooledUpstream) {
	p.mu.Lock()
	if pu.dead {
		p.mu.Unlock()
		return
	}
	pu.dead = true
	if pu.idleTimer != nil {
		pu.idleTimer.Stop()
		pu.idleTimer = nil
	}
	p.unlistLocked(pu)
	p.mu.Unlock()
	p.s.metrics.UpstreamPoolConnections.Dec()
	p.closeConn(pu)
}

// EvictMatching unlists every pooled connection satisfying match, immediately
// closing idle connections and scheduling active connections to close once idle.
func (p *upstreamPool) EvictMatching(match func(upstreamKey) bool) int {
	if p == nil || match == nil {
		return 0
	}
	p.mu.Lock()
	var toClose []*pooledUpstream
	affected := 0
	for k, list := range p.conns {
		if !match(k) {
			continue
		}
		delete(p.conns, k)
		for _, pu := range list {
			if pu.dead {
				continue
			}
			pu.unlisted = true
			affected++
			if pu.sessions <= 0 {
				pu.dead = true
				if pu.idleTimer != nil {
					pu.idleTimer.Stop()
					pu.idleTimer = nil
				}
				toClose = append(toClose, pu)
			} else {
				pu.evictWhenIdle = true
			}
		}
	}
	p.mu.Unlock()

	for _, pu := range toClose {
		p.s.metrics.UpstreamPoolConnections.Dec()
		p.closeConn(pu)
	}
	return affected
}

// EvictByIdentity evicts pooled upstream connections whose identity key SHA-256
// does not match pubDigest (or all connections when hasIdentity is false).
func (p *upstreamPool) EvictByIdentity(pubDigest [32]byte, hasIdentity bool) int {
	return p.EvictMatching(func(k upstreamKey) bool {
		return !hasIdentity || k.identity != pubDigest
	})
}

// EvictStaleRoutes evicts pooled upstream connections whose (backend, user, hostKey)
// target is no longer referenced by snap.
func (p *upstreamPool) EvictStaleRoutes(snap *RouteSnapshot) int {
	if p == nil || p.Len() == 0 {
		return 0
	}
	return p.EvictMatching(func(k upstreamKey) bool {
		return !snapshotHasTarget(snap, k.backend, k.user, k.hostKey)
	})
}

func snapshotHasTarget(snap *RouteSnapshot, backend, user string, hostKey [32]byte) bool {
	if snap == nil {
		return false
	}
	if snap.IsBinary() {
		for _, sh := range snap.BinaryShards {
			if binaryShardContainsTarget(sh, backend, user, hostKey) {
				return true
			}
		}
		return false
	}
	for _, shardMap := range snap.ShardUsers {
		for _, r := range shardMap {
			if compiledRouteMatchesTarget(r, backend, user, hostKey) {
				return true
			}
		}
	}
	for _, r := range snap.CrossShardUsers {
		if compiledRouteMatchesTarget(r, backend, user, hostKey) {
			return true
		}
	}
	return false
}

func compiledRouteMatchesTarget(r *sshgateway.CompiledRoute, backend, user string, hostKey [32]byte) bool {
	if r == nil || r.Backend != backend || r.BackendUser != user {
		return false
	}
	return sha256.Sum256(r.HostKeyWire) == hostKey
}

func (p *upstreamPool) closeConn(pu *pooledUpstream) {
	p.s.conns.untrack(pu.shardIdx, pu.raw)
	_ = pu.conn.Close()
}

// closeAll closes every pooled upstream connection and rejects future acquires.
func (p *upstreamPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	var all []*pooledUpstream
	for _, list := range p.conns {
		all = append(all, list...)
	}
	p.mu.Unlock()
	for _, pu := range all {
		p.evict(pu)
	}
}

// serveUpstreamControl rejects all upstream-initiated channels, drops
// hostkeys-00@openssh.com and hostkeys-prove-00@openssh.com so backend host
// keys never leak to clients, answers keepalives, and rejects every other
// upstream global request. It returns once the upstream connection has closed
// both streams.
func serveUpstreamControl(upChans <-chan ssh.NewChannel, upReqs <-chan *ssh.Request) {
	serveUpstreamControlWithHandler(upChans, upReqs, nil)
}

// serveUpstreamControlWithHandler behaves identically to serveUpstreamControl
// except that when onChannel is non-nil it delegates upstream-initiated channel
// opens (such as forwarded-tcpip or auth-agent@openssh.com on dedicated
// connections with forwarding explicitly enabled) to onChannel.
func serveUpstreamControlWithHandler(
	upChans <-chan ssh.NewChannel,
	upReqs <-chan *ssh.Request,
	onChannel func(ssh.NewChannel),
) {
	for upChans != nil || upReqs != nil {
		select {
		case newCh, ok := <-upChans:
			if !ok {
				upChans = nil
				continue
			}
			if onChannel != nil {
				onChannel(newCh)
				continue
			}
			_ = newCh.Reject(ssh.Prohibited, "upstream-initiated channels are disabled")
		case req, ok := <-upReqs:
			if !ok {
				upReqs = nil
				continue
			}
			if req.WantReply {
				_ = req.Reply(req.Type == sshReqKeepalive, nil)
			}
		}
	}
}
