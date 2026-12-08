package proxy

import (
	"crypto/sha256"
	"errors"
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

// upstreamSessionOpener opens one upstream "session" channel on behalf of a
// downstream session channel. release must be called exactly once after the
// returned channel is no longer used.
type upstreamSessionOpener interface {
	openSession(route *sshgateway.CompiledRoute) (ssh.Channel, <-chan *ssh.Request, func(), error)
}

// dedicatedUpstream is the default 1:1 downstream-to-upstream connection mode.
type dedicatedUpstream struct {
	conn ssh.Conn
}

func (d dedicatedUpstream) openSession(_ *sshgateway.CompiledRoute) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	ch, reqs, err := d.conn.OpenChannel(sshChannelSession, nil)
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
	sessions  int
	dead      bool
	idleTimer *time.Timer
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
// re-authorized CompiledRoute rather than a captured stale route.
type routeOpener struct {
	pool *upstreamPool
}

func (r routeOpener) openSession(route *sshgateway.CompiledRoute) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	if route == nil {
		return nil, nil, nil, errors.New("upstream route unavailable")
	}
	return r.pool.openSession(route)
}

func (p *upstreamPool) keyFor(route *sshgateway.CompiledRoute) (upstreamKey, bool) {
	identity := p.s.store.Identity()
	if identity == nil {
		return upstreamKey{}, false
	}
	return upstreamKey{
		backend:  route.Backend,
		user:     route.BackendUser,
		hostKey:  sha256.Sum256(route.HostKeyWire),
		identity: sha256.Sum256(identity.PublicKey().Marshal()),
	}, true
}

func (p *upstreamPool) openSession(route *sshgateway.CompiledRoute) (ssh.Channel, <-chan *ssh.Request, func(), error) {
	key, ok := p.keyFor(route)
	if !ok {
		p.s.metrics.incUpstreamError(upstreamReasonIdentityMissing)
		return nil, nil, nil, errors.New("gateway identity key unavailable")
	}
	for attempt := 0; ; attempt++ {
		pu, reused, err := p.acquire(key, route)
		if err != nil {
			return nil, nil, nil, err
		}
		ch, reqs, err := pu.conn.OpenChannel(sshChannelSession, nil)
		if err == nil {
			if reused {
				p.s.metrics.upstreamOpenReused.Inc()
			} else {
				p.s.metrics.upstreamOpenDialed.Inc()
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
func (p *upstreamPool) acquire(key upstreamKey, route *sshgateway.CompiledRoute) (*pooledUpstream, bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, errUpstreamPoolClosed
	}
	for _, pu := range p.conns[key] {
		if !pu.dead && pu.sessions < p.cfg.MaxSessionsPerConn {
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
	upConn, rawUpConn, upChans, upReqs, err := p.s.dialUpstream(route, shardIdx)
	if err != nil {
		return nil, false, err
	}
	pu := &pooledUpstream{key: key, conn: upConn, raw: rawUpConn, shardIdx: shardIdx, sessions: 1}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.closeConn(pu)
		return nil, false, errUpstreamPoolClosed
	}
	p.conns[key] = append(p.conns[key], pu)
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
	defer p.mu.Unlock()
	pu.sessions--
	if pu.sessions > 0 || pu.dead || p.closed {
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
	p.mu.Unlock()
	p.s.metrics.UpstreamPoolConnections.Dec()
	p.closeConn(pu)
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

// serveUpstreamControl rejects all upstream-initiated channels (disabling
// remote forwarding, X11, and agent forwarding), drops hostkeys-00@openssh.com
// and hostkeys-prove-00@openssh.com so backend host keys never leak to clients,
// answers keepalives, and rejects every other upstream global request. It
// returns once the upstream connection has closed both streams.
func serveUpstreamControl(upChans <-chan ssh.NewChannel, upReqs <-chan *ssh.Request) {
	for upChans != nil || upReqs != nil {
		select {
		case newCh, ok := <-upChans:
			if !ok {
				upChans = nil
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
