package proxy

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultMaxForwardsPerConn        = 32
	defaultMaxReverseForwardsPerConn = 16
	maxForwardsPerConnLimit          = 256
	maxReverseForwardsPerConnLimit   = 64

	sshChannelDirectTCPIP    = "direct-tcpip"
	sshChannelForwardedTCPIP = "forwarded-tcpip"
	sshChannelAuthAgent      = "auth-agent@openssh.com"
	sshReqTCPIPForward       = "tcpip-forward"
	sshReqCancelTCPIPForward = "cancel-tcpip-forward"
	sshSessionReqAuthAgent   = "auth-agent-req@openssh.com"

	loopbackIPv4 = "127.0.0.1"
	loopbackIPv6 = "::1"

	revokedReasonForwardingRevoked = "forwarding_revoked"
)

type directTCPIPPayload struct {
	Host     string
	Port     uint32
	OrigHost string
	OrigPort uint32
}

type tcpipForwardPayload struct {
	BindAddr string
	BindPort uint32
}

type forwardedTCPIPPayload struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

type reverseBindKey struct {
	addr string
	port uint32
}

type connForwardState struct {
	forwardSem   chan struct{}
	maxReverse   int
	agentEnabled atomic.Bool

	mu           sync.Mutex
	reverseSlots int
	reverseBinds map[reverseBindKey]string
}

func newConnForwardState(maxForwards, maxReverse int) *connForwardState {
	if maxForwards <= 0 {
		maxForwards = defaultMaxForwardsPerConn
	}
	if maxReverse <= 0 {
		maxReverse = defaultMaxReverseForwardsPerConn
	}
	return &connForwardState{
		forwardSem: make(chan struct{}, maxForwards),
		maxReverse: maxReverse,
	}
}

func (f *connForwardState) tryAcquireForwardSlot() bool {
	if f == nil || f.forwardSem == nil {
		return false
	}
	select {
	case f.forwardSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (f *connForwardState) releaseForwardSlot() {
	if f == nil || f.forwardSem == nil {
		return
	}
	<-f.forwardSem
}

func (f *connForwardState) reserveReverseSlot() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reverseSlots >= f.maxReverse {
		return false
	}
	f.reverseSlots++
	return true
}

func (f *connForwardState) rollbackReverseSlot() {
	f.mu.Lock()
	if f.reverseSlots > 0 {
		f.reverseSlots--
	}
	f.mu.Unlock()
}

func (f *connForwardState) commitReverseBind(k reverseBindKey, origBindAddr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reverseBinds == nil {
		f.reverseBinds = make(map[reverseBindKey]string, 4)
	}
	if _, dup := f.reverseBinds[k]; dup {
		if f.reverseSlots > 0 {
			f.reverseSlots--
		}
		return false
	}
	f.reverseBinds[k] = origBindAddr
	return true
}

func (f *connForwardState) removeReverseBind(k reverseBindKey) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.reverseBinds[k]; !ok {
		return false
	}
	delete(f.reverseBinds, k)
	if f.reverseSlots > 0 {
		f.reverseSlots--
	}
	return true
}

func (f *connForwardState) lookupReverseBind(destAddr string, destPort uint32) (string, bool) {
	normAddr, ok := normalizeLoopbackReverseBindAddr(destAddr)
	if !ok || destPort == 0 || destPort > 65535 {
		return "", false
	}
	f.mu.Lock()
	origAddr, exists := f.reverseBinds[reverseBindKey{addr: normAddr, port: destPort}]
	f.mu.Unlock()
	return origAddr, exists
}

// isLoopbackForwardHost reports whether a direct-tcpip destination host is
// strictly a loopback destination ("localhost" or a literal loopback IP without
// a zone identifier: 127.0.0.0/8 or ::1).
func isLoopbackForwardHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// normalizeLoopbackReverseBindAddr validates a tcpip-forward bind address,
// accepting only loopback binds ("", "localhost", "127.0.0.1", "::1") and
// rejecting wildcard or non-loopback addresses.
func normalizeLoopbackReverseBindAddr(addr string) (string, bool) {
	switch {
	case addr == "", strings.EqualFold(addr, "localhost"), addr == loopbackIPv4:
		return loopbackIPv4, true
	case addr == loopbackIPv6:
		return loopbackIPv6, true
	default:
		return "", false
	}
}

func (s *Server) effectiveForwarding(routeFwd sshgateway.ForwardingPolicy) sshgateway.ForwardingPolicy {
	return routeFwd.Intersect(s.cfg.Forwarding)
}

func (s *Server) handleDirectTCPIPChannel(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	newCh ssh.NewChannel,
	up upstreamSessionOpener,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
) {
	if !s.cfg.Forwarding.LocalLoopback {
		s.metrics.fwdLocalRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "local port forwarding is disabled")
		return
	}

	var req directTCPIPPayload
	if err := ssh.Unmarshal(newCh.ExtraData(), &req); err != nil || req.Port == 0 || req.Port > 65535 {
		s.metrics.fwdLocalRejected.Inc()
		_ = newCh.Reject(ssh.ConnectionFailed, "malformed direct-tcpip request")
		return
	}
	if !isLoopbackForwardHost(req.Host) {
		s.metrics.fwdLocalRejected.Inc()
		s.logger.Warn("Rejected non-loopback SSH local port forward",
			"user", downConn.User(),
			"clientIP", authCtx.clientIP.String(),
			"backend", authCtx.initialTarget.backend,
			"destHost", sanitizeAuditLogDetail(req.Host),
			"destPort", req.Port)
		_ = newCh.Reject(ssh.Prohibited, "only loopback destinations may be forwarded")
		return
	}

	username := downConn.User()
	curTarget, reason, evalErr := s.authorizeAuthAttemptTarget(username, authCtx.clientIP, authCtx.keyDigest, authCtx.keyWire)
	if evalErr != nil {
		s.metrics.fwdLocalRejected.Inc()
		s.rejectRevokedSessionChannel(authCtx, username, reason, evalErr, newCh, downConn, upConn)
		return
	}
	if upConn != nil && authCtx.initialTarget.valid() && !authCtx.initialTarget.matches(curTarget) {
		s.metrics.fwdLocalRejected.Inc()
		s.rejectRevokedSessionChannel(authCtx, username, revokedReasonTargetChanged, nil, newCh, downConn, upConn)
		return
	}
	if !s.effectiveForwarding(curTarget.forwarding).LocalLoopback {
		s.metrics.fwdLocalRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "local port forwarding is disabled for this route")
		return
	}

	if !fwdState.tryAcquireForwardSlot() {
		s.metrics.fwdLimitExceeded.Inc()
		_ = newCh.Reject(ssh.ResourceShortage, "maximum concurrent port forwards per connection exceeded")
		return
	}
	defer fwdState.releaseForwardSlot()

	upCh, upChReqs, release, err := up.openChannel(curTarget, sshChannelDirectTCPIP, newCh.ExtraData())
	if err != nil {
		s.metrics.fwdLocalRejected.Inc()
		if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); ok {
			_ = newCh.Reject(openErr.Reason, openErr.Message)
		} else {
			_ = newCh.Reject(ssh.ConnectionFailed, "failed to open upstream direct-tcpip channel")
		}
		return
	}
	defer release()

	downCh, downChReqs, err := newCh.Accept()
	if err != nil {
		_ = upCh.Close()
		return
	}
	if touch != nil {
		touch()
	}

	start := time.Now()
	s.metrics.ActiveForwards.Inc()
	defer s.metrics.ActiveForwards.Dec()
	s.metrics.fwdLocalAccepted.Inc()

	s.logger.Info("Opened SSH local port forward",
		"user", username,
		"clientIP", authCtx.clientIP.String(),
		"backend", curTarget.backend,
		"backendUser", curTarget.backendUser,
		"destHost", sanitizeAuditLogDetail(req.Host),
		"destPort", req.Port)

	bytesUp, bytesDown := bridgeRawChannel(downCh, downChReqs, upCh, upChReqs, touch)

	s.logger.Info("Closed SSH local port forward",
		"user", username,
		"clientIP", authCtx.clientIP.String(),
		"backend", curTarget.backend,
		"backendUser", curTarget.backendUser,
		"destHost", sanitizeAuditLogDetail(req.Host),
		"destPort", req.Port,
		"bytesUp", bytesUp,
		"bytesDown", bytesDown,
		"duration", time.Since(start).Round(time.Millisecond).String())
}

func rejectGlobalReq(req *ssh.Request) {
	if req.WantReply {
		_ = req.Reply(false, nil)
	}
}

func (s *Server) handleReverseForwardGlobalReq(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	req *ssh.Request,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
) {
	if upConn == nil || !s.cfg.Forwarding.RemoteLoopback {
		s.metrics.fwdRemoteRejected.Inc()
		rejectGlobalReq(req)
		return
	}

	var payload tcpipForwardPayload
	if err := ssh.Unmarshal(req.Payload, &payload); err != nil || payload.BindPort > 65535 {
		s.metrics.fwdRemoteRejected.Inc()
		rejectGlobalReq(req)
		return
	}
	normAddr, ok := normalizeLoopbackReverseBindAddr(payload.BindAddr)
	if !ok {
		s.metrics.fwdRemoteRejected.Inc()
		s.logger.Warn("Rejected non-loopback SSH reverse port forward",
			"user", downConn.User(),
			"clientIP", authCtx.clientIP.String(),
			"backend", authCtx.initialTarget.backend,
			"bindAddr", sanitizeAuditLogDetail(payload.BindAddr),
			"bindPort", payload.BindPort)
		rejectGlobalReq(req)
		return
	}

	if req.Type == sshReqCancelTCPIPForward {
		s.handleCancelReverseForwardGlobalReq(downConn, upConn, req, normAddr, payload.BindPort, touch, authCtx, fwdState)
		return
	}
	if payload.BindPort == 0 && !req.WantReply {
		s.metrics.fwdRemoteRejected.Inc()
		return
	}

	curTarget, allowed := s.authorizeReverseForwardTarget(downConn, upConn, authCtx)
	if !allowed {
		s.metrics.fwdRemoteRejected.Inc()
		rejectGlobalReq(req)
		return
	}
	s.startReverseForwardBind(downConn, upConn, req, payload, normAddr, curTarget, touch, authCtx, fwdState)
}

func (s *Server) authorizeReverseForwardTarget(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	authCtx sessionAuthContext,
) (resolvedRouteTarget, bool) {
	username := downConn.User()
	curTarget, reason, evalErr := s.authorizeAuthAttemptTarget(username, authCtx.clientIP, authCtx.keyDigest, authCtx.keyWire)
	if evalErr != nil || (authCtx.initialTarget.valid() && !authCtx.initialTarget.matches(curTarget)) {
		if evalErr == nil {
			reason = revokedReasonTargetChanged
		}
		s.logger.Info("Rejecting reverse port forward after authorization or route change",
			"user", username,
			"clientIP", authCtx.clientIP.String(),
			"backend", authCtx.initialTarget.backend,
			"reason", reason)
		_ = downConn.Close()
		_ = upConn.Close()
		return resolvedRouteTarget{}, false
	}
	if !s.effectiveForwarding(curTarget.forwarding).RemoteLoopback {
		return resolvedRouteTarget{}, false
	}
	return curTarget, true
}

func (s *Server) startReverseForwardBind(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	req *ssh.Request,
	payload tcpipForwardPayload,
	normAddr string,
	curTarget resolvedRouteTarget,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
) {
	if !fwdState.reserveReverseSlot() {
		s.metrics.fwdLimitExceeded.Inc()
		rejectGlobalReq(req)
		return
	}

	// Always send the normalized literal loopback address (127.0.0.1 or ::1)
	// upstream so even a backend sshd with GatewayPorts=yes cannot bind wildcard
	// when a client sends "" or "localhost", and ask upstream for a reply when
	// BindPort == 0 so we capture the allocated port.
	upstreamPayload := ssh.Marshal(tcpipForwardPayload{BindAddr: normAddr, BindPort: payload.BindPort})
	wantUpstreamReply := req.WantReply || payload.BindPort == 0
	accepted, replyPayload, err := upConn.SendRequest(sshReqTCPIPForward, wantUpstreamReply, upstreamPayload)
	if err != nil || (wantUpstreamReply && !accepted) {
		fwdState.rollbackReverseSlot()
		s.metrics.fwdRemoteRejected.Inc()
		rejectGlobalReq(req)
		return
	}

	boundPort, ok := resolveBoundReversePort(payload.BindPort, replyPayload)
	if !ok {
		fwdState.rollbackReverseSlot()
		s.metrics.fwdRemoteRejected.Inc()
		rejectGlobalReq(req)
		return
	}

	bindKey := reverseBindKey{addr: normAddr, port: boundPort}
	if !fwdState.commitReverseBind(bindKey, payload.BindAddr) {
		cancelPayload := ssh.Marshal(tcpipForwardPayload{BindAddr: normAddr, BindPort: boundPort})
		_, _, _ = upConn.SendRequest(sshReqCancelTCPIPForward, false, cancelPayload)
		s.metrics.fwdRemoteRejected.Inc()
		rejectGlobalReq(req)
		return
	}

	if touch != nil {
		touch()
	}
	s.logger.Info("Registered SSH reverse port forward",
		"user", downConn.User(),
		"clientIP", authCtx.clientIP.String(),
		"backend", curTarget.backend,
		"backendUser", curTarget.backendUser,
		"bindAddr", normAddr,
		"bindPort", boundPort)

	if req.WantReply {
		_ = req.Reply(true, replyPayload)
	}
}

func resolveBoundReversePort(requested uint32, replyPayload []byte) (uint32, bool) {
	if requested != 0 {
		return requested, true
	}
	var resp struct{ Port uint32 }
	if err := ssh.Unmarshal(replyPayload, &resp); err != nil || resp.Port == 0 || resp.Port > 65535 {
		return 0, false
	}
	return resp.Port, true
}

func (s *Server) handleCancelReverseForwardGlobalReq(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	req *ssh.Request,
	normAddr string,
	bindPort uint32,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
) {
	if bindPort == 0 {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	cancelPayload := ssh.Marshal(tcpipForwardPayload{BindAddr: normAddr, BindPort: bindPort})
	accepted, replyPayload, err := upConn.SendRequest(sshReqCancelTCPIPForward, req.WantReply, cancelPayload)
	ok := err == nil && (!req.WantReply || accepted)
	if ok {
		fwdState.removeReverseBind(reverseBindKey{addr: normAddr, port: bindPort})
		if touch != nil {
			touch()
		}
		s.logger.Info("Cancelled SSH reverse port forward",
			"user", downConn.User(),
			"clientIP", authCtx.clientIP.String(),
			"backend", authCtx.initialTarget.backend,
			"bindAddr", normAddr,
			"bindPort", bindPort)
	}
	if req.WantReply {
		_ = req.Reply(ok, replyPayload)
	}
}

func (s *Server) handleUpstreamForwardChannel(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	newCh ssh.NewChannel,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
	wg *sync.WaitGroup,
) {
	switch newCh.ChannelType() {
	case sshChannelForwardedTCPIP:
		s.acceptUpstreamForwardedTCPIP(downConn, upConn, newCh, touch, authCtx, fwdState, wg)
	case sshChannelAuthAgent:
		s.acceptUpstreamAuthAgent(downConn, upConn, newCh, touch, authCtx, fwdState, wg)
	default:
		_ = newCh.Reject(ssh.Prohibited, "upstream-initiated channels are disabled")
	}
}

func (s *Server) acceptUpstreamForwardedTCPIP(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	newCh ssh.NewChannel,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
	wg *sync.WaitGroup,
) {
	if !s.cfg.Forwarding.RemoteLoopback {
		s.metrics.fwdRemoteRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "reverse port forwarding is disabled")
		return
	}
	var payload forwardedTCPIPPayload
	if err := ssh.Unmarshal(newCh.ExtraData(), &payload); err != nil {
		s.metrics.fwdRemoteRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "unregistered reverse port forward target")
		return
	}
	origBindAddr, ok := fwdState.lookupReverseBind(payload.DestAddr, payload.DestPort)
	if !ok {
		s.metrics.fwdRemoteRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "unregistered reverse port forward target")
		return
	}

	username := downConn.User()
	curTarget, _, evalErr := s.authorizeAuthAttemptTarget(username, authCtx.clientIP, authCtx.keyDigest, authCtx.keyWire)
	if evalErr != nil || (authCtx.initialTarget.valid() && !authCtx.initialTarget.matches(curTarget)) ||
		!s.effectiveForwarding(curTarget.forwarding).RemoteLoopback {
		s.metrics.fwdRemoteRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "reverse port forwarding is no longer permitted")
		if evalErr != nil {
			_ = downConn.Close()
			if upConn != nil {
				_ = upConn.Close()
			}
		}
		return
	}

	if !fwdState.tryAcquireForwardSlot() {
		s.metrics.fwdLimitExceeded.Inc()
		_ = newCh.Reject(ssh.ResourceShortage, "maximum concurrent port forwards per connection exceeded")
		return
	}

	downPayload := ssh.Marshal(forwardedTCPIPPayload{
		DestAddr:   origBindAddr,
		DestPort:   payload.DestPort,
		OriginAddr: payload.OriginAddr,
		OriginPort: payload.OriginPort,
	})

	wg.Go(func() {
		defer fwdState.releaseForwardSlot()
		downCh, downReqs, err := downConn.OpenChannel(sshChannelForwardedTCPIP, downPayload)
		if err != nil {
			s.metrics.fwdRemoteRejected.Inc()
			if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); ok {
				_ = newCh.Reject(openErr.Reason, openErr.Message)
			} else {
				_ = newCh.Reject(ssh.ConnectionFailed, "failed to open downstream forwarded-tcpip channel")
			}
			return
		}
		upCh, upReqs, err := newCh.Accept()
		if err != nil {
			_ = downCh.Close()
			return
		}
		if touch != nil {
			touch()
		}

		start := time.Now()
		s.metrics.ActiveForwards.Inc()
		defer s.metrics.ActiveForwards.Dec()
		s.metrics.fwdRemoteAccepted.Inc()

		s.logger.Info("Opened SSH reverse port forward channel",
			"user", username,
			"clientIP", authCtx.clientIP.String(),
			"backend", curTarget.backend,
			"destPort", payload.DestPort)

		bytesUp, bytesDown := bridgeRawChannel(downCh, downReqs, upCh, upReqs, touch)

		s.logger.Info("Closed SSH reverse port forward channel",
			"user", username,
			"clientIP", authCtx.clientIP.String(),
			"backend", curTarget.backend,
			"destPort", payload.DestPort,
			"bytesUp", bytesUp,
			"bytesDown", bytesDown,
			"duration", time.Since(start).Round(time.Millisecond).String())
	})
}

func (s *Server) acceptUpstreamAuthAgent(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	newCh ssh.NewChannel,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
	wg *sync.WaitGroup,
) {
	if !s.cfg.Forwarding.Agent || !fwdState.agentEnabled.Load() || len(newCh.ExtraData()) != 0 {
		s.metrics.fwdAgentRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "agent forwarding is disabled")
		return
	}

	username := downConn.User()
	curTarget, _, evalErr := s.authorizeAuthAttemptTarget(username, authCtx.clientIP, authCtx.keyDigest, authCtx.keyWire)
	if evalErr != nil || (authCtx.initialTarget.valid() && !authCtx.initialTarget.matches(curTarget)) ||
		!s.effectiveForwarding(curTarget.forwarding).Agent {
		s.metrics.fwdAgentRejected.Inc()
		_ = newCh.Reject(ssh.Prohibited, "agent forwarding is no longer permitted")
		if evalErr != nil {
			_ = downConn.Close()
			if upConn != nil {
				_ = upConn.Close()
			}
		}
		return
	}

	if !fwdState.tryAcquireForwardSlot() {
		s.metrics.fwdLimitExceeded.Inc()
		_ = newCh.Reject(ssh.ResourceShortage, "maximum concurrent forwarded channels exceeded")
		return
	}

	wg.Go(func() {
		defer fwdState.releaseForwardSlot()
		downCh, downReqs, err := downConn.OpenChannel(sshChannelAuthAgent, nil)
		if err != nil {
			s.metrics.fwdAgentRejected.Inc()
			if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); ok {
				_ = newCh.Reject(openErr.Reason, openErr.Message)
			} else {
				_ = newCh.Reject(ssh.ConnectionFailed, "failed to open downstream agent channel")
			}
			return
		}
		upCh, upReqs, err := newCh.Accept()
		if err != nil {
			_ = downCh.Close()
			return
		}
		if touch != nil {
			touch()
		}

		s.metrics.ActiveForwards.Inc()
		defer s.metrics.ActiveForwards.Dec()
		s.metrics.fwdAgentAccepted.Inc()

		_, _ = bridgeRawChannel(downCh, downReqs, upCh, upReqs, touch)
	})
}

func bridgeRawChannel(
	downCh ssh.Channel,
	downReqs <-chan *ssh.Request,
	upCh ssh.Channel,
	upReqs <-chan *ssh.Request,
	touch func(),
) (bytesUp, bytesDown int64) {
	go ssh.DiscardRequests(downReqs)
	go ssh.DiscardRequests(upReqs)

	var wg sync.WaitGroup
	wg.Go(func() {
		bytesUp, _ = copyAdaptiveCountingWithTouch(upCh, downCh, mediumIOBufSize, touch)
		_ = upCh.CloseWrite()
	})
	bytesDown, _ = copyAdaptiveCountingWithTouch(downCh, upCh, mediumIOBufSize, touch)
	_ = downCh.CloseWrite()
	wg.Wait()
	_ = downCh.Close()
	_ = upCh.Close()
	return bytesUp, bytesDown
}

func copyAdaptiveCountingWithTouch(dst io.Writer, src io.Reader, initSize int, onData func()) (int64, error) {
	waitReadableIfSocket(src)
	ab := newAdaptiveIOBuf(initSize)
	defer ab.release()

	var total int64
	for {
		buf := ab.slice()
		n, readErr := src.Read(buf)
		if n > 0 {
			if err := writeAll(dst, buf[:n]); err != nil {
				return total, err
			}
			total += int64(n)
			if onData != nil {
				onData()
			}
			ab.observe(n)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return total, nil
			}
			return total, readErr
		}
	}
}
