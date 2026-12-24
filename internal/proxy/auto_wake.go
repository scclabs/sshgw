package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	// DefaultAutoWakeMaxConcurrent bounds concurrent distinct in-flight auto-wake HTTP calls.
	DefaultAutoWakeMaxConcurrent = 64

	maxAutoWakeTimeout       = 300 * time.Second
	maxAutoWakeTokenBytes    = 4096
	wakeHTTPClientGrace      = 10 * time.Second
	wakeMaxErrorBody         = 1024
	wakeMaxUserMessageLen    = 256
	wakeSessionAcceptTimeout = time.Second
	wakeReqCollectTimeout    = 250 * time.Millisecond
	wakeStderrWriteTimeout   = 2 * time.Second
	wakeMaxBufferedReqs      = 32
)

var errUpstreamTCPDial = errors.New("dial upstream")

type wakeAPIErrorResponse struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	Ready     bool   `json:"ready"`
	Message   string `json:"message"`
}

type autoWakeError struct {
	StatusCode  int
	Target      string
	Phase       string
	Message     string
	FromJSONAPI bool
	Err         error
}

func (e *autoWakeError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	if e.Message != "" {
		return fmt.Sprintf("auto-wake returned status %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("auto-wake returned status %d", e.StatusCode)
}

func (e *autoWakeError) Unwrap() error {
	return e.Err
}

func (e *autoWakeError) UserMessage() string {
	if e.FromJSONAPI {
		if msg := sanitizeTerminalMessage(e.Message); msg != "" {
			return msg
		}
	}
	if e.StatusCode >= 400 && e.StatusCode < 500 {
		if msg := sanitizeTerminalMessage(e.Message); msg != "" && !strings.HasPrefix(msg, "<") {
			return msg
		}
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("auto-wake failed (HTTP %d)", e.StatusCode)
	}
	if e.Message != "" && e.Err == nil {
		if msg := sanitizeTerminalMessage(e.Message); msg != "" {
			return msg
		}
	}
	return "auto-wake request failed; please retry"
}

func sanitizeTerminalMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), wakeMaxUserMessageLen))
	lastSpace := false
	for _, r := range s {
		if b.Len() >= wakeMaxUserMessageLen {
			break
		}
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsControl(r) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = r == ' '
	}
	return strings.TrimSpace(b.String())
}

func isValidWakeDNSLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if c == '-' && i > 0 && i < len(s)-1 {
			continue
		}
		return false
	}
	return true
}

func readBearerTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxAutoWakeTokenBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxAutoWakeTokenBytes {
		return "", fmt.Errorf("token file exceeds %d bytes", maxAutoWakeTokenBytes)
	}
	if bytes.Contains(raw, []byte("-----BEGIN ")) && bytes.Contains(raw, []byte("PRIVATE KEY")) {
		return "", errors.New("token file must not contain a PEM private key")
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", errors.New("token file must contain a single-line Bearer token")
	}
	return trimmed, nil
}

type autoWakeInflightCall struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	err     error
}

type autoWakeFlightGroup struct {
	mu    sync.Mutex
	calls map[string]*autoWakeInflightCall
}

func (g *autoWakeFlightGroup) do(
	callerCtx, rootCtx context.Context,
	key string,
	fn func(context.Context) error,
) error {
	if callerCtx == nil {
		callerCtx = context.Background()
	}
	if err := callerCtx.Err(); err != nil {
		return err
	}
	if rootCtx == nil {
		rootCtx = context.Background()
	}

	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*autoWakeInflightCall)
	}
	call, shared := g.calls[key]
	if !shared {
		callCtx, cancel := context.WithCancel(rootCtx)
		call = &autoWakeInflightCall{
			done:    make(chan struct{}),
			cancel:  cancel,
			waiters: 1,
		}
		g.calls[key] = call
		g.mu.Unlock()

		go func() {
			defer cancel()
			call.err = fn(callCtx)
			g.mu.Lock()
			delete(g.calls, key)
			g.mu.Unlock()
			close(call.done)
		}()
	} else {
		call.waiters++
		g.mu.Unlock()
	}

	select {
	case <-call.done:
		return call.err
	case <-callerCtx.Done():
		g.mu.Lock()
		call.waiters--
		remaining := call.waiters
		g.mu.Unlock()
		if remaining <= 0 {
			call.cancel()
		}
		return callerCtx.Err()
	}
}

func (s *Server) resolveAutoWakeToken() string {
	if path := strings.TrimSpace(s.cfg.AutoWakeTokenFile); path != "" {
		if tok, err := readBearerTokenFile(path); err == nil {
			return tok
		}
	}
	return strings.TrimSpace(s.cfg.AutoWakeToken)
}

func (s *Server) getAutoWakeHTTPClient() *http.Client {
	if s.autoWakeClient != nil {
		return s.autoWakeClient
	}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("auto-wake HTTP redirects are not permitted")
		},
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         s.dialer.DialContext,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     30 * time.Second,
		},
	}
}

func (s *Server) triggerAutoWake(wakeTarget string) error {
	return s.triggerAutoWakeCtx(s.hardCtx, wakeTarget)
}

func (s *Server) triggerAutoWakeCtx(parentCtx context.Context, wakeTarget string) error {
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.AutoWakeURL), "/")
	if baseURL == "" {
		return &autoWakeError{Target: wakeTarget, Message: "auto-wake url is not configured"}
	}
	parsedBase, err := url.Parse(baseURL)
	if err != nil || (parsedBase.Scheme != schemeHTTP && parsedBase.Scheme != schemeHTTPS) ||
		parsedBase.Host == "" || parsedBase.User != nil || parsedBase.RawQuery != "" || parsedBase.Fragment != "" {
		return &autoWakeError{Target: wakeTarget, Message: "invalid auto-wake base url"}
	}

	ns, name, ok := strings.Cut(strings.TrimSpace(wakeTarget), "/")
	if !ok || !isValidWakeDNSLabel(ns) || !isValidWakeDNSLabel(name) {
		return &autoWakeError{Target: wakeTarget, Message: "invalid auto-wake target"}
	}

	canonicalTarget := ns + "/" + name
	rootCtx := s.hardCtx
	if rootCtx == nil {
		rootCtx = context.Background()
	}
	if parentCtx == nil {
		parentCtx = rootCtx
	}

	return s.autoWakeFlights.do(parentCtx, rootCtx, canonicalTarget, func(callCtx context.Context) error {
		return s.executeAutoWakeHTTP(callCtx, parsedBase, ns, name, canonicalTarget)
	})
}

func (s *Server) executeAutoWakeHTTP(
	parentCtx context.Context,
	parsedBase *url.URL,
	ns, name, wakeTarget string,
) error {
	if s.autoWakeSem != nil {
		select {
		case s.autoWakeSem <- struct{}{}:
			defer func() { <-s.autoWakeSem }()
		default:
			return &autoWakeError{
				StatusCode:  http.StatusTooManyRequests,
				Target:      wakeTarget,
				Message:     "too many concurrent auto-wake requests; please retry shortly",
				FromJSONAPI: true,
			}
		}
	}

	timeout := s.cfg.AutoWakeTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	} else if timeout > maxAutoWakeTimeout {
		timeout = maxAutoWakeTimeout
	}

	targetURL := parsedBase.JoinPath("wake", ns, name)
	q := url.Values{}
	q.Set("wait", "true")
	q.Set("timeout", timeout.String())
	targetURL.RawQuery = q.Encode()

	ctx, cancel := context.WithTimeout(parentCtx, timeout+wakeHTTPClientGrace)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL.String(), nil)
	if err != nil {
		return &autoWakeError{Target: wakeTarget, Err: fmt.Errorf("build auto-wake request: %w", err)}
	}
	if tok := s.resolveAutoWakeToken(); tok != "" && !strings.ContainsAny(tok, "\r\n") {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := s.getAutoWakeHTTPClient().Do(req)
	if err != nil {
		return &autoWakeError{Target: wakeTarget, Err: fmt.Errorf("call auto-wake endpoint: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, wakeMaxErrorBody))
		if s.logger != nil {
			s.logger.Info("Woke stopped backend via auto-wake", "target", wakeTarget)
		}
		return nil
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, wakeMaxErrorBody))
	wakeErr := &autoWakeError{
		StatusCode: resp.StatusCode,
		Target:     wakeTarget,
	}
	var parsed wakeAPIErrorResponse
	if json.Unmarshal(body, &parsed) == nil && strings.TrimSpace(parsed.Message) != "" {
		wakeErr.Phase = strings.TrimSpace(parsed.Phase)
		wakeErr.Message = strings.TrimSpace(parsed.Message)
		wakeErr.FromJSONAPI = true
	} else {
		wakeErr.Message = strings.TrimSpace(string(body))
	}
	return wakeErr
}

func (s *Server) dialUpstreamWithRetry(dialAddr string, maxWait time.Duration) (net.Conn, error) {
	return s.dialUpstreamWithRetryCtx(s.hardCtx, dialAddr, maxWait)
}

func (s *Server) dialUpstreamWithRetryCtx(parentCtx context.Context, dialAddr string, maxWait time.Duration) (net.Conn, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	deadline := time.Now().Add(maxWait)
	backoff := 200 * time.Millisecond
	var lastErr error
	for {
		attemptTimeout := min(2*time.Second, max(500*time.Millisecond, time.Until(deadline)))
		ctx, cancel := context.WithTimeout(parentCtx, attemptTimeout)
		conn, err := s.dialUpstreamTCP(ctx, dialAddr)
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if parentCtx.Err() != nil || !time.Now().Before(deadline) {
			return nil, lastErr
		}
		timer := time.NewTimer(min(backoff, time.Until(deadline)))
		select {
		case <-parentCtx.Done():
			timer.Stop()
			return nil, parentCtx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, time.Second)
	}
}

type bufferedSessionReq struct {
	req     *ssh.Request
	replied bool
}

type preAcceptedSession struct {
	downCh       ssh.Channel
	downChReqs   <-chan *ssh.Request
	bufferedReqs []bufferedSessionReq
	hasPTY       bool
	isShell      bool
}

func (s *Server) shouldAttemptAutoWake(target resolvedRouteTarget, dialErr error) bool {
	return s.cfg.AutoWakeURL != "" && target.wakeTarget != "" && errors.Is(dialErr, errUpstreamTCPDial)
}

func handleWakeDownstreamGlobalReq(req *ssh.Request, noMoreSessions *bool) {
	switch req.Type {
	case sshReqKeepalive:
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
	case sshReqNoMoreSessions:
		if len(req.Payload) != 0 {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return
		}
		if noMoreSessions != nil {
			*noMoreSessions = true
		}
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
	default:
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) acceptInitialWakeSession(
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	effFwd sshgateway.ForwardingPolicy,
) (*preAcceptedSession, ssh.NewChannel, bool, bool) {
	timer := time.NewTimer(wakeSessionAcceptTimeout)
	defer timer.Stop()

	noMoreSessions := false
	for {
		select {
		case req, ok := <-downReqs:
			if !ok {
				return nil, nil, noMoreSessions, false
			}
			handleWakeDownstreamGlobalReq(req, &noMoreSessions)
		case newCh, ok := <-downChans:
			if !ok {
				return nil, nil, noMoreSessions, false
			}
			switch newCh.ChannelType() {
			case sshChannelSession:
				if noMoreSessions {
					_ = newCh.Reject(ssh.Prohibited, "no more sessions permitted")
					continue
				}
				if len(newCh.ExtraData()) != 0 {
					_ = newCh.Reject(ssh.Prohibited, "session channel extra data is not permitted")
					continue
				}
				downCh, downChReqs, err := newCh.Accept()
				if err != nil {
					return nil, nil, noMoreSessions, false
				}
				sess := &preAcceptedSession{
					downCh:     downCh,
					downChReqs: downChReqs,
				}
				collectInitialSessionReqs(sess, effFwd.Agent)
				return sess, nil, noMoreSessions, true
			case sshChannelDirectTCPIP:
				if effFwd.LocalLoopback {
					return nil, newCh, noMoreSessions, true
				}
				s.metrics.fwdLocalRejected.Inc()
				_ = newCh.Reject(ssh.Prohibited, "local port forwarding is disabled")
			default:
				_ = newCh.Reject(ssh.Prohibited, "channel type is not permitted")
			}
		case <-timer.C:
			return nil, nil, noMoreSessions, true
		}
	}
}

func collectInitialSessionReqs(sess *preAcceptedSession, allowAgent bool) {
	timer := time.NewTimer(wakeReqCollectTimeout)
	defer timer.Stop()

	for len(sess.bufferedReqs) < wakeMaxBufferedReqs {
		select {
		case req, ok := <-sess.downChReqs:
			if !ok {
				return
			}
			if !isAllowedDownstreamSessionReqFor(req.Type, allowAgent, len(req.Payload)) {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			switch req.Type {
			case sshSessionReqPtyReq:
				sess.hasPTY = true
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				sess.bufferedReqs = append(sess.bufferedReqs, bufferedSessionReq{req: req, replied: true})
			case sshSessionReqEnv, sshSessionReqWinChg:
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				sess.bufferedReqs = append(sess.bufferedReqs, bufferedSessionReq{req: req, replied: true})
			case sshSessionReqShell:
				sess.isShell = true
				sess.bufferedReqs = append(sess.bufferedReqs, bufferedSessionReq{req: req, replied: false})
				return
			case sshSessionReqExec, sshSessionReqSubsys:
				sess.bufferedReqs = append(sess.bufferedReqs, bufferedSessionReq{req: req, replied: false})
				return
			default:
				sess.bufferedReqs = append(sess.bufferedReqs, bufferedSessionReq{req: req, replied: false})
			}
		case <-timer.C:
			return
		}
	}
}

func writeWakeStatusLine(ch ssh.Channel, hasPTY bool, msg string) bool {
	if ch == nil || msg == "" {
		return true
	}
	eol := "\n"
	if hasPTY {
		eol = "\r\n"
	}
	line := "[devbox] " + msg + eol
	done := make(chan struct{})
	timer := time.NewTimer(wakeStderrWriteTimeout)
	defer timer.Stop()

	var timedOut bool
	go func() {
		select {
		case <-done:
		case <-timer.C:
			// Close the channel if the peer stalled stderr flow control (window == 0).
			_ = ch.Close()
		}
	}()
	_, err := io.WriteString(ch.Stderr(), line)
	close(done)
	if err != nil {
		timedOut = true
	}
	return !timedOut
}

func failPreAcceptedWakeSession(sess *preAcceptedSession, userMsg string) {
	if sess == nil || sess.downCh == nil {
		return
	}
	for _, br := range sess.bufferedReqs {
		if !br.replied && br.req.WantReply {
			_ = br.req.Reply(true, nil)
		}
	}
	if writeWakeStatusLine(sess.downCh, sess.hasPTY, userMsg) {
		_, _ = sess.downCh.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 1}))
		_ = sess.downCh.CloseWrite()
	}
	_ = sess.downCh.Close()
}

type autoWakeDialResult struct {
	upConn    ssh.Conn
	rawUpConn net.Conn
	upChans   <-chan ssh.NewChannel
	upReqs    <-chan *ssh.Request
	wakeErr   error
	dialErr   error
}

func (s *Server) handleAutoWakeSession(
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	target resolvedRouteTarget,
	shardIdx uint64,
	effFwd sshgateway.ForwardingPolicy,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, *preAcceptedSession, ssh.NewChannel, bool, error) {
	preSess, initialDirectCh, noMoreSessions, connAlive := s.acceptInitialWakeSession(downChans, downReqs, effFwd)
	if !connAlive {
		return nil, nil, nil, nil, nil, nil, false, errors.New("downstream connection closed before auto-wake")
	}

	showProgress := preSess != nil && (preSess.hasPTY || preSess.isShell)
	if showProgress {
		if !writeWakeStatusLine(preSess.downCh, preSess.hasPTY,
			fmt.Sprintf("Instance %s is stopped, waking up...", sanitizeTerminalMessage(target.wakeTarget))) {
			return nil, nil, nil, nil, nil, nil, false, errors.New("downstream stderr stalled before auto-wake")
		}
	}

	wakeCtx, cancelWake := context.WithCancel(s.hardCtx)
	defer cancelWake()

	resCh := make(chan autoWakeDialResult, 1)
	go func() {
		if wakeErr := s.triggerAutoWakeCtx(wakeCtx, target.wakeTarget); wakeErr != nil {
			resCh <- autoWakeDialResult{wakeErr: wakeErr}
			return
		}
		upConn, rawUpConn, upChans, upReqs, dialErr := s.dialUpstreamAfterWake(wakeCtx, target, shardIdx)
		resCh <- autoWakeDialResult{
			upConn:    upConn,
			rawUpConn: rawUpConn,
			upChans:   upChans,
			upReqs:    upReqs,
			dialErr:   dialErr,
		}
	}()

	var res autoWakeDialResult
	for {
		select {
		case res = <-resCh:
			goto finished
		case req, ok := <-downReqs:
			if !ok {
				cancelWake()
				r := <-resCh
				if r.upConn != nil {
					s.conns.untrack(shardIdx, r.rawUpConn)
					_ = r.upConn.Close()
				}
				return nil, nil, nil, nil, nil, nil, false, errors.New("downstream connection closed during auto-wake")
			}
			handleWakeDownstreamGlobalReq(req, &noMoreSessions)
		}
	}

finished:
	if res.wakeErr != nil {
		s.metrics.incUpstreamError(upstreamReasonDialFailed)
		userMsg := "failed to wake instance"
		if awErr, ok := errors.AsType[*autoWakeError](res.wakeErr); ok {
			userMsg = awErr.UserMessage()
		}
		failPreAcceptedWakeSession(preSess, userMsg)
		if initialDirectCh != nil {
			_ = initialDirectCh.Reject(ssh.ConnectionFailed, userMsg)
		}
		return nil, nil, nil, nil, nil, nil, false, fmt.Errorf("auto-wake upstream %s (%s): %w", target.backend, target.wakeTarget, res.wakeErr)
	}
	if res.dialErr != nil {
		failPreAcceptedWakeSession(preSess, "instance woke up, but SSH connection failed; please retry")
		if initialDirectCh != nil {
			_ = initialDirectCh.Reject(ssh.ConnectionFailed, "instance woke up, but SSH connection failed")
		}
		return nil, nil, nil, nil, nil, nil, false, res.dialErr
	}

	if showProgress {
		if !writeWakeStatusLine(preSess.downCh, preSess.hasPTY, "Instance is ready, connecting...") {
			s.conns.untrack(shardIdx, res.rawUpConn)
			_ = res.upConn.Close()
			return nil, nil, nil, nil, nil, nil, false, errors.New("downstream stderr stalled after auto-wake")
		}
	}
	return res.upConn, res.rawUpConn, res.upChans, res.upReqs, preSess, initialDirectCh, noMoreSessions, nil
}
