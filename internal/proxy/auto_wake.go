package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

const (
	wakeHTTPClientGrace      = 10 * time.Second
	wakeMaxErrorBody         = 1024
	wakeMaxUserMessageLen    = 256
	wakeSessionAcceptTimeout = time.Second
	wakeReqCollectTimeout    = 250 * time.Millisecond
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
	StatusCode int
	Target     string
	Phase      string
	Message    string
	Err        error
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
	if msg := sanitizeTerminalMessage(e.Message); msg != "" {
		return msg
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("auto-wake failed (HTTP %d)", e.StatusCode)
	}
	if e.Err != nil {
		return sanitizeTerminalMessage(fmt.Sprintf("auto-wake request failed: %v", e.Err))
	}
	return "auto-wake failed"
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

func (s *Server) triggerAutoWake(wakeTarget string) error {
	return s.triggerAutoWakeCtx(s.hardCtx, wakeTarget)
}

func (s *Server) triggerAutoWakeCtx(parentCtx context.Context, wakeTarget string) error {
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.AutoWakeURL), "/")
	if baseURL == "" {
		return &autoWakeError{Target: wakeTarget, Message: "auto-wake url is not configured"}
	}
	ns, name, ok := strings.Cut(strings.TrimSpace(wakeTarget), "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return &autoWakeError{Target: wakeTarget, Message: fmt.Sprintf("invalid auto-wake target %q", wakeTarget)}
	}

	timeout := s.cfg.AutoWakeTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	endpoint := fmt.Sprintf("%s/wake/%s/%s?wait=true&timeout=%s",
		baseURL, url.PathEscape(ns), url.PathEscape(name), url.QueryEscape(timeout.String()))

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout+wakeHTTPClientGrace)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return &autoWakeError{Target: wakeTarget, Err: fmt.Errorf("build auto-wake request: %w", err)}
	}
	if tok := strings.TrimSpace(s.cfg.AutoWakeToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: timeout + wakeHTTPClientGrace}
	resp, err := client.Do(req)
	if err != nil {
		return &autoWakeError{Target: wakeTarget, Err: fmt.Errorf("call auto-wake endpoint: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, wakeMaxErrorBody))
		s.logger.Info("Woke stopped backend via auto-wake", "target", wakeTarget)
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
		conn, err := s.dialer.DialContext(ctx, "tcp", dialAddr)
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

func (s *Server) acceptInitialWakeSession(
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
) (*preAcceptedSession, bool) {
	timer := time.NewTimer(wakeSessionAcceptTimeout)
	defer timer.Stop()

	for {
		select {
		case req, ok := <-downReqs:
			if !ok {
				return nil, false
			}
			if req.WantReply {
				_ = req.Reply(req.Type == sshReqKeepalive, nil)
			}
		case newCh, ok := <-downChans:
			if !ok {
				return nil, false
			}
			if newCh.ChannelType() != sshChannelSession {
				_ = newCh.Reject(ssh.Prohibited, "only session channels are permitted")
				continue
			}
			if len(newCh.ExtraData()) != 0 {
				_ = newCh.Reject(ssh.Prohibited, "session channel extra data is not permitted")
				continue
			}
			downCh, downChReqs, err := newCh.Accept()
			if err != nil {
				return nil, false
			}
			sess := &preAcceptedSession{
				downCh:     downCh,
				downChReqs: downChReqs,
			}
			collectInitialSessionReqs(sess)
			return sess, true
		case <-timer.C:
			return nil, true
		}
	}
}

func collectInitialSessionReqs(sess *preAcceptedSession) {
	timer := time.NewTimer(wakeReqCollectTimeout)
	defer timer.Stop()

	for len(sess.bufferedReqs) < wakeMaxBufferedReqs {
		select {
		case req, ok := <-sess.downChReqs:
			if !ok {
				return
			}
			if !isAllowedDownstreamSessionReq(req.Type) {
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

func writeWakeStatusLine(ch ssh.Channel, hasPTY bool, msg string) {
	if ch == nil || msg == "" {
		return
	}
	eol := "\n"
	if hasPTY {
		eol = "\r\n"
	}
	_, _ = io.WriteString(ch.Stderr(), "[devbox] "+msg+eol)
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
	writeWakeStatusLine(sess.downCh, sess.hasPTY, userMsg)
	_, _ = sess.downCh.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 1}))
	_ = sess.downCh.CloseWrite()
	_ = sess.downCh.Close()
}

func (s *Server) handleAutoWakeSession(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	target resolvedRouteTarget,
	shardIdx uint64,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, *preAcceptedSession, error) {
	preSess, connAlive := s.acceptInitialWakeSession(downChans, downReqs)
	if !connAlive {
		return nil, nil, nil, nil, nil, errors.New("downstream connection closed before auto-wake")
	}

	showProgress := preSess != nil && (preSess.hasPTY || preSess.isShell)
	if showProgress {
		writeWakeStatusLine(preSess.downCh, preSess.hasPTY,
			fmt.Sprintf("Instance %s is stopped, waking up...", sanitizeTerminalMessage(target.wakeTarget)))
	}

	wakeCtx, cancelWake := context.WithCancel(s.hardCtx)
	defer cancelWake()
	go func() {
		_ = downConn.Wait()
		cancelWake()
	}()

	if wakeErr := s.triggerAutoWakeCtx(wakeCtx, target.wakeTarget); wakeErr != nil {
		s.metrics.incUpstreamError(upstreamReasonDialFailed)
		userMsg := "failed to wake instance"
		if awErr, ok := errors.AsType[*autoWakeError](wakeErr); ok {
			userMsg = awErr.UserMessage()
		}
		failPreAcceptedWakeSession(preSess, userMsg)
		return nil, nil, nil, nil, nil, fmt.Errorf("auto-wake upstream %s (%s): %w", target.backend, target.wakeTarget, wakeErr)
	}

	upConn, rawUpConn, upChans, upReqs, err := s.dialUpstreamAfterWake(wakeCtx, target, shardIdx)
	if err != nil {
		failPreAcceptedWakeSession(preSess, "instance woke up, but SSH connection failed; please retry")
		return nil, nil, nil, nil, nil, err
	}

	if showProgress {
		writeWakeStatusLine(preSess.downCh, preSess.hasPTY, "Instance is ready, connecting...")
	}
	return upConn, rawUpConn, upChans, upReqs, preSess, nil
}
