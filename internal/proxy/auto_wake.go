package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	wakeHTTPClientGrace = 10 * time.Second
	wakeMaxErrorBody    = 512
)

func (s *Server) triggerAutoWake(wakeTarget string) error {
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.AutoWakeURL), "/")
	if baseURL == "" {
		return fmt.Errorf("auto-wake url is not configured")
	}
	ns, name, ok := strings.Cut(strings.TrimSpace(wakeTarget), "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("invalid auto-wake target %q", wakeTarget)
	}

	timeout := s.cfg.AutoWakeTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	endpoint := fmt.Sprintf("%s/wake/%s/%s?wait=true&timeout=%s",
		baseURL, url.PathEscape(ns), url.PathEscape(name), url.QueryEscape(timeout.String()))

	ctx, cancel := context.WithTimeout(s.hardCtx, timeout+wakeHTTPClientGrace)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build auto-wake request: %w", err)
	}
	if tok := strings.TrimSpace(s.cfg.AutoWakeToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: timeout + wakeHTTPClientGrace}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("call auto-wake endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, wakeMaxErrorBody))
		s.logger.Info("Woke stopped backend via auto-wake", "target", wakeTarget)
		return nil
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, wakeMaxErrorBody))
	msg := strings.TrimSpace(string(body))
	if msg != "" {
		return fmt.Errorf("auto-wake returned status %d: %s", resp.StatusCode, msg)
	}
	return fmt.Errorf("auto-wake returned status %d", resp.StatusCode)
}

func (s *Server) dialUpstreamWithRetry(dialAddr string, maxWait time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(maxWait)
	backoff := 200 * time.Millisecond
	var lastErr error
	for {
		attemptTimeout := min(2*time.Second, max(500*time.Millisecond, time.Until(deadline)))
		ctx, cancel := context.WithTimeout(s.hardCtx, attemptTimeout)
		conn, err := s.dialer.DialContext(ctx, "tcp", dialAddr)
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if s.hardCtx.Err() != nil || !time.Now().Before(deadline) {
			return nil, lastErr
		}
		timer := time.NewTimer(min(backoff, time.Until(deadline)))
		select {
		case <-s.hardCtx.Done():
			timer.Stop()
			return nil, s.hardCtx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, time.Second)
	}
}
