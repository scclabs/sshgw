package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
	"strings"

	"golang.org/x/crypto/ssh"
)

func (s *Server) dialUpstreamWithWake(
	target resolvedRouteTarget,
	shardIdx uint64,
	user string,
	suppressAutoWakeDialMetric bool,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	upConn, rawUpConn, upChans, upReqs, err := s.dialUpstreamOpt(target, shardIdx, suppressAutoWakeDialMetric && s.wakeEndpoint == "")
	if err == nil || s.wakeEndpoint == "" ||
		errors.Is(err, errUpstreamHostKeyMismatch) ||
		errors.Is(err, errUpstreamIPForbidden) {
		return upConn, rawUpConn, upChans, upReqs, err
	}
	if wakeErr := s.triggerPostAuthWake(target.backend); wakeErr != nil {
		s.logger.Warn("Post-auth wake request failed",
			"user", user, "backend", target.backend, "error", wakeErr)
		return nil, nil, nil, nil, err
	}
	return s.dialUpstreamOpt(target, shardIdx, suppressAutoWakeDialMetric)
}

// parseWakeTargetFromBackend extracts (namespace, name) from a Kubernetes Service
// backend address such as "mybox.team-a.svc.cluster.local:2222" or "mybox.team-a.svc:22".
func parseWakeTargetFromBackend(backend string) (namespace, name string, ok bool) {
	host := strings.TrimSpace(backend)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimRight(host, ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return "", "", false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return "", "", false
	}
	name = strings.TrimSpace(parts[0])
	namespace = strings.TrimSpace(parts[1])
	if !isValidWakeDNSLabel(name) || !isValidWakeDNSLabel(namespace) {
		return "", "", false
	}
	return namespace, name, true
}

// triggerPostAuthWake invokes the configured WakeServer strictly after full SSH
// signature authentication and route authorization have succeeded. Concurrency is
// bounded by a dedicated wakeSem independent of connSem.
func (s *Server) triggerPostAuthWake(backend string) error {
	if s.wakeEndpoint == "" || s.wakeClient == nil || s.wakeSem == nil {
		return errors.New("auto-wake is not configured")
	}
	ns, name, ok := parseWakeTargetFromBackend(backend)
	if !ok {
		return fmt.Errorf("cannot derive namespace/name from backend %q", backend)
	}

	select {
	case s.wakeSem <- struct{}{}:
		defer func() { <-s.wakeSem }()
	default:
		return errors.New("wake concurrency limit reached")
	}

	ctx := s.hardCtx
	if ctx == nil {
		ctx = context.Background()
	}
	wakeURL := fmt.Sprintf("%s/wake/%s/%s?wait=true",
		s.wakeEndpoint,
		neturl.PathEscape(ns),
		neturl.PathEscape(name),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wakeURL, nil)
	if err != nil {
		return fmt.Errorf("build wake request: %w", err)
	}
	if s.wakeAuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.wakeAuthToken)
	}

	resp, err := s.wakeClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute wake request: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("wake server returned HTTP %d", resp.StatusCode)
	}
	return nil
}
