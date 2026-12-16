package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testExecHelloOutput = "ok:hello\n"

type failingAfterWriter struct {
	limit   int
	written int
}

func (w *failingAfterWriter) Write(p []byte) (int, error) {
	if w.written+len(p) > w.limit {
		return 0, io.ErrClosedPipe
	}
	w.written += len(p)
	return len(p), nil
}

func TestCopyAuditedCoalescedWriteErrorNoPoolAliasing(t *testing.T) {
	t.Parallel()

	mgr, err := NewAuditManager(AuditConfig{
		Enabled: true,
		Dir:     t.TempDir(),
		Format:  AuditFormatTypescript,
	})
	if err != nil {
		t.Fatalf("NewAuditManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	payload := bytes.Repeat([]byte("A"), 16*1024)
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			for iter := range 12 {
				rec, err := mgr.OpenSessionWithMeta(SessionMetadata{
					User:        testUserAlice,
					ClientIP:    "127.0.0.1",
					Backend:     "10.0.0.1:22",
					BackendUser: testBackendUser,
				}, nil)
				if err != nil {
					t.Errorf("NewSession: %v", err)
					return
				}
				dst := &failingAfterWriter{limit: (iter % 3) * 1024}
				err = copyAuditedCoalescedWithTouch(dst, bytes.NewReader(payload), rec, nil)
				_ = rec.Close()
				if !errors.Is(err, io.ErrClosedPipe) {
					t.Errorf("copyAuditedCoalescedWithTouch err = %v, want ErrClosedPipe", err)
					return
				}

				// Concurrently allocate and mutate pooled medium buffers to trigger
				// race detector if any buffer was double-returned on write error.
				bufPtr := mediumIOBufPool.Get().(*[]byte)
				b := (*bufPtr)[:mediumIOBufSize]
				for idx := range b {
					b[idx] = byte(iter)
				}
				returnMediumPoolSlice(b)
			}
		})
	}
	wg.Wait()
}

func TestAutoWakeSingleflightCoalescingAndTokenFileReload(t *testing.T) {
	t.Parallel()

	if ns, name, ok := parseWakeTargetFromBackend("10.96.1.25:22"); ok || ns != "" || name != "" {
		t.Fatalf("parseWakeTargetFromBackend(IPv4) = (%q, %q, %v), want empty/false", ns, name, ok)
	}
	if ns, name, ok := parseWakeTargetFromBackend("mybox.team-a.svc.cluster.local:22"); !ok || ns != "team-a" || name != "mybox" {
		t.Fatalf("parseWakeTargetFromBackend(FQDN) = (%q, %q, %v), want (team-a, mybox, true)", ns, name, ok)
	}

	tokPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokPath, []byte("token-v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile token-v1: %v", err)
	}

	var calls atomic.Int32
	var lastAuth atomic.Value
	releaseFirst := make(chan struct{})
	firstEntered := make(chan struct{})
	var enterOnce sync.Once

	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		lastAuth.Store(r.Header.Get("Authorization"))
		if n == 1 {
			enterOnce.Do(func() { close(firstEntered) })
			<-releaseFirst
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	srv := &Server{
		cfg: ServerConfig{
			AutoWakeURL:       wakeSrv.URL,
			AutoWakeTokenFile: tokPath,
			AutoWakeTimeout:   5 * time.Second,
		},
		hardCtx: context.Background(),
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	// Two concurrent callers targeting the same wakeTarget coalesce into 1 HTTP request;
	// cancelling caller 1 must not abort caller 2's shared request.
	ctx1, cancel1 := context.WithCancel(context.Background())
	errCh1 := make(chan error, 1)
	errCh2 := make(chan error, 1)
	go func() {
		errCh1 <- srv.triggerAutoWakeCtx(ctx1, testWakeTarget)
	}()
	<-firstEntered
	go func() {
		errCh2 <- srv.triggerAutoWakeCtx(context.Background(), testWakeTarget)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel1()
	if err1 := <-errCh1; err1 == nil {
		t.Fatal("cancelled waiter expected error, got nil")
	}
	close(releaseFirst)
	if err2 := <-errCh2; err2 != nil {
		t.Fatalf("surviving waiter triggerAutoWakeContext error = %v", err2)
	}
	if calls.Load() != 1 {
		t.Fatalf("singleflight HTTP calls = %d, want 1", calls.Load())
	}
	if lastAuth.Load() != "Bearer token-v1" {
		t.Fatalf("Authorization = %v, want Bearer token-v1", lastAuth.Load())
	}

	// Rotate token file on disk and verify next wake picks up token-v2 dynamically.
	if err := os.WriteFile(tokPath, []byte("token-v2\n"), 0o600); err != nil {
		t.Fatalf("WriteFile token-v2: %v", err)
	}
	if err := srv.triggerAutoWake("team-a/box2"); err != nil {
		t.Fatalf("triggerAutoWake after token rotation: %v", err)
	}
	if lastAuth.Load() != "Bearer token-v2" {
		t.Fatalf("Authorization after rotation = %v, want Bearer token-v2", lastAuth.Load())
	}

	// Verify network error UserMessage never leaks internal AutoWakeURL.
	awErr := &autoWakeError{Err: errors.New("Post \"http://devbox-wake.internal:8082/v1/wake/a/b\": connection refused")}
	if strings.Contains(awErr.UserMessage(), "devbox-wake.internal") {
		t.Fatalf("UserMessage leaked internal URL: %q", awErr.UserMessage())
	}
}

func TestAutoWakeServicesKeepaliveDuringWake(t *testing.T) {
	t.Parallel()

	backendAddr := reserveFreeAddr(t)
	var env autoWakeTestEnv
	var startOnce sync.Once
	wakeEntered := make(chan struct{})
	releaseWake := make(chan struct{})

	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startOnce.Do(func() {
			close(wakeEntered)
			<-releaseWake
			startMockBackendAt(t, backendAddr, env.identityKey.pub, env.backendHost.signer)
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	env = startAutoWakeTestProxy(t, backendAddr, wakeSrv.URL)
	cli := dialAutoWakeSSHClient(t, env)
	defer func() { _ = cli.Close() }()

	errCh := make(chan error, 1)
	var outBuf bytes.Buffer
	go func() {
		sess, err := cli.NewSession()
		if err != nil {
			errCh <- err
			return
		}
		defer func() { _ = sess.Close() }()
		sess.Stdout = &outBuf
		errCh <- sess.Run("hello")
	}()

	<-wakeEntered
	// While wake HTTP call is blocked, downstream OpenSSH keepalive@openssh.com must get an immediate reply.
	doneKeepalive := make(chan error, 1)
	go func() {
		_, _, kerr := cli.SendRequest("keepalive@openssh.com", true, nil)
		doneKeepalive <- kerr
	}()
	select {
	case kerr := <-doneKeepalive:
		if kerr != nil {
			t.Fatalf("SendRequest(keepalive@openssh.com) during wake failed: %v", kerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("keepalive@openssh.com timed out while auto-wake was in progress")
	}

	close(releaseWake)
	if err := <-errCh; err != nil {
		t.Fatalf("sess.Run after wake: %v", err)
	}
	if outBuf.String() != testExecHelloOutput {
		t.Fatalf("stdout = %q, want %q", outBuf.String(), testExecHelloOutput)
	}
}
