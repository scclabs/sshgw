package proxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

type fuzzMemConn struct {
	mu     sync.Mutex
	r      bytes.Reader
	peer   net.Addr
	local  net.Addr
	closed bool
}

func newFuzzMemConn(data []byte, peer net.Addr) *fuzzMemConn {
	return &fuzzMemConn{
		r:     *bytes.NewReader(data),
		peer:  peer,
		local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222},
	}
}

func (c *fuzzMemConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.r.Read(p)
}

func (c *fuzzMemConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (c *fuzzMemConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *fuzzMemConn) LocalAddr() net.Addr              { return c.local }
func (c *fuzzMemConn) RemoteAddr() net.Addr             { return c.peer }
func (c *fuzzMemConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzMemConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzMemConn) SetWriteDeadline(time.Time) error { return nil }

func (c *fuzzMemConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func FuzzProxyProtocol(f *testing.F) {
	f.Add([]byte("PROXY TCP4 203.0.113.10 10.0.0.1 40001 2222\r\nSSH-2.0-test\r\n"))
	f.Add([]byte("PROXY TCP6 2001:db8::1 2001:db8::2 40001 2222\r\n"))
	f.Add([]byte("PROXY UNKNOWN\r\n"))
	f.Add(buildProxyV2HeaderIPv4([4]byte{198, 51, 100, 7}, 55555))
	f.Add([]byte("\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a\x21\x11\x00\x0c\x7f\x00\x00\x01\x7f\x00\x00\x01\x10\x00\x00\x16"))
	f.Add([]byte("\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a\x20\x00\x00\x00"))
	f.Add([]byte("GARBAGE\r\n"))
	f.Add([]byte{})

	compiled := compileProxyProtocol(ProxyProtocolConfig{
		Enabled:           true,
		AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
		ReadHeaderTimeout: 50 * time.Millisecond,
	})
	peer := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}
		mc := newFuzzMemConn(data, peer)
		unwrapped, err := unwrapProxyProtocolCompiled(mc, compiled)
		if err != nil {
			_ = mc.Close()
			return
		}
		if unwrapped == nil {
			t.Fatal("unwrapProxyProtocolCompiled returned nil conn without error")
		}
		ip, ok := extractRemoteAddrIP(unwrapped.RemoteAddr())
		if !ok || !ip.IsValid() {
			t.Fatalf("unwrapped RemoteAddr invalid: %v", unwrapped.RemoteAddr())
		}
		_, _ = io.ReadAll(io.LimitReader(unwrapped, 64*1024))
		_ = unwrapped.Close()
	})
}

func FuzzSSHHandshakeStateMachine(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte("SSH-2.0-fuzzer\r\n\x00\x00\x00\x14\x05\x14"))
	f.Add([]byte("SSH-1.5-legacy\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add(binary.BigEndian.AppendUint32([]byte("SSH-2.0-test\r\n"), 0x7fffffff))
	f.Add([]byte{})

	dir := f.TempDir()
	cfgDir := filepath.Join(dir, "config")
	hkDir := filepath.Join(dir, "hostkeys")
	idDir := filepath.Join(dir, "identity")
	for _, d := range []string{cfgDir, hkDir, idDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			f.Fatal(err)
		}
	}
	gwPEM, _, err := sshgateway.GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	idPEM, _, err := sshgateway.GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	_, userPubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	_, backendPubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hkDir, "ssh_host_ed25519_key"), gwPEM, 0o600); err != nil {
		f.Fatal(err)
	}
	idPath := filepath.Join(idDir, "id_ed25519")
	if err := os.WriteFile(idPath, idPEM, 0o600); err != nil {
		f.Fatal(err)
	}
	wireB64 := strings.Fields(userPubLine)[1]
	shardBytes, err := sshgateway.MarshalBinaryShard(0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     "127.0.0.1:2222",
		BackendUser: testBackendUserApp,
		WireKeysB64: []string{wireB64},
		HostKeyLine: backendPubLine,
	}})
	if err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, sshgateway.RouteShardFileName(0)), shardBytes, 0o600); err != nil {
		f.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		ConfigDir:             cfgDir,
		HostKeyDir:            hkDir,
		IdentityKeyPath:       idPath,
		LoginGraceTime:        100 * time.Millisecond,
		UpstreamDialTimeout:   100 * time.Millisecond,
		ShutdownDrainTimeout:  100 * time.Millisecond,
		MaxConnections:        64,
		MaxUnauthConnections:  64,
		MaxUnauthPerIP:        32,
		AllowLoopbackUpstream: true,
		Logger:                quietLogger(),
	})
	if err != nil {
		f.Fatal(err)
	}
	srv.Store().LoadAll()
	if ready, reason := srv.Ready(); !ready {
		f.Fatalf("fuzz server not ready: %s", reason)
	}
	f.Cleanup(func() {
		srv.wheel.Stop()
		srv.Store().Close()
	})

	peer := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 50000}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}
		select {
		case srv.connSem <- struct{}{}:
		default:
			t.Fatal("connSem saturated")
		}
		defer func() { <-srv.connSem }()

		select {
		case srv.unauthSem <- struct{}{}:
		default:
			t.Fatal("unauthSem saturated")
		}

		mc := newFuzzMemConn(data, peer)
		shardIdx := srv.nextConnID.Add(1)
		srv.handleConn(mc, shardIdx)
		if !mc.isClosed() {
			t.Fatal("handleConn left fuzz connection open")
		}
		if srv.unauthPerIP.Len() != 0 {
			t.Fatalf("unauthPerIP leaked bucket: len=%d", srv.unauthPerIP.Len())
		}
	})
}
