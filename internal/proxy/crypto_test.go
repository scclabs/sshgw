package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

type wireKexInit struct {
	Cookie                  [16]byte
	KexAlgos                string
	ServerHostKeyAlgos      string
	CiphersClientServer     string
	CiphersServerClient     string
	MACsClientServer        string
	MACsServerClient        string
	CompressionClientServer string
	CompressionServerClient string
	LanguagesClientServer   string
	LanguagesServerClient   string
	FirstKexPacketFollows   bool
	Reserved                uint32
}

func readNextKexInitPacket(br *bufio.Reader) (wireKexInit, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return wireKexInit{}, fmt.Errorf("read SSH packet length: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 2 || pktLen > 64*1024 {
		return wireKexInit{}, fmt.Errorf("unexpected SSH packet length: %d", pktLen)
	}
	pkt := make([]byte, pktLen)
	if _, err := io.ReadFull(br, pkt); err != nil {
		return wireKexInit{}, fmt.Errorf("read SSH packet body: %w", err)
	}
	padLen := int(pkt[0])
	if 1+padLen >= int(pktLen) {
		return wireKexInit{}, fmt.Errorf("invalid SSH padding length %d for packet length %d", padLen, pktLen)
	}
	payload := pkt[1 : int(pktLen)-padLen]
	if payload[0] != 20 {
		return wireKexInit{}, fmt.Errorf("expected SSH_MSG_KEXINIT (20), got %d", payload[0])
	}
	var msg wireKexInit
	if err := ssh.Unmarshal(payload[1:], &msg); err != nil {
		return wireKexInit{}, fmt.Errorf("unmarshal SSH_MSG_KEXINIT: %w", err)
	}
	return msg, nil
}

func readServerKexInit(t *testing.T, addr string) wireKexInit {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	br := bufio.NewReader(conn)
	banner, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read server banner: %v", err)
	}
	if strings.TrimRight(banner, "\r\n") != proxySSHVersion {
		t.Fatalf("unexpected SSH banner: %q, want %q", banner, proxySSHVersion)
	}
	if _, err := conn.Write([]byte("SSH-2.0-probe\r\n")); err != nil {
		t.Fatalf("write client banner: %v", err)
	}
	msg, err := readNextKexInitPacket(br)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func filterKexMarkers(csv string) []string {
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, alg := range parts {
		switch alg {
		case "ext-info-c", "ext-info-s",
			"kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com":
			continue
		default:
			out = append(out, alg)
		}
	}
	return out
}

const testKeyAlgoDSA = "ssh-dss"

type dsaTestPubKey struct{}

func (dsaTestPubKey) Type() string { return testKeyAlgoDSA }

func (dsaTestPubKey) Marshal() []byte {
	return ssh.Marshal(struct {
		Type       string
		P, Q, G, Y []byte
	}{
		Type: testKeyAlgoDSA,
		P:    []byte{1},
		Q:    []byte{1},
		G:    []byte{1},
		Y:    []byte{1},
	})
}

func (dsaTestPubKey) Verify(_ []byte, _ *ssh.Signature) error {
	return errors.New("unsupported DSA verification")
}

type dsaTestSigner struct{}

func (dsaTestSigner) PublicKey() ssh.PublicKey { return dsaTestPubKey{} }

func (dsaTestSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	return &ssh.Signature{Format: testKeyAlgoDSA, Blob: []byte{0}}, nil
}

type rsaSHA1OnlySigner struct {
	pub    ssh.PublicKey
	signer ssh.AlgorithmSigner
}

func (s rsaSHA1OnlySigner) PublicKey() ssh.PublicKey { return s.pub }

func (s rsaSHA1OnlySigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.signer.SignWithAlgorithm(r, data, ssh.KeyAlgoRSA)
}

func mustRestrictedSigner(t *testing.T, s ssh.Signer, algos ...string) ssh.Signer {
	t.Helper()
	algSigner, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatalf("signer %T does not implement ssh.AlgorithmSigner", s)
	}
	restricted, err := ssh.NewSignerWithAlgorithms(algSigner, algos)
	if err != nil {
		t.Fatalf("NewSignerWithAlgorithms(%v): %v", algos, err)
	}
	return restricted
}

func startCustomBackend(
	t *testing.T,
	identityPub ssh.PublicKey,
	mutateCfg func(*ssh.ServerConfig),
	hostKeys ...ssh.Signer,
) string {
	t.Helper()
	ln, err := net.Listen("tcp", testListenAddr)
	if err != nil {
		t.Fatalf("listen custom backend: %v", err)
	}
	acceptDone := make(chan struct{})
	var connWG sync.WaitGroup

	go func() {
		defer close(acceptDone)
		for {
			raw, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			connWG.Go(func() {
				defer func() { _ = raw.Close() }()
				cfg := &ssh.ServerConfig{
					PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
						if meta.User() != testBackendUser || !slices.Equal(key.Marshal(), identityPub.Marshal()) {
							return nil, errors.New("backend auth denied")
						}
						return &ssh.Permissions{}, nil
					},
				}
				for _, hk := range hostKeys {
					cfg.AddHostKey(hk)
				}
				if mutateCfg != nil {
					mutateCfg(cfg)
				}
				sconn, chans, reqs, hsErr := ssh.NewServerConn(raw, cfg)
				if hsErr != nil {
					return
				}
				defer func() { _ = sconn.Close() }()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					_ = newCh.Reject(ssh.Prohibited, "unexpected channel")
				}
			})
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		connWG.Wait()
	})
	return ln.Addr().String()
}

func TestHardenedCryptoConfig_ServerAndClient(t *testing.T) {
	env := newTestEnv(t)
	// Add an RSA extra host key to verify restrictHostKeySigner drops SHA-1 ssh-rsa.
	rsaHost := genRSAKey(t)
	if err := os.WriteFile(filepath.Join(env.hostKeyDir, "ssh_host_rsa_key"), rsaHost.privPEM, 0o600); err != nil {
		t.Fatalf("write rsa host key: %v", err)
	}

	env.writeSingleShard(t, sshgateway.Plan{})
	srv := startTestProxy(t, env, nil)

	hkState := srv.Store().hostKeysState()
	if hkState == nil {
		t.Fatal("expected non-nil hostKeysState")
	}

	if hkState.baseCfg.ServerVersion != proxySSHVersion {
		t.Fatalf("ServerConfig.ServerVersion = %q, want %q", hkState.baseCfg.ServerVersion, proxySSHVersion)
	}
	if hkState.baseCfg.MaxAuthTries != defaultMaxAuthTries {
		t.Fatalf("ServerConfig.MaxAuthTries = %d, want %d", hkState.baseCfg.MaxAuthTries, defaultMaxAuthTries)
	}
	if !slices.Equal(hkState.baseCfg.KeyExchanges, hardenedKeyExchanges) {
		t.Fatalf("ServerConfig.KeyExchanges = %v, want %v", hkState.baseCfg.KeyExchanges, hardenedKeyExchanges)
	}
	if !slices.Equal(hkState.baseCfg.Ciphers, hardenedCiphers) {
		t.Fatalf("ServerConfig.Ciphers = %v, want %v", hkState.baseCfg.Ciphers, hardenedCiphers)
	}
	if !slices.Equal(hkState.baseCfg.MACs, hardenedMACs) {
		t.Fatalf("ServerConfig.MACs = %v, want %v", hkState.baseCfg.MACs, hardenedMACs)
	}
	if !slices.Equal(hkState.baseCfg.PublicKeyAuthAlgorithms, hardenedPublicKeyAuthAlgorithms) {
		t.Fatalf("ServerConfig.PublicKeyAuthAlgorithms = %v, want %v",
			hkState.baseCfg.PublicKeyAuthAlgorithms, hardenedPublicKeyAuthAlgorithms)
	}

	// Calling SetDefaults() on a copy (as ssh.NewServerConn does) must not re-add weak defaults.
	cfgCopy := hkState.baseCfg
	cfgCopy.SetDefaults()
	if !slices.Equal(cfgCopy.KeyExchanges, hardenedKeyExchanges) {
		t.Fatalf("after SetDefaults(), KeyExchanges = %v, want %v", cfgCopy.KeyExchanges, hardenedKeyExchanges)
	}
	if !slices.Equal(cfgCopy.Ciphers, hardenedCiphers) {
		t.Fatalf("after SetDefaults(), Ciphers = %v, want %v", cfgCopy.Ciphers, hardenedCiphers)
	}
	if !slices.Equal(cfgCopy.MACs, hardenedMACs) {
		t.Fatalf("after SetDefaults(), MACs = %v, want %v", cfgCopy.MACs, hardenedMACs)
	}

	// Verify ClientConfig helper applies hardened algorithms without weak defaults.
	clientCfg := &ssh.ClientConfig{}
	applyHardenedClientCrypto(clientCfg)
	if !slices.Equal(clientCfg.KeyExchanges, hardenedKeyExchanges) ||
		!slices.Equal(clientCfg.Ciphers, hardenedCiphers) ||
		!slices.Equal(clientCfg.MACs, hardenedMACs) {
		t.Fatalf("unexpected ClientConfig crypto: kex=%v ciphers=%v macs=%v",
			clientCfg.KeyExchanges, clientCfg.Ciphers, clientCfg.MACs)
	}

	// Inspect live server SSH_MSG_KEXINIT wire advertisement.
	kex := readServerKexInit(t, srv.Addr())
	if got := filterKexMarkers(kex.KexAlgos); !slices.Equal(got, hardenedKeyExchanges) {
		t.Fatalf("wire KexAlgos = %v, want %v", got, hardenedKeyExchanges)
	}
	for _, weakKex := range []string{ssh.InsecureKeyExchangeDH14SHA1, ssh.KeyExchangeECDHP256} {
		if strings.Contains(kex.KexAlgos, weakKex) {
			t.Fatalf("wire KexAlgos contains weak KEX %q: %s", weakKex, kex.KexAlgos)
		}
	}
	if got := strings.Split(kex.CiphersClientServer, ","); !slices.Equal(got, hardenedCiphers) {
		t.Fatalf("wire CiphersClientServer = %v, want %v", got, hardenedCiphers)
	}
	if got := strings.Split(kex.CiphersServerClient, ","); !slices.Equal(got, hardenedCiphers) {
		t.Fatalf("wire CiphersServerClient = %v, want %v", got, hardenedCiphers)
	}
	if got := strings.Split(kex.MACsClientServer, ","); !slices.Equal(got, hardenedMACs) {
		t.Fatalf("wire MACsClientServer = %v, want %v", got, hardenedMACs)
	}
	if got := strings.Split(kex.MACsServerClient, ","); !slices.Equal(got, hardenedMACs) {
		t.Fatalf("wire MACsServerClient = %v, want %v", got, hardenedMACs)
	}
	hostAlgos := strings.Split(kex.ServerHostKeyAlgos, ",")
	if slices.Contains(hostAlgos, ssh.KeyAlgoRSA) {
		t.Fatalf("wire ServerHostKeyAlgos must not advertise SHA-1 ssh-rsa: %v", hostAlgos)
	}
	if !slices.Contains(hostAlgos, ssh.KeyAlgoRSASHA512) || !slices.Contains(hostAlgos, ssh.KeyAlgoRSASHA256) {
		t.Fatalf("wire ServerHostKeyAlgos missing RSA SHA-2 algorithms: %v", hostAlgos)
	}
}

func TestProxyCryptoHardening_RejectsWeakAndAcceptsModern(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)

	clientEd := genEd25519Key(t)
	clientECDSA := genECDSAKey(t)
	clientRSA := genRSAKey(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{clientEd.wireB64, clientECDSA.wireB64, clientRSA.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	srv := startTestProxy(t, env, nil)

	dialCustom := func(cfg *ssh.ClientConfig) (*ssh.Client, error) {
		return ssh.Dial("tcp", srv.Addr(), cfg)
	}

	rejectedCases := []struct {
		name string
		cfg  *ssh.ClientConfig
	}{
		{
			name: "weak_kex_dh14_sha1",
			cfg: &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}},
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientEd.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "weak_kex_ecdh_nistp256",
			cfg: &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeECDHP256}},
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientEd.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "non_aead_cipher_aes128_ctr",
			cfg: &ssh.ClientConfig{
				Config:          ssh.Config{Ciphers: []string{ssh.CipherAES128CTR}},
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientEd.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "weak_mac_hmac_sha1_with_ctr",
			cfg: &ssh.ClientConfig{
				Config: ssh.Config{
					Ciphers: []string{ssh.CipherAES128CTR},
					MACs:    []string{ssh.HMACSHA1},
				},
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientEd.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "weak_pubkey_rsa_sha1_restricted",
			cfg: &ssh.ClientConfig{
				User: testUserAlice,
				Auth: []ssh.AuthMethod{ssh.PublicKeys(
					mustRestrictedSigner(t, clientRSA.signer, ssh.KeyAlgoRSA),
				)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "weak_pubkey_rsa_sha1_wire_forced",
			cfg: &ssh.ClientConfig{
				User: testUserAlice,
				Auth: []ssh.AuthMethod{ssh.PublicKeys(rsaSHA1OnlySigner{
					pub:    clientRSA.pub,
					signer: clientRSA.signer.(ssh.AlgorithmSigner),
				})},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "weak_pubkey_dsa_ssh_dss",
			cfg: &ssh.ClientConfig{
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(dsaTestSigner{})},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
	}

	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := dialCustom(tc.cfg)
			if err == nil {
				_ = c.Close()
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	acceptedCases := []struct {
		name string
		cfg  *ssh.ClientConfig
	}{
		{
			name: "mlkem768x25519_chacha20_ed25519",
			cfg: &ssh.ClientConfig{
				Config: ssh.Config{
					KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
					Ciphers:      []string{ssh.CipherChaCha20Poly1305},
					MACs:         []string{ssh.HMACSHA256ETM},
				},
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientEd.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "curve25519_aes256gcm_ecdsa_p256",
			cfg: &ssh.ClientConfig{
				Config: ssh.Config{
					KeyExchanges: []string{ssh.KeyExchangeCurve25519},
					Ciphers:      []string{ssh.CipherAES256GCM},
					MACs:         []string{ssh.HMACSHA512ETM},
				},
				User:            testUserAlice,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientECDSA.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "curve25519_aes128gcm_rsa_sha2_512",
			cfg: &ssh.ClientConfig{
				Config: ssh.Config{
					KeyExchanges: []string{ssh.KeyExchangeCurve25519},
					Ciphers:      []string{ssh.CipherAES128GCM},
					MACs:         []string{ssh.HMACSHA256ETM},
				},
				User: testUserAlice,
				Auth: []ssh.AuthMethod{ssh.PublicKeys(
					mustRestrictedSigner(t, clientRSA.signer, ssh.KeyAlgoRSASHA512),
				)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
		{
			name: "curve25519_libssh_chacha20_rsa_sha2_256",
			cfg: &ssh.ClientConfig{
				Config: ssh.Config{
					KeyExchanges: []string{keyExchangeCurve25519LibSSH},
					Ciphers:      []string{ssh.CipherChaCha20Poly1305},
					MACs:         []string{ssh.HMACSHA512ETM},
				},
				User: testUserAlice,
				Auth: []ssh.AuthMethod{ssh.PublicKeys(
					mustRestrictedSigner(t, clientRSA.signer, ssh.KeyAlgoRSASHA256),
				)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				Timeout:         3 * time.Second,
			},
		},
	}

	for _, tc := range acceptedCases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := dialCustom(tc.cfg)
			if err != nil {
				t.Fatalf("dial %s: %v", tc.name, err)
			}
			defer func() { _ = c.Close() }()
			sess, err := c.NewSession()
			if err != nil {
				t.Fatalf("NewSession %s: %v", tc.name, err)
			}
			out, err := sess.CombinedOutput("crypto-ok")
			if err != nil || string(out) != "ok:crypto-ok\n" {
				t.Fatalf("exec %s = (%q, %v), want ok:crypto-ok", tc.name, string(out), err)
			}
		})
	}
}

func TestProxyCryptoHardening_UpstreamClientConfigAndRejection(t *testing.T) {
	env := newTestEnv(t)
	aliceKey := genEd25519Key(t)
	backendHostEd := genEd25519Key(t)
	backendHostRSA := genRSAKey(t)

	// 1. Capture outgoing SSH_MSG_KEXINIT sent by dialUpstream to a mock TCP upstream.
	wireLn, err := net.Listen("tcp", testListenAddr)
	if err != nil {
		t.Fatalf("listen wire probe: %v", err)
	}
	type wireResult struct {
		kex wireKexInit
		err error
	}
	wireCh := make(chan wireResult, 1)
	wireDone := make(chan struct{})
	go func() {
		defer close(wireDone)
		conn, acceptErr := wireLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = conn.Write([]byte("SSH-2.0-mockbackend\r\n"))
		br := bufio.NewReader(conn)
		_, _ = br.ReadString('\n')
		kexMsg, kexErr := readNextKexInitPacket(br)
		wireCh <- wireResult{kex: kexMsg, err: kexErr}
	}()
	t.Cleanup(func() {
		_ = wireLn.Close()
		<-wireDone
	})

	// 2. Weak-algorithm mock SSH backends that dialUpstream must reject.
	weakDH14Addr := startCustomBackend(t, env.identity.pub, func(c *ssh.ServerConfig) {
		c.KeyExchanges = []string{ssh.InsecureKeyExchangeDH14SHA1}
	}, backendHostEd.signer)

	weakECDHAddr := startCustomBackend(t, env.identity.pub, func(c *ssh.ServerConfig) {
		c.KeyExchanges = []string{ssh.KeyExchangeECDHP256}
	}, backendHostEd.signer)

	weakCipherMACAddr := startCustomBackend(t, env.identity.pub, func(c *ssh.ServerConfig) {
		c.Ciphers = []string{ssh.CipherAES128CTR}
		c.MACs = []string{ssh.HMACSHA1}
	}, backendHostEd.signer)

	weakRSASHA1Host := mustRestrictedSigner(t, backendHostRSA.signer, ssh.KeyAlgoRSA)
	weakRSAHostAddr := startCustomBackend(t, env.identity.pub, nil, weakRSASHA1Host)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{"wire-rsa"},
				Backend:     wireLn.Addr().String(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHostRSA.pubLine,
			},
			{
				Usernames:   []string{"up-dh14"},
				Backend:     weakDH14Addr,
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHostEd.pubLine,
			},
			{
				Usernames:   []string{"up-nistp256"},
				Backend:     weakECDHAddr,
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHostEd.pubLine,
			},
			{
				Usernames:   []string{"up-ctr-sha1"},
				Backend:     weakCipherMACAddr,
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHostEd.pubLine,
			},
			{
				Usernames:   []string{"up-rsa-sha1"},
				Backend:     weakRSAHostAddr,
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHostRSA.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, nil)

	wireClient, dialErr := dialProxyClient(t, srv.Addr(), "wire-rsa", env.gwHostKey.pub,
		ssh.PublicKeys(aliceKey.signer))
	if dialErr == nil {
		defer func() { _ = wireClient.Close() }()
	}
	select {
	case res := <-wireCh:
		if res.err != nil {
			t.Fatalf("read upstream SSH_MSG_KEXINIT: %v", res.err)
		}
		kex := res.kex
		if got := filterKexMarkers(kex.KexAlgos); !slices.Equal(got, hardenedKeyExchanges) {
			t.Fatalf("upstream KexAlgos = %v, want %v", got, hardenedKeyExchanges)
		}
		if got := strings.Split(kex.CiphersClientServer, ","); !slices.Equal(got, hardenedCiphers) {
			t.Fatalf("upstream Ciphers = %v, want %v", got, hardenedCiphers)
		}
		if got := strings.Split(kex.MACsClientServer, ","); !slices.Equal(got, hardenedMACs) {
			t.Fatalf("upstream MACs = %v, want %v", got, hardenedMACs)
		}
		wantRSAHost := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		if got := strings.Split(kex.ServerHostKeyAlgos, ","); !slices.Equal(got, wantRSAHost) {
			t.Fatalf("upstream RSA ServerHostKeyAlgos = %v, want %v", got, wantRSAHost)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream SSH_MSG_KEXINIT")
	}

	for _, user := range []string{"up-dh14", "up-nistp256", "up-ctr-sha1", "up-rsa-sha1"} {
		t.Run(user, func(t *testing.T) {
			c, err := dialProxyClient(t, srv.Addr(), user, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			if _, sessErr := c.NewSession(); sessErr == nil {
				t.Fatalf("expected upstream connection %s to fail closed", user)
			}
		})
	}
}
