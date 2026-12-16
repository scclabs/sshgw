/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	snapshotServiceHostEnv = "SSHGW_SNAPSHOT_SERVICE_HOST"
	defaultSnapshotSvcName = "sshgw-controller-manager-snapshot"

	snapshotSigningPrivKeyDataKey = "ed25519-private-key"
	snapshotSigningPubKeyDataKey  = "ed25519-public-key"
	snapshotSigningEpochDataKey   = "epoch"
)

type publishedGatewaySnapshot struct {
	manifest       *sshgateway.SnapshotManifest
	manifestJSON   []byte
	shards         map[int][]byte
	shardDigests   map[int]string
	partitionIndex int
	partitionCount int
}

// SnapshotTokenReviewer validates a presented Bearer token for /v1/gateways/* requests.
type SnapshotTokenReviewer func(ctx context.Context, token string) (bool, error)

// SnapshotServerOptions configures SnapshotServer persistence, TLS, and authentication.
type SnapshotServerOptions struct {
	BindAddr      string
	PrivateKey    ed25519.PrivateKey
	Epoch         uint64
	Client        client.Client
	APIReader     client.Reader
	Namespace     string
	AuthToken     string
	AuthTokenFile string
	TokenReviewer SnapshotTokenReviewer
	TLSCertFile   string
	TLSKeyFile    string
}

// SnapshotServer serves Ed25519-signed Hyperscale SnapshotManifest catalogs
// and compressed SSHGWBIN v1 shards over HTTP(S) so data-plane proxy pods can
// pull large routing tables without direct Kubernetes API access.
type SnapshotServer struct {
	bindAddr      string
	client        client.Client
	apiReader     client.Reader
	namespace     string
	authTokenHash [32]byte
	authTokenFile string
	hasAuthToken  bool
	tokenReviewer SnapshotTokenReviewer
	tlsCertFile   string
	tlsKeyFile    string

	keyMu     sync.Mutex
	keyLoaded bool
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	pubB64    string
	epoch     uint64

	mu       sync.RWMutex
	revs     map[string]uint64
	gateways map[string]*publishedGatewaySnapshot
}

// NewSnapshotServer constructs a SnapshotServer bound to bindAddr. When priv
// is nil, an ephemeral Ed25519 signing keypair is generated for this process.
func NewSnapshotServer(bindAddr string, priv ed25519.PrivateKey) (*SnapshotServer, error) {
	return NewSnapshotServerWithOptions(SnapshotServerOptions{
		BindAddr:   bindAddr,
		PrivateKey: priv,
	})
}

// NewSnapshotServerWithOptions constructs a SnapshotServer with optional Secret
// persistence, TLS serving, and Bearer/TokenReview authentication.
func NewSnapshotServerWithOptions(opts SnapshotServerOptions) (*SnapshotServer, error) {
	bindAddr := strings.TrimSpace(opts.BindAddr)
	if bindAddr == "" {
		return nil, errors.New("snapshot server: bind address must not be empty")
	}
	tlsCert := strings.TrimSpace(opts.TLSCertFile)
	tlsKey := strings.TrimSpace(opts.TLSKeyFile)
	if (tlsCert == "") != (tlsKey == "") {
		return nil, errors.New("snapshot server: both TLS cert and key files must be provided together")
	}

	srv := &SnapshotServer{
		bindAddr:      bindAddr,
		client:        opts.Client,
		apiReader:     opts.APIReader,
		namespace:     strings.TrimSpace(opts.Namespace),
		tokenReviewer: opts.TokenReviewer,
		tlsCertFile:   tlsCert,
		tlsKeyFile:    tlsKey,
		epoch:         opts.Epoch,
		revs:          make(map[string]uint64),
		gateways:      make(map[string]*publishedGatewaySnapshot),
	}
	if tokenFile := strings.TrimSpace(opts.AuthTokenFile); tokenFile != "" {
		raw, readErr := os.ReadFile(tokenFile)
		if readErr != nil {
			return nil, fmt.Errorf("snapshot server: read auth token file: %w", readErr)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return nil, errors.New("snapshot server: auth token file must not be empty")
		}
		srv.authTokenFile = tokenFile
		srv.authTokenHash = sha256.Sum256([]byte(tok))
		srv.hasAuthToken = true
	} else if tok := strings.TrimSpace(opts.AuthToken); tok != "" {
		srv.authTokenHash = sha256.Sum256([]byte(tok))
		srv.hasAuthToken = true
	}

	if len(opts.PrivateKey) > 0 {
		if len(opts.PrivateKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("snapshot server: invalid ed25519 private key length %d", len(opts.PrivateKey))
		}
		srv.priv = opts.PrivateKey
		srv.pub = opts.PrivateKey.Public().(ed25519.PublicKey)
		srv.pubB64 = base64.StdEncoding.EncodeToString(srv.pub)
		srv.keyLoaded = true
		if srv.epoch == 0 {
			srv.epoch = 1
		}
	} else if srv.client == nil {
		// Standalone/test mode without a Kubernetes client: generate an ephemeral keypair.
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("snapshot server: generate ed25519 key: %w", err)
		}
		srv.priv = priv
		srv.pub = pub
		srv.pubB64 = base64.StdEncoding.EncodeToString(pub)
		srv.keyLoaded = true
		if srv.epoch == 0 {
			srv.epoch = 1
		}
	}

	return srv, nil
}

// NewTokenReviewAuthenticator returns a SnapshotTokenReviewer that validates
// Bearer tokens using the Kubernetes authentication.k8s.io/v1 TokenReview API.
// When allowedNamespace is non-empty, only ServiceAccounts in that namespace
// are authorized.
func NewTokenReviewAuthenticator(c client.Client, allowedNamespace string) SnapshotTokenReviewer {
	prefix := ""
	if ns := strings.TrimSpace(allowedNamespace); ns != "" {
		prefix = "system:serviceaccount:" + ns + ":"
	}
	return func(ctx context.Context, token string) (bool, error) {
		if c == nil || token == "" {
			return false, nil
		}
		tr := &authenticationv1.TokenReview{
			Spec: authenticationv1.TokenReviewSpec{Token: token},
		}
		if err := c.Create(ctx, tr); err != nil {
			return false, err
		}
		if !tr.Status.Authenticated {
			return false, nil
		}
		if prefix != "" && !strings.HasPrefix(tr.Status.User.Username, prefix) {
			return false, nil
		}
		return true, nil
	}
}

// EnsureSigningKey loads or creates the persisted Ed25519 signing keypair and
// bumps the monotonic epoch in Secret/<namespace>/sshgw-snapshot-signing-key.
// Subsequent calls are no-ops once loaded.
func (s *SnapshotServer) EnsureSigningKey(ctx context.Context) error {
	if s == nil {
		return errors.New("snapshot server: nil server")
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.keyLoaded {
		return nil
	}
	if s.client == nil || s.namespace == "" {
		return errors.New("snapshot server: client and namespace required for signing key persistence")
	}

	key := types.NamespacedName{Namespace: s.namespace, Name: naming.SnapshotSigningSecretName}
	existing, found, err := fetchSecretWithFallback(ctx, s.client, s.apiReader, key)
	if err != nil {
		return fmt.Errorf("snapshot server: get signing secret: %w", err)
	}

	if !found {
		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return fmt.Errorf("snapshot server: generate ed25519 key: %w", genErr)
		}
		pubB64 := base64.StdEncoding.EncodeToString(pub)
		epoch := uint64(1)
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: s.namespace,
				Name:      naming.SnapshotSigningSecretName,
				Labels: map[string]string{
					naming.LabelManagedBy: naming.ManagedBy,
					naming.LabelComponent: naming.ComponentSSHGateway,
				},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				snapshotSigningPrivKeyDataKey: priv,
				snapshotSigningPubKeyDataKey:  []byte(pubB64),
				snapshotSigningEpochDataKey:   []byte(strconv.FormatUint(epoch, 10)),
			},
		}
		if createErr := s.client.Create(ctx, sec); createErr != nil {
			if !apierrors.IsAlreadyExists(createErr) {
				return fmt.Errorf("snapshot server: create signing secret: %w", createErr)
			}
			existing, found, err = fetchSecretWithFallback(ctx, s.client, s.apiReader, key)
			if err != nil || !found {
				return fmt.Errorf("snapshot server: reload signing secret after conflict: %w", err)
			}
		} else {
			s.priv = priv
			s.pub = pub
			s.pubB64 = pubB64
			s.epoch = epoch
			s.keyLoaded = true
			return nil
		}
	}

	privRaw := existing.Data[snapshotSigningPrivKeyDataKey]
	if len(privRaw) != ed25519.PrivateKeySize {
		return fmt.Errorf("snapshot server: persisted secret %q has invalid ed25519 private key length %d",
			naming.SnapshotSigningSecretName, len(privRaw))
	}
	priv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(priv, privRaw)
	pub := priv.Public().(ed25519.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	var prevEpoch uint64
	if rawEpoch := strings.TrimSpace(string(existing.Data[snapshotSigningEpochDataKey])); rawEpoch != "" {
		parsed, parseErr := strconv.ParseUint(rawEpoch, 10, 64)
		if parseErr == nil {
			prevEpoch = parsed
		}
	}
	nextEpoch := prevEpoch + 1

	updated := existing.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	updated.Data[snapshotSigningPubKeyDataKey] = []byte(pubB64)
	updated.Data[snapshotSigningEpochDataKey] = []byte(strconv.FormatUint(nextEpoch, 10))
	if patchErr := s.client.Patch(
		ctx, updated, client.MergeFromWithOptions(existing, client.MergeFromWithOptimisticLock{}),
	); patchErr != nil {
		return fmt.Errorf("snapshot server: persist incremented epoch: %w", patchErr)
	}

	s.priv = priv
	s.pub = pub
	s.pubB64 = pubB64
	s.epoch = nextEpoch
	s.keyLoaded = true
	return nil
}

// NextGeneration returns a strictly monotonically increasing snapshot generation
// encoding (epoch << 32) | revision for gatewayName so route updates, controller
// restarts, and SSHGateway recreations never regress generation numbers.
func (s *SnapshotServer) NextGeneration(gatewayName string) uint64 {
	if s == nil {
		return 1
	}
	s.keyMu.Lock()
	epoch := s.epoch
	s.keyMu.Unlock()
	if epoch == 0 {
		epoch = 1
	}
	s.mu.Lock()
	rev := s.revs[gatewayName] + 1
	s.revs[gatewayName] = rev
	s.mu.Unlock()
	const maxLow32 = uint64(^uint32(0))
	if rev > maxLow32 {
		epoch += rev >> 32
		rev &= maxLow32
	}
	return (epoch << 32) | rev
}

// PublishPlannedShards publishes shards for gatewayName only when shard digests
// or partition assignments changed since the last published snapshot, avoiding
// redundant shard materialization and generation churn on status-only reconciles.
func (s *SnapshotServer) PublishPlannedShards(
	gatewayName string,
	partitionIndex, partitionCount int,
	shards []plannedShard,
) error {
	if s == nil {
		return errors.New("snapshot server: nil server")
	}
	digests := make(map[int]string, len(shards))
	for i := range shards {
		digests[shards[i].Index] = shards[i].DataDigest
	}

	s.mu.RLock()
	prev := s.gateways[gatewayName]
	unchanged := prev != nil &&
		prev.partitionIndex == partitionIndex &&
		prev.partitionCount == partitionCount &&
		len(prev.shardDigests) > 0 &&
		maps.Equal(prev.shardDigests, digests)
	s.mu.RUnlock()
	if unchanged {
		return nil
	}

	payloads := make(map[int][]byte, len(shards))
	counts := make(map[int]int, len(shards))
	for i := range shards {
		data, err := shards[i].Materialize()
		if err != nil {
			return err
		}
		payloads[shards[i].Index] = data
		counts[shards[i].Index] = shards[i].RouteCount
	}
	gen := s.NextGeneration(gatewayName)
	if _, err := s.publishWithDigests(gatewayName, gen, partitionIndex, partitionCount, len(shards), payloads, counts, digests); err != nil {
		return err
	}
	return nil
}

// BindAddress returns the configured listen address.
func (s *SnapshotServer) BindAddress() string {
	if s == nil {
		return ""
	}
	return s.bindAddr
}

// PublicKey returns the Ed25519 public key used to verify published manifests.
func (s *SnapshotServer) PublicKey() ed25519.PublicKey {
	if s == nil {
		return nil
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.pub
}

// PublicKeyBase64 returns the base64-encoded Ed25519 verification public key.
func (s *SnapshotServer) PublicKeyBase64() string {
	if s == nil {
		return ""
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.pubB64
}

// AdvertiseURL returns the manifest URL that proxy pods for gwName in gwNS
// should pass to --snapshot-url.
func (s *SnapshotServer) AdvertiseURL(gwNS, gwName string) string {
	if s == nil {
		return ""
	}
	host, port, err := net.SplitHostPort(s.bindAddr)
	if err != nil {
		port = strings.TrimPrefix(s.bindAddr, ":")
	}
	if override := strings.TrimSpace(os.Getenv(snapshotServiceHostEnv)); override != "" {
		host = override
	} else if host == "" || host == "0.0.0.0" || host == "::" {
		if gwNS != "" {
			host = fmt.Sprintf("%s.%s.svc.cluster.local", defaultSnapshotSvcName, gwNS)
		} else {
			host = defaultSnapshotSvcName
		}
	}
	scheme := schemeHTTP
	if s.tlsCertFile != "" && s.tlsKeyFile != "" {
		scheme = schemeHTTPS
	}
	return fmt.Sprintf("%s://%s/v1/gateways/%s/manifest", scheme, net.JoinHostPort(host, port), gwName)
}

// Publish builds, signs, and atomically publishes a gateway's shard snapshot.
func (s *SnapshotServer) Publish(
	gatewayName string,
	gen uint64,
	partitionIndex, partitionCount, shardCount int,
	shards map[int][]byte,
	routeCounts map[int]int,
) (*sshgateway.SnapshotManifest, error) {
	return s.publishWithDigests(gatewayName, gen, partitionIndex, partitionCount, shardCount, shards, routeCounts, nil)
}

func (s *SnapshotServer) publishWithDigests(
	gatewayName string,
	gen uint64,
	partitionIndex, partitionCount, shardCount int,
	shards map[int][]byte,
	routeCounts map[int]int,
	shardDigests map[int]string,
) (*sshgateway.SnapshotManifest, error) {
	if s == nil {
		return nil, errors.New("snapshot server: nil server")
	}
	s.keyMu.Lock()
	priv := s.priv
	s.keyMu.Unlock()
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("snapshot server: signing key not initialized")
	}

	entries := make([]sshgateway.ShardDigestEntry, 0, len(shards))
	copied := make(map[int][]byte, len(shards))
	for idx, raw := range shards {
		buf := make([]byte, len(raw))
		copy(buf, raw)
		copied[idx] = buf
		entries = append(entries, sshgateway.BuildShardDigestEntry(idx, buf, routeCounts[idx]))
	}
	manifest, err := sshgateway.NewSnapshotManifest(
		gen,
		time.Now().Unix(),
		partitionIndex,
		partitionCount,
		shardCount,
		entries,
	)
	if err != nil {
		return nil, err
	}
	if err := manifest.Sign(priv); err != nil {
		return nil, err
	}
	manifestJSON, err := sshgateway.EncodeSnapshotManifest(manifest)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.gateways[gatewayName] = &publishedGatewaySnapshot{
		manifest:       manifest,
		manifestJSON:   manifestJSON,
		shards:         copied,
		shardDigests:   maps.Clone(shardDigests),
		partitionIndex: partitionIndex,
		partitionCount: partitionCount,
	}
	s.mu.Unlock()
	return manifest, nil
}

// Delete removes a deleted gateway's published snapshot from memory.
func (s *SnapshotServer) Delete(gatewayName string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.gateways, gatewayName)
	s.mu.Unlock()
}

// Handler returns the HTTP handler serving manifest, shard, and health endpoints.
func (s *SnapshotServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/v1/gateways/", s.handleGatewayPath)
	return mux
}

func (s *SnapshotServer) authenticateRequest(r *http.Request) (int, bool) {
	if !s.hasAuthToken && s.tokenReviewer == nil {
		return http.StatusOK, true
	}
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return http.StatusUnauthorized, false
	}
	token := strings.TrimSpace(auth[len(prefix):])
	if token == "" {
		return http.StatusUnauthorized, false
	}
	if s.hasAuthToken {
		wantHash := s.currentAuthTokenHash()
		gotHash := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1 {
			return http.StatusOK, true
		}
	}
	if s.tokenReviewer != nil {
		ok, err := s.tokenReviewer(r.Context(), token)
		if err == nil && ok {
			return http.StatusOK, true
		}
	}
	return http.StatusForbidden, false
}

func (s *SnapshotServer) handleGatewayPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if status, ok := s.authenticateRequest(r); !ok {
		http.Error(w, http.StatusText(status), status)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/gateways/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	gwName := parts[0]

	s.mu.RLock()
	snap := s.gateways[gwName]
	s.mu.RUnlock()
	if snap == nil {
		http.NotFound(w, r)
		return
	}

	if len(parts) == 2 && parts[1] == "manifest" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(snap.manifestJSON)
		}
		return
	}
	if len(parts) == 3 && parts[1] == "shards" {
		idx, err := strconv.Atoi(parts[2])
		if err != nil || idx < 0 {
			http.NotFound(w, r)
			return
		}
		raw, ok := snap.shards[idx]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "immutable")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(raw)
		}
		return
	}
	http.NotFound(w, r)
}

func (s *SnapshotServer) currentAuthTokenHash() [32]byte {
	if s.authTokenFile != "" {
		if raw, err := os.ReadFile(s.authTokenFile); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return sha256.Sum256([]byte(tok))
			}
		}
	}
	return s.authTokenHash
}

// NeedLeaderElection returns true so only the active leader replica loads the
// persisted signing key, increments the monotonic epoch, and serves snapshots.
func (s *SnapshotServer) NeedLeaderElection() bool {
	return true
}

// Start loads the persisted signing key (when configured) and runs the HTTP(S)
// snapshot server until ctx is cancelled.
func (s *SnapshotServer) Start(ctx context.Context) error {
	if s.client != nil {
		if err := s.EnsureSigningKey(ctx); err != nil {
			return err
		}
	}
	srv := &http.Server{
		Addr:              s.bindAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32768,
	}
	ln, err := net.Listen("tcp", s.bindAddr)
	if err != nil {
		return fmt.Errorf("snapshot server: listen %s: %w", s.bindAddr, err)
	}
	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if s.tlsCertFile != "" && s.tlsKeyFile != "" {
			if _, loadErr := tls.LoadX509KeyPair(s.tlsCertFile, s.tlsKeyFile); loadErr != nil {
				errCh <- loadErr
				close(errCh)
				return
			}
			srv.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"},
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					cert, certErr := tls.LoadX509KeyPair(s.tlsCertFile, s.tlsKeyFile)
					if certErr != nil {
						return nil, certErr
					}
					return &cert, nil
				},
			}
			serveErr = srv.ServeTLS(ln, "", "")
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}
