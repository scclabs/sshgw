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
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	snapshotServiceHostEnv = "SSHGW_SNAPSHOT_SERVICE_HOST"
	defaultSnapshotSvcName = "sshgw-controller-manager-snapshot"
)

type publishedGatewaySnapshot struct {
	manifest     *sshgateway.SnapshotManifest
	manifestJSON []byte
	shards       map[int][]byte
}

// SnapshotServer serves Ed25519-signed Hyperscale SnapshotManifest catalogs
// and compressed SSHGWBIN v1 shards over HTTP so data-plane proxy pods can
// pull large routing tables without mounting a Kubernetes ServiceAccount token.
type SnapshotServer struct {
	bindAddr string
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	pubB64   string

	mu       sync.RWMutex
	gateways map[string]*publishedGatewaySnapshot
}

// NewSnapshotServer constructs a SnapshotServer bound to bindAddr. When priv
// is nil, an ephemeral Ed25519 signing keypair is generated for this process.
func NewSnapshotServer(bindAddr string, priv ed25519.PrivateKey) (*SnapshotServer, error) {
	bindAddr = strings.TrimSpace(bindAddr)
	if bindAddr == "" {
		return nil, errors.New("snapshot server: bind address must not be empty")
	}
	var pub ed25519.PublicKey
	if len(priv) == 0 {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("snapshot server: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("snapshot server: invalid ed25519 private key length %d", len(priv))
		}
		pub = priv.Public().(ed25519.PublicKey)
	}
	return &SnapshotServer{
		bindAddr: bindAddr,
		priv:     priv,
		pub:      pub,
		pubB64:   base64.StdEncoding.EncodeToString(pub),
		gateways: make(map[string]*publishedGatewaySnapshot),
	}, nil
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
	return s.pub
}

// PublicKeyBase64 returns the base64-encoded Ed25519 verification public key.
func (s *SnapshotServer) PublicKeyBase64() string {
	if s == nil {
		return ""
	}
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
	return fmt.Sprintf("http://%s/v1/gateways/%s/manifest", net.JoinHostPort(host, port), gwName)
}

// Publish builds, signs, and atomically publishes a gateway's shard snapshot.
func (s *SnapshotServer) Publish(
	gatewayName string,
	gen uint64,
	partitionIndex, partitionCount, shardCount int,
	shards map[int][]byte,
	routeCounts map[int]int,
) (*sshgateway.SnapshotManifest, error) {
	if s == nil {
		return nil, errors.New("snapshot server: nil server")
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
	if err := manifest.Sign(s.priv); err != nil {
		return nil, err
	}
	manifestJSON, err := sshgateway.EncodeSnapshotManifest(manifest)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.gateways[gatewayName] = &publishedGatewaySnapshot{
		manifest:     manifest,
		manifestJSON: manifestJSON,
		shards:       copied,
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

func (s *SnapshotServer) handleGatewayPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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

// NeedLeaderElection returns false so snapshot serving starts immediately on
// manager startup alongside health probes.
func (s *SnapshotServer) NeedLeaderElection() bool {
	return false
}

// Start runs the HTTP snapshot server until ctx is cancelled.
func (s *SnapshotServer) Start(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.bindAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", s.bindAddr)
	if err != nil {
		return fmt.Errorf("snapshot server: listen %s: %w", s.bindAddr, err)
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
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
