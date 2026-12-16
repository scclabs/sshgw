package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	maxManifestHTTPBytes = 16 * 1024 * 1024
	maxVerifyPubKeyBytes = 64 * 1024
	defaultHTTPTimeout   = 15 * time.Second
	schemeHTTP           = "http"
	schemeHTTPS          = "https"
)

// SnapshotClientConfig configures the unprivileged signed snapshot pull client.
type SnapshotClientConfig struct {
	ManifestURL  string
	VerifyPubKey string
	CacheDir     string
	AuthToken    string
	PollInterval time.Duration
	HTTPClient   *http.Client
	Logger       *slog.Logger
	OnSync       func(generation uint64)
}

// SnapshotClient periodically fetches Ed25519-signed SnapshotManifest documents
// and verified route shards from a controller snapshot endpoint, staging them
// atomically into a local last-known-good cache directory without Kubernetes API
// credentials.
type SnapshotClient struct {
	manifestURL  string
	baseURL      string
	pubKey       ed25519.PublicKey
	cacheDir     string
	authToken    string
	pollInterval time.Duration
	httpClient   *http.Client
	logger       *slog.Logger
	onSync       func(generation uint64)

	mu             sync.Mutex
	hasSynced      bool
	lastGeneration uint64
	cachedShards   map[int]string // shardIdx -> verified sha256 hex
	preferRouteURL bool
}

// NewSnapshotClient validates cfg, parses cfg.VerifyPubKey into an Ed25519
// verification key, and constructs a SnapshotClient.
func NewSnapshotClient(cfg SnapshotClientConfig) (*SnapshotClient, error) {
	trimmedURL := strings.TrimSpace(cfg.ManifestURL)
	if trimmedURL == "" {
		return nil, errors.New("snapshot client: manifest URL must not be empty")
	}
	parsed, err := neturl.Parse(trimmedURL)
	if err != nil || (parsed.Scheme != schemeHTTP && parsed.Scheme != schemeHTTPS) || parsed.Host == "" {
		return nil, fmt.Errorf("snapshot client: invalid manifest URL %q", cfg.ManifestURL)
	}
	pub, err := parseSnapshotVerifyPubKey(cfg.VerifyPubKey)
	if err != nil {
		return nil, fmt.Errorf("snapshot client: %w", err)
	}
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		return nil, errors.New("snapshot client: cache directory must not be empty")
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = DefaultSnapshotPollInterval
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: defaultHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("snapshot client: HTTP redirects are not permitted")
			},
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     30 * time.Second,
			},
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	baseURL := deriveSnapshotBaseURL(parsed)
	return &SnapshotClient{
		manifestURL:  trimmedURL,
		baseURL:      baseURL,
		pubKey:       pub,
		cacheDir:     cacheDir,
		authToken:    strings.TrimSpace(cfg.AuthToken),
		pollInterval: poll,
		httpClient:   client,
		logger:       logger,
		onSync:       cfg.OnSync,
		cachedShards: make(map[int]string),
	}, nil
}

func deriveSnapshotBaseURL(parsed *neturl.URL) string {
	cloned := *parsed
	cloned.RawQuery = ""
	cloned.Fragment = ""
	p := strings.TrimRight(cloned.Path, "/")
	switch {
	case strings.HasSuffix(p, "/manifest"):
		p = strings.TrimSuffix(p, "/manifest")
	case strings.HasSuffix(p, "/manifest.json"):
		p = strings.TrimSuffix(p, "/manifest.json")
	default:
		dir := filepath.ToSlash(filepath.Dir(p))
		if dir == "." || dir == "/" {
			p = ""
		} else {
			p = dir
		}
	}
	cloned.Path = p
	return strings.TrimRight(cloned.String(), "/")
}

func parseSnapshotVerifyPubKey(spec string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("snapshot verification public key must not be empty")
	}
	if pub, ok := tryParseEd25519Bytes([]byte(trimmed)); ok {
		return pub, nil
	}
	raw, err := readBoundedKeySpecFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("read verify public key %q: %w", trimmed, err)
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	if pub, ok := tryParseEd25519Bytes(bytes.TrimSpace(raw)); ok {
		return pub, nil
	}
	return nil, errors.New("invalid ed25519 verification public key format")
}

func readBoundedKeySpecFile(filePath string) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxVerifyPubKeyBytes+1))
}

func tryParseEd25519Bytes(raw []byte) (ed25519.PublicKey, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, false
	}
	if strings.HasPrefix(text, "-----BEGIN ") {
		block, _ := pem.Decode(raw)
		if block != nil {
			if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
				if edPub, ok := parsed.(ed25519.PublicKey); ok && len(edPub) == ed25519.PublicKeySize {
					return edPub, true
				}
			}
		}
	}
	if strings.HasPrefix(text, ssh.KeyAlgoED25519+" ") {
		if pub, err := sshgateway.ParsePublicKey(text); err == nil {
			if cpk, ok := pub.(ssh.CryptoPublicKey); ok {
				if edPub, ok2 := cpk.CryptoPublicKey().(ed25519.PublicKey); ok2 && len(edPub) == ed25519.PublicKeySize {
					return edPub, true
				}
			}
		}
	}
	if len(text) == ed25519.PublicKeySize*2 {
		if b, err := hex.DecodeString(text); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), true
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(text); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), true
		}
	}
	return nil, false
}

// Run polls the snapshot manifest endpoint on PollInterval until ctx is cancelled.
func (c *SnapshotClient) Run(ctx context.Context) {
	if c == nil {
		return
	}
	if err := c.SyncOnce(ctx); err != nil && ctx.Err() == nil {
		c.logger.Warn("Initial signed snapshot sync failed; preserving local cache", "error", err)
	}

	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				c.logger.Warn("Signed snapshot sync failed; preserving local cache", "error", err)
			}
		}
	}
}

type stagedShardWrite struct {
	idx       int
	sha256Hex string
	tmpPath   string
	dstPath   string
}

// SyncOnce fetches the current manifest, validates its Ed25519 signature and
// monotonic generation, downloads any changed shards, validates their digests
// and binary structure, and atomically commits them into CacheDir.
func (c *SnapshotClient) SyncOnce(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	rawManifest, err := c.fetchBytes(ctx, c.manifestURL, maxManifestHTTPBytes)
	if err != nil {
		return fmt.Errorf("fetch snapshot manifest: %w", err)
	}
	manifest, err := sshgateway.DecodeSnapshotManifest(rawManifest)
	if err != nil {
		return err
	}
	if err := manifest.Verify(c.pubKey); err != nil {
		return err
	}
	if c.hasSynced && manifest.Generation < c.lastGeneration {
		return fmt.Errorf(
			"snapshot manifest generation regression rejected (%d < %d)",
			manifest.Generation, c.lastGeneration,
		)
	}
	if err := os.MkdirAll(c.cacheDir, 0o700); err != nil {
		return fmt.Errorf("create snapshot cache directory: %w", err)
	}
	prevGen := c.lastGeneration

	staged, unchangedCount, err := c.stageChangedShards(ctx, manifest)
	if err != nil {
		cleanupStagedFiles(staged)
		return err
	}

	if len(staged) == 0 && unchangedCount == len(manifest.Shards) && c.hasSynced &&
		manifest.Generation == c.lastGeneration {
		return nil
	}

	activeIdxs := make(map[int]struct{}, len(manifest.Shards))
	for _, entry := range manifest.Shards {
		activeIdxs[entry.Index] = struct{}{}
	}
	for _, st := range staged {
		if err := os.Rename(st.tmpPath, st.dstPath); err != nil {
			cleanupStagedFiles(staged)
			return fmt.Errorf("commit snapshot shard %d: %w", st.idx, err)
		}
		c.cachedShards[st.idx] = st.sha256Hex
	}
	removedOrphans := c.pruneOrphanShardsLocked(activeIdxs)

	c.lastGeneration = manifest.Generation
	c.hasSynced = true
	if (len(staged) > 0 || removedOrphans || manifest.Generation != prevGen) && c.onSync != nil {
		c.onSync(manifest.Generation)
	}
	c.logger.Info("Synchronized signed route snapshot",
		"generation", manifest.Generation,
		"shards", len(manifest.Shards),
		"updated", len(staged))
	return nil
}

func (c *SnapshotClient) pruneOrphanShardsLocked(activeIdxs map[int]struct{}) bool {
	removed := false
	for idx := range c.cachedShards {
		if _, keep := activeIdxs[idx]; keep {
			continue
		}
		_ = os.Remove(filepath.Join(c.cacheDir, sshgateway.RouteShardFileName(idx)))
		delete(c.cachedShards, idx)
		removed = true
	}
	entries, err := os.ReadDir(c.cacheDir)
	if err != nil {
		return removed
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, "routes-") || !strings.HasSuffix(name, ".dat") {
			continue
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(name, "routes-"), ".dat")
		idx, parseErr := strconv.Atoi(numStr)
		if parseErr != nil {
			continue
		}
		if _, keep := activeIdxs[idx]; !keep {
			if os.Remove(filepath.Join(c.cacheDir, name)) == nil {
				removed = true
			}
		}
	}
	return removed
}

func (c *SnapshotClient) stageChangedShards(
	ctx context.Context,
	manifest *sshgateway.SnapshotManifest,
) ([]stagedShardWrite, int, error) {
	staged := make([]stagedShardWrite, 0, len(manifest.Shards))
	unchanged := 0
	for _, entry := range manifest.Shards {
		dstPath := filepath.Join(c.cacheDir, sshgateway.RouteShardFileName(entry.Index))
		if c.cachedShards[entry.Index] == entry.SHA256 && fileMatchesDigest(dstPath, entry) {
			unchanged++
			continue
		}
		rawShard, err := c.fetchShardBytes(ctx, entry.Index, c.lastGeneration, entry.ByteLen)
		if err != nil {
			return staged, unchanged, fmt.Errorf("fetch snapshot shard %d: %w", entry.Index, err)
		}
		if err := manifest.VerifyShardData(entry.Index, rawShard); err != nil {
			return staged, unchanged, err
		}
		if err := validatePulledShardPayload(entry.Index, rawShard); err != nil {
			return staged, unchanged, fmt.Errorf("validate snapshot shard %d: %w", entry.Index, err)
		}
		tmpPath, err := writeStagedTempFile(c.cacheDir, sshgateway.RouteShardFileName(entry.Index), rawShard)
		if err != nil {
			return staged, unchanged, fmt.Errorf("stage snapshot shard %d: %w", entry.Index, err)
		}
		staged = append(staged, stagedShardWrite{
			idx:       entry.Index,
			sha256Hex: entry.SHA256,
			tmpPath:   tmpPath,
			dstPath:   dstPath,
		})
	}
	return staged, unchanged, nil
}

func fileMatchesDigest(filePath string, entry sshgateway.ShardDigestEntry) bool {
	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() || info.Size() != int64(entry.ByteLen) {
		return false
	}
	raw, err := os.ReadFile(filePath)
	if err != nil || len(raw) != entry.ByteLen {
		return false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == entry.SHA256
}

func validatePulledShardPayload(shardIdx int, raw []byte) error {
	if sshgateway.IsBinaryShard(raw) {
		uncompressed := raw
		if bytes.HasPrefix(raw, []byte("SSHGWLZ4")) {
			dec, err := sshgateway.DecompressShardEnvelope(raw)
			if err != nil {
				return err
			}
			uncompressed = dec
		}
		bin, err := sshgateway.OpenBinaryShard(uncompressed)
		if err != nil {
			return err
		}
		if bin.ShardIndex() != shardIdx {
			return fmt.Errorf("shard index mismatch %d != %d", bin.ShardIndex(), shardIdx)
		}
		return nil
	}
	_, err := sshgateway.CompileShard(raw, shardIdx)
	return err
}

func writeStagedTempFile(dir, baseName string, data []byte) (string, error) {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmpName := "." + baseName + ".tmp." + hex.EncodeToString(rnd[:])
	tmpPath := filepath.Join(dir, tmpName)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, wErr := f.Write(data); wErr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", wErr
	}
	if cErr := f.Close(); cErr != nil {
		_ = os.Remove(tmpPath)
		return "", cErr
	}
	return tmpPath, nil
}

func cleanupStagedFiles(staged []stagedShardWrite) {
	for _, st := range staged {
		if st.tmpPath != "" {
			_ = os.Remove(st.tmpPath)
		}
	}
}

func (c *SnapshotClient) fetchShardBytes(
	ctx context.Context,
	shardIdx int,
	fromGen uint64,
	expectedLen int,
) ([]byte, error) {
	maxBytes := int64(maxBinaryShardBytes)
	if expectedLen > 0 && int64(expectedLen) < maxBytes {
		maxBytes = int64(expectedLen) + 1
	}

	shardsURL := c.baseURL + "/shards/" + strconv.Itoa(shardIdx)
	if fromGen > 0 {
		shardsURL += "?from_gen=" + strconv.FormatUint(fromGen, 10)
	}
	routeURL := c.baseURL + "/" + sshgateway.RouteShardFileName(shardIdx)

	firstURL, secondURL := shardsURL, routeURL
	if c.preferRouteURL {
		firstURL, secondURL = routeURL, shardsURL
	}

	data, statusCode, err := c.fetchBytesWithStatus(ctx, firstURL, maxBytes)
	if err == nil {
		return data, nil
	}
	if statusCode == http.StatusNotFound {
		data2, _, err2 := c.fetchBytesWithStatus(ctx, secondURL, maxBytes)
		if err2 == nil {
			c.preferRouteURL = !c.preferRouteURL
			return data2, nil
		}
		return nil, err2
	}
	return nil, err
}

func (c *SnapshotClient) fetchBytes(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	data, _, err := c.fetchBytesWithStatus(ctx, targetURL, maxBytes)
	return data, err
}

func (c *SnapshotClient) fetchBytesWithStatus(
	ctx context.Context,
	targetURL string,
	maxBytes int64,
) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("unexpected HTTP status %d from %s", resp.StatusCode, targetURL)
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(data)) > maxBytes {
		return nil, resp.StatusCode, fmt.Errorf("payload from %s exceeds maximum allowed %d bytes", targetURL, maxBytes)
	}
	return data, resp.StatusCode, nil
}
