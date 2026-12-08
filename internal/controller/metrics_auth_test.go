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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-logr/logr"
	authenticationv1 "k8s.io/api/authentication/v1"
)

type stubMetricsReviewer struct {
	tokenCalls int
	sarCalls   int
	authOK     bool
	allowOK    bool
	tokenErr   error
	sarErr     error
	lastPath   string
}

func (s *stubMetricsReviewer) reviewToken(_ context.Context, _ string) (authenticationv1.UserInfo, bool, error) {
	s.tokenCalls++
	if s.tokenErr != nil {
		return authenticationv1.UserInfo{}, false, s.tokenErr
	}
	return authenticationv1.UserInfo{Username: "system:serviceaccount:monitoring:prometheus"}, s.authOK, nil
}

func (s *stubMetricsReviewer) reviewAccess(_ context.Context, _ authenticationv1.UserInfo, path string) (bool, error) {
	s.sarCalls++
	s.lastPath = path
	if s.sarErr != nil {
		return false, s.sarErr
	}
	return s.allowOK, nil
}

func TestMetricsAuthFilterAuthCacheAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	rev := &stubMetricsReviewer{authOK: true, allowOK: true}
	f := newMetricsAuthFilter(rev, func() time.Time { return now })
	h := f.wrap(logr.Discard(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Missing or malformed Authorization header -> 401.
	for _, hdr := range []string{"", "Basic dXNlcjpwYXNz", "Bearer ", "Bearer   "} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("header %q status = %d, want 401", hdr, rr.Code)
		}
	}
	if rev.tokenCalls != 0 || rev.sarCalls != 0 {
		t.Fatalf("malformed headers invoked reviewer: token=%d sar=%d", rev.tokenCalls, rev.sarCalls)
	}

	// Authorized bearer token succeeds and caches for 30s.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer good-token")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rev.tokenCalls != 1 || rev.sarCalls != 1 || rev.lastPath != "/metrics" {
		t.Fatalf("first valid request = (code=%d, token=%d, sar=%d, path=%q)", rr.Code, rev.tokenCalls, rev.sarCalls, rev.lastPath)
	}

	// Within 30s TTL: cache hit avoids TokenReview/SAR.
	now = now.Add(15 * time.Second)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rev.tokenCalls != 1 || rev.sarCalls != 1 {
		t.Fatalf("cached request = (code=%d, token=%d, sar=%d), want cache hit", rr.Code, rev.tokenCalls, rev.sarCalls)
	}

	// Past 30s TTL: cache expires and re-validates.
	now = now.Add(16 * time.Second)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rev.tokenCalls != 2 || rev.sarCalls != 2 {
		t.Fatalf("expired cache request = (code=%d, token=%d, sar=%d), want re-review", rr.Code, rev.tokenCalls, rev.sarCalls)
	}

	// Unauthenticated token -> 401.
	rev.authOK = false
	reqBad := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqBad.Header.Set("Authorization", "Bearer bad-token")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBad)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rr.Code)
	}

	// Authenticated but unauthorized -> 403.
	rev.authOK = true
	rev.allowOK = false
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBad)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("forbidden status = %d, want 403", rr.Code)
	}

	// Reviewer errors -> 500.
	rev.tokenErr = errors.New("apiserver down")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBad)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("token review error status = %d, want 500", rr.Code)
	}
	rev.tokenErr = nil
	rev.sarErr = errors.New("sar failed")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBad)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("sar error status = %d, want 500", rr.Code)
	}

	// Bounded cache: inserting 100 distinct tokens never exceeds metricsAuthCacheMaxEntries (64).
	rev.sarErr = nil
	rev.allowOK = true
	for i := range 100 {
		r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		r.Header.Set("Authorization", fmt.Sprintf("Bearer token-%d", i))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("token-%d status = %d, want 200", i, w.Code)
		}
	}
	f.mu.Lock()
	cacheLen := len(f.cache)
	f.mu.Unlock()
	if cacheLen > metricsAuthCacheMaxEntries {
		t.Fatalf("cache len = %d, exceeds bound %d", cacheLen, metricsAuthCacheMaxEntries)
	}
}
