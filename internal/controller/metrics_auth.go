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
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const (
	metricsAuthCacheMaxEntries = 64
	metricsAuthCacheTTL        = 30 * time.Second
)

type metricsAuthReviewer interface {
	reviewToken(ctx context.Context, token string) (authenticationv1.UserInfo, bool, error)
	reviewAccess(ctx context.Context, user authenticationv1.UserInfo, path string) (bool, error)
}

type kubeMetricsAuthReviewer struct {
	cs kubernetes.Interface
}

func (k *kubeMetricsAuthReviewer) reviewToken(ctx context.Context, token string) (authenticationv1.UserInfo, bool, error) {
	res, err := k.cs.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil {
		return authenticationv1.UserInfo{}, false, err
	}
	return res.Status.User, res.Status.Authenticated, nil
}

func (k *kubeMetricsAuthReviewer) reviewAccess(ctx context.Context, user authenticationv1.UserInfo, path string) (bool, error) {
	var extra map[string]authorizationv1.ExtraValue
	if len(user.Extra) > 0 {
		extra = make(map[string]authorizationv1.ExtraValue, len(user.Extra))
		for key, vals := range user.Extra {
			extra[key] = authorizationv1.ExtraValue(vals)
		}
	}
	res, err := k.cs.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user.Username,
			Groups: user.Groups,
			UID:    user.UID,
			Extra:  extra,
			NonResourceAttributes: &authorizationv1.NonResourceAttributes{
				Path: path,
				Verb: "get",
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	return res.Status.Allowed, nil
}

type metricsAuthCacheKey struct {
	tokenHash [sha256.Size]byte
	path      string
}

type metricsAuthCacheEntry struct {
	expiresAt time.Time
}

type metricsAuthFilter struct {
	reviewer metricsAuthReviewer
	now      func() time.Time
	mu       sync.Mutex
	cache    map[metricsAuthCacheKey]metricsAuthCacheEntry
}

func newMetricsAuthFilter(reviewer metricsAuthReviewer, now func() time.Time) *metricsAuthFilter {
	if now == nil {
		now = time.Now
	}
	return &metricsAuthFilter{
		reviewer: reviewer,
		now:      now,
		cache:    make(map[metricsAuthCacheKey]metricsAuthCacheEntry, 16),
	}
}

func (f *metricsAuthFilter) isCachedAllowed(key metricsAuthCacheKey, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry, ok := f.cache[key]
	if !ok {
		return false
	}
	if !now.Before(entry.expiresAt) {
		delete(f.cache, key)
		return false
	}
	return true
}

func (f *metricsAuthFilter) recordAllowed(key metricsAuthCacheKey, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cache) >= metricsAuthCacheMaxEntries {
		for k, v := range f.cache {
			if !now.Before(v.expiresAt) {
				delete(f.cache, k)
			}
		}
		if len(f.cache) >= metricsAuthCacheMaxEntries {
			var oldestKey metricsAuthCacheKey
			var oldestExp time.Time
			first := true
			for k, v := range f.cache {
				if first || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
					first = false
				}
			}
			if !first {
				delete(f.cache, oldestKey)
			}
		}
	}
	f.cache[key] = metricsAuthCacheEntry{expiresAt: now.Add(metricsAuthCacheTTL)}
}

func (f *metricsAuthFilter) wrap(log logr.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(authz, "Bearer ")
		token = strings.TrimSpace(token)
		if !ok || token == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		now := f.now()
		cacheKey := metricsAuthCacheKey{
			tokenHash: sha256.Sum256([]byte(token)),
			path:      r.URL.Path,
		}
		if f.isCachedAllowed(cacheKey, now) {
			next.ServeHTTP(w, r)
			return
		}

		user, authenticated, err := f.reviewer.reviewToken(r.Context(), token)
		if err != nil {
			log.Error(err, "Metrics TokenReview request failed")
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if !authenticated {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		allowed, err := f.reviewer.reviewAccess(r.Context(), user, r.URL.Path)
		if err != nil {
			log.Error(err, "Metrics SubjectAccessReview request failed")
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if !allowed {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		f.recordAllowed(cacheKey, now)
		next.ServeHTTP(w, r)
	})
}

// WithMetricsAuth is a controller-runtime metricsserver.FilterProvider using
// native client-go TokenReview + SubjectAccessReview (nonResourceURL "get")
// with a bounded 64-entry SHA-256 bearer-token cache (30s TTL), avoiding
// controller-runtime/pkg/metrics/filters and its k8s.io/apiserver dependency.
func WithMetricsAuth(c *rest.Config, httpClient *http.Client) (metricsserver.Filter, error) {
	cs, err := kubernetes.NewForConfigAndClient(c, httpClient)
	if err != nil {
		return nil, err
	}
	f := newMetricsAuthFilter(&kubeMetricsAuthReviewer{cs: cs}, nil)
	return func(log logr.Logger, handler http.Handler) (http.Handler, error) {
		return f.wrap(log, handler), nil
	}, nil
}
