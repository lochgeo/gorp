package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

func enableCache(cfg *config.Config) {
	cfg.Token.VerifiedCache = config.VerifiedCacheConfig{
		Enabled:    true,
		MaxEntries: 100,
		MaxBytes:   1 << 20,
		TTL:        config.Duration{Duration: 30 * time.Second},
	}
}

// rotateES256Keys replaces the JWKS server keys with a fresh key under the
// same kid and refreshes the manager cache, so previously issued tokens no
// longer verify cryptographically.
func rotateES256Keys(t *testing.T, h *testHarness) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := h.keys["ES256"].kid
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"}
	h.server.SetKeys([]jose.JSONWebKey{jwk})
	if err := h.mgr.IssuerCache(h.issuer()).Refresh(context.Background()); err != nil {
		t.Fatalf("refresh after rotation: %v", err)
	}
}

func restoreES256Keys(t *testing.T, h *testHarness) {
	t.Helper()
	h.server.SetKeys([]jose.JSONWebKey{h.keys["ES256"].jwk})
	if err := h.mgr.IssuerCache(h.issuer()).Refresh(context.Background()); err != nil {
		t.Fatalf("refresh after restore: %v", err)
	}
}

// newFakeClockHarness builds a harness whose verifier and JWKS manager both
// read the mutable clock, for TTL/max_key_age tests.
func newFakeClockHarness(t *testing.T, start time.Time, mutate func(*config.Config)) (*testHarness, *time.Time) {
	t.Helper()
	keys := allTestKeys(t)
	all := make([]jose.JSONWebKey, 0, len(algset.Supported))
	for _, alg := range algset.Supported {
		all = append(all, keys[alg].jwk)
	}
	server := newJWKSServer(all)
	t.Cleanup(server.Close)

	clock := start
	now := func() time.Time { return clock }

	cfg := &config.Config{
		Server:  config.ServerConfig{Listen: ":8080"},
		Metrics: config.MetricsConfig{Listen: ":9090"},
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			Algorithms:   append([]string(nil), algset.Supported...),
		},
		Issuers: []config.IssuerConfig{{
			Issuer:     server.URL(),
			JWKSURL:    server.URL() + "/.well-known/jwks.json",
			Audiences:  []string{"resource-api"},
			Algorithms: append([]string(nil), algset.Supported...),
		}},
		Routes: []config.RouteConfig{{Path: "/", Upstream: "http://127.0.0.1:9002"}},
	}
	if mutate != nil {
		mutate(cfg)
	}
	opts := DefaultJWKSOptions()
	opts.Now = now
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{
		Issuer:    cfg.Issuers[0].Issuer,
		JWKSURL:   cfg.Issuers[0].JWKSURL,
		MaxKeyAge: cfg.Issuers[0].MaxKeyAge.Duration,
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	errs := mgr.Start(ctx)
	cancel()
	if len(errs) != 0 {
		t.Fatalf("initial JWKS fetch failed: %v", errs)
	}
	h := &testHarness{
		keys:     keys,
		server:   server,
		cfg:      cfg,
		mgr:      mgr,
		verifier: NewVerifier(cfg, mgr, now, m),
		metrics:  m,
	}
	return h, &clock
}

func cacheClaims(issuer string, now, exp time.Time) map[string]any {
	return map[string]any{
		"iss":       issuer,
		"sub":       "lochan",
		"aud":       "resource-api",
		"exp":       exp.Unix(),
		"nbf":       now.Add(-time.Minute).Unix(),
		"iat":       now.Unix(),
		"scope":     []string{"read", "write"},
		"client_id": "test-client",
	}
}

func TestVerifiedCacheDisabledByDefault(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	if stats := h.verifier.VerifiedCacheStats(); stats.Enabled {
		t.Fatalf("cache should be disabled by default: %+v", stats)
	}
	token := signToken(t, h.keys["ES256"], baseClaims(h.issuer()))
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	rotateES256Keys(t, h)
	_, err := h.verifier.Verify(context.Background(), token)
	requireAuthError(t, err, ReasonBadSignature)
}

func TestVerifiedCacheHitCloneSafetyAndMetrics(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config) {
		enableCache(cfg)
		cfg.Headers.Identity.ExtraClaims = map[string]string{"X-Gorp-Tenant": "tenant_id"}
	}, nil)
	claims := baseClaims(h.issuer())
	claims["tenant_id"] = "acme"
	token := signToken(t, h.keys["ES256"], claims)

	id1, err := h.verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("first verify (miss): %v", err)
	}
	// Mutating the returned identity must not poison the cached snapshot.
	id1.Subject = "attacker"
	id1.Scopes[0] = "admin"
	id1.ExtraHeaders["X-Gorp-Tenant"] = "evil"

	rotateES256Keys(t, h)

	id2, err := h.verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("cached verify after rotation (hit): %v", err)
	}
	if id2.Subject != "lochan" || id2.Scopes[0] != "read" || id2.ExtraHeaders["X-Gorp-Tenant"] != "acme" {
		t.Fatalf("hit identity = %+v, want pristine snapshot", id2)
	}
	if id2.Algorithm != "ES256" || id2.KeyID != h.keys["ES256"].kid {
		t.Fatalf("hit alg/kid = %s/%s", id2.Algorithm, id2.KeyID)
	}
	// Mutating a hit must not poison later hits either.
	id2.Subject = "attacker2"
	id3, err := h.verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("second hit: %v", err)
	}
	if id3.Subject != "lochan" {
		t.Fatalf("second hit subject = %q, want lochan", id3.Subject)
	}

	stats := h.verifier.VerifiedCacheStats()
	if !stats.Enabled || stats.Hits != 2 || stats.Misses != 1 || stats.Entries != 1 {
		t.Fatalf("stats = %+v, want enabled hits=2 misses=1 entries=1", stats)
	}

	rec := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	want := `gorp_verified_token_cache_hits_total{issuer="` + h.issuer() + `"} 2`
	if !strings.Contains(body, want) {
		t.Fatalf("missing metric %q\n%s", want, body)
	}
	if strings.Contains(body, token) || strings.Contains(body, "lochan") {
		t.Fatalf("metrics leak token/identity data:\n%s", body)
	}
}

// A fresh Verifier (as built on hot reload) starts with an empty cache, so
// policy changes can never serve entries admitted under the old policy.
func TestVerifiedCacheFreshVerifierMisses(t *testing.T) {
	h := newTestHarness(t, enableCache, nil)
	token := signToken(t, h.keys["ES256"], baseClaims(h.issuer()))
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify: %v", err)
	}
	rotateES256Keys(t, h)

	fresh := NewVerifier(h.cfg, h.mgr, time.Now, h.metrics)
	if stats := fresh.VerifiedCacheStats(); stats.Hits != 0 || stats.Entries != 0 {
		t.Fatalf("fresh verifier stats = %+v, want empty", stats)
	}
	_, err := fresh.Verify(context.Background(), token)
	requireAuthError(t, err, ReasonBadSignature)
}

func TestVerifiedCacheTTLExpiry(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	h, clock := newFakeClockHarness(t, start, enableCache)
	token := signToken(t, h.keys["ES256"], cacheClaims(h.issuer(), start, start.Add(10*time.Minute)))

	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify at t0: %v", err)
	}
	rotateES256Keys(t, h)

	*clock = start.Add(10 * time.Second)
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify within TTL (hit): %v", err)
	}

	// Past the 30s TTL cap the entry must not be served; full verification
	// against the rotated JWKS then fails.
	*clock = start.Add(31 * time.Second)
	_, err := h.verifier.Verify(context.Background(), token)
	requireAuthError(t, err, ReasonBadSignature)

	stats := h.verifier.VerifiedCacheStats()
	if stats.Hits != 1 || stats.Misses != 2 || stats.Expirations != 1 || stats.Entries != 0 {
		t.Fatalf("stats = %+v, want hits=1 misses=2 expirations=1 entries=0", stats)
	}
}

func TestVerifiedCacheTTLClampedToExpPlusSkew(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	h, clock := newFakeClockHarness(t, start, func(cfg *config.Config) {
		enableCache(cfg)
		cfg.Token.VerifiedCache.TTL = config.Duration{Duration: time.Hour}
	})
	// exp+skew = start+40s bounds the entry even with a 1h TTL cap.
	token := signToken(t, h.keys["ES256"], cacheClaims(h.issuer(), start, start.Add(10*time.Second)))
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify at t0: %v", err)
	}
	rotateES256Keys(t, h)

	*clock = start.Add(39 * time.Second)
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify after exp but within skew (hit): %v", err)
	}

	// Past exp+skew the entry is gone; with the original key restored full
	// verification is authoritative and rejects as expired.
	*clock = start.Add(41 * time.Second)
	restoreES256Keys(t, h)
	_, err := h.verifier.Verify(context.Background(), token)
	requireAuthError(t, err, ReasonExpired)
	if stats := h.verifier.VerifiedCacheStats(); stats.Entries != 0 {
		t.Fatalf("entries = %d, want 0 (expired token never cached/served)", stats.Entries)
	}
}

func TestVerifiedCacheNotYetValidAfterClockRewind(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	h, clock := newFakeClockHarness(t, start, enableCache)
	claims := cacheClaims(h.issuer(), start, start.Add(10*time.Minute))
	claims["nbf"] = start.Add(20 * time.Second).Unix() // within 30s skew at start
	token := signToken(t, h.keys["ES256"], claims)
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify at t0: %v", err)
	}
	// Rewinding before nbf-skew must not serve the hit; full verification
	// rejects as not_yet_valid.
	*clock = start.Add(-20 * time.Second)
	_, err := h.verifier.Verify(context.Background(), token)
	requireAuthError(t, err, ReasonNotYetValid)
}

func TestVerifiedCacheMaxKeyAgeFailClosed(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	h, clock := newFakeClockHarness(t, start, func(cfg *config.Config) {
		enableCache(cfg)
		cfg.Token.VerifiedCache.TTL = config.Duration{Duration: 5 * time.Minute}
		cfg.Issuers[0].MaxKeyAge = config.Duration{Duration: 20 * time.Second}
	})
	token := signToken(t, h.keys["ES256"], cacheClaims(h.issuer(), start, start.Add(10*time.Minute)))
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify at t0: %v", err)
	}

	// Keys are stale (> max_key_age) while the cache entry is still within
	// its TTL: the hit must not be served and full verification fails
	// closed with unknown_kid, exactly as without the cache.
	*clock = start.Add(21 * time.Second)
	_, err := h.verifier.Verify(context.Background(), token)
	requireAuthError(t, err, ReasonUnknownKid)

	// A successful JWKS refresh makes keys usable again; the still-valid
	// entry may then hit.
	*clock = start.Add(22 * time.Second)
	if err := h.mgr.IssuerCache(h.issuer()).Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	id, err := h.verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify after refresh (hit): %v", err)
	}
	if id.Subject != "lochan" {
		t.Fatalf("subject = %q", id.Subject)
	}
	if stats := h.verifier.VerifiedCacheStats(); stats.Hits != 1 {
		t.Fatalf("hits = %d, want 1: %+v", stats.Hits, stats)
	}
}

func TestVerifiedCacheFailuresNotCached(t *testing.T) {
	h := newTestHarness(t, enableCache, nil)
	valid := signToken(t, h.keys["ES256"], baseClaims(h.issuer()))

	if _, err := h.verifier.Verify(context.Background(), tamperSignature(t, valid)); err == nil {
		t.Fatal("tampered token should fail")
	}
	expiredClaims := baseClaims(h.issuer())
	expiredClaims["exp"] = time.Now().Add(-10 * time.Minute).Unix()
	if _, err := h.verifier.Verify(context.Background(), signToken(t, h.keys["ES256"], expiredClaims)); err == nil {
		t.Fatal("expired token should fail")
	}
	unknownIssuer := baseClaims("https://wrong-issuer.invalid")
	if _, err := h.verifier.Verify(context.Background(), signToken(t, h.keys["ES256"], unknownIssuer)); err == nil {
		t.Fatal("unknown-issuer token should fail")
	}

	stats := h.verifier.VerifiedCacheStats()
	if stats.Entries != 0 {
		t.Fatalf("entries = %d, want 0 (failures are never cached): %+v", stats.Entries, stats)
	}
	// The valid token still verifies and is admitted exactly once.
	if _, err := h.verifier.Verify(context.Background(), valid); err != nil {
		t.Fatalf("valid verify: %v", err)
	}
	if stats := h.verifier.VerifiedCacheStats(); stats.Entries != 1 {
		t.Fatalf("entries after valid = %d, want 1", stats.Entries)
	}
}

func TestVerifiedCacheFloodBounds(t *testing.T) {
	const total = 120
	h := newTestHarness(t, func(cfg *config.Config) {
		enableCache(cfg)
		cfg.Token.VerifiedCache.MaxEntries = 50
		cfg.Token.VerifiedCache.TTL = config.Duration{Duration: 5 * time.Minute}
	}, nil)
	k := h.keys["ES256"]
	for i := 0; i < total; i++ {
		claims := baseClaims(h.issuer())
		claims["sub"] = fmt.Sprintf("user-%d", i)
		if _, err := h.verifier.Verify(context.Background(), signToken(t, k, claims)); err != nil {
			t.Fatalf("verify %d: %v", i, err)
		}
	}
	stats := h.verifier.VerifiedCacheStats()
	if stats.Entries != 50 {
		t.Fatalf("entries = %d, want hard cap 50: %+v", stats.Entries, stats)
	}
	if stats.Bytes <= 0 || stats.Bytes > stats.MaxBytes {
		t.Fatalf("bytes = %d, want 0 < bytes <= max_bytes %d", stats.Bytes, stats.MaxBytes)
	}
	if stats.Evictions != total-50 {
		t.Fatalf("evictions = %d, want %d", stats.Evictions, total-50)
	}
}

func TestVerifiedTokenCacheLRUByteCapAndGeneration(t *testing.T) {
	now := time.Now().UTC()
	gen := [32]byte{1}
	c := newVerifiedTokenCache(config.VerifiedCacheConfig{
		Enabled: true, MaxEntries: 3, MaxBytes: 1 << 20, TTL: config.Duration{Duration: time.Minute},
	}, gen, nil)
	put := func(seed, subject string) verifiedCacheKey {
		key := c.keyFor("token-"+seed, "issuer")
		id := &Identity{
			Subject: subject, Issuer: "issuer", Audiences: []string{"resource-api"},
			TokenExpiry: now.Add(time.Hour), Algorithm: "ES256",
		}
		c.put(key, id, now.Add(time.Hour))
		return key
	}
	keyA := put("a", "a")
	keyB := put("b", "b")
	keyC := put("c", "c")
	if _, ok := c.get(keyA, now); !ok { // A becomes most-recently-used
		t.Fatal("get a: want hit")
	}
	keyD := put("d", "d") // evicts LRU (b)
	if _, ok := c.get(keyB, now); ok {
		t.Fatal("get b: want miss (evicted)")
	}
	for name, key := range map[string]verifiedCacheKey{"a": keyA, "c": keyC, "d": keyD} {
		if _, ok := c.get(key, now); !ok {
			t.Fatalf("get %s: want hit", name)
		}
	}
	if stats := c.stats(); stats.Entries != 3 || stats.Evictions != 1 {
		t.Fatalf("stats = %+v, want entries=3 evictions=1", stats)
	}

	// A different policy generation scopes keys apart.
	other := newVerifiedTokenCache(config.VerifiedCacheConfig{
		Enabled: true, MaxEntries: 3, MaxBytes: 1 << 20, TTL: config.Duration{Duration: time.Minute},
	}, [32]byte{2}, nil)
	if _, ok := other.get(other.keyFor("token-a", "issuer"), now); ok {
		t.Fatal("other-generation get: want miss")
	}

	// Oversized entries are never admitted.
	small := newVerifiedTokenCache(config.VerifiedCacheConfig{
		Enabled: true, MaxEntries: 10, MaxBytes: 4096, TTL: config.Duration{Duration: time.Minute},
	}, gen, nil)
	bigKey := small.keyFor("token-big", "issuer")
	small.put(bigKey, &Identity{
		Subject: strings.Repeat("x", 10000), Issuer: "issuer",
		TokenExpiry: now.Add(time.Hour), Algorithm: "ES256",
	}, now.Add(time.Hour))
	if stats := small.stats(); stats.Entries != 0 || stats.Bytes != 0 {
		t.Fatalf("oversized stats = %+v, want empty", stats)
	}

	// Expired entries are not served.
	expKey := c.keyFor("token-exp", "issuer")
	c.put(expKey, &Identity{Subject: "exp", Issuer: "issuer", TokenExpiry: now.Add(time.Hour)}, now.Add(10*time.Second))
	if _, ok := c.get(expKey, now.Add(11*time.Second)); ok {
		t.Fatal("get expired: want miss")
	}
}

func TestVerifiedCacheConcurrentVerify(t *testing.T) {
	h := newTestHarness(t, enableCache, nil)
	k := h.keys["ES256"]
	shared := signToken(t, k, baseClaims(h.issuer()))
	ctx := context.Background()

	workers := make([][]string, 8)
	for g := range workers {
		workers[g] = make([]string, 25)
		for i := range workers[g] {
			if i%2 == 0 {
				claims := baseClaims(h.issuer())
				claims["sub"] = fmt.Sprintf("user-%d-%d", g, i)
				workers[g][i] = signToken(t, k, claims)
			} else {
				workers[g][i] = shared
			}
		}
	}

	errs := make(chan error, 8*25)
	for g := 0; g < 8; g++ {
		go func(g int) {
			for i := 0; i < 25; i++ {
				token := workers[g][i]
				id, err := h.verifier.Verify(ctx, token)
				if err != nil {
					errs <- err
					return
				}
				if id == nil || id.Subject == "" {
					errs <- fmt.Errorf("empty identity")
					return
				}
				// Mutating returned identities must be race-free vs the cache.
				id.Subject = "mutated"
			}
			errs <- nil
		}(g)
	}
	for g := 0; g < 8; g++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent verify: %v", err)
		}
	}
	stats := h.verifier.VerifiedCacheStats()
	if stats.Entries == 0 || stats.Entries > stats.MaxEntries || stats.Bytes > stats.MaxBytes {
		t.Fatalf("stats after concurrency = %+v", stats)
	}
}

func BenchmarkVerifyCached(b *testing.B) {
	h := newTestHarness(b, enableCache, nil)
	token := signToken(b, h.keys["ES256"], baseClaims(h.issuer()))
	ctx := context.Background()
	if _, err := h.verifier.Verify(ctx, token); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id, err := h.verifier.Verify(ctx, token)
		if err != nil {
			b.Fatal(err)
		}
		if id == nil || id.Subject == "" {
			b.Fatal("invalid identity")
		}
	}
}

func BenchmarkVerifyCacheFlood(b *testing.B) {
	h := newTestHarness(b, func(cfg *config.Config) {
		enableCache(cfg)
		cfg.Token.VerifiedCache.MaxEntries = 64
		cfg.Token.VerifiedCache.TTL = config.Duration{Duration: 5 * time.Minute}
	}, nil)
	const tokens = 512
	distinct := make([]string, tokens)
	k := h.keys["ES256"]
	for i := range distinct {
		claims := baseClaims(h.issuer())
		claims["sub"] = fmt.Sprintf("user-%d", i)
		distinct[i] = signToken(b, k, claims)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := h.verifier.Verify(ctx, distinct[i%tokens]); err != nil {
			b.Fatal(err)
		}
	}
}
