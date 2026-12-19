package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

func TestJWKSPrivateKeyRejected(t *testing.T) {
	keys := allTestKeys(t)
	priv := keys["PS256"]
	server := newJWKSServer([]jose.JSONWebKey{{
		Key:       priv.signerKey,
		KeyID:     priv.kid,
		Algorithm: priv.alg,
		Use:       "sig",
	}})
	t.Cleanup(server.Close)
	mgr := NewJWKSManager([]IssuerSpec{{
		Issuer:  server.URL(),
		JWKSURL: server.URL() + "/.well-known/jwks.json",
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, DefaultJWKSOptions(), metrics.New("test"))
	if mgr.Ready() {
		t.Fatal("manager should not be ready before fetch")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errs := mgr.Start(ctx)
	if len(errs) != 1 {
		t.Fatalf("expected private JWKS to be rejected, errors=%v", errs)
	}
	if mgr.Ready() {
		t.Fatal("manager should not be ready after rejected JWKS")
	}
}

func TestJWKSRedirectPolicy(t *testing.T) {
	keys := allTestKeys(t)
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}}

	t.Run("same-origin redirects up to limit succeed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/r0":
				http.Redirect(w, r, "/r1", http.StatusFound)
			case "/r1":
				http.Redirect(w, r, "/r2", http.StatusFound)
			case "/r2":
				http.Redirect(w, r, "/r3", http.StatusFound)
			case "/r3":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(jwks)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		// Caller-supplied client without a redirect policy still gets enforcement.
		src := &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}
		res, err := src.Fetch(context.Background(), JWKSRequest{URL: srv.URL + "/r0"})
		if err != nil {
			t.Fatalf("same-origin redirect chain should succeed: %v", err)
		}
		if res.KeySet == nil || len(res.KeySet.Keys) != 1 {
			t.Fatalf("unexpected keyset: %+v", res.KeySet)
		}
	})

	t.Run("redirect limit and loops rejected", func(t *testing.T) {
		var finalHits int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/t0":
				http.Redirect(w, r, "/t1", http.StatusFound)
			case "/t1":
				http.Redirect(w, r, "/t2", http.StatusFound)
			case "/t2":
				http.Redirect(w, r, "/t3", http.StatusFound)
			case "/t3":
				http.Redirect(w, r, "/t4", http.StatusFound)
			case "/t4":
				finalHits++
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(jwks)
			case "/loop":
				http.Redirect(w, r, "/loop", http.StatusFound)
			}
		}))
		defer srv.Close()
		src := &HTTPJWKSSource{}
		if _, err := src.Fetch(context.Background(), JWKSRequest{URL: srv.URL + "/t0"}); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("4 redirects should be rejected, got %v", err)
		}
		if finalHits != 0 {
			t.Fatalf("redirect target was fetched %d times", finalHits)
		}
		if _, err := src.Fetch(context.Background(), JWKSRequest{URL: srv.URL + "/loop"}); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("redirect loop should be rejected, got %v", err)
		}
	})

	t.Run("cross-origin redirect rejected and surfaces in metrics", func(t *testing.T) {
		var targetHits int
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(jwks)
		}))
		defer target.Close()
		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/jwks", http.StatusFound)
		}))
		defer source.Close()
		src := &HTTPJWKSSource{}
		if _, err := src.Fetch(context.Background(), JWKSRequest{URL: source.URL + "/jwks"}); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("cross-origin redirect should be rejected, got %v", err)
		}
		if targetHits != 0 {
			t.Fatalf("cross-origin target was fetched %d times", targetHits)
		}

		m := metrics.New("test")
		mgr := NewJWKSManager([]IssuerSpec{{Issuer: source.URL, JWKSURL: source.URL + "/jwks"}},
			src, DefaultJWKSOptions(), m)
		errs := mgr.Start(context.Background())
		if len(errs) != 1 {
			t.Fatalf("expected JWKS manager error, got %v", errs)
		}
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		want := `gorp_jwks_refreshes_total{issuer="` + source.URL + `",result="error"} 1`
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("missing JWKS error metric %q\n%s", want, rec.Body.String())
		}
	})

	t.Run("https to http downgrade rejected", func(t *testing.T) {
		var plainHits int
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			plainHits++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(jwks)
		}))
		defer plain.Close()
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+"/jwks", http.StatusFound)
		}))
		defer tlsSrv.Close()
		src := &HTTPJWKSSource{Client: tlsSrv.Client()}
		if _, err := src.Fetch(context.Background(), JWKSRequest{URL: tlsSrv.URL + "/jwks"}); err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("https to http redirect should be rejected, got %v", err)
		}
		if plainHits != 0 {
			t.Fatalf("http downgrade target was fetched %d times", plainHits)
		}
	})
}

func TestJWKSRefreshJitterAndMaxKeyAge(t *testing.T) {
	base := 5 * time.Minute
	span := time.Duration(int64(base) * jwksRefreshJitterPercent / 100)
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)

	t.Run("distribution stays within +/-15% band", func(t *testing.T) {
		var r float64
		opts := DefaultJWKSOptions()
		opts.TTL = base
		opts.Jitter = func() float64 { return r }
		cache := NewIssuerJWKS(IssuerSpec{Issuer: "issuer", JWKSURL: "http://issuer/jwks"}, nil, opts, metrics.New("test"))
		minDelay, maxDelay := base+span, base-span
		for i := 0; i <= 20; i++ {
			r = float64(i) / 20
			delay := cache.nextRefreshDeadline(now, 0).Sub(now)
			if delay < base-span || delay > base+span {
				t.Fatalf("r=%.2f delay=%v outside [%v, %v]", r, delay, base-span, base+span)
			}
			if delay < minDelay {
				minDelay = delay
			}
			if delay > maxDelay {
				maxDelay = delay
			}
		}
		if minDelay != base-span || maxDelay != base+span {
			t.Fatalf("jitter range = [%v, %v], want [%v, %v]", minDelay, maxDelay, base-span, base+span)
		}
	})

	t.Run("cache-control max-age also jittered", func(t *testing.T) {
		var r float64 = 0
		opts := DefaultJWKSOptions()
		opts.TTL = time.Hour
		opts.Jitter = func() float64 { return r }
		cache := NewIssuerJWKS(IssuerSpec{Issuer: "issuer", JWKSURL: "http://issuer/jwks"}, nil, opts, metrics.New("test"))
		delay := cache.nextRefreshDeadline(now, time.Minute).Sub(now)
		if want := time.Minute - time.Minute*time.Duration(jwksRefreshJitterPercent)/100; delay != want {
			t.Fatalf("max-age jittered delay = %v, want %v", delay, want)
		}
	})

	t.Run("jitter never exceeds max_key_age", func(t *testing.T) {
		for _, maxAge := range []time.Duration{
			base + 10*time.Second, // inside the upper half of the jitter band
			2 * time.Minute,       // shorter than the minimum jittered interval
		} {
			for _, r := range []float64{0, 0.5, 1} {
				opts := DefaultJWKSOptions()
				opts.TTL = base
				opts.Jitter = func() float64 { return r }
				cache := NewIssuerJWKS(IssuerSpec{
					Issuer: "issuer", JWKSURL: "http://issuer/jwks", MaxKeyAge: maxAge,
				}, nil, opts, metrics.New("test"))
				deadline := cache.nextRefreshDeadline(now, 0)
				if deadline.Before(now) {
					t.Fatalf("max_key_age=%v r=%.1f scheduled in the past: %v", maxAge, r, deadline)
				}
				if deadline.After(now.Add(maxAge)) {
					t.Fatalf("max_key_age=%v r=%.1f deadline=%v exceeds staleness bound %v", maxAge, r, deadline, now.Add(maxAge))
				}
			}
		}
	})
}

func TestJWKSRetryBackoffJitter(t *testing.T) {
	var r = 1.0
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits++
		http.Error(w, "idp unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	now := time.Now().UTC()
	opts := DefaultJWKSOptions()
	opts.RetryInterval = 5 * time.Second
	opts.Now = func() time.Time { return now }
	opts.Jitter = func() float64 { return r }
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{Issuer: server.URL, JWKSURL: server.URL}},
		&HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if errs := mgr.Start(ctx); len(errs) != 1 {
		t.Fatalf("Start errors = %v, want 1", errs)
	}
	if hits != 1 {
		t.Fatalf("hits after failed Start = %d, want 1", hits)
	}
	wantRetry := now.Add(5*time.Second + 750*time.Millisecond)
	st := mgr.Status()[0]
	if st.NextRefresh != wantRetry.UTC().Format(time.RFC3339) {
		t.Fatalf("next_refresh after failure = %q, want %q", st.NextRefresh, wantRetry.UTC().Format(time.RFC3339))
	}
	if st.SecondsUntilRefresh <= 0 {
		t.Fatalf("seconds_until_refresh after failure = %v, want positive retry countdown", st.SecondsUntilRefresh)
	}

	// Before the jittered retry deadline, MaybeRefresh must not fetch again.
	now = now.Add(5 * time.Second)
	if err := mgr.IssuerCache(server.URL).MaybeRefresh(ctx); err != nil {
		t.Fatalf("MaybeRefresh before retry deadline: %v", err)
	}
	if hits != 1 {
		t.Fatalf("hits before retry deadline = %d, want 1", hits)
	}

	// At the deadline, retry with a new jittered backoff (minimum side).
	r = 0
	now = now.Add(750 * time.Millisecond)
	if err := mgr.IssuerCache(server.URL).MaybeRefresh(ctx); err == nil {
		t.Fatal("expected retry fetch to fail")
	}
	if hits != 2 {
		t.Fatalf("hits at retry deadline = %d, want 2", hits)
	}
	wantRetry = now.Add(5*time.Second - 750*time.Millisecond)
	if got := mgr.Status()[0].NextRefresh; got != wantRetry.UTC().Format(time.RFC3339) {
		t.Fatalf("next_refresh after retry failure = %q, want %q", got, wantRetry.UTC().Format(time.RFC3339))
	}
}

type delayedJWKSSource struct {
	delay time.Duration
	keys  *jose.JSONWebKeySet
	hits  atomic.Int32
}

func (s *delayedJWKSSource) Fetch(ctx context.Context, req JWKSRequest) (*JWKSFetchResult, error) {
	s.hits.Add(1)
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return &JWKSFetchResult{KeySet: s.keys}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestJWKSStartParallelAcrossIssuers(t *testing.T) {
	keys := allTestKeys(t)
	src := &delayedJWKSSource{
		delay: 300 * time.Millisecond,
		keys:  &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}},
	}
	specs := []IssuerSpec{
		{Issuer: "issuer-1", JWKSURL: "http://issuer-1/jwks"},
		{Issuer: "issuer-2", JWKSURL: "http://issuer-2/jwks"},
		{Issuer: "issuer-3", JWKSURL: "http://issuer-3/jwks"},
	}
	mgr := NewJWKSManager(specs, src, DefaultJWKSOptions(), metrics.New("test"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	errs := mgr.Start(ctx)
	elapsed := time.Since(start)
	if len(errs) != 0 {
		t.Fatalf("Start errors: %v", errs)
	}
	if got := src.hits.Load(); got != 3 {
		t.Fatalf("Start fetch hits = %d, want 3", got)
	}
	if elapsed >= 650*time.Millisecond {
		t.Fatalf("Start took %v for 3 x 300ms fetches; expected concurrent execution (~300ms)", elapsed)
	}
	if !mgr.Ready() {
		t.Fatal("manager should be ready after parallel Start")
	}
}

type barrierJWKSSource struct {
	keys         *jose.JSONWebKeySet
	hits         atomic.Int32
	mu           sync.Mutex
	refreshCalls int
	allEntered   chan struct{}
}

func (s *barrierJWKSSource) Fetch(ctx context.Context, req JWKSRequest) (*JWKSFetchResult, error) {
	n := s.hits.Add(1)
	if n <= 3 {
		return &JWKSFetchResult{KeySet: s.keys}, nil
	}
	s.mu.Lock()
	s.refreshCalls++
	if s.refreshCalls == 3 {
		close(s.allEntered)
	}
	s.mu.Unlock()
	select {
	case <-s.allEntered:
		return &JWKSFetchResult{KeySet: s.keys}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestJWKSBackgroundRefreshParallelAcrossIssuers(t *testing.T) {
	keys := allTestKeys(t)
	src := &barrierJWKSSource{
		keys:       &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}},
		allEntered: make(chan struct{}),
	}
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	var nowNanos atomic.Int64
	nowNanos.Store(now.UnixNano())
	opts := DefaultJWKSOptions()
	opts.TTL = time.Hour
	opts.Now = func() time.Time { return time.Unix(0, nowNanos.Load()).UTC() }
	opts.Jitter = func() float64 { return 0.5 }
	specs := []IssuerSpec{
		{Issuer: "issuer-1", JWKSURL: "http://issuer-1/jwks"},
		{Issuer: "issuer-2", JWKSURL: "http://issuer-2/jwks"},
		{Issuer: "issuer-3", JWKSURL: "http://issuer-3/jwks"},
	}
	mgr := NewJWKSManager(specs, src, opts, metrics.New("test"))
	backgroundCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if errs := mgr.Start(backgroundCtx); len(errs) != 0 {
		t.Fatalf("Start errors: %v", errs)
	}

	advanced := now.Add(2 * time.Hour)
	nowNanos.Store(advanced.UnixNano())
	runDone := make(chan struct{})
	go func() {
		mgr.Run(backgroundCtx, 10*time.Millisecond)
		close(runDone)
	}()

	select {
	case <-src.allEntered:
	case <-time.After(500 * time.Millisecond):
		cancel()
		t.Fatal("background refresh did not enter all 3 issuer fetches concurrently")
	}

	deadline := time.Now().Add(time.Second)
	for {
		allRefreshed := true
		for _, st := range mgr.Status() {
			if st.LastSuccess != advanced.UTC().Format(time.RFC3339) {
				allRefreshed = false
				break
			}
		}
		if allRefreshed {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("parallel background refresh did not complete")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
	if got := src.hits.Load(); got != 6 {
		t.Fatalf("total fetch hits = %d, want 6 (3 initial + 3 refreshed)", got)
	}
}

type blockingJWKSSource struct {
	first   *jose.JSONWebKeySet
	started chan struct{}
	release chan struct{}
	hits    atomic.Int32
}

func (s *blockingJWKSSource) Fetch(ctx context.Context, req JWKSRequest) (*JWKSFetchResult, error) {
	n := s.hits.Add(1)
	if n == 1 {
		return &JWKSFetchResult{KeySet: s.first}, nil
	}
	if n == 2 {
		close(s.started)
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &JWKSFetchResult{KeySet: s.first}, nil
}

func TestJWKSUnknownKidDoesNotBlockBehindInFlightRefresh(t *testing.T) {
	keys := allTestKeys(t)
	src := &blockingJWKSSource{
		first:   &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	opts := DefaultJWKSOptions()
	opts.Now = func() time.Time { return now }
	opts.Cooldown = 10 * time.Second
	cache := NewIssuerJWKS(IssuerSpec{Issuer: "issuer", JWKSURL: "http://issuer/jwks"}, src, opts, metrics.New("test"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cache.Refresh(ctx); err != nil {
		t.Fatalf("initial Refresh: %v", err)
	}
	if got := src.hits.Load(); got != 1 {
		t.Fatalf("initial fetch hits = %d, want 1", got)
	}

	// Advance past the initial-fetch cooldown, then start one unknown-kid lookup
	// that acquires refreshMu and blocks inside Fetch.
	now = now.Add(11 * time.Second)
	firstDone := make(chan error, 1)
	go func() {
		_, err := cache.Lookup(ctx, "missing-kid")
		firstDone <- err
	}()
	select {
	case <-src.started:
	case <-time.After(time.Second):
		t.Fatal("triggering unknown-kid refresh did not start")
	}

	// Concurrent unknown-kid lookups must fail fast instead of queuing on
	// refreshMu while the fetch is blocked.
	const waiters = 16
	errCh := make(chan error, waiters)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := cache.Lookup(ctx, "missing-kid")
			errCh <- err
		}()
	}
	allDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(allDone)
	}()
	select {
	case <-allDone:
	case <-time.After(500 * time.Millisecond):
		close(src.release)
		t.Fatalf("%d concurrent unknown-kid lookups blocked behind in-flight refresh", waiters)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		close(src.release)
		t.Fatalf("concurrent unknown-kid lookups took %v, want prompt failure", elapsed)
	}
	close(errCh)
	for err := range errCh {
		if !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("concurrent unknown-kid lookup error = %v, want ErrUnknownKey", err)
		}
	}
	if got := src.hits.Load(); got != 2 {
		close(src.release)
		t.Fatalf("fetch hits while one refresh is blocked = %d, want 2 (initial + one unknown-kid refresh)", got)
	}

	close(src.release)
	select {
	case err := <-firstDone:
		if !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("triggering unknown-kid lookup error = %v, want ErrUnknownKey", err)
		}
	case <-time.After(time.Second):
		t.Fatal("triggering unknown-kid lookup did not finish after release")
	}
	if got := src.hits.Load(); got != 2 {
		t.Fatalf("fetch hits after release = %d, want 2", got)
	}
}

func TestJWKSCacheControlMaxAgeCap(t *testing.T) {
	if got := parseCacheMaxAge("max-age=99999999999"); got != maxCacheControlMaxAge {
		t.Fatalf("overflowing max-age = %v, want clamp to %v", got, maxCacheControlMaxAge)
	}
	if got := parseCacheMaxAge("max-age=315360000"); got != 315360000*time.Second {
		t.Fatalf("large max-age = %v, want 315360000s", got)
	}
	if got := parseCacheMaxAge(`public, max-age="60"`); got != time.Minute {
		t.Fatalf("quoted max-age = %v, want 1m", got)
	}

	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	newCache := func(ttl time.Duration) *IssuerJWKS {
		opts := DefaultJWKSOptions()
		opts.TTL = ttl
		opts.Jitter = func() float64 { return 0.5 } // zero offset
		return NewIssuerJWKS(IssuerSpec{Issuer: "issuer", JWKSURL: "http://issuer/jwks"}, nil, opts, metrics.New("test"))
	}

	const ttl = 5 * time.Minute
	for _, tc := range []struct {
		name         string
		cacheControl string
		ttl          time.Duration
		want         time.Duration
	}{
		{"max-age longer than TTL capped at TTL", "max-age=315360000", ttl, ttl},
		{"overflowing max-age capped at TTL", "max-age=99999999999", ttl, ttl},
		{"normal max-age shortens TTL", "max-age=60", ttl, time.Minute},
		{"tiny max-age floored", "max-age=1", ttl, minCacheControlMaxAge},
		{"configured shorter TTL wins over floor", "max-age=1", 10 * time.Second, 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := newCache(tc.ttl).nextRefreshDeadline(now, parseCacheMaxAge(tc.cacheControl)).Sub(now)
			if got != tc.want {
				t.Fatalf("scheduled interval = %v, want %v", got, tc.want)
			}
			if got <= 0 {
				t.Fatalf("scheduled interval = %v, must be positive and not in the past", got)
			}
		})
	}

	keys := allTestKeys(t)
	for _, cacheControl := range []string{"max-age=315360000", "max-age=99999999999"} {
		t.Run("manager/"+cacheControl, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", cacheControl)
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}})
			}))
			defer server.Close()
			opts := DefaultJWKSOptions()
			opts.TTL = ttl
			opts.Now = func() time.Time { return now }
			opts.Jitter = func() float64 { return 0.5 }
			mgr := NewJWKSManager([]IssuerSpec{{Issuer: server.URL, JWKSURL: server.URL}},
				&HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, metrics.New("test"))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if errs := mgr.Start(ctx); len(errs) != 0 {
				t.Fatalf("Start: %v", errs)
			}
			st := mgr.Status()[0]
			want := now.Add(ttl).UTC().Format(time.RFC3339)
			if st.NextRefresh != want {
				t.Fatalf("next_refresh = %q, want %q", st.NextRefresh, want)
			}
			if !st.Ready {
				t.Fatal("cache should be ready")
			}
		})
	}
}

func TestJWKSMaxKeyAgeStaleness(t *testing.T) {
	keys := allTestKeys(t)
	var mu sync.Mutex
	fail := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		shouldFail := fail
		mu.Unlock()
		if shouldFail {
			http.Error(w, "idp unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}})
	}))
	defer server.Close()

	now := time.Now().UTC()
	opts := DefaultJWKSOptions()
	opts.Now = func() time.Time { return now }
	opts.TTL = time.Hour

	cfg := &config.Config{
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			Algorithms:   []string{"PS256"},
		},
		Issuers: []config.IssuerConfig{{
			Issuer: server.URL, JWKSURL: server.URL, Audiences: []string{"resource-api"},
			Algorithms: []string{"PS256"},
		}},
	}
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{
		Issuer: server.URL, JWKSURL: server.URL, MaxKeyAge: time.Hour,
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if errs := mgr.Start(ctx); len(errs) != 0 {
		t.Fatalf("Start: %v", errs)
	}
	verifier := NewVerifier(cfg, mgr, time.Now, m)
	token := signToken(t, keys["PS256"], baseClaims(server.URL))
	if _, err := verifier.Verify(ctx, token); err != nil {
		t.Fatalf("fresh key verify: %v", err)
	}
	if !mgr.Ready() || !mgr.Status()[0].Ready {
		t.Fatal("fresh cache should be ready")
	}

	// Past max_key_age while refresh fails: cache fails closed.
	now = now.Add(2 * time.Hour)
	mu.Lock()
	fail = true
	mu.Unlock()
	if err := mgr.IssuerCache(server.URL).MaybeRefresh(ctx); err == nil {
		t.Fatal("expected refresh failure")
	}
	if mgr.Ready() {
		t.Fatal("stale cache should not be ready")
	}
	if mgr.IssuerCache(server.URL).Ready() {
		t.Fatal("stale issuer cache should not be ready")
	}
	if mgr.Status()[0].Ready {
		t.Fatal("stale admin status should not be ready")
	}
	_, err := verifier.Verify(ctx, token)
	requireAuthError(t, err, ReasonUnknownKid)

	// A successful refresh restores readiness and verification.
	mu.Lock()
	fail = false
	mu.Unlock()
	if err := mgr.IssuerCache(server.URL).Refresh(ctx); err != nil {
		t.Fatalf("recovery Refresh: %v", err)
	}
	if !mgr.Ready() {
		t.Fatal("cache should be ready after successful refresh")
	}
	if _, err := verifier.Verify(ctx, token); err != nil {
		t.Fatalf("verify after refresh: %v", err)
	}

	// max_key_age: 0 preserves unbounded behavior.
	unbounded := NewJWKSManager([]IssuerSpec{{
		Issuer: server.URL, JWKSURL: server.URL, MaxKeyAge: 0,
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	if errs := unbounded.Start(ctx); len(errs) != 0 {
		t.Fatalf("unbounded Start: %v", errs)
	}
	now = now.Add(1000 * time.Hour)
	if !unbounded.Ready() {
		t.Fatal("max_key_age=0 should keep cache ready indefinitely")
	}
	key, err := unbounded.Lookup(ctx, server.URL, keys["PS256"].kid)
	if err != nil || key.JWK.KeyID != keys["PS256"].kid {
		t.Fatalf("unbounded lookup: key=%v err=%v", key.JWK.KeyID, err)
	}
}

func TestJWKSConditionalRefreshCacheControlAndStatus(t *testing.T) {
	keys := allTestKeys(t)
	var mu sync.Mutex
	phase := 0
	requests := 0
	var ifNoneMatch []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests++
		ifNoneMatch = append(ifNoneMatch, r.Header.Get("If-None-Match"))
		w.Header().Set("Content-Type", "application/json")
		switch phase {
		case 0:
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Cache-Control", "max-age=60")
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk, keys["ES256"].jwk}})
		case 1:
			if r.Header.Get("If-None-Match") != `"v1"` {
				t.Errorf("phase 1 expected If-None-Match %q, got %q", `"v1"`, r.Header.Get("If-None-Match"))
			}
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Cache-Control", "max-age=60")
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", `"v2"`)
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{keys["PS256"].jwk}})
		}
	}))
	defer server.Close()

	now := time.Now().UTC()
	opts := DefaultJWKSOptions()
	opts.TTL = time.Hour // Cache-Control max-age=60s must override this.
	opts.Cooldown = 10 * time.Second
	opts.Now = func() time.Time { return now }
	opts.Jitter = func() float64 { return 0.5 } // deterministic, zero offset
	cfg := &config.Config{
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			Algorithms:   []string{"PS256", "ES256"},
		},
		Issuers: []config.IssuerConfig{{
			Issuer: server.URL, JWKSURL: server.URL, Audiences: []string{"resource-api"},
			Algorithms: []string{"PS256", "ES256"},
		}},
	}
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{Issuer: server.URL, JWKSURL: server.URL}},
		&HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if errs := mgr.Start(ctx); len(errs) != 0 {
		t.Fatalf("Start: %v", errs)
	}
	verifier := NewVerifier(cfg, mgr, time.Now, m)
	psToken := signToken(t, keys["PS256"], baseClaims(server.URL))
	esToken := signToken(t, keys["ES256"], baseClaims(server.URL))
	if _, err := verifier.Verify(ctx, psToken); err != nil {
		t.Fatalf("PS256: %v", err)
	}

	getReq := func() (int, []string) {
		mu.Lock()
		defer mu.Unlock()
		return requests, append([]string(nil), ifNoneMatch...)
	}
	status := mgr.Status()
	if len(status) != 1 || !status[0].Ready || status[0].KeyCount != 2 || !status[0].ETag || status[0].LastResult != "success" {
		t.Fatalf("unexpected initial status: %+v", status)
	}
	// Before max-age expires, MaybeRefresh should be a no-op.
	now = now.Add(59 * time.Second)
	if err := mgr.IssuerCache(server.URL).MaybeRefresh(ctx); err != nil {
		t.Fatalf("early MaybeRefresh: %v", err)
	}
	if reqCount, _ := getReq(); reqCount != 1 {
		t.Fatalf("requests before max-age = %d, want 1", reqCount)
	}

	// After max-age, conditional refresh returns 304 and keeps cached keys.
	now = now.Add(2 * time.Second)
	mu.Lock()
	phase = 1
	mu.Unlock()
	if err := mgr.IssuerCache(server.URL).MaybeRefresh(ctx); err != nil {
		t.Fatalf("conditional MaybeRefresh: %v", err)
	}
	reqCount, inm := getReq()
	if reqCount != 2 || inm[1] != `"v1"` {
		t.Fatalf("conditional request not sent: requests=%d inm=%v", reqCount, inm)
	}
	if _, err := verifier.Verify(ctx, esToken); err != nil {
		t.Fatalf("ES256 after 304: %v", err)
	}
	status = mgr.Status()
	if status[0].KeyCount != 2 || status[0].LastResult != "not_modified" || status[0].LastError != "" {
		t.Fatalf("unexpected status after 304: %+v", status[0])
	}

	// Next conditional refresh returns a rotated key set with only PS256.
	now = now.Add(61 * time.Second)
	mu.Lock()
	phase = 2
	mu.Unlock()
	if err := mgr.IssuerCache(server.URL).MaybeRefresh(ctx); err != nil {
		t.Fatalf("rotation MaybeRefresh: %v", err)
	}
	reqCount, inm = getReq()
	if reqCount != 3 || inm[2] != `"v1"` {
		t.Fatalf("rotation conditional request mismatch: requests=%d inm=%v", reqCount, inm)
	}
	if _, err := verifier.Verify(ctx, psToken); err != nil {
		t.Fatalf("PS256 after rotation: %v", err)
	}
	_, err := verifier.Verify(ctx, esToken)
	requireAuthError(t, err, ReasonUnknownKid)
	status = mgr.Status()
	if status[0].KeyCount != 1 || status[0].LastResult != "success" || len(status[0].Kids) != 1 || status[0].Kids[0] != keys["PS256"].kid {
		t.Fatalf("unexpected status after rotation: %+v", status[0])
	}
	if reqCount, _ := getReq(); reqCount != 3 {
		t.Fatalf("unknown kid within cooldown triggered extra fetch: requests=%d", reqCount)
	}
}

func TestJWKSCacheHitRefreshAndCooldown(t *testing.T) {
	keys := allTestKeys(t)
	server := newJWKSServer([]jose.JSONWebKey{keys["PS256"].jwk})
	t.Cleanup(server.Close)

	now := time.Now().UTC()
	opts := DefaultJWKSOptions()
	opts.Cooldown = 10 * time.Second
	opts.TTL = time.Hour
	opts.Now = func() time.Time { return now }
	opts.Jitter = func() float64 { return 0.5 } // deterministic, zero offset

	cfg := &config.Config{
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			Algorithms:   []string{"PS256", "ES256"},
		},
		Issuers: []config.IssuerConfig{{
			Issuer:     server.URL(),
			JWKSURL:    server.URL() + "/.well-known/jwks.json",
			Audiences:  []string{"resource-api"},
			Algorithms: []string{"PS256", "ES256"},
		}},
	}
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{
		Issuer:  server.URL(),
		JWKSURL: server.URL() + "/.well-known/jwks.json",
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if errs := mgr.Start(ctx); len(errs) != 0 {
		t.Fatalf("Start errors: %v", errs)
	}
	if !mgr.Ready() {
		t.Fatal("manager should be ready after Start")
	}
	verifier := NewVerifier(cfg, mgr, time.Now, m)

	if _, err := verifier.Verify(ctx, signToken(t, keys["PS256"], baseClaims(server.URL()))); err != nil {
		t.Fatalf("PS256 verify: %v", err)
	}
	if got := server.hits.Load(); got != 1 {
		t.Fatalf("JWKS hits after cached verify = %d, want 1", got)
	}

	// Rotate: add ES256 key, advance clock past cooldown, and verify an ES256 token.
	server.SetKeys([]jose.JSONWebKey{keys["PS256"].jwk, keys["ES256"].jwk})
	now = now.Add(11 * time.Second)
	if _, err := verifier.Verify(ctx, signToken(t, keys["ES256"], baseClaims(server.URL()))); err != nil {
		t.Fatalf("ES256 verify after rotation: %v", err)
	}
	if got := server.hits.Load(); got != 2 {
		t.Fatalf("JWKS hits after unknown kid refresh = %d, want 2", got)
	}

	// Unknown kid attempts inside cooldown must not hammer the JWKS endpoint.
	now = now.Add(11 * time.Second)
	unknown := signTokenWithKid(t, keys["PS256"], "still-unknown", baseClaims(server.URL()))
	_, err := verifier.Verify(ctx, unknown)
	requireAuthError(t, err, ReasonUnknownKid)
	if got := server.hits.Load(); got != 3 {
		t.Fatalf("JWKS hits after first unknown kid = %d, want 3", got)
	}
	_, err = verifier.Verify(ctx, unknown)
	requireAuthError(t, err, ReasonUnknownKid)
	if got := server.hits.Load(); got != 3 {
		t.Fatalf("JWKS hits inside cooldown = %d, want 3", got)
	}

	// TTL-based background refresh.
	now = now.Add(2 * time.Hour)
	if err := mgr.IssuerCache(server.URL()).MaybeRefresh(ctx); err != nil {
		t.Fatalf("MaybeRefresh: %v", err)
	}
	if got := server.hits.Load(); got != 4 {
		t.Fatalf("JWKS hits after TTL refresh = %d, want 4", got)
	}
}
