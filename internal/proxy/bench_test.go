package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/auth"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

func benchEchoUpstream(b *testing.B, body string) *httptest.Server {
	b.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	b.Cleanup(srv.Close)
	return srv
}

func benchHandler(b *testing.B, cfg *config.Config, verifier TokenVerifier) *Handler {
	b.Helper()
	if verifier == nil {
		verifier = &stubVerifier{}
	}
	h, err := New(cfg, verifier, metrics.New("test"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatal(err)
	}
	return h
}

func benchServeHTTP(b *testing.B, h http.Handler, newReq func() *http.Request) {
	b.Helper()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newReq())
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func benchManyHeaders() http.Header {
	hdr := make(http.Header, 32)
	for i := 0; i < 32; i++ {
		hdr.Set(fmt.Sprintf("X-Bench-%02d", i), "value")
	}
	return hdr
}

func benchIP(n uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
}

func BenchmarkIPRateLimiter(b *testing.B) {
	b.Run("ParallelDistinctIPs", func(b *testing.B) {
		l := NewIPRateLimiter(1000, 10, nil)
		var counter atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				l.Allow(benchIP(uint32(counter.Add(1))))
			}
		})
	})

	b.Run("AtCapacityNewIP", func(b *testing.B) {
		l := NewIPRateLimiter(1000, 1000, nil)
		for i := 0; i < defaultRateLimiterMaxEntries; i++ {
			l.Allow(benchIP(uint32(i)))
		}
		if got := l.entryCount(); got != defaultRateLimiterMaxEntries {
			b.Fatalf("limiter entries = %d, want %d", got, defaultRateLimiterMaxEntries)
		}
		var counter atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				l.Allow(benchIP(uint32(counter.Add(1)) + defaultRateLimiterMaxEntries))
			}
		})
	})
}

func BenchmarkServeHTTP(b *testing.B) {
	b.Run("NoAuthFastPath", func(b *testing.B) {
		upstream := benchEchoUpstream(b, "hello")
		h := benchHandler(b, &config.Config{
			Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.URL, Auth: boolPtr(false)}},
		}, nil)
		benchServeHTTP(b, h, func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "/echo", nil)
		})
	})

	b.Run("AuthenticatedES256", func(b *testing.B) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "bench-es256", Algorithm: "ES256", Use: "sig"}
		jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
		}))
		b.Cleanup(jwksSrv.Close)

		m := metrics.New("test")
		mgr := auth.NewJWKSManager([]auth.IssuerSpec{{
			Issuer:  jwksSrv.URL,
			JWKSURL: jwksSrv.URL + "/.well-known/jwks.json",
		}}, &auth.HTTPJWKSSource{Client: auth.NewJWKSHTTPClient(5 * time.Second)}, auth.DefaultJWKSOptions(), m)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if errs := mgr.Start(ctx); len(errs) != 0 {
			cancel()
			b.Fatalf("JWKS start: %v", errs)
		}
		cancel()

		upstream := benchEchoUpstream(b, "hello")
		cfg := &config.Config{
			Token: config.TokenConfig{
				ClockSkew:    config.Duration{Duration: 30 * time.Second},
				MaxSizeBytes: 12288,
				Algorithms:   []string{"ES256"},
			},
			Issuers: []config.IssuerConfig{{
				Issuer:     jwksSrv.URL,
				JWKSURL:    jwksSrv.URL + "/.well-known/jwks.json",
				Audiences:  []string{"resource-api"},
				Algorithms: []string{"ES256"},
			}},
			Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.URL}},
		}
		verifier := auth.NewVerifier(cfg, mgr, time.Now, m)

		now := time.Now().UTC()
		payload, _ := json.Marshal(map[string]any{
			"iss":   jwksSrv.URL,
			"sub":   "bench",
			"aud":   "resource-api",
			"exp":   now.Add(24 * time.Hour).Unix(),
			"nbf":   now.Add(-time.Minute).Unix(),
			"iat":   now.Unix(),
			"scope": []string{"read"},
		})
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.ES256, Key: priv},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), "bench-es256"),
		)
		if err != nil {
			b.Fatal(err)
		}
		jws, err := signer.Sign(payload)
		if err != nil {
			b.Fatal(err)
		}
		token, err := jws.CompactSerialize()
		if err != nil {
			b.Fatal(err)
		}

		h, err := New(cfg, verifier, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			b.Fatal(err)
		}
		benchServeHTTP(b, h, func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "/echo", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			return req
		})
	})

	b.Run("HeaderAllowlistOffManyHeaders", func(b *testing.B) {
		upstream := benchEchoUpstream(b, "hello")
		h := benchHandler(b, &config.Config{
			Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.URL, Auth: boolPtr(false)}},
		}, nil)
		benchServeHTTP(b, h, func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "/echo", nil)
			req.Header = benchManyHeaders()
			return req
		})
	})

	b.Run("HeaderAllowlistOnManyHeaders", func(b *testing.B) {
		upstream := benchEchoUpstream(b, "hello")
		allowed := make([]string, 0, 16)
		for i := 0; i < 16; i++ {
			allowed = append(allowed, fmt.Sprintf("X-Bench-%02d", i))
		}
		h := benchHandler(b, &config.Config{
			Routes: []config.RouteConfig{{
				Path: "/", Upstream: upstream.URL, Auth: boolPtr(false), HeaderAllowlist: allowed,
			}},
		}, nil)
		benchServeHTTP(b, h, func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "/echo", nil)
			req.Header = benchManyHeaders()
			return req
		})
	})

	b.Run("MultiUpstreamRetry", func(b *testing.B) {
		dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := dead.URL
		dead.Close()
		upstream := benchEchoUpstream(b, "hello")
		h := benchHandler(b, &config.Config{
			Routes: []config.RouteConfig{{
				Path: "/", Upstreams: []string{deadURL, upstream.URL}, Auth: boolPtr(false), Retries: 1,
			}},
		}, nil)
		benchServeHTTP(b, h, func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "/echo", nil)
		})
	})

	b.Run("BodyCopyingResponse", func(b *testing.B) {
		payload := strings.Repeat("0123456789abcdef", 4096) // 64 KiB
		upstream := benchEchoUpstream(b, payload)
		h := benchHandler(b, &config.Config{
			Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.URL, Auth: boolPtr(false)}},
		}, nil)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/echo", nil))
			if rec.Code != http.StatusOK || rec.Body.Len() != len(payload) {
				b.Fatalf("status=%d bodyLen=%d, want 200/%d", rec.Code, rec.Body.Len(), len(payload))
			}
		}
	})
}
