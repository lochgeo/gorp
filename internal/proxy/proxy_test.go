package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lochgeo/gorp/internal/auth"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

type countingVerifier struct {
	calls    atomic.Int32
	identity *auth.Identity
	err      error
}

func (c *countingVerifier) Verify(_ context.Context, _ string) (*auth.Identity, error) {
	c.calls.Add(1)
	if c.err != nil {
		return nil, c.err
	}
	return c.identity, nil
}

type stubVerifier struct {
	identities map[string]*auth.Identity
	errors     map[string]error
}

func (s *stubVerifier) Verify(_ context.Context, token string) (*auth.Identity, error) {
	if err, ok := s.errors[token]; ok {
		return nil, err
	}
	if id, ok := s.identities[token]; ok {
		return id, nil
	}
	return nil, &auth.AuthError{Status: http.StatusUnauthorized, Reason: auth.ReasonBadSignature, Message: "bad signature"}
}

type upstreamEcho struct {
	Method   string      `json:"method"`
	Path     string      `json:"path"`
	RawQuery string      `json:"query"`
	Name     string      `json:"name"`
	Host     string      `json:"host"`
	Headers  http.Header `json:"headers"`
}

type echoUpstream struct {
	server *httptest.Server
	calls  atomic.Int32
}

func newEchoUpstream(name string) *echoUpstream {
	e := &echoUpstream{}
	e.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(upstreamEcho{
			Method:   r.Method,
			Path:     r.URL.Path,
			RawQuery: r.URL.RawQuery,
			Name:     name,
			Host:     r.Host,
			Headers:  r.Header.Clone(),
		})
	}))
	return e
}

func (e *echoUpstream) Close() { e.server.Close() }

func boolPtr(v bool) *bool { return &v }

func newProxyForTest(t *testing.T, routes []config.RouteConfig, verifier TokenVerifier) *Handler {
	t.Helper()
	return newProxyForConfig(t, &config.Config{
		Server:  config.ServerConfig{Listen: ":8080"},
		Metrics: config.MetricsConfig{Listen: ":9090"},
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
		},
		Routes: routes,
	}, verifier)
}

func newProxyForConfig(t *testing.T, cfg *config.Config, verifier TokenVerifier) *Handler {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h, err := New(cfg, verifier, metrics.New("test"), logger)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	return h
}

func doProxyRequest(t *testing.T, h http.Handler, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return doProxyRequestFrom(t, h, "192.0.2.1:1234", method, target, headers)
}

func doProxyRequestFrom(t *testing.T, h http.Handler, remoteAddr, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON response %q: %v", rec.Body.String(), err)
	}
	return out
}

func TestPublicRouteStripsCredentialHeaders(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/health", Upstream: upstream.server.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	rec := doProxyRequest(t, h, http.MethodGet, "/health", map[string]string{
		"Authorization":        "Bearer attacker",
		"X-Gorp-Subject":       "attacker",
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Extra":         "evil",
		"X-Normal":             "keep-me",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("Authorization") != "" {
		t.Fatalf("Authorization leaked upstream: %q", echo.Headers.Get("Authorization"))
	}
	for k := range echo.Headers {
		if strings.HasPrefix(strings.ToLower(k), "x-gorp-") {
			t.Fatalf("unexpected identity header leaked upstream: %s", k)
		}
	}
	if echo.Headers.Get("X-Normal") != "keep-me" {
		t.Fatalf("normal header missing: %v", echo.Headers)
	}
}

func TestProtectedRouteMissingAndMalformedBearer(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.server.URL,
	}}, &stubVerifier{})

	rec := doProxyRequest(t, h, http.MethodGet, "/whoami", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	body := decodeJSONMap(t, rec)
	if body["reason"] != auth.ReasonMissingToken {
		t.Fatalf("missing token reason = %v", body["reason"])
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate header")
	}

	for _, authHeader := range []string{"Basic abc", "Bearer", "Bearer a b", "bearer"} {
		rec = doProxyRequest(t, h, http.MethodGet, "/whoami", map[string]string{"Authorization": authHeader})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("header %q status = %d, want 401", authHeader, rec.Code)
		}
		body = decodeJSONMap(t, rec)
		if body["reason"] != auth.ReasonInvalidToken {
			t.Fatalf("header %q reason = %v", authHeader, body["reason"])
		}
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("upstream called %d times for rejected requests", upstream.calls.Load())
	}
}

func TestValidTokenInjectsIdentityHeaders(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	expiry := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject:     "lochan",
			Issuer:      "http://localhost:9001",
			ClientID:    "test-client",
			Audiences:   []string{"resource-api"},
			Scopes:      []string{"read", "write"},
			TokenExpiry: expiry,
			Algorithm:   "PS256",
			KeyID:       "rsa-ps256-001",
		},
	}}
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.server.URL,
	}}, verifier)
	rec := doProxyRequest(t, h, http.MethodGet, "/whoami?x=1", map[string]string{
		"Authorization":   "Bearer valid-token",
		"X-Gorp-Subject":  "attacker",
		"X-Gorp-Audience": "evil",
		"X-Gorp-Extra":    "evil",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Path != "/whoami" || echo.RawQuery != "x=1" {
		t.Fatalf("upstream request = %s?%s", echo.Path, echo.RawQuery)
	}
	want := map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
		"X-Gorp-Issuer":        "http://localhost:9001",
		"X-Gorp-Client-Id":     "test-client",
		"X-Gorp-Audience":      "resource-api",
		"X-Gorp-Scope":         "read write",
		"X-Gorp-Token-Expiry":  "2026-12-19T08:00:00Z",
	}
	for k, v := range want {
		if got := echo.Headers.Get(k); got != v {
			t.Fatalf("%s = %q, want %q", k, got, v)
		}
	}
	if echo.Headers.Get("Authorization") != "" {
		t.Fatalf("Authorization leaked upstream: %q", echo.Headers.Get("Authorization"))
	}
	if echo.Headers.Get("X-Gorp-Extra") != "" {
		t.Fatalf("spoofed X-Gorp-Extra leaked upstream")
	}
}

func TestIdentityHeadersSanitized(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject:     "evil\r\nX-Injected: yes",
			Issuer:      "http://localhost:9001",
			ClientID:    "client\nid",
			Audiences:   []string{"resource-api"},
			Scopes:      []string{"read\r\nX-Bad: 1"},
			TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC),
			Algorithm:   "PS256",
		},
	}}
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.server.URL,
	}}, verifier)
	rec := doProxyRequest(t, h, http.MethodGet, "/whoami", map[string]string{"Authorization": "Bearer valid-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("X-Injected") != "" || echo.Headers.Get("X-Bad") != "" {
		t.Fatalf("header injection occurred: %v", echo.Headers)
	}
	if got := echo.Headers.Get("X-Gorp-Subject"); got != "evilX-Injected: yes" {
		t.Fatalf("sanitized subject = %q", got)
	}
	if got := echo.Headers.Get("X-Gorp-Client-Id"); got != "clientid" {
		t.Fatalf("sanitized client id = %q", got)
	}
}

func TestVerifierErrorsReturnStatusAndReason(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{errors: map[string]error{
		"expired": &auth.AuthError{Status: http.StatusUnauthorized, Reason: auth.ReasonExpired, Message: "token is expired"},
		"weird":   errors.New("unexpected verifier failure"),
	}}
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.server.URL,
	}}, verifier)

	rec := doProxyRequest(t, h, http.MethodGet, "/whoami", map[string]string{"Authorization": "Bearer expired"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	body := decodeJSONMap(t, rec)
	if body["reason"] != auth.ReasonExpired {
		t.Fatalf("reason = %v", body["reason"])
	}

	rec = doProxyRequest(t, h, http.MethodGet, "/whoami", map[string]string{"Authorization": "Bearer weird"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unexpected error status = %d, want 401", rec.Code)
	}
	body = decodeJSONMap(t, rec)
	if body["reason"] != auth.ReasonInvalidToken {
		t.Fatalf("reason = %v, want %s", body["reason"], auth.ReasonInvalidToken)
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("upstream called for verifier failures")
	}
}

func TestRequiredScopes(t *testing.T) {
	upstream := newEchoUpstream("admin")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"read-write": {
			Subject: "lochan", Issuer: "issuer", Audiences: []string{"resource-api"},
			Scopes: []string{"read", "write"}, TokenExpiry: time.Now().Add(time.Minute), Algorithm: "PS256",
		},
		"admin": {
			Subject: "admin", Issuer: "issuer", Audiences: []string{"resource-api"},
			Scopes: []string{"read", "admin"}, TokenExpiry: time.Now().Add(time.Minute), Algorithm: "PS256",
		},
	}}
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/admin", Upstream: upstream.server.URL, RequiredScopes: []string{"read", "admin"},
	}}, verifier)

	rec := doProxyRequest(t, h, http.MethodGet, "/admin/users", map[string]string{"Authorization": "Bearer read-write"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing scope status = %d, want 403", rec.Code)
	}
	body := decodeJSONMap(t, rec)
	if body["reason"] != auth.ReasonInsufficientScope {
		t.Fatalf("reason = %v", body["reason"])
	}
	if upstream.calls.Load() != 0 {
		t.Fatal("upstream called on 403")
	}

	rec = doProxyRequest(t, h, http.MethodGet, "/admin/users", map[string]string{"Authorization": "Bearer admin"})
	if rec.Code != http.StatusOK {
		t.Fatalf("with scope status = %d, body=%s", rec.Code, rec.Body.String())
	}
}

func TestLongestPrefixRouting(t *testing.T) {
	root := newEchoUpstream("root")
	defer root.Close()
	api := newEchoUpstream("api")
	defer api.Close()
	v1 := newEchoUpstream("v1")
	defer v1.Close()

	h := newProxyForTest(t, []config.RouteConfig{
		{Path: "/", Upstream: root.server.URL, Auth: boolPtr(false)},
		{Path: "/api", Upstream: api.server.URL, Auth: boolPtr(false)},
		{Path: "/api/v1", Upstream: v1.server.URL, Auth: boolPtr(false)},
	}, &stubVerifier{})

	cases := map[string]string{
		"/":         "root",
		"/other":    "root",
		"/api":      "api",
		"/api/x":    "api",
		"/api/v1":   "v1",
		"/api/v1/x": "v1",
		"/api/v10":  "api",
	}
	for path, wantName := range cases {
		rec := doProxyRequest(t, h, http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("path %s status = %d", path, rec.Code)
		}
		var echo upstreamEcho
		if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
			t.Fatal(err)
		}
		if echo.Name != wantName {
			t.Fatalf("path %s routed to %q, want %q", path, echo.Name, wantName)
		}
	}
}

func TestArbitraryHTTPMethodMetricsBounded(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	cfg := &config.Config{
		Server:  config.ServerConfig{Listen: ":8080"},
		Metrics: config.MetricsConfig{Listen: ":9090"},
		Routes:  []config.RouteConfig{{Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false)}},
	}
	m := metrics.New("test")
	h, err := New(cfg, &stubVerifier{}, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, method := range []string{"ARBITRARY-A", "ARBITRARY-B"} {
		rec := doProxyRequest(t, h, method, "/echo", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("method %s status = %d, body=%s", method, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `gorp_http_requests_total{method="OTHER",route="/",status="200"} 2`) {
		t.Fatalf("missing bounded OTHER method series:\n%s", body)
	}
	for _, method := range []string{"ARBITRARY-A", "ARBITRARY-B"} {
		if strings.Contains(body, `method="`+method+`"`) {
			t.Fatalf("metrics output contains arbitrary method label %q:\n%s", method, body)
		}
	}
}

func TestHeaderAllowlistConfigured(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject:     "lochan",
			Issuer:      "http://localhost:9001",
			ClientID:    "test-client",
			Audiences:   []string{"resource-api"},
			Scopes:      []string{"read"},
			TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC),
			Algorithm:   "PS256",
		},
	}}
	cfg := &config.Config{
		HeaderAllowlist:           []string{"Content-Type", "X-Request-Id"},
		HeaderAllowlistConfigured: true,
		Routes: []config.RouteConfig{{
			Path: "/", Upstream: upstream.server.URL,
		}},
	}
	h := newProxyForConfig(t, cfg, verifier)
	rec := doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{
		"Authorization":  "Bearer valid-token",
		"Content-Type":   "application/json",
		"X-Request-Id":   "req-123",
		"X-Drop-Me":      "secret",
		"User-Agent":     "custom-agent",
		"X-Gorp-Subject": "attacker",
		"X-Gorp-Extra":   "evil",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("Content-Type") != "application/json" {
		t.Fatalf("allowed Content-Type missing: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Request-Id") != "req-123" {
		t.Fatalf("allowed X-Request-Id missing: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Drop-Me") != "" {
		t.Fatalf("non-allowlisted X-Drop-Me leaked upstream")
	}
	if echo.Headers.Get("User-Agent") == "custom-agent" {
		t.Fatalf("non-allowlisted User-Agent leaked upstream")
	}
	if echo.Headers.Get("X-Gorp-Subject") != "lochan" {
		t.Fatalf("Gorp-identity header was affected by allowlist: %q", echo.Headers.Get("X-Gorp-Subject"))
	}
	if echo.Headers.Get("X-Gorp-Authenticated") != "true" {
		t.Fatalf("X-Gorp-Authenticated missing: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Gorp-Extra") != "" {
		t.Fatalf("spoofed X-Gorp-Extra leaked upstream")
	}
	if echo.Headers.Get("Authorization") != "" {
		t.Fatalf("Authorization leaked upstream")
	}
}

func TestHeaderAllowlistInlineConfig(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	// Inline form only: Headers.Allowlist set, loaded runtime fields unset.
	cfg := &config.Config{
		Headers: config.HeadersConfig{Allowlist: []string{"Content-Type", "X-Request-Id"}},
		Routes: []config.RouteConfig{{
			Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
		}},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})
	rec := doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{
		"Content-Type": "application/json",
		"X-Request-Id": "req-123",
		"X-Drop-Me":    "secret",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("Content-Type") != "application/json" || echo.Headers.Get("X-Request-Id") != "req-123" {
		t.Fatalf("allowlisted headers missing: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Drop-Me") != "" {
		t.Fatalf("non-allowlisted X-Drop-Me leaked upstream: %v", echo.Headers)
	}
}

func TestHeaderAllowlistEmptyDropsAllClientHeaders(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject: "lochan", Issuer: "http://localhost:9001",
			Audiences: []string{"resource-api"}, Scopes: []string{"read"},
			TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC), Algorithm: "PS256",
		},
	}}
	cfg := &config.Config{
		HeaderAllowlist:           []string{},
		HeaderAllowlistConfigured: true,
		Routes: []config.RouteConfig{
			{Path: "/public", Upstream: upstream.server.URL, Auth: boolPtr(false)},
			{Path: "/", Upstream: upstream.server.URL},
		},
	}
	h := newProxyForConfig(t, cfg, verifier)

	rec := doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{
		"Authorization": "Bearer valid-token",
		"X-Drop-Me":     "secret",
		"X-Normal":      "value",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("X-Drop-Me") != "" || echo.Headers.Get("X-Normal") != "" {
		t.Fatalf("client headers leaked with empty allowlist: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Gorp-Authenticated") != "true" || echo.Headers.Get("X-Gorp-Subject") != "lochan" {
		t.Fatalf("identity headers should still be injected: %v", echo.Headers)
	}

	rec = doProxyRequest(t, h, http.MethodGet, "/public", map[string]string{
		"X-Drop-Me": "secret",
		"X-Normal":  "value",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("public status = %d", rec.Code)
	}
	echo = upstreamEcho{}
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("X-Drop-Me") != "" || echo.Headers.Get("X-Normal") != "" {
		t.Fatalf("client headers leaked on public route: %v", echo.Headers)
	}
	for k := range echo.Headers {
		if strings.HasPrefix(strings.ToLower(k), "x-gorp-") {
			t.Fatalf("public route should not have identity headers: %s", k)
		}
	}
}

func TestHeaderAllowlistCaseInsensitiveEntries(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	cfg := &config.Config{
		HeaderAllowlist:           []string{"x-request-id"},
		HeaderAllowlistConfigured: true,
		Routes: []config.RouteConfig{{
			Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
		}},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})
	rec := doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{
		"X-Request-Id": "abc",
		"X-Other":      "drop",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("X-Request-Id") != "abc" {
		t.Fatalf("case-insensitive allowlist entry did not match: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Other") != "" {
		t.Fatalf("X-Other leaked upstream: %v", echo.Headers)
	}
}

func TestRoutePoliciesIssuerAndAudience(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject: "lochan", Issuer: "http://issuer-a",
			Audiences: []string{"resource-api", "other-api"}, Scopes: []string{"read"},
			TokenExpiry: time.Now().Add(time.Minute), Algorithm: "PS256",
		},
	}}
	cfg := &config.Config{
		Routes: []config.RouteConfig{
			{Path: "/issuer", Upstream: upstream.server.URL, AllowedIssuers: []string{"http://issuer-b"}},
			{Path: "/audience", Upstream: upstream.server.URL, AllowedIssuers: []string{"http://issuer-a"}, AllowedAudiences: []string{"different-api"}},
			{Path: "/ok", Upstream: upstream.server.URL, AllowedIssuers: []string{"http://issuer-a"}, AllowedAudiences: []string{"resource-api"}},
		},
	}
	h := newProxyForConfig(t, cfg, verifier)

	rec := doProxyRequest(t, h, http.MethodGet, "/issuer", map[string]string{"Authorization": "Bearer valid-token"})
	if rec.Code != http.StatusForbidden || decodeJSONMap(t, rec)["reason"] != auth.ReasonIssuerNotAllowed {
		t.Fatalf("issuer policy response: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doProxyRequest(t, h, http.MethodGet, "/audience", map[string]string{"Authorization": "Bearer valid-token"})
	if rec.Code != http.StatusForbidden || decodeJSONMap(t, rec)["reason"] != auth.ReasonAudienceNotAllowed {
		t.Fatalf("audience policy response: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doProxyRequest(t, h, http.MethodGet, "/ok", map[string]string{"Authorization": "Bearer valid-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed policy response: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestEarlyHintsPassThroughAndFinalResponseHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</early.css>; rel=preload; as=style")
		w.Header().Set("X-Early-Only", "yes")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Del("X-Early-Only")
		w.Header().Set("X-Final", "yes")
		w.Header().Set("X-Strip-Me", "secret")
		w.Header().Set("X-Upstream", "keep")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("final-body"))
	}))
	defer upstream.Close()

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	cfg := &config.Config{
		Server:  config.ServerConfig{Listen: ":8080", RequestIDHeader: "X-Request-Id"},
		Logging: config.LoggingConfig{AccessLogSampleRate: 1},
		Headers: config.HeadersConfig{
			ResponseHeaders: config.ResponseHeadersConfig{
				Strip: []string{"X-Strip-Me"},
				Set:   map[string]string{"X-Set": "gorp"},
			},
		},
		Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.URL, Auth: boolPtr(false)}},
	}
	h, err := New(cfg, &stubVerifier{}, metrics.New("test"), logger)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	var earlyCodes []int
	var earlyHeaders []http.Header
	trace := &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			earlyCodes = append(earlyCodes, code)
			earlyHeaders = append(earlyHeaders, http.Header(header).Clone())
			return nil
		},
	}
	req, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(context.Background(), trace),
		http.MethodGet, proxySrv.URL+"/hello", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Request-Id", "early-req-1")
	resp, err := proxySrv.Client().Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "final-body" {
		t.Fatalf("final response: status=%d body=%q", resp.StatusCode, body)
	}

	if len(earlyCodes) != 1 || earlyCodes[0] != http.StatusEarlyHints {
		t.Fatalf("forwarded 1xx codes = %v, want [103]", earlyCodes)
	}
	if link := earlyHeaders[0].Get("Link"); !strings.Contains(link, "early.css") {
		t.Fatalf("103 Link header = %q, want early.css preload", link)
	}
	if earlyHeaders[0].Get("X-Early-Only") != "yes" {
		t.Fatalf("103 headers = %v, want X-Early-Only", earlyHeaders[0])
	}
	// Final-response hygiene must not be applied to the informational response.
	if earlyHeaders[0].Get("X-Set") != "" || earlyHeaders[0].Get("X-Request-Id") != "" {
		t.Fatalf("103 response received final header hygiene: %v", earlyHeaders[0])
	}

	if got := resp.Header.Get("X-Request-Id"); got != "early-req-1" {
		t.Fatalf("final X-Request-Id = %q, want early-req-1", got)
	}
	if got := resp.Header.Get("X-Set"); got != "gorp" {
		t.Fatalf("final X-Set = %q, want gorp", got)
	}
	if got := resp.Header.Get("X-Strip-Me"); got != "" {
		t.Fatalf("final X-Strip-Me leaked: %q", got)
	}
	if got := resp.Header.Get("X-Final"); got != "yes" {
		t.Fatalf("final X-Final = %q, want yes", got)
	}

	logLine := logs.String()
	if !strings.Contains(logLine, `"status":200`) || strings.Contains(logLine, `"status":103`) {
		t.Fatalf("access log recorded wrong status: %s", logLine)
	}
}

func TestConcurrencyLimits(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	t.Run("route max in flight", func(t *testing.T) {
		cfg := &config.Config{
			Routes: []config.RouteConfig{{Path: "/slow", Upstream: upstream.URL, Auth: boolPtr(false), MaxInFlight: 1}},
		}
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		rec1 := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/slow", nil))
			close(done)
		}()
		<-entered
		rec2 := doProxyRequest(t, h, http.MethodGet, "/slow", nil)
		if rec2.Code != http.StatusServiceUnavailable || rec2.Header().Get("Retry-After") != "1" {
			t.Fatalf("overload response: status=%d retry-after=%q body=%s", rec2.Code, rec2.Header().Get("Retry-After"), rec2.Body.String())
		}
		if decodeJSONMap(t, rec2)["reason"] != auth.ReasonOverloaded {
			t.Fatalf("overload body = %s", rec2.Body.String())
		}
		close(release)
		<-done
		if rec1.Code != http.StatusOK {
			t.Fatalf("first request status=%d", rec1.Code)
		}
	})

	t.Run("global max in flight", func(t *testing.T) {
		entered2 := make(chan struct{}, 1)
		release2 := make(chan struct{})
		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered2 <- struct{}{}
			<-release2
			w.WriteHeader(http.StatusOK)
		}))
		defer slow.Close()
		cfg := &config.Config{
			Server: config.ServerConfig{MaxInFlight: 1},
			Routes: []config.RouteConfig{
				{Path: "/a", Upstream: slow.URL, Auth: boolPtr(false)},
				{Path: "/b", Upstream: slow.URL, Auth: boolPtr(false)},
			},
		}
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		rec1 := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/a", nil))
			close(done)
		}()
		<-entered2
		rec2 := doProxyRequest(t, h, http.MethodGet, "/b", nil)
		if rec2.Code != http.StatusServiceUnavailable {
			t.Fatalf("global overload status=%d body=%s", rec2.Code, rec2.Body.String())
		}
		close(release2)
		<-done
		if rec1.Code != http.StatusOK {
			t.Fatalf("first request status=%d", rec1.Code)
		}
	})
}

func TestProtocolLimitsAndRequestID(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	cfg := &config.Config{
		Server: config.ServerConfig{
			MaxURLLength:        30,
			MaxRequestBodyBytes: 10,
			RequestIDHeader:     "X-Request-Id",
		},
		Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false)}},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})

	rec := doProxyRequest(t, h, http.MethodGet, "/?abcdefghijklmnopqrstuvwxyz0123456789", nil)
	if rec.Code != http.StatusRequestURITooLong {
		t.Fatalf("long URL status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doProxyRequest(t, h, http.MethodPost, "/submit", nil)
	req := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("01234567890"))
	req.ContentLength = 11
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("01234567890"))
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked large body status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{"X-Request-Id": "client-req-123"})
	if rec.Code != http.StatusOK || rec.Header().Get("X-Request-Id") != "client-req-123" {
		t.Fatalf("request id response: status=%d id=%q", rec.Code, rec.Header().Get("X-Request-Id"))
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("X-Request-Id") != "client-req-123" {
		t.Fatalf("upstream request id=%q", echo.Headers.Get("X-Request-Id"))
	}

	rec = doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{"X-Request-Id": strings.Repeat("x", 200)})
	if rec.Code != http.StatusOK {
		t.Fatalf("generated request id status=%d", rec.Code)
	}
	generated := rec.Header().Get("X-Request-Id")
	if generated == "" || generated == strings.Repeat("x", 200) {
		t.Fatalf("request id was not generated: %q", generated)
	}
	echo = upstreamEcho{}
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("X-Request-Id") != generated {
		t.Fatalf("upstream generated id=%q, response id=%q", echo.Headers.Get("X-Request-Id"), generated)
	}
}

func TestIdentityHeaderCustomizationAndExtraClaims(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject: "lochan", Issuer: "http://issuer-a", ClientID: "client-1",
			Audiences: []string{"resource-api"}, Scopes: []string{"read"},
			TokenExpiry:  time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC),
			ExtraHeaders: map[string]string{"X-Gateway-Tenant": "acme"},
		},
	}}
	cfg := &config.Config{
		Headers: config.HeadersConfig{
			Identity: config.IdentityHeadersConfig{
				Authenticated: "X-Gateway-Auth",
				Subject:       "X-User-Subject",
				Issuer:        "X-Token-Issuer",
				ClientID:      "X-Client-Id",
				Audience:      "X-Token-Audience",
				Scope:         "X-Token-Scope",
				TokenExpiry:   "X-Token-Expiry",
				ExtraClaims:   map[string]string{"X-Gateway-Tenant": "tenant_id"},
			},
		},
		Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.server.URL}},
	}
	h := newProxyForConfig(t, cfg, verifier)
	rec := doProxyRequest(t, h, http.MethodGet, "/echo", map[string]string{
		"Authorization":    "Bearer valid-token",
		"X-User-Subject":   "attacker",
		"X-Gateway-Tenant": "evil",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"X-Gateway-Auth":   "true",
		"X-User-Subject":   "lochan",
		"X-Token-Issuer":   "http://issuer-a",
		"X-Client-Id":      "client-1",
		"X-Token-Audience": "resource-api",
		"X-Token-Scope":    "read",
		"X-Token-Expiry":   "2026-12-19T08:00:00Z",
		"X-Gateway-Tenant": "acme",
	} {
		if got := echo.Headers.Get(k); got != want {
			t.Fatalf("%s=%q, want %q", k, got, want)
		}
	}
	if echo.Headers.Get("X-Gorp-Subject") != "" {
		t.Fatalf("default identity header should not be injected when custom names are configured")
	}
}

func TestDuplicateAuthorizationHeaders(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject: "lochan", Issuer: "http://localhost:9001",
			Audiences: []string{"resource-api"}, Scopes: []string{"read"},
			TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC), Algorithm: "PS256",
		},
	}}
	cfg := &config.Config{
		Routes: []config.RouteConfig{
			{Path: "/forward", Upstream: upstream.server.URL, ForwardAuthorization: true},
			{Path: "/public", Upstream: upstream.server.URL, Auth: boolPtr(false), ForwardAuthorization: true},
		},
	}
	h := newProxyForConfig(t, cfg, verifier)

	// Authenticated forward_authorization route rejects duplicates before
	// verification and never reaches the upstream.
	req := httptest.NewRequest(http.MethodGet, "/forward", nil)
	req.Header.Add("Authorization", "Bearer valid-token")
	req.Header.Add("Authorization", "Bearer attacker-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate auth status=%d body=%s", rec.Code, rec.Body.String())
	}
	if decodeJSONMap(t, rec)["reason"] != auth.ReasonInvalidToken {
		t.Fatalf("duplicate auth body=%s", rec.Body.String())
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("upstream called %d times for duplicate Authorization", upstream.calls.Load())
	}

	// Public forwarding route collapses to exactly the first Authorization value.
	req = httptest.NewRequest(http.MethodGet, "/public", nil)
	req.Header.Add("Authorization", "Basic first")
	req.Header.Add("Authorization", "Basic second")
	req.Header.Add("Proxy-Authorization", "Basic should-strip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("public duplicate status=%d body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	values := echo.Headers["Authorization"]
	if len(values) != 1 || values[0] != "Basic first" {
		t.Fatalf("forwarded Authorization values = %#v, want [Basic first]", values)
	}
	if echo.Headers.Get("Proxy-Authorization") != "" {
		t.Fatalf("Proxy-Authorization leaked upstream")
	}
	for k := range echo.Headers {
		if strings.HasPrefix(strings.ToLower(k), "x-gorp-") {
			t.Fatalf("public route should not inject identity header %s", k)
		}
	}
}

func TestPerIPRateLimiting(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &countingVerifier{identity: &auth.Identity{
		Subject: "lochan", Issuer: "http://localhost:9001",
		Audiences: []string{"resource-api"}, Scopes: []string{"read"},
		TokenExpiry: time.Now().Add(time.Minute), Algorithm: "PS256",
	}}
	cfg := &config.Config{
		Server: config.ServerConfig{RateLimitPerSecond: 2, Burst: 2},
		Routes: []config.RouteConfig{{Path: "/", Upstream: upstream.server.URL}},
	}
	m := metrics.New("test")
	h, err := New(cfg, verifier, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h.rateLimiter.now = func() time.Time { return now }
	headers := map[string]string{"Authorization": "Bearer valid-token"}
	ipA := "203.0.113.10:40000"
	ipB := "203.0.113.11:40000"

	// Burst of two passes for IP A and reaches the verifier.
	for i := 0; i < 2; i++ {
		rec := doProxyRequestFrom(t, h, ipA, http.MethodGet, "/", headers)
		if rec.Code != http.StatusOK {
			t.Fatalf("burst request %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	if verifier.calls.Load() != 2 {
		t.Fatalf("verifier calls after burst = %d, want 2", verifier.calls.Load())
	}

	// Sustained over-limit from IP A is rejected pre-auth with 429.
	rec := doProxyRequestFrom(t, h, ipA, http.MethodGet, "/", headers)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", rec.Header().Get("Retry-After"))
	}
	if decodeJSONMap(t, rec)["reason"] != "rate_limited" {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if verifier.calls.Load() != 2 {
		t.Fatalf("verifier was called for rate-limited request: calls=%d", verifier.calls.Load())
	}

	// Another IP is unaffected.
	rec = doProxyRequestFrom(t, h, ipB, http.MethodGet, "/", headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("other IP status=%d body=%s", rec.Code, rec.Body.String())
	}
	if verifier.calls.Load() != 3 {
		t.Fatalf("verifier calls after other IP = %d, want 3", verifier.calls.Load())
	}

	// Tokens refill over time: 500ms at 2/s yields one token for IP A.
	now = now.Add(500 * time.Millisecond)
	rec = doProxyRequestFrom(t, h, ipA, http.MethodGet, "/", headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("refilled request status=%d body=%s", rec.Code, rec.Body.String())
	}
	if verifier.calls.Load() != 4 {
		t.Fatalf("verifier calls after refill = %d, want 4", verifier.calls.Load())
	}
	rec = doProxyRequestFrom(t, h, ipA, http.MethodGet, "/", headers)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("post-refill over-limit status=%d", rec.Code)
	}

	// Rejections are visible in metrics.
	metricsRec := httptest.NewRecorder()
	m.Handler().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metricsRec.Body.String(), `gorp_requests_rejected_total{reason="rate_limited",route="/"} 2`) {
		t.Fatalf("missing rate_limited metric:\n%s", metricsRec.Body.String())
	}
}

func TestUnmatchedRequestsAreRateLimited(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	cfg := &config.Config{
		Server: config.ServerConfig{RateLimitPerSecond: 1, Burst: 1},
		Routes: []config.RouteConfig{{Path: "/api", Upstream: upstream.server.URL, Auth: boolPtr(false)}},
	}
	m := metrics.New("test")
	h, err := New(cfg, &stubVerifier{}, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	peer := "203.0.113.10:40000"

	// An unmatched path consumes a token like any other request.
	rec := doProxyRequestFrom(t, h, peer, http.MethodGet, "/does-not-exist", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("first unmatched status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Once the bucket is empty, both an unmatched path and a dot-segment path
	// are rejected before route handling.
	for _, path := range []string{"/does-not-exist", "/../secret"} {
		rec = doProxyRequestFrom(t, h, peer, http.MethodGet, path, nil)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") != "1" || decodeJSONMap(t, rec)["reason"] != "rate_limited" {
			t.Fatalf("%s headers=%v body=%s", path, rec.Header(), rec.Body.String())
		}
	}

	// The matched route is not affected by another peer's unmatched flood.
	rec = doProxyRequestFrom(t, h, peer, http.MethodGet, "/api", nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("matched path after bucket empty status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doProxyRequestFrom(t, h, "203.0.113.11:40000", http.MethodGet, "/api", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("other peer matched path status=%d body=%s", rec.Code, rec.Body.String())
	}

	metricsRec := httptest.NewRecorder()
	m.Handler().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := metricsRec.Body.String()
	for _, want := range []string{
		`gorp_requests_rejected_total{reason="rate_limited",route="unmatched"} 2`,
		`gorp_http_requests_total{method="GET",route="unmatched",status="429"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q:\n%s", want, body)
		}
	}
}

func TestIPRateLimiterBoundedMapAndSweep(t *testing.T) {
	now := time.Now()
	l := newIPRateLimiter(10, 1, 3, func() time.Time { return now })
	l.sweepInterval = time.Minute
	l.idleTTL = 10 * time.Minute

	for i := 0; i < 20; i++ {
		l.allow(fmt.Sprintf("198.51.100.%d", i))
		if got := l.entryCount(); got > 3 {
			t.Fatalf("bucket map grew beyond cap: %d", got)
		}
	}
	if got := l.entryCount(); got != 3 {
		t.Fatalf("entries = %d, want 3", got)
	}

	// Pick a bucket that is still live after the sampled evictions.
	var stale netip.Addr
	for i := 0; i < 20; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		if _, ok := l.bucket(addr); ok {
			stale = addr
			break
		}
	}
	if !stale.IsValid() {
		t.Fatal("no bucket survived the initial insertions")
	}

	// After the idle TTL + sweep interval, touching each shard sweeps its stale
	// buckets. Use a different /24 so the fresh IPs cannot collide with the
	// original buckets.
	now = now.Add(11 * time.Minute)
	for i := range l.shards {
		for j := 0; ; j++ {
			addr := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", j))
			if int(shardIndex(addr, len(l.shards))) != i {
				continue
			}
			if !l.allow(addr.String()) {
				t.Fatalf("fresh bucket for %s was rejected", addr)
			}
			break
		}
	}
	if got := l.entryCount(); got != 3 {
		t.Fatalf("entries after sweep = %d, want 3", got)
	}
	if b, ok := l.bucket(stale); ok {
		t.Fatalf("stale bucket for %s survived sweep (lastSeen %v)", stale, b.lastSeen)
	}
}

func TestPreserveHostOption(t *testing.T) {
	a := newEchoUpstream("a")
	defer a.Close()
	b := newEchoUpstream("b")
	defer b.Close()
	ua, err := url.Parse(a.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ub, err := url.Parse(b.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Routes: []config.RouteConfig{
			{Path: "/single-default", Upstream: a.server.URL, Auth: boolPtr(false)},
			{Path: "/single-rewrite", Upstream: a.server.URL, Auth: boolPtr(false), PreserveHost: boolPtr(false)},
			{Path: "/multi-default", Upstreams: []string{a.server.URL, b.server.URL}, Auth: boolPtr(false)},
			{Path: "/multi-rewrite", Upstreams: []string{a.server.URL, b.server.URL}, Auth: boolPtr(false), PreserveHost: boolPtr(false)},
		},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})
	send := func(path string) upstreamEcho {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "client.example.test"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var echo upstreamEcho
		if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
			t.Fatal(err)
		}
		return echo
	}

	if echo := send("/single-default/echo"); echo.Host != "client.example.test" {
		t.Fatalf("single default Host=%q, want client.example.test", echo.Host)
	}
	if echo := send("/single-rewrite/echo"); echo.Host != ua.Host {
		t.Fatalf("single rewrite Host=%q, want %q", echo.Host, ua.Host)
	}
	if echo := send("/multi-default/echo"); echo.Host != "client.example.test" {
		t.Fatalf("multi default Host=%q, want client.example.test", echo.Host)
	}
	if echo := send("/multi-rewrite/echo"); echo.Host != ua.Host && echo.Host != ub.Host {
		t.Fatalf("multi rewrite Host=%q, want %q or %q", echo.Host, ua.Host, ub.Host)
	}
}

func TestForwardAuthorizationOption(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	verifier := &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject: "lochan", Issuer: "http://localhost:9001",
			Audiences: []string{"resource-api"}, Scopes: []string{"read"},
			TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC), Algorithm: "PS256",
		},
	}}
	cfg := &config.Config{
		HeaderAllowlist:           []string{"X-Allowed"},
		HeaderAllowlistConfigured: true,
		Routes: []config.RouteConfig{
			{Path: "/forward", Upstream: upstream.server.URL, ForwardAuthorization: true, HeaderAllowlist: []string{"X-Allowed"}},
			{Path: "/public-forward", Upstream: upstream.server.URL, Auth: boolPtr(false), ForwardAuthorization: true},
			{Path: "/default", Upstream: upstream.server.URL},
		},
	}
	h := newProxyForConfig(t, cfg, verifier)

	// Authenticated route with forwarding enabled: token is verified, forwarded
	// unchanged, and identity headers are still injected. Other stripping and
	// allowlist rules continue to apply.
	rec := doProxyRequest(t, h, http.MethodGet, "/forward", map[string]string{
		"Authorization":       "Bearer valid-token",
		"Proxy-Authorization": "Basic secret",
		"X-Allowed":           "yes",
		"X-Dropped":           "no",
		"X-Gorp-Subject":      "attacker",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("forward status=%d body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if got := echo.Headers.Get("Authorization"); got != "Bearer valid-token" {
		t.Fatalf("forwarded Authorization=%q, want %q", got, "Bearer valid-token")
	}
	if echo.Headers.Get("Proxy-Authorization") != "" {
		t.Fatalf("Proxy-Authorization leaked upstream")
	}
	if echo.Headers.Get("X-Allowed") != "yes" || echo.Headers.Get("X-Dropped") != "" {
		t.Fatalf("allowlist behavior changed: %v", echo.Headers)
	}
	if echo.Headers.Get("X-Gorp-Subject") != "lochan" || echo.Headers.Get("X-Gorp-Authenticated") != "true" {
		t.Fatalf("identity headers not injected: %v", echo.Headers)
	}

	// Default route keeps stripping Authorization.
	rec = doProxyRequest(t, h, http.MethodGet, "/default", map[string]string{"Authorization": "Bearer valid-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("default status=%d", rec.Code)
	}
	echo = upstreamEcho{}
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("Authorization") != "" {
		t.Fatalf("Authorization leaked on default route")
	}

	// Public route with forwarding enabled passes Authorization as-is and
	// injects no identity headers; missing Authorization stays absent.
	rec = doProxyRequest(t, h, http.MethodGet, "/public-forward", map[string]string{
		"Authorization":       "Basic dXNlcjpwYXNz",
		"Proxy-Authorization": "Basic secret",
		"X-Dropped":           "no",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("public forward status=%d", rec.Code)
	}
	echo = upstreamEcho{}
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("Authorization") != "Basic dXNlcjpwYXNz" {
		t.Fatalf("public forwarded Authorization=%q", echo.Headers.Get("Authorization"))
	}
	if echo.Headers.Get("Proxy-Authorization") != "" || echo.Headers.Get("X-Dropped") != "" {
		t.Fatalf("unexpected headers on public forward route: %v", echo.Headers)
	}
	for k := range echo.Headers {
		if strings.HasPrefix(strings.ToLower(k), "x-gorp-") {
			t.Fatalf("public route should not inject identity header %s", k)
		}
	}
	rec = doProxyRequest(t, h, http.MethodGet, "/public-forward", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("public forward without auth status=%d", rec.Code)
	}
	echo = upstreamEcho{}
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers.Get("Authorization") != "" {
		t.Fatalf("unexpected Authorization when client sent none")
	}
}

func TestResponseHeaderHygiene(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "upstream-server")
		w.Header().Set("X-Powered-By", "test")
		w.Header().Set("X-Keep", "yes")
		w.Header().Set("X-Static", "old")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	cfg := &config.Config{
		Headers: config.HeadersConfig{
			ResponseHeaders: config.ResponseHeadersConfig{
				Strip: []string{"Server", "X-Powered-By"},
				Set:   map[string]string{"X-Static": "gorp", "X-Content-Type-Options": "nosniff"},
			},
		},
		Routes: []config.RouteConfig{
			{Path: "/public", Upstream: upstream.URL, Auth: boolPtr(false)},
			{Path: "/", Upstream: upstream.URL},
		},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})
	rec := doProxyRequest(t, h, http.MethodGet, "/public", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	if rec.Header().Get("Server") != "" || rec.Header().Get("X-Powered-By") != "" {
		t.Fatalf("headers not stripped: %v", rec.Header())
	}
	if rec.Header().Get("X-Static") != "gorp" || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Keep") != "yes" {
		t.Fatalf("unexpected response headers: %v", rec.Header())
	}

	// Error responses get the static hygiene headers too.
	rec = doProxyRequest(t, h, http.MethodGet, "/private", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("error status=%d", rec.Code)
	}
	if rec.Header().Get("X-Static") != "gorp" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("error response missing static headers: %v", rec.Header())
	}
}

func TestMultipleUpstreamsRoundRobinAndRetry(t *testing.T) {
	a := newEchoUpstream("a")
	defer a.Close()
	b := newEchoUpstream("b")
	defer b.Close()

	t.Run("round robin", func(t *testing.T) {
		cfg := &config.Config{
			Routes: []config.RouteConfig{{Path: "/", Upstreams: []string{a.server.URL, b.server.URL}, Auth: boolPtr(false)}},
		}
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		want := []string{"a", "b", "a", "b"}
		for i, name := range want {
			rec := doProxyRequest(t, h, http.MethodGet, "/echo", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("request %d status=%d", i, rec.Code)
			}
			var echo upstreamEcho
			if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
				t.Fatal(err)
			}
			if echo.Name != name {
				t.Fatalf("request %d upstream=%q, want %q", i, echo.Name, name)
			}
		}
	})

	t.Run("retry and passive health", func(t *testing.T) {
		dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := dead.URL
		dead.Close()
		live := newEchoUpstream("live")
		defer live.Close()
		cfg := &config.Config{
			Routes: []config.RouteConfig{{
				Path: "/", Upstreams: []string{deadURL, live.server.URL}, Auth: boolPtr(false),
				Retries: 1, UpstreamTimeout: config.Duration{Duration: time.Second},
			}},
		}
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		rec := doProxyRequest(t, h, http.MethodGet, "/echo", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("retried GET status=%d body=%s", rec.Code, rec.Body.String())
		}
		var echo upstreamEcho
		if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
			t.Fatal(err)
		}
		if echo.Name != "live" {
			t.Fatalf("retry did not use live upstream: %q", echo.Name)
		}
		if h.routes[0].transport.targets[0].healthy(time.Now()) {
			t.Fatalf("failed upstream should be marked unhealthy")
		}
		callsBefore := live.calls.Load()
		rec = doProxyRequest(t, h, http.MethodGet, "/echo", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("second GET status=%d", rec.Code)
		}
		if live.calls.Load() != callsBefore+1 {
			t.Fatalf("second GET did not go straight to healthy upstream")
		}

		// POST with body is not retried (fresh route with both targets initially healthy).
		cfg2 := &config.Config{
			Routes: []config.RouteConfig{{
				Path: "/", Upstreams: []string{deadURL, live.server.URL}, Auth: boolPtr(false),
				Retries: 1, UpstreamTimeout: config.Duration{Duration: time.Second},
			}},
		}
		h2 := newProxyForConfig(t, cfg2, &stubVerifier{})
		callsBefore = live.calls.Load()
		req := httptest.NewRequest(http.MethodPost, "/echo", strings.NewReader("body"))
		req.Header.Set("Content-Type", "text/plain")
		rec = httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("non-retryable POST status=%d body=%s", rec.Code, rec.Body.String())
		}
		if live.calls.Load() != callsBefore {
			t.Fatalf("POST was unexpectedly retried")
		}
	})
}

func TestUpstreamAndRequestTimeouts(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	t.Run("upstream timeout", func(t *testing.T) {
		cfg := &config.Config{
			Routes: []config.RouteConfig{{
				Path: "/", Upstream: slow.URL, Auth: boolPtr(false),
				UpstreamTimeout: config.Duration{Duration: 40 * time.Millisecond},
			}},
		}
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		rec := doProxyRequest(t, h, http.MethodGet, "/", nil)
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("upstream timeout status=%d body=%s", rec.Code, rec.Body.String())
		}
		if decodeJSONMap(t, rec)["error"] != "gateway_timeout" {
			t.Fatalf("upstream timeout body=%s", rec.Body.String())
		}
	})

	t.Run("request timeout", func(t *testing.T) {
		cfg := &config.Config{
			Routes: []config.RouteConfig{{
				Path: "/", Upstream: slow.URL, Auth: boolPtr(false),
				RequestTimeout: config.Duration{Duration: 40 * time.Millisecond},
			}},
		}
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		rec := doProxyRequest(t, h, http.MethodGet, "/", nil)
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("request timeout status=%d body=%s", rec.Code, rec.Body.String())
		}
	})
}

func TestUpstreamErrorLoggingRateLimited(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	m := metrics.New("test")
	cfg := &config.Config{
		Routes: []config.RouteConfig{{Path: "/", Upstream: deadURL, Auth: boolPtr(false)}},
	}
	h, err := New(cfg, &stubVerifier{}, m, logger)
	if err != nil {
		t.Fatal(err)
	}
	limiter := h.routes[0].errorLogLimiter
	now := time.Now()
	limiter.window = 10 * time.Second
	limiter.now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		rec := doProxyRequest(t, h, http.MethodGet, "/anything", nil)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("request %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 warning line for 5 errors in window, got %d:\n%s", len(lines), buf.String())
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["msg"] != "upstream proxy error" || first["route"] != "/" {
		t.Fatalf("unexpected warning line: %v", first)
	}
	if _, ok := first["suppressed"]; ok {
		t.Fatalf("first warning should not have suppressed count: %v", first)
	}

	// After the window, the next error logs again and accounts for the 4
	// suppressed errors since the previous line.
	now = now.Add(11 * time.Second)
	rec := doProxyRequest(t, h, http.MethodGet, "/anything", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("post-window status=%d", rec.Code)
	}
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 warning lines after window, got %d:\n%s", len(lines), buf.String())
	}
	var second map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if second["suppressed"] != float64(4) {
		t.Fatalf("suppressed = %v, want 4", second["suppressed"])
	}

	// Metrics and client-visible statuses are unaffected by log rate limiting.
	rec = httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `gorp_upstream_errors_total{route="/"} 6`) {
		t.Fatalf("metrics count mismatch:\n%s", rec.Body.String())
	}
}

func TestAccessLogSampling(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	cfg := &config.Config{
		Logging: config.LoggingConfig{AccessLogSampleRate: 1},
		Routes:  []config.RouteConfig{{Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false)}},
	}
	h, err := New(cfg, &stubVerifier{}, metrics.New("test"), logger)
	if err != nil {
		t.Fatal(err)
	}
	rec := doProxyRequest(t, h, http.MethodGet, "/echo", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	logged := buf.String()
	if !strings.Contains(logged, `"msg":"access"`) || !strings.Contains(logged, `"route":"/"`) {
		t.Fatalf("access log not emitted: %s", logged)
	}
}

func TestUnmatchedRouteAndUpstreamFailure(t *testing.T) {
	upstream := newEchoUpstream("api")
	defer upstream.Close()
	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/api", Upstream: upstream.server.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	rec := doProxyRequest(t, h, http.MethodGet, "/nope", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unmatched status = %d, want 404", rec.Code)
	}
	body := decodeJSONMap(t, rec)
	if body["error"] != "not_found" {
		t.Fatalf("unmatched body = %v", body)
	}

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	h = newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: deadURL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	rec = doProxyRequest(t, h, http.MethodGet, "/anything", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("dead upstream status = %d, want 502", rec.Code)
	}
	body = decodeJSONMap(t, rec)
	if body["error"] != "bad_gateway" {
		t.Fatalf("dead upstream body = %v", body)
	}
}

func TestInflightAdmissionBoundaryAndStress(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{MaxInFlight: 3},
		Routes: []config.RouteConfig{{
			Path: "/", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false), MaxInFlight: 2,
		}},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})
	route := &h.routes[0]

	for i := 0; i < 3; i++ {
		if !h.acquireGlobal() {
			t.Fatalf("global acquire %d unexpectedly rejected", i)
		}
	}
	if h.acquireGlobal() {
		t.Fatal("global acquire succeeded above max")
	}
	if got := h.globalInflight.Load(); got != 3 {
		t.Fatalf("global counter after rejected acquire = %d, want 3", got)
	}
	h.releaseGlobal()
	if !h.acquireGlobal() {
		t.Fatal("global acquire after release failed")
	}
	for i := 0; i < 3; i++ {
		h.releaseGlobal()
	}
	if got := h.globalInflight.Load(); got != 0 {
		t.Fatalf("global counter after releases = %d, want 0", got)
	}

	for i := 0; i < 2; i++ {
		if !route.acquireInflight() {
			t.Fatalf("route acquire %d unexpectedly rejected", i)
		}
	}
	if route.acquireInflight() {
		t.Fatal("route acquire succeeded above max")
	}
	if got := route.inflight.Load(); got != 2 {
		t.Fatalf("route counter after rejected acquire = %d, want 2", got)
	}
	route.releaseInflight()
	if !route.acquireInflight() {
		t.Fatal("route acquire after release failed")
	}
	route.releaseInflight()
	route.releaseInflight()
	if got := route.inflight.Load(); got != 0 {
		t.Fatalf("route counter after releases = %d, want 0", got)
	}

	const workers = 32
	const iterations = 1000
	var (
		wg       sync.WaitGroup
		current  atomic.Int64
		maxSeen  atomic.Int64
		admitted atomic.Int64
		rejected atomic.Int64
		negative atomic.Bool
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				if !h.acquireGlobal() {
					rejected.Add(1)
					continue
				}
				if !route.acquireInflight() {
					h.releaseGlobal()
					rejected.Add(1)
					continue
				}
				n := current.Add(1)
				for {
					seen := maxSeen.Load()
					if n <= seen || maxSeen.CompareAndSwap(seen, n) {
						break
					}
				}
				admitted.Add(1)
				runtime.Gosched()
				if current.Add(-1) < 0 {
					negative.Store(true)
				}
				route.releaseInflight()
				h.releaseGlobal()
			}
		}()
	}
	wg.Wait()

	if negative.Load() {
		t.Fatal("concurrent admitted counter went negative")
	}
	if got := maxSeen.Load(); got > 2 {
		t.Fatalf("max concurrent admitted = %d, want <= 2", got)
	}
	if admitted.Load() == 0 || rejected.Load() == 0 {
		t.Fatalf("stress test did not exercise both outcomes: admitted=%d rejected=%d", admitted.Load(), rejected.Load())
	}
	if got := h.globalInflight.Load(); got != 0 {
		t.Fatalf("global counter leaked: %d", got)
	}
	if got := route.inflight.Load(); got != 0 {
		t.Fatalf("route counter leaked: %d", got)
	}
}

func TestProxyRouteMetricsExposition(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	m := metrics.New("test")
	cfg := &config.Config{
		Routes: []config.RouteConfig{{Path: "/api", Upstream: upstream.server.URL, Auth: boolPtr(false)}},
	}
	h, err := New(cfg, &stubVerifier{}, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if rec := doProxyRequest(t, h, http.MethodGet, "/api/echo", nil); rec.Code != http.StatusOK {
		t.Fatalf("route request status = %d", rec.Code)
	}
	if rec := doProxyRequest(t, h, http.MethodGet, "/nope", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unmatched request status = %d", rec.Code)
	}

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`gorp_http_requests_total{method="GET",route="/api",status="200"} 1`,
		`gorp_http_request_duration_seconds_count{route="/api"} 1`,
		`gorp_http_response_bytes_total{route="/api"}`,
		`gorp_inflight_requests{route="/api"} 0`,
		`gorp_upstream_request_duration_seconds_count{route="/api"} 1`,
		`gorp_http_requests_total{method="GET",route="unmatched",status="404"} 1`,
		`gorp_http_request_duration_seconds_count{route="unmatched"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\n%s", want, body)
		}
	}
}

func TestStripTrustedHeadersCanonicalAndNonCanonical(t *testing.T) {
	cfg := &config.Config{
		Headers: config.HeadersConfig{
			Identity: config.IdentityHeadersConfig{Subject: "X-User-Subject"},
		},
		Routes: []config.RouteConfig{{Path: "/", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false)}},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})

	hdr := http.Header{
		"Authorization":        {"Bearer a"},
		"authorization":        {"Bearer b"},
		"Proxy-Authorization":  {"Basic c"},
		"proxy-authorization":  {"Basic d"},
		"X-Gorp-Subject":       {"evil"},
		"x-gorp-subject":       {"evil"},
		"x-gorp-extra":         {"evil"},
		"X-User-Subject":       {"evil"},
		"x-user-subject":       {"evil"},
		"X-Gorp-Authenticated": {"true"},
		"X-Normal":             {"keep"},
		"x-normal-lowercase":   {"keep"},
		"X-Gorp-Client-Id":     {"evil"},
		"X-Not-Reserved":       {"keep"},
		"Content-Type":         {"application/json"},
	}
	h.stripTrustedHeaders(hdr)
	for _, gone := range []string{
		"Authorization", "authorization", "Proxy-Authorization", "proxy-authorization",
		"X-Gorp-Subject", "x-gorp-subject", "x-gorp-extra", "X-Gorp-Authenticated", "X-Gorp-Client-Id",
		"X-User-Subject", "x-user-subject",
	} {
		if _, ok := hdr[gone]; ok {
			t.Fatalf("trusted header %q was not stripped: %v", gone, hdr)
		}
	}
	for _, kept := range []string{"X-Normal", "x-normal-lowercase", "X-Not-Reserved", "Content-Type"} {
		if _, ok := hdr[kept]; !ok {
			t.Fatalf("non-trusted header %q was stripped: %v", kept, hdr)
		}
	}
}

func TestPruneHeadersCanonicalAndNonCanonical(t *testing.T) {
	hdr := http.Header{
		"X-Request-Id":  {"1"},
		"x-request-id":  {"2"},
		"X-Drop":        {"3"},
		"authorization": {"4"},
	}
	allowed := map[string]struct{}{"X-Request-Id": {}}
	pruneHeaders(hdr, allowed)
	if _, ok := hdr["X-Request-Id"]; !ok {
		t.Fatal("canonical allowed header was pruned")
	}
	if _, ok := hdr["x-request-id"]; !ok {
		t.Fatal("non-canonical allowed header was pruned")
	}
	if len(hdr) != 2 {
		t.Fatalf("unexpected remaining headers: %v", hdr)
	}
}

func TestCopyBufferPool(t *testing.T) {
	var nilPool *copyBufferPool
	if got := len(nilPool.Get()); got != proxyCopyBufferSize {
		t.Fatalf("nil pool Get len = %d, want %d", got, proxyCopyBufferSize)
	}
	nilPool.Put(make([]byte, proxyCopyBufferSize))

	p := newCopyBufferPool()
	buf := p.Get()
	if len(buf) != proxyCopyBufferSize || cap(buf) != proxyCopyBufferSize {
		t.Fatalf("Get returned len=%d cap=%d, want %d", len(buf), cap(buf), proxyCopyBufferSize)
	}
	p.Put(buf[:proxyCopyBufferSize-1])
	p.Put(buf)
	if got := len(p.Get()); got != proxyCopyBufferSize {
		t.Fatalf("pooled Get len = %d, want %d", got, proxyCopyBufferSize)
	}
}

func TestReverseProxyUsesBufferPool(t *testing.T) {
	payload := strings.Repeat("0123456789abcdef", 8192)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{
		{Path: "/a", Upstream: upstream.URL, Auth: boolPtr(false)},
		{Path: "/b", Upstream: upstream.URL, Auth: boolPtr(false)},
	}, &stubVerifier{})
	if h.bufferPool == nil {
		t.Fatal("handler bufferPool is nil")
	}
	for i := range h.routes {
		if h.routes[i].proxy.BufferPool != h.bufferPool {
			t.Fatalf("route %d ReverseProxy.BufferPool not wired to handler pool", i)
		}
	}

	rec := doProxyRequest(t, h, http.MethodGet, "/a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Body.String() != payload {
		t.Fatalf("body length = %d, want %d", rec.Body.Len(), len(payload))
	}
}

func TestStreamingResponseFlushesWithBufferPool(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: one\n\n")
		flusher.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: two\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/events", Upstream: upstream.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	firstLine := make(chan string, 1)
	firstErr := make(chan error, 1)
	go func() {
		line, err := reader.ReadString('\n')
		if err != nil {
			firstErr <- err
			return
		}
		firstLine <- line
	}()
	select {
	case line := <-firstLine:
		if line != "data: one\n" {
			t.Fatalf("first event line = %q", line)
		}
	case err := <-firstErr:
		t.Fatalf("read first event: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("first SSE event was not flushed through proxy")
	}

	unblock()
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rest), "data: two") {
		t.Fatalf("second SSE event missing: %q", string(rest))
	}
}

func TestWebSocketUpgradePassthrough(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
			http.Error(w, "missing upgrade headers", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		if err := rw.Flush(); err != nil {
			return
		}
		// Echo one line of tunneled post-upgrade bytes.
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(rw, "echo:"+line)
		_ = rw.Flush()
	}))
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/ws", Upstream: upstream.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	front := httptest.NewServer(h)
	defer front.Close()

	frontURL, err := url.Parse(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", frontURL.Host, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	handshake := "GET /ws/chat HTTP/1.1\r\n" +
		"Host: " + frontURL.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, handshake); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.Contains(statusLine, "101") || !strings.Contains(strings.ToLower(statusLine), "switching protocols") {
		t.Fatalf("upgrade status line = %q, want 101 Switching Protocols", statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read upgrade headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(conn, "hello-websocket\n"); err != nil {
		t.Fatalf("write tunneled data: %v", err)
	}
	echoed, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read tunneled echo: %v", err)
	}
	if echoed != "echo:hello-websocket\n" {
		t.Fatalf("tunneled echo = %q, want %q", echoed, "echo:hello-websocket\n")
	}
}

func TestMatchIndexedEquivalence(t *testing.T) {
	routes := []config.RouteConfig{}
	for _, p := range []string{"/", "/api", "/api/v2", "/api/v2/items", "/apiary", "/files"} {
		routes = append(routes, config.RouteConfig{Path: p, Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false)})
	}
	h := newProxyForTest(t, routes, &stubVerifier{})

	cases := []struct{ path, want string }{
		{"/", "/"},
		{"/api", "/api"},
		{"/api/", "/api"},
		{"/api/x", "/api"},
		{"/api/v2", "/api/v2"},
		{"/api/v2/", "/api/v2"},
		{"/api/v2/other", "/api/v2"},
		{"/api/v2/items", "/api/v2/items"},
		{"/api/v2/items/42", "/api/v2/items"},
		{"/apiary", "/apiary"},
		{"/apiary/x", "/apiary"},
		// Segment boundary: /api must not claim /apix; root falls back.
		{"/apix", "/"},
		{"/ap", "/"},
		{"/other", "/"},
		{"/files/report.pdf", "/files"},
	}
	for _, tc := range cases {
		r := h.match(tc.path)
		if r == nil {
			t.Fatalf("match(%q) = nil, want %q", tc.path, tc.want)
		}
		if r.path != tc.want {
			t.Fatalf("match(%q) = %q, want %q", tc.path, r.path, tc.want)
		}
	}

	// Without a root route, unmatched segments and boundary misses return nil.
	h2 := newProxyForTest(t, []config.RouteConfig{
		{Path: "/api", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false)},
	}, &stubVerifier{})
	for _, p := range []string{"/", "/apiary", "/other", "/apix"} {
		if r := h2.match(p); r != nil {
			t.Fatalf("match(%q) without root = %q, want nil", p, r.path)
		}
	}
	if r := h2.match("/api/x"); r == nil || r.path != "/api" {
		t.Fatalf("match(/api/x) without root = %v, want /api", r)
	}
}

func BenchmarkMatchManyRoutes(b *testing.B) {
	routes := make([]config.RouteConfig, 0, 400)
	for i := 0; i < 200; i++ {
		routes = append(routes, config.RouteConfig{
			Path: fmt.Sprintf("/svc%03d", i), Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false),
		})
		routes = append(routes, config.RouteConfig{
			Path: fmt.Sprintf("/svc%03d/sub", i), Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false),
		})
	}
	h, err := New(&config.Config{Routes: routes}, &stubVerifier{}, metrics.New("test"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatal(err)
	}
	paths := []string{
		"/svc199/sub/thing", // deep hit, longest-prefix
		"/svc000",           // first-segment hit
		"/svc150/other",     // mid-table hit
		"/nope/nothing",     // miss (root fallback bucket empty)
		"/svc199x",          // boundary miss
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = h.match(paths[i%len(paths)])
	}
}
func TestTrailersStrippedBeforeUpstream(t *testing.T) {
	type capture struct {
		trailer http.Header
		header  http.Header
		body    string
	}
	capCh := make(chan capture, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capCh <- capture{trailer: r.Trailer.Clone(), header: r.Header.Clone(), body: string(body)}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	send := func(t *testing.T, h *Handler) capture {
		t.Helper()
		// Handler-level request with trailers preset (the embedder/test
		// shape): values are present in r.Trailer before proxying, and the
		// chunked (-1) length makes the transport actually send them.
		req := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("hello"))
		req.ContentLength = -1
		req.Trailer = http.Header{
			"X-Gorp-Subject":   {"evil-trailer"},
			"Authorization":    {"Bearer evil-trailer"},
			"X-Custom-Trailer": {"keep-trailer"},
			"X-Other-Trailer":  {"other-trailer"},
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		select {
		case got := <-capCh:
			return got
		default:
			t.Fatal("upstream did not capture request")
			return capture{}
		}
	}

	// Pass-through mode: identity/credential trailers stripped, legitimate
	// non-reserved trailers still reach the upstream.
	h := newProxyForTest(t, []config.RouteConfig{
		{Path: "/", Upstream: upstream.URL, Auth: boolPtr(false)},
	}, &stubVerifier{})
	got := send(t, h)
	if got.body != "hello" {
		t.Fatalf("upstream body=%q", got.body)
	}
	if v := got.trailer.Get("X-Gorp-Subject"); v != "" {
		t.Fatalf("spoofed identity trailer reached upstream: %q (%v)", v, got.trailer)
	}
	if v := got.trailer.Get("Authorization"); v != "" {
		t.Fatalf("credential trailer reached upstream: %q (%v)", v, got.trailer)
	}
	if v := got.header.Get("X-Gorp-Subject"); v != "" {
		t.Fatalf("spoofed identity header reached upstream: %q", v)
	}
	if v := got.trailer.Get("X-Custom-Trailer"); v != "keep-trailer" {
		t.Fatalf("legitimate trailer lost: %q (%v)", v, got.trailer)
	}

	// Allowlist mode: non-allowlisted trailers are pruned as well.
	h = newProxyForTest(t, []config.RouteConfig{
		{Path: "/", Upstream: upstream.URL, Auth: boolPtr(false), HeaderAllowlist: []string{"X-Custom-Trailer"}},
	}, &stubVerifier{})
	got = send(t, h)
	if v := got.trailer.Get("X-Gorp-Subject"); v != "" {
		t.Fatalf("allowlist mode: spoofed identity trailer reached upstream: %q", v)
	}
	if v := got.trailer.Get("X-Other-Trailer"); v != "" {
		t.Fatalf("allowlist mode: non-allowlisted trailer reached upstream: %q", v)
	}
	if v := got.trailer.Get("X-Custom-Trailer"); v != "keep-trailer" {
		t.Fatalf("allowlist mode: allowed trailer lost: %q (%v)", v, got.trailer)
	}
}
func TestStripTrustedHeadersUnderscoreVariants(t *testing.T) {
	cfg := &config.Config{
		Headers: config.HeadersConfig{
			Identity: config.IdentityHeadersConfig{
				// Operator-configured name that itself contains underscores.
				Subject: "X_Tenant_Id",
				ExtraClaims: map[string]string{
					"X-Dept-Code": "dept_code",
				},
			},
		},
		Routes: []config.RouteConfig{{Path: "/", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false)}},
	}
	h := newProxyForConfig(t, cfg, &stubVerifier{})

	hdr := http.Header{
		"X_Gorp_Subject":      {"evil"},
		"x_gorp_subject":      {"evil"},
		"X-Gorp_Subject":      {"evil"},
		"X_Gorp_Anything":     {"evil"},
		"Proxy_Authorization": {"evil"},
		"proxy_authorization": {"evil"},
		// Variants of the underscore-configured subject name, both directions.
		"X_Tenant_Id": {"evil"},
		"x_tenant_id": {"evil"},
		"X-Tenant-Id": {"evil"},
		"x-tenant-id": {"evil"},
		// Underscore variant of a dash-configured extra-claim header name.
		"X_Dept_Code": {"evil"},
		// Unrelated headers are kept, including ones containing underscores.
		"X-Normal":      {"keep"},
		"x-normal_lone": {"keep"},
		"Content-Type":  {"application/json"},
	}
	h.stripTrustedHeaders(hdr)
	for _, gone := range []string{
		"X_Gorp_Subject", "x_gorp_subject", "X-Gorp_Subject", "X_Gorp_Anything",
		"Proxy_Authorization", "proxy_authorization",
		"X_Tenant_Id", "x_tenant_id", "X-Tenant-Id", "x-tenant-id",
		"X_Dept_Code",
	} {
		if _, ok := hdr[gone]; ok {
			t.Fatalf("underscore/dash variant %q was not stripped: %v", gone, hdr)
		}
	}
	for _, kept := range []string{"X-Normal", "x-normal_lone", "Content-Type"} {
		if _, ok := hdr[kept]; !ok {
			t.Fatalf("unrelated header %q was stripped: %v", kept, hdr)
		}
	}
}

func TestUnderscoreIdentityHeadersDoNotReachUpstream(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	identity := &auth.Identity{
		Subject: "victim", Issuer: "http://localhost:9001",
		Audiences: []string{"resource-api"}, Scopes: []string{"read"},
		TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC), Algorithm: "PS256",
	}
	verifier := &stubVerifier{identities: map[string]*auth.Identity{"valid-token": identity}}

	// Default dash identity names: underscore variants must not collide with
	// the injected X-Gorp-Subject at CGI-style upstreams.
	h := newProxyForTest(t, []config.RouteConfig{
		{Path: "/", Upstream: upstream.server.URL},
	}, verifier)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer valid-token")
	req.Header.Set("X_Gorp_Subject", "evil-underscore")
	req.Header.Set("X-Gorp-Subject", "evil-dash")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var echo upstreamEcho
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	if _, ok := echo.Headers["X_Gorp_Subject"]; ok {
		t.Fatalf("underscore identity header reached upstream: %v", echo.Headers)
	}
	subjectKeys := 0
	for k := range echo.Headers {
		if normalizedHeaderEqual(k, "x-gorp-subject") {
			subjectKeys++
			if k != "X-Gorp-Subject" {
				t.Fatalf("non-canonical subject key %q reached upstream: %v", k, echo.Headers)
			}
		}
	}
	if subjectKeys != 1 || echo.Headers.Get("X-Gorp-Subject") != "victim" {
		t.Fatalf("upstream subject headers = %v, want single injected X-Gorp-Subject=victim", echo.Headers)
	}

	// Underscore-configured identity name: injection still works under the
	// configured name, and neither client variant survives.
	cfg := &config.Config{
		Headers: config.HeadersConfig{Identity: config.IdentityHeadersConfig{Subject: "X_Tenant_Id"}},
		Routes:  []config.RouteConfig{{Path: "/", Upstream: upstream.server.URL}},
	}
	h2 := newProxyForConfig(t, cfg, verifier)
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer valid-token")
	req.Header.Set("X-Tenant-Id", "evil-dash")
	req.Header.Set("X_Tenant_Id", "evil-underscore")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("underscore-configured status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
		t.Fatal(err)
	}
	tenantKeys := 0
	for k := range echo.Headers {
		if normalizedHeaderEqual(k, "x-tenant-id") {
			tenantKeys++
			if k != "X_tenant_id" {
				t.Fatalf("unexpected tenant key %q reached upstream: %v", k, echo.Headers)
			}
		}
	}
	if tenantKeys != 1 || echo.Headers.Get("X_Tenant_Id") != "victim" {
		t.Fatalf("upstream tenant headers = %v, want single injected X_Tenant_Id=victim", echo.Headers)
	}
}
func TestDotSegmentPathsRejected(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	h := newProxyForTest(t, []config.RouteConfig{
		{Path: "/api", Upstream: upstream.server.URL, Auth: boolPtr(false)},
		{Path: "/files", Upstream: upstream.server.URL, Auth: boolPtr(false)},
		{Path: "/v1.2", Upstream: upstream.server.URL, Auth: boolPtr(false)},
	}, &stubVerifier{})

	// Bare handler: encoded and plain dot segments never reach the upstream.
	rejected := []string{
		"/api/../admin",
		"/api/./admin",
		"/api/%2e%2e/admin",
		"/api/%2e%2e%2fadmin",
		"/api/..%2fadmin",
		"/api/..;/admin",
		"/api/%2e%2e%5cadmin",
		"/api/..\\admin",
	}
	for _, target := range rejected {
		rec := doProxyRequest(t, h, http.MethodGet, target, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("target %q status=%d body=%s, want 400", target, rec.Code, rec.Body.String())
		}
		if decodeJSONMap(t, rec)["reason"] != "dot_segment" {
			t.Fatalf("target %q body=%s, want dot_segment reason", target, rec.Body.String())
		}
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("upstream called %d times for dot-segment paths", upstream.calls.Load())
	}

	// Same forms through a ServeMux wired like cmd/gorp ("/" -> proxy handler):
	// the mux only redirects literal dot segments, so encoded forms reach the
	// handler and must be rejected there.
	mux := http.NewServeMux()
	mux.HandleFunc("/", h.ServeHTTP)
	for _, target := range []string{"/api/%2e%2e/admin", "/api/%2e%2e%2fadmin", "/api/..%2fadmin", "/api/..;/admin"} {
		rec := doProxyRequest(t, mux, http.MethodGet, target, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("mux target %q status=%d body=%s, want 400", target, rec.Code, rec.Body.String())
		}
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("upstream called %d times via mux for dot-segment paths", upstream.calls.Load())
	}

	// Benign paths with dots in filenames still proxy.
	for _, target := range []string{"/files/report..pdf", "/v1.2/items", "/api/normal"} {
		rec := doProxyRequest(t, h, http.MethodGet, target, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("benign target %q status=%d body=%s, want 200", target, rec.Code, rec.Body.String())
		}
	}
}

func TestRouteHealthSnapshot(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()
	h := newProxyForTest(t, []config.RouteConfig{{
		Path:             "/api",
		Upstream:         upstream.server.URL,
		Auth:             boolPtr(false),
		UpstreamCooldown: config.Duration{Duration: time.Hour},
	}}, &stubVerifier{})

	initial := h.RouteHealth()
	rh, ok := initial["/api"]
	if !ok || len(rh.Targets) != 1 {
		t.Fatalf("initial RouteHealth = %+v", initial)
	}
	if tgt := rh.Targets[0]; !tgt.Healthy || tgt.URL != upstream.server.URL || tgt.DownUntil != "" || tgt.DownFor != "" {
		t.Fatalf("initial target health = %+v", tgt)
	}
	if rh.ProbeInFlight {
		t.Fatal("initial ProbeInFlight = true, want false")
	}

	// Mark the target down and simulate a half-open probe in flight.
	tr := h.routes[0].transport
	tr.targets[0].markDown(time.Now(), time.Hour)
	tr.probeInFlight.Store(true)
	rh = h.RouteHealth()["/api"]
	tgt := rh.Targets[0]
	if tgt.Healthy || tgt.DownUntil == "" || tgt.DownFor == "" || !rh.ProbeInFlight {
		t.Fatalf("unhealthy snapshot = %+v", rh)
	}
	until, err := time.Parse(time.RFC3339Nano, tgt.DownUntil)
	if err != nil || !until.After(time.Now()) {
		t.Fatalf("down_until = %q (err=%v), want future RFC3339Nano timestamp", tgt.DownUntil, err)
	}

	// Recovery clears the cooldown fields.
	tr.targets[0].markUp()
	tr.probeInFlight.Store(false)
	rh = h.RouteHealth()["/api"]
	if tgt := rh.Targets[0]; !tgt.Healthy || tgt.DownUntil != "" || tgt.DownFor != "" || rh.ProbeInFlight {
		t.Fatalf("recovered snapshot = %+v", rh)
	}

	var nilHandler *Handler
	if got := nilHandler.RouteHealth(); len(got) != 0 {
		t.Fatalf("nil handler RouteHealth = %+v, want empty", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRouteTransportCancellation(t *testing.T) {
	const upstream = "http://upstream.example"
	tests := []struct {
		name         string
		upstreams    []string
		retries      int
		probe        bool
		cancelBefore bool
		wantAttempts int
	}{
		{name: "single upstream", upstreams: []string{upstream}, wantAttempts: 1},
		{name: "retries", upstreams: []string{upstream, "http://other.example"}, retries: 1, wantAttempts: 1},
		{name: "probe", upstreams: []string{upstream}, probe: true, wantAttempts: 1},
		{name: "canceled before probe", upstreams: []string{upstream}, probe: true, cancelBefore: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt, err := newRouteTransport("/", config.RouteConfig{Upstreams: tc.upstreams, Retries: tc.retries}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}

			var downUntil int64
			if tc.probe {
				downUntil = time.Now().Add(time.Hour).UnixNano()
				rt.targets[0].downUntil.Store(downUntil)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			attempts := 0
			rt.base.RegisterProtocol("http", roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts++
				cancel()
				return nil, r.Context().Err()
			}))

			if tc.cancelBefore {
				cancel()
			}

			req := httptest.NewRequestWithContext(ctx, http.MethodGet, upstream, nil)
			if _, err := rt.RoundTrip(req); !errors.Is(err, context.Canceled) {
				t.Fatalf("RoundTrip error = %v, want context.Canceled", err)
			}

			if attempts != tc.wantAttempts {
				t.Errorf("upstream attempts = %d, want %d", attempts, tc.wantAttempts)
			}

			if tc.cancelBefore && rt.lastProbeNano.Load() != 0 {
				t.Error("canceled request used a probe slot")
			}

			for _, target := range rt.targets {
				if got := target.downUntil.Load(); got != downUntil {
					t.Errorf("upstream %s downUntil = %d, want %d", target.url, got, downUntil)
				}
			}
		})
	}
}

func TestHalfOpenProbeGateConcurrent(t *testing.T) {
	gate := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate) }) }
	defer release()

	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-gate
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	rt, err := newRouteTransport("/", config.RouteConfig{
		Upstreams:        []string{upstream.URL},
		UpstreamCooldown: config.Duration{Duration: time.Hour},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rt.targets[0].markDown(time.Now(), time.Hour)

	const n = 8
	results := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, upstream.URL+"/", nil)
			resp, err := rt.RoundTrip(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			results <- err
		}()
	}

	// Exactly one probe reaches the upstream; all others fail fast.
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits while probe blocked = %d, want 1", hits.Load())
	}
	time.Sleep(100 * time.Millisecond)
	fastFailures := 0
drain:
	for {
		select {
		case err := <-results:
			if !errors.Is(err, errAllUpstreamsDown) {
				t.Fatalf("concurrent request error = %v, want errAllUpstreamsDown", err)
			}
			fastFailures++
		default:
			break drain
		}
	}
	if fastFailures != n-1 {
		t.Fatalf("fast failures before probe release = %d, want %d", fastFailures, n-1)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits before release = %d, want exactly 1 probe", hits.Load())
	}

	release()
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("probe successes = %d, want 1", successes)
	}

	// Recovery: the successful probe marked the target up, so subsequent
	// requests are proxied normally without waiting out the cooldown.
	if !rt.targets[0].healthy(time.Now()) {
		t.Fatal("target should be marked up after successful probe")
	}
	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("post-recovery RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || hits.Load() != 2 {
		t.Fatalf("post-recovery status=%d hits=%d, want 200/2", resp.StatusCode, hits.Load())
	}
}

func TestHalfOpenProbeWindowAfterFailure(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	u, _ := url.Parse(deadURL)
	rt := &routeTransport{
		targets:  []*upstreamTarget{{url: u}},
		base:     http.DefaultTransport.(*http.Transport).Clone(),
		cooldown: 150 * time.Millisecond,
	}
	rt.targets[0].markDown(time.Now(), time.Hour)

	newReq := func() *http.Request { return httptest.NewRequest(http.MethodGet, deadURL+"/", nil) }

	// First request probes (and fails against the dead upstream).
	if _, err := rt.RoundTrip(newReq()); err == nil || errors.Is(err, errAllUpstreamsDown) {
		t.Fatalf("first probe error = %v, want dial failure", err)
	}
	// Immediate retry is gated: no new upstream attempt within the window.
	if _, err := rt.RoundTrip(newReq()); !errors.Is(err, errAllUpstreamsDown) {
		t.Fatalf("gated error = %v, want errAllUpstreamsDown", err)
	}
	// After the window, a new probe is admitted (and fails again).
	time.Sleep(200 * time.Millisecond)
	if _, err := rt.RoundTrip(newReq()); err == nil || errors.Is(err, errAllUpstreamsDown) {
		t.Fatalf("probe after window error = %v, want dial failure", err)
	}
}
