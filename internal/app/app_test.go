package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"github.com/go-jose/go-jose/v4"
	"github.com/lochgeo/gorp/internal/metrics"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testEnv struct {
	dir          string
	configPath   string
	jwksServer   *httptest.Server
	upstream     *httptest.Server
	issuerURL    string
	upstreamHits atomic.Int32
	priv         *rsa.PrivateKey
	kid          string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWithRSA(t, 3072)
}

func newTestEnvWithRSA(t *testing.T, rsaBits int) *testEnv {
	t.Helper()
	dir := t.TempDir()
	priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "kid-1"
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "PS256", Use: "sig"}
	env := &testEnv{dir: dir, priv: priv, kid: kid}
	env.jwksServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	}))
	t.Cleanup(env.jwksServer.Close)
	env.issuerURL = env.jwksServer.URL
	env.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(env.upstream.Close)
	env.configPath = filepath.Join(dir, "gorp.yaml")
	env.writeConfig(t, "v1", 1*time.Second)
	return env
}

func (e *testEnv) configYAML(version string, refreshInterval time.Duration) string {
	return fmt.Sprintf(`server:
  listen: "127.0.0.1:18080"
  drain_delay: 0s
  shutdown_timeout: 2s
metrics:
  listen: "127.0.0.1:19090"
admin:
  listen: "127.0.0.1:19091"
  pprof_enabled: false
logging:
  access_log_sample_rate: 0
token:
  clock_skew: 30s
  max_size_bytes: 12288
  algorithms: [PS256]
headers:
  allowlist:
    - X-Request-Id
  response_headers:
    set:
      X-Config-Version: %q
issuers:
  - issuer: %q
    jwks_url: %q
    audiences: [resource-api]
    algorithms: [PS256]
    refresh_interval: %s
    refresh_timeout: 2s
routes:
  - path: "/"
    upstream: %q
    auth: true
    retries: 1
`, version, e.issuerURL, e.jwksServer.URL, refreshInterval, e.upstream.URL)
}

func (e *testEnv) writeConfig(t *testing.T, version string, refreshInterval time.Duration) {
	t.Helper()
	if err := os.WriteFile(e.configPath, []byte(e.configYAML(version, refreshInterval)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *testEnv) token(t *testing.T) string {
	t.Helper()
	now := time.Now().UTC()
	claims, err := json.Marshal(map[string]any{
		"iss": e.issuerURL, "sub": "lochan", "aud": "resource-api",
		"exp": now.Add(10 * time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(),
		"iat": now.Unix(), "scope": []string{"read"}, "client_id": "test-client",
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), e.kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: e.priv}, opts)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTransportsReusedAcrossReload(t *testing.T) {
	env := newTestEnv(t)
	var conns atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	writeVariant := func(version string, poolChange bool) {
		content := env.configYAML(version, time.Second)
		content = strings.Replace(content, fmt.Sprintf("upstream: %q", env.upstream.URL), fmt.Sprintf("upstream: %q", upstream.URL), 1)
		if poolChange {
			content = strings.Replace(content, "    retries: 1\n", "    retries: 1\n    max_idle_conns: 7\n", 1)
		}
		if err := os.WriteFile(env.configPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeVariant("v1", false)
	logs := &lockedBuffer{}
	a, err := New(env.configPath, "testver", "commit1", "date1", slog.New(slog.NewTextHandler(logs, nil)), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	serve := func() {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+env.token(t))
		rec := httptest.NewRecorder()
		a.State().Proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	serve()
	if got := conns.Load(); got != 1 {
		t.Fatalf("upstream connections after first request = %d, want 1", got)
	}

	// Unrelated reload (response header version only): transport and its
	// pooled idle connection survive, so no new upstream connection.
	writeVariant("v2", false)
	if err := a.Reload(); err != nil {
		t.Fatalf("unrelated Reload: %v", err)
	}
	serve()
	if got := conns.Load(); got != 1 {
		t.Fatalf("upstream connections after unrelated reload = %d, want 1 (transport reused)", got)
	}

	// Pool-size change: a new transport is created (old one evicted and its
	// idle connections closed), so the next request dials a new connection.
	writeVariant("v3", true)
	if err := a.Reload(); err != nil {
		t.Fatalf("pool-change Reload: %v", err)
	}
	if got := len(a.transports.Snapshot()); got != 1 {
		t.Fatalf("cached transports after pool change = %d, want 1 (old evicted)", got)
	}
	serve()
	if got := conns.Load(); got != 2 {
		t.Fatalf("upstream connections after pool change = %d, want 2 (new transport)", got)
	}
}

func TestPassThroughHeaderModeWarning(t *testing.T) {
	env := newTestEnv(t)
	noAllowlist := func(version string) string {
		return strings.Replace(env.configYAML(version, time.Second), "  allowlist:\n    - X-Request-Id\n", "", 1)
	}
	if err := os.WriteFile(env.configPath, []byte(noAllowlist("v1")), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	a, err := New(env.configPath, "testver", "commit1", "date1", logger, metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const warning = "headers.allowlist not configured: non-reserved client headers are forwarded upstream; consider an allowlist for production"
	if got := strings.Count(logs.String(), warning); got != 1 {
		t.Fatalf("pass-through warning count after startup = %d, want 1\n%s", got, logs.String())
	}

	// A successful reload with an allowlist configured must not warn.
	env.writeConfig(t, "v2", time.Second)
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload with allowlist: %v", err)
	}
	if got := strings.Count(logs.String(), warning); got != 1 {
		t.Fatalf("pass-through warning count after allowlist reload = %d, want 1\n%s", got, logs.String())
	}

	// Removing the allowlist warns again on the next successful state build.
	if err := os.WriteFile(env.configPath, []byte(noAllowlist("v3")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload without allowlist: %v", err)
	}
	if got := strings.Count(logs.String(), warning); got != 2 {
		t.Fatalf("pass-through warning count after pass-through reload = %d, want 2\n%s", got, logs.String())
	}

	// A failed reload does not build a state and must not warn.
	if err := os.WriteFile(env.configPath, []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err == nil {
		t.Fatal("expected invalid reload error")
	}
	if got := strings.Count(logs.String(), warning); got != 2 {
		t.Fatalf("pass-through warning count after failed reload = %d, want 2\n%s", got, logs.String())
	}
}

func TestPlaintextJWKSURLWarning(t *testing.T) {
	const warning = "issuer JWKS URL uses plaintext http with a non-loopback host"

	// Loopback http JWKS (the test env default) loads without the warning.
	env := newTestEnv(t)
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	if _, err := New(env.configPath, "testver", "commit1", "date1", logger, metrics.New("testver")); err != nil {
		t.Fatalf("New loopback: %v", err)
	}
	if strings.Contains(logs.String(), warning) {
		t.Fatalf("unexpected plaintext warning for loopback JWKS URL:\n%s", logs.String())
	}

	// Non-loopback http JWKS warns once per state build.
	content := env.configYAML("v1", time.Second)
	content = strings.Replace(content, fmt.Sprintf("jwks_url: %q", env.jwksServer.URL), `jwks_url: "http://192.0.2.10:19093/.well-known/jwks.json"`, 1)
	content = strings.Replace(content, "refresh_timeout: 2s", "refresh_timeout: 200ms", 1)
	if err := os.WriteFile(env.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	logs2 := &lockedBuffer{}
	logger2 := slog.New(slog.NewTextHandler(logs2, nil))
	if _, err := New(env.configPath, "testver", "commit1", "date1", logger2, metrics.New("testver")); err != nil {
		t.Fatalf("New non-loopback: %v", err)
	}
	if got := strings.Count(logs2.String(), warning); got != 1 {
		t.Fatalf("plaintext warning count = %d, want 1\n%s", got, logs2.String())
	}
}

func TestIsPlaintextNonLoopbackURL(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"https://idp.example.com/jwks.json", false},
		{"http://127.0.0.1:9001/jwks.json", false},
		{"http://[::1]:9001/jwks.json", false},
		{"http://localhost:9001/jwks.json", false},
		{"http://app.localhost:9001/jwks.json", false},
		{"http://192.168.1.10/jwks.json", true},
		{"http://10.0.0.5/jwks.json", true},
		{"http://idp.example.com/jwks.json", true},
		{"http://[2001:db8::1]/jwks.json", true},
		{"not a url", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isPlaintextNonLoopbackURL(tc.raw); got != tc.want {
			t.Fatalf("isPlaintextNonLoopbackURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestAllowlistConfiguredDoesNotWarnPassThrough(t *testing.T) {
	env := newTestEnv(t)
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	if _, err := New(env.configPath, "testver", "commit1", "date1", logger, metrics.New("testver")); err != nil {
		t.Fatalf("New: %v", err)
	}
	if strings.Contains(logs.String(), "headers.allowlist not configured") {
		t.Fatalf("unexpected pass-through warning with allowlist configured:\n%s", logs.String())
	}
}

func TestJWTRequestHeaders(t *testing.T) {
	const tokenHeader = "X-Access-Token"

	env := newTestEnv(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(tokenHeader) != "" || r.Header.Get("Authorization") != "" {
			http.Error(w, "credential header reached upstream", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, r.Header.Get("X-Gorp-Subject"))
	}))
	t.Cleanup(upstream.Close)

	content := env.configYAML("v1", time.Second)
	content = strings.Replace(content, env.upstream.URL, upstream.URL, 1)
	content = strings.Replace(content, "token:\n", "token:\n  header: x-access-token\n", 1)
	content = strings.Replace(content, "    - X-Request-Id\n", "    - X-Request-Id\n    - "+tokenHeader+"\n", 1)
	if err := os.WriteFile(env.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	jwt := env.token(t)

	for _, tc := range []struct {
		name    string
		headers http.Header
		reason  string
	}{
		{name: "bearer", headers: http.Header{"Authorization": {"Bearer " + jwt}}},
		{name: "custom header", headers: http.Header{tokenHeader: {jwt}}},
		{name: "basic with JWT", headers: http.Header{"Authorization": {"Basic " + jwt}}, reason: "invalid_token"},
		{name: "prefixed custom header", headers: http.Header{tokenHeader: {"Bearer " + jwt}}, reason: "invalid_token"},
		{name: "duplicate custom header", headers: http.Header{tokenHeader: {jwt, jwt}}, reason: "invalid_token"},
		{name: "both headers", headers: http.Header{"Authorization": {"Bearer " + jwt}, tokenHeader: {jwt}}, reason: "invalid_token"},
		{name: "empty custom header", headers: http.Header{tokenHeader: {" "}}, reason: "missing_token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header = tc.headers
			rec := httptest.NewRecorder()

			a.State().Proxy.ServeHTTP(rec, req)

			if tc.reason == "" {
				if rec.Code != http.StatusOK || rec.Body.String() != "lochan" {
					t.Fatalf("expected verified subject upstream, got %d %s", rec.Code, rec.Body.String())
				}

				return
			}

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}

			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}

			if got := body["reason"]; got != tc.reason {
				t.Fatalf("reason = %q, want %q", got, tc.reason)
			}
		})
	}
}

func TestAppReloadDrainAdminAndProxy(t *testing.T) {
	env := newTestEnv(t)
	m := metrics.New("testver")
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), m)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if st := a.State(); st.Generation != 1 || len(st.Config.Routes) != 1 {
		t.Fatalf("unexpected initial state: %+v", st)
	}
	if code, reason := a.Ready(); code != http.StatusOK || reason != "ready" {
		t.Fatalf("initial ready: %d %s", code, reason)
	}

	// Proxy request via state; response hygiene version should be v1.
	token := env.token(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://gorp.test/hello", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	a.State().Proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Config-Version") != "v1" {
		t.Fatalf("initial proxy response: code=%d version=%q body=%s", rec.Code, rec.Header().Get("X-Config-Version"), rec.Body.String())
	}

	// Admin endpoints.
	admin := a.AdminMux()
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin status code=%d body=%s", rec.Code, rec.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["generation"].(float64) != 1 || status["version"] != "testver" || status["jwks_ready"] != true {
		t.Fatalf("unexpected admin status: %v", status)
	}
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/jwks", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), env.issuerURL) || !strings.Contains(rec.Body.String(), env.kid) {
		t.Fatalf("admin jwks code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/status", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("admin POST status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("pprof should be disabled, status=%d", rec.Code)
	}

	// Reload with a changed response header.
	env.writeConfig(t, "v2", 2*time.Second)
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if st := a.State(); st.Generation != 2 || st.Config.Headers.ResponseHeaders.Set["X-Config-Version"] != "v2" {
		t.Fatalf("reload did not apply new config: gen=%d set=%v", st.Generation, st.Config.Headers.ResponseHeaders.Set)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://gorp.test/hello", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	a.State().Proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Config-Version") != "v2" {
		t.Fatalf("reloaded proxy response: code=%d version=%q", rec.Code, rec.Header().Get("X-Config-Version"))
	}

	// Invalid reload keeps old state.
	if err := os.WriteFile(env.configPath, []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err == nil {
		t.Fatal("expected invalid reload error")
	}
	if st := a.State(); st.Generation != 2 {
		t.Fatalf("failed reload changed generation to %d", st.Generation)
	}
	// Listener change is rejected.
	bad := strings.Replace(env.configYAML("v3", 2*time.Second), `listen: "127.0.0.1:18080"`, `listen: "127.0.0.1:18081"`, 1)
	if err := os.WriteFile(env.configPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err == nil || !strings.Contains(err.Error(), "listeners") {
		t.Fatalf("expected listener reload error, got %v", err)
	}
	if a.State().Generation != 2 {
		t.Fatalf("listener reload changed generation")
	}

	// Metrics include reload counts, generation, JWKS gauges, age.
	metricsRec := httptest.NewRecorder()
	m.Handler().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := metricsRec.Body.String()
	for _, want := range []string{
		`gorp_config_generation 2`,
		`gorp_config_reloads_total{result="success"} 1`,
		`gorp_config_reloads_total{result="error"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q\n%s", want, body)
		}
	}
	a.ObserveJWKSMetrics()
	metricsRec = httptest.NewRecorder()
	m.Handler().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body = metricsRec.Body.String()
	for _, want := range []string{
		`gorp_jwks_cached_keys{issuer="` + env.issuerURL + `"} 1`,
		`gorp_jwks_age_seconds{issuer="` + env.issuerURL + `"}`,
		`gorp_jwks_last_success_timestamp_seconds{issuer="` + env.issuerURL + `"}`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("JWKS metrics missing %q\n%s", want, body)
		}
	}

	// Drain flips readiness.
	a.BeginDrain()
	if code, reason := a.Ready(); code != http.StatusServiceUnavailable || reason != "draining" {
		t.Fatalf("draining ready: %d %s", code, reason)
	}
}

func TestReloadRejectsLogLevelChange(t *testing.T) {
	env := newTestEnv(t)
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.State().Config.Logging.Level; got != "info" {
		t.Fatalf("initial logging.level = %q, want info", got)
	}
	edited := strings.Replace(env.configYAML("v1", time.Second),
		"logging:\n  access_log_sample_rate: 0",
		"logging:\n  level: debug\n  access_log_sample_rate: 0", 1)
	if err := os.WriteFile(env.configPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err == nil || !strings.Contains(err.Error(), "logging.level") {
		t.Fatalf("expected logging.level reload error, got %v", err)
	}
	if st := a.State(); st.Generation != 1 || st.Config.Logging.Level != "info" {
		t.Fatalf("rejected log level reload changed state: gen=%d level=%q", st.Generation, st.Config.Logging.Level)
	}
}

func TestAdminStatusExposesUpstreamHealth(t *testing.T) {
	env := newTestEnv(t)
	var failing atomic.Bool
	failing.Store(true)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			// Drop the connection to force a transport error (502) rather than
			// an HTTP error response, which would mark the target healthy.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	content := env.configYAML("v1", time.Second)
	content = strings.Replace(content, fmt.Sprintf("upstream: %q", env.upstream.URL), fmt.Sprintf("upstream: %q", upstream.URL), 1)
	content = strings.Replace(content, "    retries: 1\n", "    retries: 1\n    upstream_cooldown: 400ms\n", 1)
	if err := os.WriteFile(env.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(env.configPath, "testver", "confirm1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token := env.token(t)
	proxyRequest := func() int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://gorp.test/hello", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		a.State().Proxy.ServeHTTP(rec, req)
		return rec.Code
	}
	type healthTarget struct {
		URL       string `json:"url"`
		Healthy   bool   `json:"healthy"`
		DownUntil string `json:"down_until"`
		DownFor   string `json:"down_for"`
	}
	type healthRoute struct {
		Path           string         `json:"path"`
		UpstreamHealth []healthTarget `json:"upstream_health"`
		ProbeInFlight  bool           `json:"probe_in_flight"`
	}
	adminStatus := func() []healthRoute {
		t.Helper()
		rec := httptest.NewRecorder()
		a.AdminMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("admin status code=%d body=%s", rec.Code, rec.Body.String())
		}
		var payload struct {
			Routes []healthRoute `json:"routes"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode admin status: %v body=%s", err, rec.Body.String())
		}
		return payload.Routes
	}

	if code := proxyRequest(); code != http.StatusBadGateway {
		t.Fatalf("failing request status=%d, want 502", code)
	}
	routes := adminStatus()
	if len(routes) != 1 || routes[0].Path != "/" || len(routes[0].UpstreamHealth) != 1 {
		t.Fatalf("admin status routes = %+v", routes)
	}
	route := routes[0]
	if route.ProbeInFlight {
		t.Fatalf("probe_in_flight = true after normal failure, want false")
	}
	target := route.UpstreamHealth[0]
	if target.URL != upstream.URL || target.Healthy || target.DownFor == "" {
		t.Fatalf("unhealthy target snapshot = %+v, want url %s unhealthy with down_for", target, upstream.URL)
	}
	downUntil, err := time.Parse(time.RFC3339Nano, target.DownUntil)
	if err != nil || !downUntil.After(time.Now()) {
		t.Fatalf("down_until = %q (err=%v), want future timestamp", target.DownUntil, err)
	}

	// After the cooldown and a successful request the target is healthy again
	// and the cooldown fields disappear.
	time.Sleep(450 * time.Millisecond)
	failing.Store(false)
	deadline := time.Now().Add(1 * time.Second)
	var code int
	for time.Now().Before(deadline) {
		code = proxyRequest()
		if code == http.StatusOK {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if code != http.StatusOK {
		t.Fatalf("recovery request status=%d, want 200", code)
	}
	routes = adminStatus()
	if len(routes) != 1 || len(routes[0].UpstreamHealth) != 1 {
		t.Fatalf("admin status routes after recovery = %+v", routes)
	}
	route = routes[0]
	target = route.UpstreamHealth[0]
	if target.URL != upstream.URL || !target.Healthy || target.DownUntil != "" || target.DownFor != "" {
		t.Fatalf("recovered target snapshot = %+v, want healthy with no cooldown fields", target)
	}
	if route.ProbeInFlight {
		t.Fatalf("probe_in_flight = true after recovery")
	}
}

func TestReloadPreservesRateLimitBuckets(t *testing.T) {
	env := newTestEnv(t)
	withRateLimit := func(version string) string {
		content := env.configYAML(version, time.Second)
		return strings.Replace(content, "  shutdown_timeout: 2s\n",
			"  shutdown_timeout: 2s\n  rate_limit_per_second: 0.01\n  burst: 1\n", 1)
	}
	if err := os.WriteFile(env.configPath, []byte(withRateLimit("v1")), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token := env.token(t)
	requestFrom := func(remoteAddr string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://gorp.test/hello", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Authorization", "Bearer "+token)
		a.State().Proxy.ServeHTTP(rec, req)
		return rec.Code
	}
	peer := "203.0.113.50:40000"
	if code := requestFrom(peer); code != http.StatusOK {
		t.Fatalf("first request status=%d body expected 200", code)
	}

	// Reloading while rate limiting stays enabled must keep the existing
	// buckets (0.01/s refill means the token cannot refill during the test).
	if err := os.WriteFile(env.configPath, []byte(withRateLimit("v2")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if a.State().Generation != 2 {
		t.Fatalf("generation = %d, want 2", a.State().Generation)
	}
	if code := requestFrom(peer); code != http.StatusTooManyRequests {
		t.Fatalf("post-reload request from same peer status=%d, want 429 (bucket preserved)", code)
	}
	if code := requestFrom("203.0.113.51:40000"); code != http.StatusOK {
		t.Fatalf("request from other peer status=%d, want 200", code)
	}
}

func TestReloadAppliesMinRSABits(t *testing.T) {
	env := newTestEnvWithRSA(t, 2048)
	allowConfig := strings.Replace(
		env.configYAML("v1", time.Second),
		"  algorithms: [PS256]\nheaders:",
		"  min_rsa_bits: 3072\n  algorithms: [PS256]\nheaders:", 1)
	if err := os.WriteFile(env.configPath, []byte(allowConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token := env.token(t)
	request := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://gorp.test/hello", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		a.State().Proxy.ServeHTTP(rec, req)
		return rec
	}

	rec := request()
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"weak_key"`) {
		t.Fatalf("initial min_rsa_bits=3072 request status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Reload without min_rsa_bits restores the default 2048-bit floor.
	env.writeConfig(t, "v2", time.Second)
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := a.State().Config.Token.EffectiveMinRSABits(); got != 2048 {
		t.Fatalf("reloaded effective min_rsa_bits = %d, want 2048", got)
	}
	if rec := request(); rec.Code != http.StatusOK {
		t.Fatalf("reloaded default floor request status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Reload with an explicit 3072 floor rejects the key again.
	allowConfig = strings.Replace(
		env.configYAML("v3", time.Second),
		"  algorithms: [PS256]\nheaders:",
		"  min_rsa_bits: 3072\n  algorithms: [PS256]\nheaders:", 1)
	if err := os.WriteFile(env.configPath, []byte(allowConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err != nil {
		t.Fatalf("Reload explicit 3072: %v", err)
	}
	rec = request()
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"weak_key"`) {
		t.Fatalf("reloaded min_rsa_bits=3072 request status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestReloadFailsWhenIssuerJWKSFetchFails(t *testing.T) {
	env := newTestEnv(t)
	m := metrics.New("testver")
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), m)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	failingJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "idp unavailable", http.StatusServiceUnavailable)
	}))
	defer failingJWKS.Close()

	content := strings.ReplaceAll(env.configYAML("v2", time.Second), env.issuerURL, failingJWKS.URL)
	if err := os.WriteFile(env.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	err = a.Reload()
	if err == nil || !strings.Contains(err.Error(), "initial JWKS fetch failed") {
		t.Fatalf("Reload with failing issuer fetch error = %v, want initial JWKS fetch failed", err)
	}
	if got := a.State().Generation; got != 1 {
		t.Fatalf("failed reload changed generation to %d, want 1", got)
	}
	if code, reason := a.Ready(); code != http.StatusOK || reason != "ready" {
		t.Fatalf("old state should stay ready after failed reload: %d %s", code, reason)
	}
	if a.lastReloadErr.Load() == "" {
		t.Fatal("failed reload error was not recorded")
	}
}

func TestExternalReloadDoesNotTriggerRedundantWatcherReload(t *testing.T) {
	env := newTestEnv(t)
	m := metrics.New("testver")
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	a, err := New(env.configPath, "testver", "commit1", "date1", logger, m)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Simulate an external reload (SIGHUP path) before watcher ticks.
	env.writeConfig(t, "v2", 2*time.Second)
	a.ReloadAndLog("sighup")
	if got := a.State().Generation; got != 2 {
		t.Fatalf("generation after external reload = %d, want 2", got)
	}

	a.watchInterval = 25 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.WatchConfig(ctx)
		close(done)
	}()
	time.Sleep(180 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop")
	}

	if got := a.State().Generation; got != 2 {
		t.Fatalf("watcher redundantly reloaded after external reload: generation = %d, want 2", got)
	}
	logText := logs.String()
	if got := strings.Count(logText, `"msg":"config reloaded"`); got != 1 {
		t.Fatalf("config reloaded log count = %d, want 1\n%s", got, logText)
	}
	if strings.Contains(logText, `"source":"file-watch"`) {
		t.Fatalf("watcher reloaded unchanged files after external reload:\n%s", logText)
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `gorp_config_reloads_total{result="success"} 1`) {
		t.Fatalf("expected exactly one successful reload metric\n%s", body)
	}
	if !strings.Contains(body, `gorp_config_generation 2`) {
		t.Fatalf("expected generation 2 metric\n%s", body)
	}
}

func TestFailedExternalReloadNotRetriedByWatcher(t *testing.T) {
	env := newTestEnv(t)
	m := metrics.New("testver")
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	a, err := New(env.configPath, "testver", "commit1", "date1", logger, m)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// External reload fails on invalid config content.
	if err := os.WriteFile(env.configPath, []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.ReloadAndLog("sighup")
	if got := a.State().Generation; got != 1 {
		t.Fatalf("failed external reload changed generation to %d", got)
	}

	a.watchInterval = 25 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		a.WatchConfig(ctx)
		close(done)
	}()
	time.Sleep(180 * time.Millisecond)

	logText := logs.String()
	if got := strings.Count(logText, `"msg":"config reload failed"`); got != 1 {
		t.Fatalf("config reload failed log count = %d, want 1 (no watcher retry)\n%s", got, logText)
	}
	if strings.Contains(logText, `"source":"file-watch"`) {
		t.Fatalf("watcher retried unchanged invalid config:\n%s", logText)
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `gorp_config_reloads_total{result="error"} 1`) {
		t.Fatalf("expected exactly one failed reload metric\n%s", body)
	}

	// Changing the file content again lets the watcher retry and succeed.
	env.writeConfig(t, "v2", 2*time.Second)
	waitForGeneration(t, a, 2)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop")
	}
	if !strings.Contains(logs.String(), `"msg":"config reloaded","source":"file-watch","generation":2`) {
		t.Fatalf("watcher did not log successful reload after content change:\n%s", logs.String())
	}
}

func TestReloadEditDuringSlowRebuildIsNotMissed(t *testing.T) {
	env := newTestEnv(t)
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// A deliberately slow JWKS endpoint for the v2 issuer keeps the reload in
	// buildState long enough to edit the config file underneath it.
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseSlow := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseSlow()
	jwk := jose.JSONWebKey{Key: &env.priv.PublicKey, KeyID: env.kid, Algorithm: "PS256", Use: "sig"}
	slowJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	}))
	defer slowJWKS.Close()

	a.watchInterval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.WatchConfig(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("watcher did not stop")
		}
	}()

	v2 := strings.ReplaceAll(env.configYAML("v2", time.Second), env.issuerURL, slowJWKS.URL)
	if err := os.WriteFile(env.configPath, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not start the slow v2 reload")
	}

	// Edit the config again while the v2 rebuild is blocked in buildState.
	env.writeConfig(t, "v3", 2*time.Second)
	releaseSlow()

	// The in-flight v2 reload settles at generation 2, then the watcher must
	// notice that disk content (v3) differs from the bytes v2 loaded and apply
	// it without any further file edit.
	waitForGeneration(t, a, 3)
	if got := a.State().Config.Headers.ResponseHeaders.Set["X-Config-Version"]; got != "v3" {
		t.Fatalf("final config version = %q, want v3", got)
	}
}

func TestAppWatchConfigAndInlineAllowlist(t *testing.T) {
	env := newTestEnv(t)
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	a.watchInterval = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		a.WatchConfig(ctx)
		close(done)
	}()

	env.writeConfig(t, "v2", 2*time.Second)
	waitForGeneration(t, a, 2)
	if a.State().Config.Headers.ResponseHeaders.Set["X-Config-Version"] != "v2" {
		t.Fatalf("watcher did not reload config")
	}

	// Changing only the inline allowlist in the main config must trigger
	// a reload too.
	content, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(content), "    - X-Request-Id\n", "    - X-Request-Id\n    - X-Added-Later\n", 1)
	if changed == string(content) {
		t.Fatal("inline allowlist replacement did not apply")
	}
	if err := os.WriteFile(env.configPath, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForGeneration(t, a, 3)
	found := false
	for _, name := range a.State().Config.HeaderAllowlist {
		if name == "X-Added-Later" {
			found = true
		}
	}
	if !found {
		t.Fatalf("allowlist change not picked up: %v", a.State().Config.HeaderAllowlist)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop")
	}
}

func TestReloadCannotChangeHTTP2Enabled(t *testing.T) {
	env := newTestEnv(t)
	a, err := New(env.configPath, "testver", "commit1", "date1", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if a.State().Config.Server.HTTP2Enabled {
		t.Fatal("http2_enabled should default to false")
	}
	gen := a.State().Generation

	content := strings.Replace(env.configYAML("v2", time.Second), "  listen: \"127.0.0.1:18080\"\n", "  listen: \"127.0.0.1:18080\"\n  http2_enabled: true\n", 1)
	if !strings.Contains(content, "http2_enabled: true") {
		t.Fatal("http2_enabled insertion did not apply")
	}
	if err := os.WriteFile(env.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err == nil || !strings.Contains(err.Error(), "http2_enabled") {
		t.Fatalf("expected http2_enabled reload error, got %v", err)
	}
	if got := a.State().Generation; got != gen {
		t.Fatalf("reload changed generation to %d, want %d", got, gen)
	}
	if a.State().Config.Server.HTTP2Enabled {
		t.Fatal("rejected reload still enabled HTTP/2")
	}
}

func waitForGeneration(t *testing.T, a *App, want uint64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.State().Generation == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for generation %d (have %d)", want, a.State().Generation)
}

func TestAppPprofEnabled(t *testing.T) {
	env := newTestEnv(t)
	cfg := strings.Replace(env.configYAML("v1", time.Minute), "pprof_enabled: false", "pprof_enabled: true", 1)
	if err := os.WriteFile(env.configPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(env.configPath, "testver", "c", "d", testLogger(), metrics.New("testver"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	admin := a.AdminMux()

	for _, remote := range []string{"127.0.0.1:12345", "[::1]:12345"} {
		req := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("pprof loopback %s status=%d body=%s", remote, rec.Code, rec.Body.String())
		}
	}

	for _, remote := range []string{"192.0.2.10:4567", "[2001:db8::1]:4567", "not-an-ip"} {
		req := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "loopback_only") {
			t.Fatalf("pprof non-loopback %s status=%d body=%s", remote, rec.Code, rec.Body.String())
		}
	}

	// Other admin endpoints remain unaffected for non-loopback peers.
	req := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
	req.RemoteAddr = "192.0.2.10:4567"
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin status with non-loopback peer status=%d body=%s", rec.Code, rec.Body.String())
	}
}
