package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"crypto/rand"
	"crypto/rsa"

	"github.com/go-jose/go-jose/v4"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitForHTTP(t *testing.T, url string, timeout time.Duration, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: time.Second}
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("gorp exited before becoming ready: %v", err)
		default:
		}
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", url)
}

func jsonRequest(t *testing.T, client *http.Client, method, url string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	return resp.StatusCode, parsed, string(body)
}

func TestGorpBinaryEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary integration test in short mode")
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	binName := "gorp"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	build := exec.Command("go", "build", "-o", binPath, "./cmd/gorp")
	build.Dir = repoRoot
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build gorp: %v\n%s", err, output)
	}

	// Version and config check flags.
	if out, err := exec.Command(binPath, "--version").CombinedOutput(); err != nil || !strings.Contains(string(out), "gorp ") {
		t.Fatalf("--version failed: %v output=%q", err, out)
	}

	// Ephemeral issuer key, JWKS, and upstream echo server.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "integration-key"
	publicJWK := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "PS256", Use: "sig"}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{publicJWK}}
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer jwksServer.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":    r.URL.Path,
			"headers": r.Header,
		})
	}))
	defer upstream.Close()

	proxyPort := freePort(t)
	metricsPort := freePort(t)
	adminPort := freePort(t)
	cfg := fmt.Sprintf(`server:
  listen: "127.0.0.1:%d"
metrics:
  listen: "127.0.0.1:%d"
admin:
  listen: "127.0.0.1:%d"
  pprof_enabled: false
token:
  clock_skew: 30s
  max_size_bytes: 12288
  min_rsa_bits: 2048
  algorithms: [PS256]
headers:
  response_headers:
    set:
      X-Integration-Version: "v1"
issuers:
  - issuer: %q
    jwks_url: %q
    audiences: [resource-api]
    algorithms: [PS256]
routes:
  - path: "/health"
    upstream: %q
    auth: false
  - path: "/admin"
    upstream: %q
    auth: true
    required_scopes: [admin]
  - path: "/forward"
    upstream: %q
    auth: true
    forward_authorization: true
  - path: "/"
    upstream: %q
    auth: true
`, proxyPort, metricsPort, adminPort, jwksServer.URL, jwksServer.URL+"/.well-known/jwks.json", upstream.URL, upstream.URL, upstream.URL, upstream.URL)
	configPath := filepath.Join(t.TempDir(), "gorp.yaml")
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "--config", configPath, "--check-config").CombinedOutput(); err != nil || !strings.Contains(string(out), "configuration OK") {
		t.Fatalf("--check-config failed: %v output=%q", err, out)
	}

	var procOut bytes.Buffer
	cmd := exec.Command(binPath, "--config", configPath)
	cmd.Stdout = &procOut
	cmd.Stderr = &procOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gorp: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	proxyBase := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	waitForHTTP(t, proxyBase+"/health/ready", 15*time.Second, done)

	// Deep config check must succeed without binding listeners (the server
	// already owns the configured ports) and exit promptly.
	deepStart := time.Now()
	if out, err := exec.Command(binPath, "--config", configPath, "--check-config-deep").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "deep configuration OK") || !strings.Contains(string(out), jwksServer.URL) {
		t.Fatalf("--check-config-deep failed: %v output=%q", err, out)
	} else if elapsed := time.Since(deepStart); elapsed > 5*time.Second {
		t.Fatalf("--check-config-deep took %v, want prompt exit", elapsed)
	}
	// And fail non-zero naming the issuer when its JWKS is unreachable.
	badCfg := strings.Replace(cfg, jwksServer.URL+"/.well-known/jwks.json", "http://127.0.0.1:1/.well-known/jwks.json", 1)
	badCfgPath := filepath.Join(t.TempDir(), "gorp-bad-jwks.yaml")
	if err := os.WriteFile(badCfgPath, []byte(badCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "--config", badCfgPath, "--check-config-deep").CombinedOutput(); err == nil || !strings.Contains(string(out), jwksServer.URL) {
		t.Fatalf("--check-config-deep with unreachable JWKS: err=%v output=%q, want non-zero naming issuer", err, out)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	sign := func(scope []string, exp time.Time) string {
		t.Helper()
		now := time.Now().UTC()
		claims := map[string]any{
			"iss":       jwksServer.URL,
			"sub":       "lochan",
			"aud":       "resource-api",
			"exp":       exp.Unix(),
			"nbf":       now.Add(-time.Minute).Unix(),
			"iat":       now.Unix(),
			"scope":     scope,
			"client_id": "test-client",
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: priv}, opts)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		compact, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}

	// Public health route requires no token and gets no identity headers.
	status, body, raw := jsonRequest(t, client, http.MethodGet, proxyBase+"/health", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /health status=%d body=%s", status, raw)
	}
	headers := body["headers"].(map[string]any)
	for k := range headers {
		if strings.HasPrefix(strings.ToLower(k), "x-gorp-") {
			t.Fatalf("public route leaked identity header %s", k)
		}
	}

	// Missing token -> 401.
	status, body, raw = jsonRequest(t, client, http.MethodGet, proxyBase+"/whoami", nil)
	if status != http.StatusUnauthorized || body["reason"] != "missing_token" {
		t.Fatalf("missing token: status=%d body=%s", status, raw)
	}

	// Expired token -> 401.
	expired := sign([]string{"read", "write"}, time.Now().Add(-5*time.Minute))
	status, body, raw = jsonRequest(t, client, http.MethodGet, proxyBase+"/whoami", map[string]string{"Authorization": "Bearer " + expired})
	if status != http.StatusUnauthorized || body["reason"] != "expired" {
		t.Fatalf("expired token: status=%d body=%s", status, raw)
	}

	// Valid token -> 200 with identity headers and spoofed headers removed.
	valid := sign([]string{"read", "write"}, time.Now().Add(10*time.Minute))
	status, body, raw = jsonRequest(t, client, http.MethodGet, proxyBase+"/whoami", map[string]string{
		"Authorization":        "Bearer " + valid,
		"X-Gorp-Subject":       "attacker",
		"X-Gorp-Authenticated": "false",
		"X-Gorp-Extra":         "evil",
	})
	if status != http.StatusOK {
		t.Fatalf("valid token: status=%d body=%s", status, raw)
	}
	headers = body["headers"].(map[string]any)
	headerValue := func(name string) string {
		v, _ := headers[name].([]any)
		if len(v) == 0 {
			return ""
		}
		s, _ := v[0].(string)
		return s
	}
	if headerValue("X-Gorp-Subject") != "lochan" {
		t.Fatalf("subject header = %q", headerValue("X-Gorp-Subject"))
	}
	if headerValue("X-Gorp-Authenticated") != "true" {
		t.Fatalf("authenticated header = %q", headerValue("X-Gorp-Authenticated"))
	}
	if headerValue("Authorization") != "" {
		t.Fatalf("Authorization header leaked upstream")
	}
	if _, ok := headers["X-Gorp-Extra"]; ok {
		t.Fatalf("spoofed X-Gorp-Extra leaked upstream")
	}

	// Route with forward_authorization: true passes the verified Authorization
	// header upstream while keeping identity injection and default stripping intact.
	status, body, raw = jsonRequest(t, client, http.MethodGet, proxyBase+"/forward", map[string]string{
		"Authorization":       "Bearer " + valid,
		"Proxy-Authorization": "Basic secret",
	})
	if status != http.StatusOK {
		t.Fatalf("forward route: status=%d body=%s", status, raw)
	}
	headers = body["headers"].(map[string]any)
	if headerValue("Authorization") != "Bearer "+valid {
		t.Fatalf("forwarded Authorization = %q", headerValue("Authorization"))
	}
	if headerValue("Proxy-Authorization") != "" {
		t.Fatalf("Proxy-Authorization leaked upstream")
	}
	if headerValue("X-Gorp-Subject") != "lochan" || headerValue("X-Gorp-Authenticated") != "true" {
		t.Fatalf("identity headers missing on forward route: %s", raw)
	}

	// Scope authorization: 403 without admin, 200 with admin.
	status, body, raw = jsonRequest(t, client, http.MethodGet, proxyBase+"/admin", map[string]string{"Authorization": "Bearer " + valid})
	if status != http.StatusForbidden || body["reason"] != "insufficient_scope" {
		t.Fatalf("missing scope: status=%d body=%s", status, raw)
	}
	admin := sign([]string{"read", "admin"}, time.Now().Add(10*time.Minute))
	status, _, raw = jsonRequest(t, client, http.MethodGet, proxyBase+"/admin", map[string]string{"Authorization": "Bearer " + admin})
	if status != http.StatusOK {
		t.Fatalf("admin token: status=%d body=%s", status, raw)
	}

	// Metrics listener exposes Prometheus metrics.
	status, _, raw = jsonRequest(t, client, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort), nil)
	if status != http.StatusOK || !strings.Contains(raw, "gorp_http_requests_total") || !strings.Contains(raw, "gorp_auth_failures_total") {
		t.Fatalf("metrics: status=%d body=%s", status, raw)
	}

	// Admin listener and response header hygiene.
	adminBase := fmt.Sprintf("http://127.0.0.1:%d", adminPort)
	status, body, raw = jsonRequest(t, client, http.MethodGet, adminBase+"/admin/status", nil)
	if status != http.StatusOK || body["generation"].(float64) != 1 || body["jwks_ready"] != true {
		t.Fatalf("admin status: status=%d body=%s", status, raw)
	}
	status, _, raw = jsonRequest(t, client, http.MethodGet, adminBase+"/admin/jwks", nil)
	if status != http.StatusOK || !strings.Contains(raw, kid) {
		t.Fatalf("admin jwks: status=%d body=%s", status, raw)
	}
	resp, err := client.Get(proxyBase + "/health")
	if err != nil {
		t.Fatalf("GET /health for header: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Integration-Version") != "v1" {
		t.Fatalf("initial response header = %q", resp.Header.Get("X-Integration-Version"))
	}

	// Hot reload: file watcher picks up the updated config and swaps state.
	updatedCfg := strings.Replace(cfg, `X-Integration-Version: "v1"`, `X-Integration-Version: "v2"`, 1)
	if err := os.WriteFile(configPath, []byte(updatedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(7 * time.Second)
	reloaded := false
	for time.Now().Before(deadline) {
		status, body, _ := jsonRequest(t, client, http.MethodGet, adminBase+"/admin/status", nil)
		if status == http.StatusOK && body["generation"].(float64) == 2 {
			reloaded = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !reloaded {
		t.Fatalf("config was not hot reloaded; gorp output:\n%s", procOut.String())
	}
	resp, err = client.Get(proxyBase + "/health")
	if err != nil {
		t.Fatalf("GET /health after reload: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Integration-Version") != "v2" {
		t.Fatalf("reloaded response header = %q", resp.Header.Get("X-Integration-Version"))
	}
}

// TestGorpBinaryHTTP2EndToEnd exercises server.http2_enabled through the
// compiled binary: the cleartext proxy port serves HTTP/2 prior knowledge
// (h2c) and HTTP/1.1 side by side, with auth and identity injection
// behaving identically over h2.
func TestGorpBinaryHTTP2EndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary integration test in short mode")
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	binName := "gorp"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	build := exec.Command("go", "build", "-o", binPath, "./cmd/gorp")
	build.Dir = repoRoot
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build gorp: %v\n%s", err, output)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "integration-h2-key"
	publicJWK := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "PS256", Use: "sig"}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{publicJWK}}
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer jwksServer.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":    r.URL.Path,
			"proto":   r.Proto,
			"headers": r.Header,
		})
	}))
	defer upstream.Close()

	proxyPort := freePort(t)
	metricsPort := freePort(t)
	adminPort := freePort(t)
	cfg := fmt.Sprintf(`server:
  listen: "127.0.0.1:%d"
  http2_enabled: true
metrics:
  listen: "127.0.0.1:%d"
admin:
  listen: "127.0.0.1:%d"
  pprof_enabled: false
token:
  clock_skew: 30s
  max_size_bytes: 12288
  min_rsa_bits: 2048
  algorithms: [PS256]
issuers:
  - issuer: %q
    jwks_url: %q
    audiences: [resource-api]
    algorithms: [PS256]
routes:
  - path: "/health"
    upstream: %q
    auth: false
  - path: "/"
    upstream: %q
    auth: true
`, proxyPort, metricsPort, adminPort, jwksServer.URL, jwksServer.URL+"/.well-known/jwks.json", upstream.URL, upstream.URL)
	configPath := filepath.Join(t.TempDir(), "gorp.yaml")
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binPath, "--config", configPath, "--check-config").CombinedOutput(); err != nil || !strings.Contains(string(out), "configuration OK") {
		t.Fatalf("--check-config failed: %v output=%q", err, out)
	}

	var procOut bytes.Buffer
	cmd := exec.Command(binPath, "--config", configPath)
	cmd.Stdout = &procOut
	cmd.Stderr = &procOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gorp: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	proxyBase := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	// Readiness probe uses a plain HTTP/1.1 client, proving the same port
	// still serves HTTP/1.1 with http2_enabled set.
	waitForHTTP(t, proxyBase+"/health/ready", 15*time.Second, done)

	sign := func() string {
		t.Helper()
		now := time.Now().UTC()
		claims := map[string]any{
			"iss":       jwksServer.URL,
			"sub":       "lochan",
			"aud":       "resource-api",
			"exp":       now.Add(10 * time.Minute).Unix(),
			"nbf":       now.Add(-time.Minute).Unix(),
			"iat":       now.Unix(),
			"scope":     "read",
			"client_id": "test-client",
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: priv}, opts)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		compact, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}

	protocols := &http.Protocols{}
	protocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{Protocols: protocols},
		Timeout:   5 * time.Second,
	}
	h2Request := func(path string, headers map[string]string) (*http.Response, map[string]any, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, proxyBase+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := h2cClient.Do(req)
		if err != nil {
			t.Fatalf("h2 request %s: %v (gorp output:\n%s)", path, err, procOut.String())
		}
		defer resp.Body.Close()
		if resp.Proto != "HTTP/2.0" {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("h2 request %s proto = %q, want HTTP/2.0; body=%s", path, resp.Proto, body)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		_ = json.Unmarshal(body, &parsed)
		return resp, parsed, string(body)
	}

	// Public route over h2: 200, and the cleartext upstream sees HTTP/1.1
	// (ingress h2c translates; upstream h2c egress is Phase 3 territory).
	resp, body, raw := h2Request("/health", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("h2 GET /health status=%d body=%s", resp.StatusCode, raw)
	}
	if body["proto"] != "HTTP/1.1" {
		t.Fatalf("upstream proto = %v, want HTTP/1.1 translation", body["proto"])
	}

	// Missing token over h2 matches HTTP/1.1 behaviour.
	resp, body, raw = h2Request("/whoami", nil)
	if resp.StatusCode != http.StatusUnauthorized || body["reason"] != "missing_token" {
		t.Fatalf("h2 missing token: status=%d body=%s", resp.StatusCode, raw)
	}

	// Valid token over h2: identity injected, spoofed header stripped,
	// Authorization not leaked upstream.
	resp, body, raw = h2Request("/whoami", map[string]string{
		"Authorization":  "Bearer " + sign(),
		"X-Gorp-Subject": "attacker",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("h2 valid token: status=%d body=%s", resp.StatusCode, raw)
	}
	headers, ok := body["headers"].(map[string]any)
	if !ok {
		t.Fatalf("h2 valid token: upstream headers missing in %s", raw)
	}
	headerValue := func(name string) string {
		v, _ := headers[name].([]any)
		if len(v) == 0 {
			return ""
		}
		s, _ := v[0].(string)
		return s
	}
	if headerValue("X-Gorp-Subject") != "lochan" {
		t.Fatalf("h2 subject header = %q, want lochan", headerValue("X-Gorp-Subject"))
	}
	if headerValue("Authorization") != "" {
		t.Fatal("h2 Authorization leaked upstream")
	}

	// HTTP/1.1 on the same port is unaffected.
	h1Client := &http.Client{Timeout: 5 * time.Second}
	h1Resp, err := h1Client.Get(proxyBase + "/health")
	if err != nil {
		t.Fatalf("h1 request on h2-enabled port: %v", err)
	}
	defer h1Resp.Body.Close()
	if h1Resp.Proto != "HTTP/1.1" || h1Resp.StatusCode != http.StatusOK {
		t.Fatalf("h1 response proto=%q status=%d, want HTTP/1.1 200", h1Resp.Proto, h1Resp.StatusCode)
	}
}
