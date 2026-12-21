package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/config"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testTimeoutConfig() *config.Config {
	return &config.Config{Server: config.ServerConfig{
		MaxHeaderBytes:    1 << 20,
		ReadHeaderTimeout: config.Duration{Duration: 3 * time.Second},
		IdleTimeout:       config.Duration{Duration: 7 * time.Second},
		ReadTimeout:       config.Duration{Duration: 300 * time.Millisecond},
		WriteTimeout:      config.Duration{Duration: 11 * time.Second},
	}}
}

func TestServerTimeoutHelpers(t *testing.T) {
	cfg := testTimeoutConfig()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	logger := discardLogger()
	proxy := proxyHTTPServer(cfg, handler, logger)
	if proxy.ReadTimeout != 300*time.Millisecond || proxy.WriteTimeout != 11*time.Second {
		t.Fatalf("proxy read/write timeouts = %v/%v", proxy.ReadTimeout, proxy.WriteTimeout)
	}
	if proxy.ReadHeaderTimeout != 3*time.Second || proxy.IdleTimeout != 7*time.Second {
		t.Fatalf("proxy header/idle timeouts = %v/%v", proxy.ReadHeaderTimeout, proxy.IdleTimeout)
	}
	if proxy.MaxHeaderBytes != 1<<20 {
		t.Fatalf("proxy max header bytes = %d", proxy.MaxHeaderBytes)
	}

	for name, srv := range map[string]*http.Server{
		"admin":   adminHTTPServer(cfg, handler, logger),
		"metrics": metricsHTTPServer(cfg, handler, logger),
	} {
		if srv.ReadHeaderTimeout != 3*time.Second || srv.IdleTimeout != 7*time.Second {
			t.Fatalf("%s header/idle timeouts = %v/%v, want configured 3s/7s", name, srv.ReadHeaderTimeout, srv.IdleTimeout)
		}
	}

	// Unset (0) read/write timeouts stay disabled.
	cfg.Server.ReadTimeout.Duration = 0
	cfg.Server.WriteTimeout.Duration = 0
	proxy = proxyHTTPServer(cfg, handler, logger)
	if proxy.ReadTimeout != 0 || proxy.WriteTimeout != 0 {
		t.Fatalf("zero config should disable proxy read/write timeouts, got %v/%v", proxy.ReadTimeout, proxy.WriteTimeout)
	}
}

func TestSlowTrickleBodyCutOffByReadTimeout(t *testing.T) {
	cfg := testTimeoutConfig()
	bodyErr := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		bodyErr <- err
		if err == nil {
			_, _ = io.WriteString(w, "ok")
		}
	})
	srv := proxyHTTPServer(cfg, handler, discardLogger())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	// Trickle the rest of the body well past the 300ms read timeout.
	time.Sleep(700 * time.Millisecond)
	_, _ = conn.Write([]byte("defghij"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, _ := io.ReadAll(conn)
	if strings.Contains(string(resp), "ok") {
		t.Fatalf("trickled request unexpectedly succeeded: %q", resp)
	}

	select {
	case err := <-bodyErr:
		if err == nil {
			t.Fatal("handler read the full trickled body despite read_timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler never finished reading the trickled body")
	}
}

func startTestHTTPServer(t *testing.T, handler http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, "http://" + ln.Addr().String()
}

func TestShutdownServersDrainsConcurrently(t *testing.T) {
	proxyRelease := make(chan struct{})
	proxyClosed := false
	defer func() {
		if !proxyClosed {
			close(proxyRelease)
		}
	}()
	otherRelease := make(chan struct{})
	otherClosed := false
	defer func() {
		if !otherClosed {
			close(otherRelease)
		}
	}()

	started := make(chan string, 3)
	blockingHandler := func(name, body string, release <-chan struct{}) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started <- name
			<-release
			_, _ = io.WriteString(w, body)
		})
	}
	proxy, proxyURL := startTestHTTPServer(t, blockingHandler("proxy", "proxy ok", proxyRelease))
	metrics, metricsURL := startTestHTTPServer(t, blockingHandler("metrics", "metrics ok", otherRelease))
	admin, adminURL := startTestHTTPServer(t, blockingHandler("admin", "admin ok", otherRelease))
	wantBodies := map[string]string{proxyURL: "proxy ok", metricsURL: "metrics ok", adminURL: "admin ok"}

	type result struct {
		url  string
		body string
		err  error
	}
	results := make(chan result, 3)
	client := &http.Client{Timeout: 5 * time.Second}
	for _, url := range []string{proxyURL, metricsURL, adminURL} {
		go func(url string) {
			resp, err := client.Get(url)
			if err != nil {
				results <- result{url: url, err: err}
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			results <- result{url: url, body: string(body), err: err}
		}(url)
	}
	for i := 0; i < 3; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("in-flight request did not reach handler")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- shutdownServers(ctx,
			namedServer{name: "proxy", server: proxy},
			namedServer{name: "metrics", server: metrics},
			namedServer{name: "admin", server: admin},
		)
	}()

	// While the proxy handler is still blocked, metrics and admin must already
	// be shutting down (listeners closed) because all drains run concurrently.
	// A sequential shutdown would leave them accepting connections until the
	// proxy drain completes.
	waitListenerClosed := func(url string) bool {
		addr := strings.TrimPrefix(url, "http://")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
			if err != nil {
				return true
			}
			_ = conn.Close()
			time.Sleep(5 * time.Millisecond)
		}
		return false
	}
	if !waitListenerClosed(metricsURL) {
		t.Fatal("metrics listener stayed open while proxy drain was still in progress")
	}
	if !waitListenerClosed(adminURL) {
		t.Fatal("admin listener stayed open while proxy drain was still in progress")
	}

	close(proxyRelease)
	proxyClosed = true
	close(otherRelease)
	otherClosed = true
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("shutdownServers returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not complete after releasing in-flight handlers")
	}
	for i := 0; i < 3; i++ {
		select {
		case res := <-results:
			if res.err != nil {
				t.Fatalf("in-flight request %s failed: %v", res.url, res.err)
			}
			if res.body != wantBodies[res.url] {
				t.Fatalf("request %s body = %q, want %q", res.url, res.body, wantBodies[res.url])
			}
		case <-time.After(3 * time.Second):
			t.Fatal("in-flight request did not complete after shutdown")
		}
	}
}

func TestShutdownServersBoundedByDeadline(t *testing.T) {
	release := make(chan struct{})
	closed := false
	defer func() {
		if !closed {
			close(release)
		}
	}()
	proxyStarted := make(chan struct{}, 1)
	proxy, proxyURL := startTestHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyStarted <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "proxy done")
	}))
	metrics, metricsURL := startTestHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "metrics ok")
	}))

	// Keep one request in flight on the proxy server for the whole shutdown window.
	proxyResult := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(proxyURL)
		if err != nil {
			proxyResult <- err
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		proxyResult <- nil
	}()
	select {
	case <-proxyStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy request did not reach handler")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := shutdownServers(ctx,
		namedServer{name: "proxy", server: proxy},
		namedServer{name: "metrics", server: metrics},
		namedServer{name: "admin", server: nil},
	)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected shutdown error from timed-out proxy drain")
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "shutdown proxy server") {
		t.Fatalf("shutdown error = %v, want proxy context deadline exceeded", err)
	}
	if elapsed < 150*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("shutdown elapsed = %v, want bounded by ~200ms deadline", elapsed)
	}

	// The metrics listener closes even though the proxy drain is still active.
	metricsClient := &http.Client{Timeout: time.Second}
	if resp, err := metricsClient.Get(metricsURL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("metrics listener still accepting connections after shutdown")
	}

	close(release)
	closed = true
	select {
	case err := <-proxyResult:
		if err != nil {
			t.Fatalf("in-flight proxy request failed after release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight proxy request did not complete after release")
	}
}

func TestServerErrorLogUsesStructuredLogger(t *testing.T) {
	cfg := testTimeoutConfig()
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	servers := map[string]*http.Server{
		"proxy":   proxyHTTPServer(cfg, handler, logger),
		"admin":   adminHTTPServer(cfg, handler, logger),
		"metrics": metricsHTTPServer(cfg, handler, logger),
	}
	for name, srv := range servers {
		if srv.ErrorLog == nil {
			t.Fatalf("%s server ErrorLog is nil", name)
		}
		buf.Reset()
		srv.ErrorLog.Printf("synthetic %s failure", name)
		var record map[string]any
		if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
			t.Fatalf("%s ErrorLog output is not structured JSON: %v (output %q)", name, err, buf.String())
		}
		if record["level"] != "WARN" {
			t.Fatalf("%s ErrorLog level = %v, want WARN", name, record["level"])
		}
		msg, _ := record["msg"].(string)
		if !strings.Contains(msg, "synthetic "+name+" failure") {
			t.Fatalf("%s ErrorLog msg = %q, want synthetic failure text", name, msg)
		}
	}

	// WARN-level records are filtered out when the handler's minimum level is ERROR.
	var quiet bytes.Buffer
	errorOnly := slog.New(slog.NewJSONHandler(&quiet, &slog.HandlerOptions{Level: slog.LevelError}))
	proxyHTTPServer(cfg, handler, errorOnly).ErrorLog.Printf("should be suppressed")
	if quiet.Len() != 0 {
		t.Fatalf("WARN-level server error log was emitted to an ERROR-level handler: %q", quiet.String())
	}
}

func deepCheckConfigYAML(proxyListen, metricsListen, issuer, jwksURL, algs string) string {
	return fmt.Sprintf(`server:
  listen: %q
  shutdown_timeout: 2s
metrics:
  listen: %q
token:
  algorithms: [%s]
issuers:
  - issuer: %q
    jwks_url: %q
    audiences: [resource-api]
    algorithms: [%s]
    refresh_timeout: 500ms
routes:
  - path: "/"
    upstream: "http://127.0.0.1:9002"
`, proxyListen, metricsListen, algs, issuer, jwksURL, algs)
}

func jwksServerFor(t *testing.T, keys ...jose.JSONWebKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDeepCheckConfig(t *testing.T) {
	// Reserve the configured proxy/metrics addresses: a deep check must succeed
	// without trying to bind listeners, so attempting to listen would fail.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	metricsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer metricsLn.Close()
	proxyListen := proxyLn.Addr().String()
	metricsListen := metricsLn.Addr().String()

	dir := t.TempDir()
	writeConfig := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("valid local JWKS", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		jwks := jwksServerFor(t, jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "good-es256", Algorithm: "ES256", Use: "sig"})
		path := writeConfig("good.yaml", deepCheckConfigYAML(proxyListen, metricsListen, jwks.URL, jwks.URL, "ES256"))
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		var out bytes.Buffer
		if err := deepCheckConfig(&out, path, cfg); err != nil {
			t.Fatalf("deepCheckConfig: %v\n%s", err, out.String())
		}
		text := out.String()
		for _, want := range []string{jwks.URL, "OK", "good-es256", "deep configuration OK"} {
			if !strings.Contains(text, want) {
				t.Fatalf("deep check output missing %q:\n%s", want, text)
			}
		}
	})

	t.Run("unreachable JWKS names issuer", func(t *testing.T) {
		dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := dead.URL
		dead.Close()
		issuer := "https://unreachable.example"
		path := writeConfig("unreachable.yaml", deepCheckConfigYAML(proxyListen, metricsListen, issuer, deadURL, "ES256"))
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		var out bytes.Buffer
		start := time.Now()
		err = deepCheckConfig(&out, path, cfg)
		if err == nil || !strings.Contains(err.Error(), issuer) {
			t.Fatalf("error = %v, want failure naming issuer %q", err, issuer)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatalf("deep check took %v, want bounded by refresh_timeout", time.Since(start))
		}
		if text := out.String(); !strings.Contains(text, issuer) || !strings.Contains(text, "FAILED") {
			t.Fatalf("deep check output = %q, want failed issuer line", text)
		}
	})

	t.Run("no usable keys", func(t *testing.T) {
		jwks := jwksServerFor(t) // empty keys array
		issuer := "https://empty-jwks.example"
		path := writeConfig("empty.yaml", deepCheckConfigYAML(proxyListen, metricsListen, issuer, jwks.URL, "ES256"))
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		var out bytes.Buffer
		err = deepCheckConfig(&out, path, cfg)
		if err == nil || !strings.Contains(err.Error(), issuer) || !strings.Contains(err.Error(), "no keys found") {
			t.Fatalf("error = %v, want empty-JWKS failure naming issuer", err)
		}
		if text := out.String(); !strings.Contains(text, "FAILED") || !strings.Contains(text, issuer) {
			t.Fatalf("deep check output = %q, want failed issuer line", text)
		}
	})

	t.Run("all keys weak for configured RSA floor", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		jwks := jwksServerFor(t, jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "weak-rsa", Algorithm: "RS256", Use: "sig"})
		issuer := "https://weak-jwks.example"
		path := writeConfig("weak.yaml", deepCheckConfigYAML(proxyListen, metricsListen, issuer, jwks.URL, "RS256"))
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		// The 2048-bit key is weak only under a floor above 2048; the default
		// floor is 2048, so configure 3072 explicitly for this scenario.
		cfg.Token.MinRSABits = 3072
		var out bytes.Buffer
		err = deepCheckConfig(&out, path, cfg)
		if err == nil || !strings.Contains(err.Error(), issuer) || !strings.Contains(err.Error(), "weak_key") {
			t.Fatalf("error = %v, want weak_key failure naming issuer", err)
		}
		if text := out.String(); !strings.Contains(text, "FAILED") || !strings.Contains(text, "weak_key") {
			t.Fatalf("deep check output = %q, want weak_key failure line", text)
		}
	})

	t.Run("key algorithm not configured policy", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		// Publish an ES256 key while the issuer only allows PS256.
		jwks := jwksServerFor(t, jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "es-key", Algorithm: "ES256", Use: "sig"})
		issuer := "https://mismatch-jwks.example"
		path := writeConfig("mismatch.yaml", deepCheckConfigYAML(proxyListen, metricsListen, issuer, jwks.URL, "PS256"))
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		var out bytes.Buffer
		err = deepCheckConfig(&out, path, cfg)
		if err == nil || !strings.Contains(err.Error(), issuer) || !strings.Contains(err.Error(), "no usable keys") {
			t.Fatalf("error = %v, want no usable keys failure naming issuer", err)
		}
		if text := out.String(); !strings.Contains(text, "FAILED") {
			t.Fatalf("deep check output = %q, want failed issuer line", text)
		}
	})

	t.Run("key use is not sig", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		// Publish an ES256 key for encryption use while the issuer only
		// allows ES256 signing; verification would reject it as not a
		// signing key, so the deep check must fail too.
		jwks := jwksServerFor(t, jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "enc-es256", Algorithm: "ES256", Use: "enc"})
		issuer := "https://enc-jwks.example"
		path := writeConfig("enc.yaml", deepCheckConfigYAML(proxyListen, metricsListen, issuer, jwks.URL, "ES256"))
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		var out bytes.Buffer
		err = deepCheckConfig(&out, path, cfg)
		if err == nil || !strings.Contains(err.Error(), issuer) || !strings.Contains(err.Error(), "key_use_not_sig") {
			t.Fatalf("error = %v, want key_use_not_sig failure naming issuer", err)
		}
		if text := out.String(); !strings.Contains(text, "FAILED") {
			t.Fatalf("deep check output = %q, want failed issuer line", text)
		}
	})
}

func TestProxyHTTPServerHTTP2Protocols(t *testing.T) {
	cfg := testTimeoutConfig()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	logger := discardLogger()

	// Disabled by default: no explicit protocol selection.
	srv := proxyHTTPServer(cfg, handler, logger)
	if srv.Protocols != nil || srv.HTTP2 != nil {
		t.Fatalf("disabled proxy server protocols = %v http2 = %v, want nil/nil", srv.Protocols, srv.HTTP2)
	}

	cfg.Server.HTTP2Enabled = true
	srv = proxyHTTPServer(cfg, handler, logger)
	if srv.Protocols == nil {
		t.Fatal("enabled proxy server Protocols is nil")
	}
	if !srv.Protocols.HTTP1() {
		t.Fatal("enabled proxy server should keep HTTP/1.1")
	}
	if !srv.Protocols.UnencryptedHTTP2() {
		t.Fatal("enabled proxy server should accept unencrypted HTTP/2 (h2c)")
	}
	if srv.Protocols.HTTP2() {
		t.Fatal("enabled proxy server should not claim HTTP/2 over TLS on a cleartext listener")
	}
	if srv.HTTP2 == nil || srv.HTTP2.MaxConcurrentStreams != defaultHTTP2MaxConcurrentStreams {
		t.Fatalf("enabled proxy server HTTP2 config = %+v, want MaxConcurrentStreams=%d", srv.HTTP2, defaultHTTP2MaxConcurrentStreams)
	}

	// Admin and metrics listeners stay HTTP/1.1 regardless.
	for name, other := range map[string]*http.Server{
		"admin":   adminHTTPServer(cfg, handler, logger),
		"metrics": metricsHTTPServer(cfg, handler, logger),
	} {
		if other.Protocols != nil || other.HTTP2 != nil {
			t.Fatalf("%s server protocols = %v http2 = %v, want nil/nil", name, other.Protocols, other.HTTP2)
		}
	}
}

func TestProxyHTTPServerServesH2CAndHTTP1(t *testing.T) {
	cfg := testTimeoutConfig()
	cfg.Server.HTTP2Enabled = true
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	})
	srv := proxyHTTPServer(cfg, handler, discardLogger())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ln) }()
	base := "http://" + ln.Addr().String()

	protocols := &http.Protocols{}
	protocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{Protocols: protocols},
		Timeout:   5 * time.Second,
	}
	resp, err := h2cClient.Get(base + "/")
	if err != nil {
		t.Fatalf("h2c request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Proto != "HTTP/2.0" || string(body) != "HTTP/2.0" {
		t.Fatalf("h2c response proto = %q body = %q, want HTTP/2.0", resp.Proto, body)
	}

	h1Client := &http.Client{Timeout: 5 * time.Second}
	resp, err = h1Client.Get(base + "/")
	if err != nil {
		t.Fatalf("http/1.1 request on same port: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Proto != "HTTP/1.1" || string(body) != "HTTP/1.1" {
		t.Fatalf("http/1.1 response proto = %q body = %q, want HTTP/1.1", resp.Proto, body)
	}
}

// With http2_enabled off (the default), an h2c prior-knowledge client
// must not get an HTTP/2 response from the proxy listener.
func TestProxyHTTPServerRejectsH2CWhenDisabled(t *testing.T) {
	cfg := testTimeoutConfig() // HTTP2Enabled false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	})
	srv := proxyHTTPServer(cfg, handler, discardLogger())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ln) }()
	base := "http://" + ln.Addr().String()

	protocols := &http.Protocols{}
	protocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{Protocols: protocols},
		Timeout:   3 * time.Second,
	}
	resp, err := h2cClient.Get(base + "/")
	if err == nil {
		body, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr == nil && resp.Proto == "HTTP/2.0" {
			t.Fatalf("h2c request unexpectedly succeeded with http2_enabled=false: proto=%q body=%q", resp.Proto, body)
		}
	}

	// HTTP/1.1 on the same listener still works.
	h1Client := &http.Client{Timeout: 5 * time.Second}
	resp, err = h1Client.Get(base + "/")
	if err != nil {
		t.Fatalf("http/1.1 request with http2_enabled=false: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Proto != "HTTP/1.1" || string(body) != "HTTP/1.1" {
		t.Fatalf("http/1.1 response proto = %q body = %q, want HTTP/1.1", resp.Proto, body)
	}
}

func TestNewLoggerRespectsConfiguredLevel(t *testing.T) {
	var buf bytes.Buffer
	logger, err := newLogger(&buf, "warn")
	if err != nil {
		t.Fatalf("newLogger: %v", err)
	}
	logger.Info("info suppressed")
	logger.Warn("warn emitted")
	out := buf.String()
	if strings.Contains(out, "info suppressed") {
		t.Fatalf("warn-level logger emitted info record: %q", out)
	}
	if !strings.Contains(out, `"level":"WARN"`) || !strings.Contains(out, "warn emitted") {
		t.Fatalf("warn-level logger did not emit warn record: %q", out)
	}
	if _, err := newLogger(&buf, "verbose"); err == nil || !strings.Contains(err.Error(), "invalid log level") {
		t.Fatalf("newLogger(verbose) error = %v, want invalid log level", err)
	}
}
