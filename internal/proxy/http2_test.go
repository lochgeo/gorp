package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lochgeo/gorp/internal/auth"
	"github.com/lochgeo/gorp/internal/config"
)

func h2cClientProtocols() *http.Protocols {
	protocols := &http.Protocols{}
	protocols.SetUnencryptedHTTP2(true)
	return protocols
}

func h2cClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{Protocols: h2cClientProtocols()},
		Timeout:   10 * time.Second,
	}
}

// startH2CServer serves h on a cleartext listener accepting both HTTP/1.1
// and HTTP/2 prior knowledge (h2c), mirroring proxyHTTPServer with
// server.http2_enabled set (covered end-to-end by the binary wiring in
// cmd/gorp and tests).
func startH2CServer(t *testing.T, h http.Handler, configure func(*http.Server)) (string, *http.Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   h,
		Protocols: protocols,
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: 100},
	}
	if configure != nil {
		configure(srv)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String(), srv
}

func http2TestConfig(routes []config.RouteConfig) *config.Config {
	return &config.Config{
		Server:  config.ServerConfig{Listen: ":8080"},
		Metrics: config.MetricsConfig{Listen: ":9090"},
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
		},
		Routes: routes,
	}
}

func http2TestVerifier() *stubVerifier {
	return &stubVerifier{identities: map[string]*auth.Identity{
		"valid-token": {
			Subject:     "lochan",
			Issuer:      "http://localhost:9001",
			ClientID:    "test-client",
			Audiences:   []string{"resource-api"},
			Scopes:      []string{"read", "write"},
			TokenExpiry: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC),
			Algorithm:   "PS256",
			KeyID:       "rsa-ps256-001",
		},
	}}
}

type gatedUpstream struct {
	server   *httptest.Server
	arrivals chan string
	release  chan struct{}
	once     sync.Once
}

func newGatedUpstream() *gatedUpstream {
	g := &gatedUpstream{
		arrivals: make(chan string, 64),
		release:  make(chan struct{}),
	}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.arrivals <- r.URL.Path
		select {
		case <-g.release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "ok:"+r.URL.Path)
	}))
	return g
}

func (g *gatedUpstream) unblock() {
	g.once.Do(func() { close(g.release) })
}

func (g *gatedUpstream) Close() { g.server.Close() }

func waitArrivals(t *testing.T, g *gatedUpstream, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-g.arrivals:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d/%d requests reached upstream", i, n)
		}
	}
}

func readBodyErr(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

// readBody is for the test goroutine only: t.FailNow must not run on
// spawned goroutines. Goroutines use readBodyErr and report errors over
// their result channels instead.
func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := readBodyErr(resp)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return body
}

func TestHTTP2AuthAllowlistIdentityAndPreserveHost(t *testing.T) {
	type echo struct {
		Proto   string      `json:"proto"`
		Host    string      `json:"host"`
		Headers http.Header `json:"headers"`
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(echo{Proto: r.Proto, Host: r.Host, Headers: r.Header.Clone()})
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := http2TestConfig([]config.RouteConfig{
		{Path: "/nohost", Upstream: upstream.URL, Auth: boolPtr(false), PreserveHost: boolPtr(false)},
		{Path: "/", Upstream: upstream.URL},
	})
	cfg.Headers.Allowlist = []string{"X-Normal"}
	h := newProxyForConfig(t, cfg, http2TestVerifier())
	base, _ := startH2CServer(t, h, nil)
	authority := strings.TrimPrefix(base, "http://")
	client := h2cClient()

	do := func(path string, headers map[string]string) (*http.Response, echo) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("h2 request %s: %v", path, err)
		}
		if resp.Proto != "HTTP/2.0" {
			t.Fatalf("request %s proto = %q, want HTTP/2.0", path, resp.Proto)
		}
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %s status = %d body=%s", path, resp.StatusCode, body)
		}
		var got echo
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode echo %q: %v", body, err)
		}
		return resp, got
	}

	// Missing token over h2 behaves exactly like HTTP/1.1.
	req, err := http.NewRequest(http.MethodGet, base+"/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401; body=%s", resp.StatusCode, body)
	}
	var errBody map[string]any
	if err := json.Unmarshal([]byte(body), &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody["reason"] != auth.ReasonMissingToken {
		t.Fatalf("missing token reason = %v", errBody["reason"])
	}

	// Valid token: identity injected, spoofed headers stripped, allowlist
	// enforced, and (default) preserve_host forwards the h2 :authority.
	// The cleartext upstream still sees HTTP/1.1 — ingress h2c translates.
	_, got := do("/whoami?x=1", map[string]string{
		"Authorization":  "Bearer valid-token",
		"X-Gorp-Subject": "attacker",
		"X-Normal":       "keep-me",
		"X-Dropped":      "drop-me",
		"X-Gorp-Extra":   "evil",
	})
	if got.Proto != "HTTP/1.1" {
		t.Fatalf("upstream proto = %q, want HTTP/1.1 translation for cleartext upstream", got.Proto)
	}
	if got.Host != authority {
		t.Fatalf("upstream Host = %q, want preserved :authority %q", got.Host, authority)
	}
	if v := got.Headers.Get("X-Gorp-Subject"); v != "lochan" {
		t.Fatalf("X-Gorp-Subject = %q, want lochan", v)
	}
	if v := got.Headers.Get("X-Gorp-Authenticated"); v != "true" {
		t.Fatalf("X-Gorp-Authenticated = %q, want true", v)
	}
	if v := got.Headers.Get("Authorization"); v != "" {
		t.Fatalf("Authorization leaked upstream: %q", v)
	}
	if v := got.Headers.Get("X-Normal"); v != "keep-me" {
		t.Fatalf("allowlisted header lost: %q", v)
	}
	if v := got.Headers.Get("X-Dropped"); v != "" {
		t.Fatalf("non-allowlisted header reached upstream: %q", v)
	}
	if v := got.Headers.Get("X-Gorp-Extra"); v != "" {
		t.Fatalf("spoofed header reached upstream: %q", v)
	}

	// preserve_host: false rewrites Host to the upstream authority.
	_, got = do("/nohost", nil)
	if got.Host != upstreamURL.Host {
		t.Fatalf("preserve_host=false upstream Host = %q, want %q", got.Host, upstreamURL.Host)
	}
}

func TestHTTP2MultiplexedStreamsCancelOne(t *testing.T) {
	gated := newGatedUpstream()
	defer gated.Close()
	defer gated.unblock()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: gated.server.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)
	client := h2cClient()

	const n = 6
	type result struct {
		idx    int
		status int
		proto  string
		body   string
		err    error
	}
	results := make(chan result, n)
	cancels := make([]context.CancelFunc, n)
	for i := 0; i < n; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancels[i] = cancel
		go func(idx int, ctx context.Context) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/s%d", base, idx), nil)
			if err != nil {
				results <- result{idx: idx, err: err}
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				results <- result{idx: idx, err: err}
				return
			}
			body, err := readBodyErr(resp)
			if err != nil {
				results <- result{idx: idx, err: err}
				return
			}
			results <- result{idx: idx, status: resp.StatusCode, proto: resp.Proto, body: body}
		}(i, ctx)
	}

	// All streams are in flight at the upstream at the same time.
	waitArrivals(t, gated, n)

	// Cancelling one stream must not disturb the others.
	cancels[2]()
	gated.unblock()

	for collected := 0; collected < n; collected++ {
		select {
		case res := <-results:
			if res.idx == 2 {
				if res.err == nil {
					t.Fatalf("cancelled stream unexpectedly succeeded: status=%d body=%q", res.status, res.body)
				}
				continue
			}
			if res.err != nil {
				t.Fatalf("stream %d: %v", res.idx, res.err)
			}
			if res.proto != "HTTP/2.0" {
				t.Fatalf("stream %d proto = %q, want HTTP/2.0", res.idx, res.proto)
			}
			if res.status != http.StatusOK || res.body != fmt.Sprintf("ok:/s%d", res.idx) {
				t.Fatalf("stream %d status=%d body=%q", res.idx, res.status, res.body)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out collecting stream results")
		}
	}
}

func TestHTTP2RouteMaxInFlightPerStream(t *testing.T) {
	gated := newGatedUpstream()
	defer gated.Close()
	defer gated.unblock()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: gated.server.URL, Auth: boolPtr(false), MaxInFlight: 2,
	}}, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)
	client := h2cClient()

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(path string) {
			resp, err := client.Get(base + path)
			if err == nil {
				if _, rerr := readBodyErr(resp); rerr != nil {
					err = rerr
				} else if resp.StatusCode != http.StatusOK {
					err = fmt.Errorf("status = %d, want 200", resp.StatusCode)
				}
			}
			results <- err
		}(fmt.Sprintf("/blocked%d", i))
	}
	waitArrivals(t, gated, 2)

	// The third concurrent stream exceeds the per-route admission cap.
	resp, err := client.Get(base + "/blocked2")
	if err != nil {
		t.Fatalf("over-limit request: %v", err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "overloaded") {
		t.Fatalf("over-limit status = %d body=%s, want 503 overloaded", resp.StatusCode, body)
	}

	gated.unblock()
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("admitted stream: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("admitted streams did not complete")
		}
	}
}

func TestHTTP2RateLimitPerStream(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()

	cfg := http2TestConfig([]config.RouteConfig{{
		Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
	}})
	cfg.Server.RateLimitPerSecond = 0.1
	cfg.Server.Burst = 2
	h := newProxyForConfig(t, cfg, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)
	client := h2cClient()

	want := []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests, http.StatusTooManyRequests}
	for i, wantStatus := range want {
		resp, err := client.Get(base + "/")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body := readBody(t, resp)
		if resp.StatusCode != wantStatus {
			t.Fatalf("request %d status = %d, want %d; body=%s", i, resp.StatusCode, wantStatus, body)
		}
		if wantStatus == http.StatusTooManyRequests && !strings.Contains(body, "rate_limited") {
			t.Fatalf("request %d body = %s, want rate_limited", i, body)
		}
	}
}

func TestHTTP2ResponseTrailersForwarded(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "Grpc-Status, X-Resp-Trailer")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		w.Header().Set(http.TrailerPrefix+"X-Resp-Trailer", "resp-ok")
	}))
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)

	resp, err := h2cClient().Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if body != "ok" {
		t.Fatalf("body = %q", body)
	}
	if v := resp.Trailer.Get("Grpc-Status"); v != "0" {
		t.Fatalf("Grpc-Status trailer = %q, want 0 (trailers=%v)", v, resp.Trailer)
	}
	if v := resp.Trailer.Get("X-Resp-Trailer"); v != "resp-ok" {
		t.Fatalf("X-Resp-Trailer = %q, want resp-ok (trailers=%v)", v, resp.Trailer)
	}
}

// TestHTTP2RequestTrailers pins real-wire request-trailer behaviour over
// HTTP/2. Unlike the handler-level TestTrailersStrippedBeforeUpstream
// (preset trailer values), values arriving on the wire during the body
// read land in the server request's Trailer map after ReverseProxy has
// cloned the request, so legitimate trailer values are dropped (the
// declared key still reaches the upstream, empty) — identically on
// HTTP/1.1. That is fail-safe: spoofed identity/credential trailers and
// non-allowlisted trailers cannot leak upstream. Forwarding legitimate
// request trailer values would need a shared Trailer map plus pruning at
// body EOF; deferred to the Phase 3 upstream/gRPC evaluation.
func TestHTTP2RequestTrailers(t *testing.T) {
	type capture struct {
		trailer http.Header
		body    string
	}
	capCh := make(chan capture, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capCh <- capture{trailer: r.Trailer.Clone(), body: string(body)}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.URL, Auth: boolPtr(false),
		HeaderAllowlist: []string{"X-Custom-Trailer"},
	}}, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)

	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, base+"/submit", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Trailer = http.Header{
		"X-Custom-Trailer": nil,
		"X-Gorp-Subject":   nil,
		"X-Other-Trailer":  nil,
	}
	type done struct {
		status int
		err    error
	}
	doneCh := make(chan done, 1)
	go func() {
		resp, err := h2cClient().Do(req)
		if err != nil {
			doneCh <- done{err: err}
			return
		}
		if _, err := readBodyErr(resp); err != nil {
			doneCh <- done{err: err}
			return
		}
		doneCh <- done{status: resp.StatusCode}
	}()
	go func() {
		_, _ = io.WriteString(pw, "hello")
		req.Trailer.Set("X-Custom-Trailer", "keep-trailer")
		req.Trailer.Set("X-Gorp-Subject", "evil-trailer")
		req.Trailer.Set("X-Other-Trailer", "other-trailer")
		_ = pw.Close()
	}()

	select {
	case got := <-capCh:
		if got.body != "hello" {
			t.Fatalf("upstream body = %q", got.body)
		}
		if _, ok := got.trailer["X-Custom-Trailer"]; !ok {
			t.Fatalf("declared trailer key lost entirely (trailers=%v)", got.trailer)
		}
		if v := got.trailer.Get("X-Custom-Trailer"); v != "" {
			t.Fatalf("allowed trailer value = %q, want empty on real wire (see test comment)", v)
		}
		if v := got.trailer.Get("X-Gorp-Subject"); v != "" {
			t.Fatalf("spoofed identity trailer reached upstream: %q (%v)", v, got.trailer)
		}
		if v := got.trailer.Get("X-Other-Trailer"); v != "" {
			t.Fatalf("non-allowlisted trailer reached upstream: %q (%v)", v, got.trailer)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not capture request")
	}
	select {
	case d := <-doneCh:
		if d.err != nil {
			t.Fatalf("h2 request: %v", d.err)
		}
		if d.status != http.StatusOK {
			t.Fatalf("status = %d, want 200", d.status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("h2 request did not complete")
	}
}

func TestHTTP2StreamingFlushes(t *testing.T) {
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
	base, _ := startH2CServer(t, h, nil)

	resp, err := h2cClient().Get(base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("proto = %q, want HTTP/2.0", resp.Proto)
	}

	reader := bufio.NewReader(resp.Body)
	firstLine := make(chan string, 1)
	go func() {
		line, err := reader.ReadString('\n')
		if err != nil {
			firstLine <- "err: " + err.Error()
			return
		}
		firstLine <- line
	}()
	select {
	case line := <-firstLine:
		if line != "data: one\n" {
			t.Fatalf("first event line = %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first SSE event was not flushed through proxy over HTTP/2")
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

func TestHTTP2UpgradeRequestFailsCleanly(t *testing.T) {
	upstream := newEchoUpstream("root")
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)
	client := h2cClient()

	req, err := http.NewRequest(http.MethodGet, base+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	resp, err := client.Do(req)
	if err == nil {
		status := resp.StatusCode
		_ = readBody(t, resp)
		if status == http.StatusSwitchingProtocols {
			t.Fatal("HTTP/2 upgrade unexpectedly returned 101 Switching Protocols")
		}
	}
	// err != nil is also acceptable: either the h2 client or server
	// rejects connection-specific headers. What matters is no hang,
	// panic, or half-open tunnel, and the server stays responsive.
	resp, err = client.Get(base + "/")
	if err != nil {
		t.Fatalf("server unresponsive after h2 upgrade attempt: %v", err)
	}
	_ = readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status after upgrade attempt = %d, want 200", resp.StatusCode)
	}
}

func TestHTTP2Limits(t *testing.T) {
	t.Run("url too long", func(t *testing.T) {
		upstream := newEchoUpstream("root")
		defer upstream.Close()
		cfg := http2TestConfig([]config.RouteConfig{{
			Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
		}})
		cfg.Server.MaxURLLength = 32
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		base, _ := startH2CServer(t, h, nil)

		resp, err := h2cClient().Get(base + "/" + strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusRequestURITooLong || !strings.Contains(body, "uri_too_long") {
			t.Fatalf("status = %d body=%s, want 414 uri_too_long", resp.StatusCode, body)
		}
	})

	t.Run("body too large", func(t *testing.T) {
		upstream := newEchoUpstream("root")
		defer upstream.Close()
		cfg := http2TestConfig([]config.RouteConfig{{
			Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
		}})
		cfg.Server.MaxRequestBodyBytes = 4
		h := newProxyForConfig(t, cfg, &stubVerifier{})
		base, _ := startH2CServer(t, h, nil)

		resp, err := h2cClient().Post(base+"/", "text/plain", strings.NewReader("0123456789"))
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(body, "payload_too_large") {
			t.Fatalf("status = %d body=%s, want 413 payload_too_large", resp.StatusCode, body)
		}
	})

	t.Run("headers too large", func(t *testing.T) {
		// Drive the server's own 431 path with a raw HTTP/2 connection:
		// a Go h2 client honors the server's
		// SETTINGS_MAX_HEADER_LIST_SIZE and refuses to send an oversized
		// header list, never proving the server rejects it itself.
		upstream := newEchoUpstream("root")
		defer upstream.Close()
		h := newProxyForTest(t, []config.RouteConfig{{
			Path: "/", Upstream: upstream.server.URL, Auth: boolPtr(false),
		}}, &stubVerifier{})
		base, _ := startH2CServer(t, h, func(srv *http.Server) {
			srv.MaxHeaderBytes = 1024
		})
		host := strings.TrimPrefix(base, "http://")

		conn, err := net.DialTimeout("tcp", host, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		writeFrame := func(frameType, flags byte, streamID uint32, payload []byte) {
			hdr := []byte{
				byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)),
				frameType, flags,
				byte(streamID >> 24), byte(streamID >> 16), byte(streamID >> 8), byte(streamID),
			}
			if _, err := conn.Write(hdr); err != nil {
				t.Fatalf("write frame header: %v", err)
			}
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("write frame payload: %v", err)
			}
		}
		// HPACK integer with the given prefix width, never Huffman-coded.
		hpackInt := func(n, prefixBits int) []byte {
			maxPrefix := (1 << prefixBits) - 1
			if n < maxPrefix {
				return []byte{byte(n)}
			}
			out := []byte{byte(maxPrefix)}
			n -= maxPrefix
			for n >= 128 {
				out = append(out, byte(n%128+128))
				n /= 128
			}
			return append(out, byte(n))
		}
		hpackLiteral := func(name, value string) []byte {
			// Literal without indexing, new name: 0x00 (name index 0),
			// then name and value as HPACK strings (7-bit-prefix
			// lengths, never Huffman-coded).
			out := []byte{0x00}
			out = append(out, hpackInt(len(name), 7)...)
			out = append(out, name...)
			out = append(out, hpackInt(len(value), 7)...)
			return append(out, value...)
		}

		if _, err := io.WriteString(conn, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		writeFrame(0x04, 0x00, 0, nil) // SETTINGS, empty
		// Many medium headers whose cumulative decoded size crosses the
		// server's header-list budget (MaxHeaderBytes=1024, adjusted to
		// 1344): a single oversized value would instead trip the HPACK
		// max-string-length limit and kill the connection. The crossing
		// field lands in the final fragment, which is what makes the
		// server truncate the list and answer 431 rather than closing
		// the connection; fragments stay small for the server's
		// per-fragment size guard.
		var first, rest bytes.Buffer
		first.WriteByte(0x82) // :method: GET (indexed field 2)
		first.WriteByte(0x86) // :scheme: http (indexed field 6)
		first.WriteByte(0x84) // :path: / (indexed field 4)
		first.Write(hpackLiteral(":authority", host))
		for i := 0; i < 12; i++ {
			lit := hpackLiteral(fmt.Sprintf("x-big-%02d", i), strings.Repeat("a", 200))
			if i < 4 {
				first.Write(lit)
			} else {
				rest.Write(lit)
			}
		}
		writeFrame(0x01, 0x01, 1, first.Bytes()) // HEADERS, END_STREAM (no END_HEADERS yet)
		writeFrame(0x09, 0x04, 1, rest.Bytes())  // CONTINUATION, END_HEADERS

		saw431 := false
		var frames []string
		for i := 0; i < 100 && !saw431; i++ {
			hdr := make([]byte, 9)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				break
			}
			length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
			frameType := hdr[3]
			payload := make([]byte, length)
			if _, err := io.ReadFull(conn, payload); err != nil {
				break
			}
			preview := payload
			if len(preview) > 80 {
				preview = preview[:80]
			}
			frames = append(frames, fmt.Sprintf("type=%d flags=%x len=%d payload=%q", frameType, hdr[4], length, preview))
			// The server's 431 handler writes a plain-text body in a
			// DATA frame; assert on that instead of decoding HPACK.
			if frameType == 0x00 && bytes.Contains(payload, []byte("<h1>HTTP Error 431</h1>")) {
				saw431 = true
			}
		}
		if !saw431 {
			t.Fatalf("server did not answer oversized h2 header list with its 431 response; frames=%v", frames)
		}
		if got := upstream.calls.Load(); got != 0 {
			t.Fatalf("upstream called %d times for oversized headers, want 0", got)
		}

		// Server must survive and serve a normal request afterwards.
		resp, err := h2cClient().Get(base + "/")
		if err != nil {
			t.Fatalf("server unresponsive after oversized headers: %v", err)
		}
		_ = readBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status after oversized headers = %d, want 200", resp.StatusCode)
		}
	})
}

func TestHTTP2GracefulShutdownWithInflightStream(t *testing.T) {
	gated := newGatedUpstream()
	defer gated.Close()
	defer gated.unblock()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: gated.server.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	base, srv := startH2CServer(t, h, nil)

	type result struct {
		status int
		err    error
	}
	resCh := make(chan result, 1)
	go func() {
		resp, err := h2cClient().Get(base + "/slow")
		if err != nil {
			resCh <- result{err: err}
			return
		}
		if _, err := readBodyErr(resp); err != nil {
			resCh <- result{err: err}
			return
		}
		resCh <- result{status: resp.StatusCode}
	}()
	waitArrivals(t, gated, 1)

	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- srv.Shutdown(context.Background()) }()

	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned (%v) while a stream was still in flight", err)
	case <-time.After(200 * time.Millisecond):
	}

	gated.unblock()
	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("in-flight request during shutdown: %v", res.err)
		}
		if res.status != http.StatusOK {
			t.Fatalf("in-flight status = %d, want 200", res.status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight request did not complete during shutdown")
	}
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return after in-flight stream completed")
	}
}

// TestHTTP2MalformedAndCancelledStreamsSurvived is a smoke test: garbage
// on the wire and a burst of client-side cancellations (stream resets)
// must not wedge the listener. It does not drive crafted RST_STREAM
// floods or assert the stdlib too_many_early_resets mitigation internals.
func TestHTTP2MalformedAndCancelledStreamsSurvived(t *testing.T) {
	gated := newGatedUpstream()
	defer gated.Close()
	defer gated.unblock()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: gated.server.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	base, _ := startH2CServer(t, h, nil)
	host := strings.TrimPrefix(base, "http://")
	client := h2cClient()

	// Garbage on the wire (not a valid h1 request or h2 preface) must not
	// wedge the listener.
	for _, junk := range []string{"GARBAGE NOT HTTP\r\n\r\n", "PRI * HTTP/2.0\r\n\r\n\x00\x00\xff\x04\x00\x00\x00\x00"} {
		conn, err := net.DialTimeout("tcp", host, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, junk)
		_ = conn.Close()
	}

	// Burst of client-side cancellations: start requests against the
	// gated upstream and cancel each immediately.
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/rapid", nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			resp, err := client.Do(req)
			if err == nil {
				_, err = readBodyErr(resp)
			}
			done <- err
		}()
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("cancelled request %d never settled", i)
		}
	}

	gated.unblock()
	resp, err := client.Get(base + "/final")
	if err != nil {
		t.Fatalf("server unresponsive after malformed/cancelled-stream traffic: %v", err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || body != "ok:/final" {
		t.Fatalf("final status = %d body=%q, want 200 ok:/final", resp.StatusCode, body)
	}
}

// trustUpstreamCert points the handler's cloned upstream transport at a
// pool trusting cert for this probe. In-package access is intentional:
// the transport is built by New before any request is served, and the
// proxy otherwise verifies upstreams against system roots.
func trustUpstreamCert(t *testing.T, h *Handler, cert *x509.Certificate) {
	t.Helper()
	if cert == nil {
		t.Fatal("upstream test server has no certificate")
	}
	if len(h.routes) == 0 || h.routes[0].transport == nil || h.routes[0].transport.base == nil {
		t.Fatal("handler has no upstream transport to configure")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	h.routes[0].transport.base.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// Phase 0 baseline probe: cleartext ingress already translates to HTTP/2
// for https:// upstreams through the cloned default transport. This pins
// that behaviour so Phase 3 (h2c egress) starts from known ground.
func TestHTTP2UpstreamHTTPSNegotiates(t *testing.T) {
	var upstreamProto atomic.Value
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamProto.Store(r.Proto)
		_, _ = io.WriteString(w, "ok")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	h := newProxyForTest(t, []config.RouteConfig{{
		Path: "/", Upstream: upstream.URL, Auth: boolPtr(false),
	}}, &stubVerifier{})
	trustUpstreamCert(t, h, upstream.Certificate())

	base, _ := startH2CServer(t, h, nil)
	resp, err := h2cClient().Get(base + "/")
	if err != nil {
		t.Fatalf("request via https h2 upstream: %v", err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	got, _ := upstreamProto.Load().(string)
	if got != "HTTP/2.0" {
		t.Fatalf("upstream proto = %q, want HTTP/2.0 for https upstream", got)
	}
}
