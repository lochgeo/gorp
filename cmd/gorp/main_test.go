package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lochgeo/gorp/internal/config"
)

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

	proxy := proxyHTTPServer(cfg, handler)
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
		"admin":   adminHTTPServer(cfg, handler),
		"metrics": metricsHTTPServer(cfg, handler),
	} {
		if srv.ReadHeaderTimeout != 3*time.Second || srv.IdleTimeout != 7*time.Second {
			t.Fatalf("%s header/idle timeouts = %v/%v, want configured 3s/7s", name, srv.ReadHeaderTimeout, srv.IdleTimeout)
		}
	}

	// Unset (0) read/write timeouts stay disabled.
	cfg.Server.ReadTimeout.Duration = 0
	cfg.Server.WriteTimeout.Duration = 0
	proxy = proxyHTTPServer(cfg, handler)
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
	srv := proxyHTTPServer(cfg, handler)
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
