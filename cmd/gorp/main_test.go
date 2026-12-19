package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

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
