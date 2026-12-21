// Command gorp is a Go reverse proxy that verifies compact JWS access tokens.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lochgeo/gorp/internal/app"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

// serverErrorLog routes net/http's internal server logging (accept/read/write
// errors and panic stack traces) through the structured slog logger at WARN
// level instead of the standard library's stderr logger.
func serverErrorLog(logger *slog.Logger) *log.Logger {
	return slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
}

// defaultHTTP2MaxConcurrentStreams bounds the number of concurrent HTTP/2
// streams a single client connection may open on the proxy listener when
// server.http2_enabled is set.
const defaultHTTP2MaxConcurrentStreams = 100

// proxyHTTPServer builds the public proxy listener server. ReadTimeout and
// WriteTimeout stay disabled (0) unless configured via
// server.read_timeout / server.write_timeout, preserving long-lived
// streaming semantics by default.
func proxyHTTPServer(cfg *config.Config, handler http.Handler, logger *slog.Logger) *http.Server {
	srv := &http.Server{
		Handler:           handler,
		ErrorLog:          serverErrorLog(logger),
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
		ReadTimeout:       cfg.Server.ReadTimeout.Duration,
		WriteTimeout:      cfg.Server.WriteTimeout.Duration,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration,
		IdleTimeout:       cfg.Server.IdleTimeout.Duration,
	}
	if cfg.Server.HTTP2Enabled {
		protocols := &http.Protocols{}
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		srv.Protocols = protocols
		srv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: defaultHTTP2MaxConcurrentStreams}
	}
	return srv
}

// adminHTTPServer builds the admin listener server with the configured
// header/idle timeouts.
func adminHTTPServer(cfg *config.Config, handler http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           handler,
		ErrorLog:          serverErrorLog(logger),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration,
		IdleTimeout:       cfg.Server.IdleTimeout.Duration,
	}
}

// metricsHTTPServer builds the metrics listener server with the configured
// header/idle timeouts.
func metricsHTTPServer(cfg *config.Config, handler http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           handler,
		ErrorLog:          serverErrorLog(logger),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration,
		IdleTimeout:       cfg.Server.IdleTimeout.Duration,
	}
}

// namedServer pairs an http.Server with its role for shutdown error messages.
type namedServer struct {
	name   string
	server *http.Server
}

// shutdownServers drains all non-nil servers concurrently under a single
// overall deadline. Running the Shutdown calls in parallel keeps a slow proxy
// drain from consuming the time budget of the metrics and admin servers, while
// the combined shutdown still respects the shared deadline. It returns the
// first error in server order, if any.
func shutdownServers(ctx context.Context, servers ...namedServer) error {
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, ns := range servers {
		if ns.server == nil {
			continue
		}
		wg.Add(1)
		go func(i int, ns namedServer) {
			defer wg.Done()
			if err := ns.server.Shutdown(ctx); err != nil {
				errs[i] = fmt.Errorf("shutdown %s server: %w", ns.name, err)
			}
		}(i, ns)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gorp:", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "", "path to YAML configuration file")
	checkConfig := flag.Bool("check-config", false, "validate configuration and exit")
	checkConfigDeep := flag.Bool("check-config-deep", false, "deep-validate configuration: fetch JWKS, validate keys, build runtime state, and exit without binding listeners")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("gorp %s (commit %s, built %s)\n", version, commit, buildDate)
		return nil
	}
	if *configPath == "" {
		return fmt.Errorf("--config is required")
	}
	if *checkConfig && *checkConfigDeep {
		return fmt.Errorf("use either --check-config or --check-config-deep, not both")
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *checkConfig {
		fmt.Printf("configuration OK: %s\n", *configPath)
		return nil
	}
	if *checkConfigDeep {
		return deepCheckConfig(os.Stdout, *configPath, cfg)
	}

	logger, err := newLogger(os.Stdout, cfg.Logging.Level)
	if err != nil {
		return err
	}
	m := metrics.New(version)
	runtimeApp, err := app.NewWithConfig(cfg, *configPath, version, commit, buildDate, logger, m)
	if err != nil {
		return err
	}

	liveHandler := healthHandler(func() (int, map[string]string) {
		return http.StatusOK, map[string]string{"status": "ok"}
	})
	readyHandler := healthHandler(func() (int, map[string]string) {
		code, reason := runtimeApp.Ready()
		if code == http.StatusOK {
			return code, map[string]string{"status": "ready"}
		}
		return code, map[string]string{"status": "not_ready", "reason": reason}
	})

	proxyMux := http.NewServeMux()
	proxyMux.HandleFunc("/health/live", liveHandler)
	proxyMux.HandleFunc("/health/ready", readyHandler)
	proxyMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		runtimeApp.State().Proxy.ServeHTTP(w, r)
	})

	metricsMux := http.NewServeMux()
	metricsMux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		runtimeApp.ObserveJWKSMetrics()
		m.Handler().ServeHTTP(w, r)
	})
	metricsMux.HandleFunc("/health/live", liveHandler)
	metricsMux.HandleFunc("/health/ready", readyHandler)

	proxyLn, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Server.Listen, err)
	}
	metricsLn, err := net.Listen("tcp", cfg.Metrics.Listen)
	if err != nil {
		_ = proxyLn.Close()
		return fmt.Errorf("listen %s: %w", cfg.Metrics.Listen, err)
	}
	var adminLn net.Listener
	var adminServer *http.Server
	if cfg.Admin.Listen != "" {
		adminLn, err = net.Listen("tcp", cfg.Admin.Listen)
		if err != nil {
			_ = proxyLn.Close()
			_ = metricsLn.Close()
			return fmt.Errorf("listen admin %s: %w", cfg.Admin.Listen, err)
		}
		adminMux := runtimeApp.AdminMux()
		adminMux.HandleFunc("/health/live", liveHandler)
		adminMux.HandleFunc("/health/ready", readyHandler)
		adminServer = adminHTTPServer(cfg, adminMux, logger)
	} else if cfg.Admin.PprofEnabled {
		_ = proxyLn.Close()
		_ = metricsLn.Close()
		return fmt.Errorf("admin.pprof_enabled requires admin.listen")
	}

	proxyServer := proxyHTTPServer(cfg, proxyMux, logger)
	metricsServer := metricsHTTPServer(cfg, metricsMux, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	go runtimeApp.WatchConfig(bgCtx)

	hupCh := make(chan os.Signal, 1)
	notifyReloadSignals(hupCh)
	defer stopReloadSignals(hupCh)
	go func() {
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-hupCh:
				runtimeApp.ReloadAndLog("sighup")
			}
		}
	}()

	errCh := make(chan error, 3)
	serve := func(name string, srv *http.Server, ln net.Listener) {
		logger.Info("gorp listening", "server", name, "addr", ln.Addr().String(), "version", version)
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("%s server: %w", name, serveErr)
		}
	}
	go serve("proxy", proxyServer, proxyLn)
	go serve("metrics", metricsServer, metricsLn)
	if adminServer != nil {
		go serve("admin", adminServer, adminLn)
	}

	var shutdownErr error
	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining")
	case shutdownErr = <-errCh:
		logger.Error("server failed", "error", shutdownErr.Error())
	}

	runtimeApp.BeginDrain()
	drainDelay := cfg.Server.DrainDelay.Duration
	if drainDelay > 0 && shutdownErr == nil {
		logger.Info("waiting for readiness drain", "drain_delay", drainDelay.String())
		timer := time.NewTimer(drainDelay)
		select {
		case <-timer.C:
		case extraErr := <-errCh:
			shutdownErr = extraErr
			timer.Stop()
		}
	}
	bgCancel()

	shutdownTimeout := cfg.Server.ShutdownTimeout.Duration
	if shutdownTimeout <= 0 {
		shutdownTimeout = 10 * time.Second
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()
	if err := shutdownServers(shutdownCtx,
		namedServer{name: "proxy", server: proxyServer},
		namedServer{name: "metrics", server: metricsServer},
		namedServer{name: "admin", server: adminServer},
	); err != nil && shutdownErr == nil {
		shutdownErr = err
	}
	logger.Info("gorp stopped")
	return shutdownErr
}

// deepCheckConfig runs the deep configuration check, prints per-issuer results
// to w, and returns an error if any issuer or runtime-state check fails.
func deepCheckConfig(w io.Writer, configPath string, cfg *config.Config) error {
	m := metrics.New(version)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	result, err := app.DeepCheck(cfg, version, commit, buildDate, logger, m)
	if result != nil {
		for _, ic := range result.Issuers {
			if ic.OK {
				fmt.Fprintf(w, "issuer %s: OK (%d usable key(s) of %d", ic.Issuer, ic.UsableKeyCount, ic.KeyCount)
				if len(ic.UsableKids) > 0 {
					fmt.Fprintf(w, ": %s", strings.Join(ic.UsableKids, ", "))
				}
				fmt.Fprintln(w, ")")
			} else {
				fmt.Fprintf(w, "issuer %s: FAILED: %s\n", ic.Issuer, ic.Error)
			}
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "deep configuration OK: %s\n", configPath)
	return nil
}

// newLogger builds the structured JSON slog logger at the configured level.
// The level is fixed for the process lifetime; logging.level is not reloadable.
func newLogger(w io.Writer, levelName string) (*slog.Logger, error) {
	level, err := config.ParseLogLevel(levelName)
	if err != nil {
		return nil, fmt.Errorf("logging.level: %w", err)
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})), nil
}

func healthHandler(status func() (int, map[string]string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		code, body := status()
		writeJSON(w, code, body)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status == http.StatusNoContent {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}
