// Package app manages Gorp's immutable runtime state, hot reload, lifecycle, and admin endpoints.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lochgeo/gorp/internal/auth"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
	"github.com/lochgeo/gorp/internal/proxy"
)

// State is an immutable configuration/runtime snapshot.
type State struct {
	Config     *config.Config
	JWKS       *auth.JWKSManager
	Verifier   *auth.Verifier
	Proxy      *proxy.Handler
	Generation uint64
	LoadedAt   time.Time
	cancel     context.CancelFunc
}

// App owns the active state and supports atomic hot reloads.
type App struct {
	configPath string
	version    string
	commit     string
	buildDate  string
	logger     *slog.Logger
	metrics    *metrics.Metrics
	source     *auth.HTTPJWKSSource
	transports *proxy.TransportCache
	// rateLimiter is owned by App so token buckets survive hot reloads while
	// rate limiting stays enabled; nil means rate limiting is disabled.
	rateLimiter *proxy.IPRateLimiter

	state    atomic.Pointer[State]
	draining atomic.Bool

	reloadMu      sync.Mutex
	watchInterval time.Duration
	watchSig      atomic.Value // string: last attempted config/allowlist signature
	lastReloadAt  atomic.Int64
	lastReloadErr atomic.Value // string
}

// New loads the initial configuration and builds the active runtime state.
func New(configPath, version, commit, buildDate string, logger *slog.Logger, m *metrics.Metrics) (*App, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	return NewWithConfig(cfg, configPath, version, commit, buildDate, logger, m)
}

// NewWithConfig builds the active runtime state from an already loaded
// configuration. Callers that need configuration-derived settings (such as the
// startup log level) before constructing the runtime logger can load the
// config once and pass it here.
func NewWithConfig(cfg *config.Config, configPath, version, commit, buildDate string, logger *slog.Logger, m *metrics.Metrics) (*App, error) {
	if logger == nil {
		logger = slog.Default()
	}
	a := &App{
		configPath:    configPath,
		version:       version,
		commit:        commit,
		buildDate:     buildDate,
		logger:        logger,
		metrics:       m,
		source:        &auth.HTTPJWKSSource{Client: auth.NewJWKSHTTPClient(15 * time.Second)},
		transports:    proxy.NewTransportCache(),
		watchInterval: 2 * time.Second,
	}
	a.lastReloadErr.Store("")
	if cfg.Server.RateLimitPerSecond > 0 {
		a.rateLimiter = proxy.NewIPRateLimiter(cfg.Server.RateLimitPerSecond, float64(cfg.Server.Burst), time.Now)
	}
	state, err := a.buildState(cfg, 1, false, a.rateLimiter)
	if err != nil {
		return nil, err
	}
	a.state.Store(state)
	if cfg.LoadSignature != "" {
		a.watchSig.Store(cfg.LoadSignature)
	} else {
		a.watchSig.Store(a.configSignature(state.Config))
	}
	a.metrics.SetConfigGeneration(float64(state.Generation))
	a.lastReloadAt.Store(state.LoadedAt.UnixNano())
	return a, nil
}

func (a *App) buildState(cfg *config.Config, generation uint64, enforceReady bool, rateLimiter *proxy.IPRateLimiter) (*State, error) {
	specs := make([]auth.IssuerSpec, 0, len(cfg.Issuers))
	for _, iss := range cfg.Issuers {
		specs = append(specs, auth.IssuerSpec{
			Issuer:          iss.Issuer,
			JWKSURL:         iss.JWKSURL,
			RefreshInterval: iss.RefreshInterval.Duration,
			RefreshTimeout:  iss.RefreshTimeout.Duration,
			MaxKeyAge:       iss.MaxKeyAge.Duration,
		})
	}
	jwksOpts := auth.DefaultJWKSOptions()
	jwksOpts.MinRSABits = cfg.Token.EffectiveMinRSABits()
	mgr := auth.NewJWKSManager(specs, a.source, jwksOpts, a.metrics)
	startCtx, cancelStart := context.WithTimeout(context.Background(), 10*time.Second)
	errs := mgr.Start(startCtx)
	cancelStart()
	if len(errs) > 0 {
		if enforceReady {
			return nil, fmt.Errorf("initial JWKS fetch failed: %s", formatFetchErrors(errs))
		}
		for issuer, fetchErr := range errs {
			a.logger.Warn("initial JWKS fetch failed", "issuer", issuer, "error", fetchErr.Error())
		}
	}
	verifier := auth.NewVerifier(cfg, mgr, time.Now, a.metrics)
	if a.transports == nil {
		a.transports = proxy.NewTransportCache()
	}
	preBuildTransports := a.transports.Snapshot()
	proxyHandler, err := proxy.NewWithCaches(cfg, verifier, a.metrics, a.logger, a.transports, rateLimiter)
	if err != nil {
		// Roll back any transports created by the failed build so reload
		// failure paths do not leak them; the old generation is untouched.
		a.transports.Retain(preBuildTransports)
		return nil, err
	}
	if !cfg.HeaderAllowlistConfigured {
		a.logger.Warn(
			"headers.allowlist_file not configured: non-reserved client headers are forwarded upstream; consider an allowlist for production",
			"generation", generation,
		)
	}
	for _, iss := range cfg.Issuers {
		if isPlaintextNonLoopbackURL(iss.JWKSURL) {
			a.logger.Warn(
				"issuer JWKS URL uses plaintext http with a non-loopback host; use https for remote JWKS endpoints",
				"issuer", iss.Issuer,
				"jwks_url", redactedURL(iss.JWKSURL),
				"generation", generation,
			)
		}
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	go mgr.Run(bgCtx, 15*time.Second)
	return &State{
		Config:     cfg,
		JWKS:       mgr,
		Verifier:   verifier,
		Proxy:      proxyHandler,
		Generation: generation,
		LoadedAt:   time.Now().UTC(),
		cancel:     bgCancel,
	}, nil
}

func transportKeysForConfig(cfg *config.Config) map[string]struct{} {
	keys := make(map[string]struct{}, len(cfg.Routes))
	for _, rc := range cfg.Routes {
		keys[proxy.TransportKey(rc)] = struct{}{}
	}
	return keys
}

// isPlaintextNonLoopbackURL reports whether raw is an http URL whose host is
// not loopback (IP literal or localhost name), where on-path attackers could
// substitute signing keys.
func isPlaintextNonLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		// A non-IP hostname cannot be proven loopback.
		return true
	}
	return !addr.Unmap().IsLoopback()
}

func redactedURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Redacted()
	}
	return raw
}

func formatFetchErrors(errs map[string]error) string {
	keys := make([]string, 0, len(errs))
	for k := range errs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %v", k, errs[k]))
	}
	return strings.Join(parts, "; ")
}

// State returns the active immutable runtime snapshot.
func (a *App) State() *State {
	return a.state.Load()
}

// Reload loads and validates configuration, then atomically swaps runtime state.
// It records the signature of the exact config/allowlist bytes read by the
// attempt for the file watcher on both success and failure, so edits landing
// during a slow rebuild are still applied and unchanged files are not retried.
func (a *App) Reload() error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	sig, err := a.reloadLocked()
	if sig != "" {
		a.watchSig.Store(sig)
	}
	return err
}

func (a *App) reloadLocked() (string, error) {
	old := a.state.Load()
	// Snapshot the active allowlist file before loading/building: if the
	// attempt fails, the active state (and watcher) still refer to this path.
	oldAllowlist := a.activeAllowlistFile(old)

	cfg, files, err := config.LoadWithFiles(a.configPath)
	if err != nil {
		sig := failedAttemptSignature(files, a.configPath, oldAllowlist)
		a.recordReload(err)
		return sig, err
	}
	if !sameImmutableConfig(old.Config, cfg) {
		err = fmt.Errorf("reload cannot change listeners, admin.pprof_enabled, or logging.level")
		sig := failedAttemptSignature(files, a.configPath, oldAllowlist)
		a.recordReload(err)
		return sig, err
	}
	limiter := a.rateLimiter
	if cfg.Server.RateLimitPerSecond <= 0 {
		limiter = nil
	} else if limiter == nil {
		limiter = proxy.NewIPRateLimiter(cfg.Server.RateLimitPerSecond, float64(cfg.Server.Burst), time.Now)
	}
	next, err := a.buildState(cfg, old.Generation+1, true, limiter)
	if err != nil {
		sig := failedAttemptSignature(files, a.configPath, oldAllowlist)
		a.recordReload(err)
		return sig, err
	}
	// Commit runtime-cache changes only after the build succeeds so a failed
	// reload cannot mutate the active limiter. Existing buckets are preserved
	// across reloads while rate limiting remains enabled.
	if cfg.Server.RateLimitPerSecond > 0 {
		if a.rateLimiter == nil {
			a.rateLimiter = limiter
		} else {
			a.rateLimiter.Reconfigure(cfg.Server.RateLimitPerSecond, float64(cfg.Server.Burst))
		}
	} else {
		a.rateLimiter = nil
	}
	a.state.Store(next)
	if old.cancel != nil {
		old.cancel()
	}
	if old.Proxy != nil {
		old.Proxy.CloseIdleConnections()
	}
	// Evict transports whose routes changed or disappeared; transports for
	// unchanged routes stay cached with their pooled connections intact.
	if a.transports != nil {
		a.transports.Retain(transportKeysForConfig(next.Config))
	}
	a.metrics.IncConfigReload(true)
	a.metrics.SetConfigGeneration(float64(next.Generation))
	a.lastReloadAt.Store(time.Now().UnixNano())
	a.lastReloadErr.Store("")
	return config.Signature(files...), nil
}

// failedAttemptSignature signs the exact config bytes read by the failed
// attempt together with the allowlist file watched by the still-active state,
// so the watcher neither ignores edits made during the attempt nor retries
// identical invalid content.
func failedAttemptSignature(files []config.File, configPath string, oldAllowlist []config.File) string {
	var attempted []config.File
	if len(files) > 0 && files[0].Path == configPath {
		attempted = append(attempted, files[0])
	} else {
		attempted = append(attempted, readWatchedFile(configPath))
	}
	attempted = append(attempted, oldAllowlist...)
	return config.Signature(attempted...)
}

// activeAllowlistFile snapshots the allowlist file watched by st, if any.
func (a *App) activeAllowlistFile(st *State) []config.File {
	if st == nil || st.Config == nil {
		return nil
	}
	path := config.ResolveAllowlistPath(a.configPath, st.Config.Headers.AllowlistFile)
	if path == "" {
		return nil
	}
	return []config.File{readWatchedFile(path)}
}

func (a *App) recordReload(err error) {
	a.metrics.IncConfigReload(false)
	a.lastReloadAt.Store(time.Now().UnixNano())
	a.lastReloadErr.Store(err.Error())
}

func sameImmutableConfig(a, b *config.Config) bool {
	return a.Server.Listen == b.Server.Listen &&
		a.Metrics.Listen == b.Metrics.Listen &&
		a.Admin.Listen == b.Admin.Listen &&
		a.Admin.PprofEnabled == b.Admin.PprofEnabled &&
		a.Logging.Level == b.Logging.Level
}

// ReloadAndLog reloads configuration and logs the result.
func (a *App) ReloadAndLog(source string) {
	if err := a.Reload(); err != nil {
		a.logger.Error("config reload failed", "source", source, "error", err.Error())
		return
	}
	st := a.State()
	a.logger.Info("config reloaded", "source", source, "generation", st.Generation)
}

// WatchConfig polls the config file and its allowlist for changes until ctx is canceled.
func (a *App) WatchConfig(ctx context.Context) {
	if a.watchInterval <= 0 {
		a.watchInterval = 2 * time.Second
	}
	ticker := time.NewTicker(a.watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st := a.state.Load()
			if st == nil {
				continue
			}
			sig := a.configSignature(st.Config)
			if last, _ := a.watchSig.Load().(string); last == sig {
				continue
			}
			if err := a.Reload(); err != nil {
				a.logger.Error("config reload failed", "source", "file-watch", "error", err.Error())
				continue
			}
			newState := a.State()
			a.logger.Info("config reloaded", "source", "file-watch", "generation", newState.Generation)
		}
	}
}

func (a *App) configSignature(cfg *config.Config) string {
	files := []config.File{readWatchedFile(a.configPath)}
	if cfg != nil {
		if path := config.ResolveAllowlistPath(a.configPath, cfg.Headers.AllowlistFile); path != "" {
			files = append(files, readWatchedFile(path))
		}
	}
	return config.Signature(files...)
}

func readWatchedFile(path string) config.File {
	data, err := os.ReadFile(path)
	return config.File{Path: path, Data: data, Err: err}
}

// BeginDrain flips readiness to draining.
func (a *App) BeginDrain() {
	a.draining.Store(true)
}

// Draining reports whether graceful drain has started.
func (a *App) Draining() bool {
	return a.draining.Load()
}

// Ready reports readiness status HTTP code and reason string.
func (a *App) Ready() (int, string) {
	if a.draining.Load() {
		return http.StatusServiceUnavailable, "draining"
	}
	st := a.state.Load()
	if st == nil || st.JWKS == nil || !st.JWKS.Ready() {
		return http.StatusServiceUnavailable, "jwks_unavailable"
	}
	return http.StatusOK, "ready"
}

// ObserveJWKSMetrics refreshes JWKS age/last-success gauges before a metrics scrape.
func (a *App) ObserveJWKSMetrics() {
	if st := a.state.Load(); st != nil && st.JWKS != nil {
		st.JWKS.ObserveMetrics()
	}
}

// AdminMux builds the admin endpoints (pprof is enabled only when configured).
func (a *App) AdminMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/status", a.handleAdminStatus)
	mux.HandleFunc("/admin/jwks", a.handleAdminJWKS)
	st := a.state.Load()
	if st != nil && st.Config != nil && st.Config.Admin.PprofEnabled {
		mux.HandleFunc("/debug/pprof/", loopbackOnly(pprof.Index))
		mux.HandleFunc("/debug/pprof/cmdline", loopbackOnly(pprof.Cmdline))
		mux.HandleFunc("/debug/pprof/profile", loopbackOnly(pprof.Profile))
		mux.HandleFunc("/debug/pprof/symbol", loopbackOnly(pprof.Symbol))
		mux.HandleFunc("/debug/pprof/trace", loopbackOnly(pprof.Trace))
	}
	return mux
}

// loopbackOnly restricts a handler to loopback peers regardless of the admin
// listener bind address, so profiling endpoints cannot leak secrets to remote
// clients if the admin port is accidentally exposed.
func loopbackOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Unmap().IsLoopback() {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":  "forbidden",
				"reason": "loopback_only",
			})
			return
		}
		next(w, r)
	}
}

type routeSummary struct {
	Path             string               `json:"path"`
	Auth             bool                 `json:"auth"`
	Upstreams        []string             `json:"upstreams"`
	RequiredScopes   []string             `json:"required_scopes,omitempty"`
	AllowedIssuers   []string             `json:"allowed_issuers,omitempty"`
	AllowedAudiences []string             `json:"allowed_audiences,omitempty"`
	HeaderAllowlist  bool                 `json:"header_allowlist_override"`
	MaxInFlight      int                  `json:"max_in_flight,omitempty"`
	RequestTimeout   string               `json:"request_timeout,omitempty"`
	Retries          int                  `json:"retries,omitempty"`
	UpstreamHealth   []proxy.TargetHealth `json:"upstream_health"`
	ProbeInFlight    bool                 `json:"probe_in_flight"`
}

type adminStatus struct {
	Status               string            `json:"status"`
	Version              string            `json:"version"`
	Commit               string            `json:"commit"`
	BuildDate            string            `json:"build_date"`
	Generation           uint64            `json:"generation"`
	LoadedAt             string            `json:"loaded_at"`
	Draining             bool              `json:"draining"`
	ConfigPath           string            `json:"config_path"`
	LastReloadAt         string            `json:"last_reload_at,omitempty"`
	LastReloadError      string            `json:"last_reload_error,omitempty"`
	Listeners            map[string]string `json:"listeners"`
	Issuers              []string          `json:"issuers"`
	JwksReady            bool              `json:"jwks_ready"`
	HeaderAllowlist      bool              `json:"header_allowlist_configured"`
	HeaderAllowlistCount int               `json:"header_allowlist_count"`
	Algorithms           []string          `json:"algorithms"`
	Routes               []routeSummary    `json:"routes"`
}

func (a *App) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !adminMethodOK(w, r) {
		return
	}
	st := a.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_ready"})
		return
	}
	cfg := st.Config
	status := adminStatus{
		Status:               "ok",
		Version:              a.version,
		Commit:               a.commit,
		BuildDate:            a.buildDate,
		Generation:           st.Generation,
		LoadedAt:             st.LoadedAt.UTC().Format(time.RFC3339),
		Draining:             a.Draining(),
		ConfigPath:           a.configPath,
		Listeners:            map[string]string{"proxy": cfg.Server.Listen, "metrics": cfg.Metrics.Listen, "admin": cfg.Admin.Listen},
		Issuers:              st.JWKS.Issuers(),
		JwksReady:            st.JWKS.Ready(),
		HeaderAllowlist:      cfg.HeaderAllowlistConfigured,
		HeaderAllowlistCount: len(cfg.HeaderAllowlist),
		Algorithms:           append([]string(nil), cfg.Token.Algorithms...),
		Routes:               make([]routeSummary, 0, len(cfg.Routes)),
	}
	if ts := a.lastReloadAt.Load(); ts > 0 {
		status.LastReloadAt = time.Unix(0, ts).UTC().Format(time.RFC3339)
	}
	if s, ok := a.lastReloadErr.Load().(string); ok {
		status.LastReloadError = s
	}
	var routeHealth map[string]proxy.RouteHealth
	if st.Proxy != nil {
		routeHealth = st.Proxy.RouteHealth()
	}
	for _, route := range cfg.Routes {
		summary := routeSummary{
			Path:             route.Path,
			Auth:             route.RequiresAuth(),
			Upstreams:        append([]string(nil), route.EffectiveUpstreams()...),
			RequiredScopes:   append([]string(nil), route.RequiredScopes...),
			AllowedIssuers:   append([]string(nil), route.AllowedIssuers...),
			AllowedAudiences: append([]string(nil), route.AllowedAudiences...),
			HeaderAllowlist:  route.HeaderAllowlist != nil,
			MaxInFlight:      route.MaxInFlight,
			RequestTimeout:   route.RequestTimeout.Duration.String(),
			Retries:          route.Retries,
			UpstreamHealth:   []proxy.TargetHealth{},
		}
		if health, ok := routeHealth[route.Path]; ok {
			if health.Targets != nil {
				summary.UpstreamHealth = health.Targets
			}
			summary.ProbeInFlight = health.ProbeInFlight
		}
		if route.RequestTimeout.Duration <= 0 {
			summary.RequestTimeout = ""
		}
		status.Routes = append(status.Routes, summary)
	}
	writeJSON(w, http.StatusOK, status)
}

func (a *App) handleAdminJWKS(w http.ResponseWriter, r *http.Request) {
	if !adminMethodOK(w, r) {
		return
	}
	st := a.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"issuers": st.JWKS.Status()})
}

func adminMethodOK(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	return false
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
