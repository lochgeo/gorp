// Package proxy implements Gorp's authenticated reverse proxy handler.
package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lochgeo/gorp/internal/auth"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

const (
	defaultUpstreamTimeout  = 30 * time.Second
	defaultUpstreamCooldown = 5 * time.Second
	defaultMaxIdleConns     = 256
	defaultMaxIdlePerHost   = 128
	maxRetries              = 3
	proxyCopyBufferSize     = 32 * 1024
)

// copyBufferPool reuses 32KB buffers for ReverseProxy response copying.
type copyBufferPool struct {
	pool sync.Pool
}

func newCopyBufferPool() *copyBufferPool {
	return &copyBufferPool{pool: sync.Pool{
		New: func() any {
			return new([proxyCopyBufferSize]byte)
		},
	}}
}

func (p *copyBufferPool) Get() []byte {
	if p == nil {
		return make([]byte, proxyCopyBufferSize)
	}
	buf, ok := p.pool.Get().(*[proxyCopyBufferSize]byte)
	if !ok || buf == nil {
		buf = new([proxyCopyBufferSize]byte)
	}
	return buf[:]
}

func (p *copyBufferPool) Put(buf []byte) {
	if p == nil || len(buf) != proxyCopyBufferSize {
		return
	}
	p.pool.Put((*[proxyCopyBufferSize]byte)(buf))
}

// TokenVerifier validates a bearer token and returns its identity.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*auth.Identity, error)
}

type identityHeaderNames struct {
	authenticated string
	subject       string
	issuer        string
	clientID      string
	audience      string
	scope         string
	tokenExpiry   string
}

func defaultIdentityHeaders() identityHeaderNames {
	return identityHeaderNames{
		authenticated: "X-Gorp-Authenticated",
		subject:       "X-Gorp-Subject",
		issuer:        "X-Gorp-Issuer",
		clientID:      "X-Gorp-Client-Id",
		audience:      "X-Gorp-Audience",
		scope:         "X-Gorp-Scope",
		tokenExpiry:   "X-Gorp-Token-Expiry",
	}
}

func resolveIdentityHeaders(cfg config.IdentityHeadersConfig) identityHeaderNames {
	d := defaultIdentityHeaders()
	if cfg.Authenticated != "" {
		d.authenticated = cfg.Authenticated
	}
	if cfg.Subject != "" {
		d.subject = cfg.Subject
	}
	if cfg.Issuer != "" {
		d.issuer = cfg.Issuer
	}
	if cfg.ClientID != "" {
		d.clientID = cfg.ClientID
	}
	if cfg.Audience != "" {
		d.audience = cfg.Audience
	}
	if cfg.Scope != "" {
		d.scope = cfg.Scope
	}
	if cfg.TokenExpiry != "" {
		d.tokenExpiry = cfg.TokenExpiry
	}
	return d
}

type headerKV struct {
	name  string
	value string
}

type compiledRoute struct {
	path                 string
	config               config.RouteConfig
	requiresAuth         bool
	forwardAuthorization bool
	errorLogLimiter      *errorLogLimiter
	allowedIssuers       map[string]struct{}
	allowedAudiences     map[string]struct{}
	requiredScopes       []string
	allowedHeaders       map[string]struct{} // nil means allowlist disabled for this route
	maxInFlight          int64
	inflight             *atomic.Int64
	requestTimeout       time.Duration
	proxy                *httputil.ReverseProxy
	transport            *routeTransport
	metrics              *metrics.RouteMetrics
}

// Handler routes and authenticates incoming requests before proxying them upstream.
type Handler struct {
	routes []compiledRoute
	// routesBySegment indexes routes by first path segment ("" holds the
	// root/fallback routes). Each bucket preserves the global
	// length-descending order, so match results are unchanged.
	routesBySegment     map[string][]*compiledRoute
	verifier            TokenVerifier
	metrics             *metrics.Metrics
	unmatchedMetrics    *metrics.RouteMetrics
	logger              *slog.Logger
	allowedHeaders      map[string]struct{} // global allowlist; nil when disabled
	rateLimiter         *IPRateLimiter
	globalMaxInFlight   int64
	globalInflight      atomic.Int64
	maxRequestBodyBytes int64
	maxURLLength        int
	requestIDHeader     string
	tokenHeader         string
	identity            identityHeaderNames
	reservedHeaders     map[string]struct{}
	// reservedNormalized holds reserved names lowercased with '_' folded to
	// '-', so underscore/dash variants (which collide under CGI-style env
	// normalization at upstreams) are stripped too.
	reservedNormalized   map[string]struct{}
	extraHeaderNames     map[string]struct{}
	responseStrip        []string
	responseSet          []headerKV
	bufferPool           *copyBufferPool
	reqIDPrefix          string
	reqIDCounter         atomic.Uint64
	accessLogSampleEvery uint64
	accessLogCounter     atomic.Uint64
}

// New builds a proxy handler from configuration. Each route gets a fresh
// http.Transport owned by the handler.
func New(cfg *config.Config, verifier TokenVerifier, m *metrics.Metrics, logger *slog.Logger) (*Handler, error) {
	return newHandler(cfg, verifier, m, logger, nil, nil)
}

// NewWithTransportCache builds a proxy handler whose route transports are
// obtained from cache, so transports (and their pooled connections) survive
// hot reloads when transport-relevant route config is unchanged. A nil
// cache behaves like New.
func NewWithTransportCache(cfg *config.Config, verifier TokenVerifier, m *metrics.Metrics, logger *slog.Logger, cache *TransportCache) (*Handler, error) {
	return newHandler(cfg, verifier, m, logger, cache, nil)
}

// NewWithCaches builds a proxy handler that reuses both the transport cache
// and an optional App-owned per-IP rate limiter across hot reloads, so pooled
// connections and rate-limit buckets survive generation swaps. A nil limiter
// means a fresh limiter is created from cfg (or none when rate limiting is
// disabled); a nil cache behaves like New.
func NewWithCaches(cfg *config.Config, verifier TokenVerifier, m *metrics.Metrics, logger *slog.Logger, cache *TransportCache, limiter *IPRateLimiter) (*Handler, error) {
	return newHandler(cfg, verifier, m, logger, cache, limiter)
}

func newHandler(cfg *config.Config, verifier TokenVerifier, m *metrics.Metrics, logger *slog.Logger, cache *TransportCache, sharedLimiter *IPRateLimiter) (*Handler, error) {
	if logger == nil {
		logger = slog.Default()
	}
	var globalAllowed map[string]struct{}
	if allowlist, configured := cfg.EffectiveHeaderAllowlist(); configured {
		globalAllowed = compileAllowlist(allowlist)
	}

	identity := resolveIdentityHeaders(cfg.Headers.Identity)
	reserved := make(map[string]struct{})
	for _, name := range []string{
		identity.authenticated, identity.subject, identity.issuer,
		identity.clientID, identity.audience, identity.scope, identity.tokenExpiry,
	} {
		if name != "" {
			reserved[textproto.CanonicalMIMEHeaderKey(name)] = struct{}{}
		}
	}
	extraNames := make(map[string]struct{}, len(cfg.Headers.Identity.ExtraClaims))
	for header := range cfg.Headers.Identity.ExtraClaims {
		canonical := textproto.CanonicalMIMEHeaderKey(header)
		extraNames[canonical] = struct{}{}
		reserved[canonical] = struct{}{}
	}

	tokenHeader := textproto.CanonicalMIMEHeaderKey(cfg.Token.Header)
	if tokenHeader != "" {
		reserved[tokenHeader] = struct{}{}
	}

	reservedNormalized := make(map[string]struct{}, len(reserved))
	for name := range reserved {
		reservedNormalized[normalizeHeaderCollisionName(name)] = struct{}{}
	}

	requestIDHeader := ""
	if cfg.Server.RequestIDHeader != "" {
		requestIDHeader = textproto.CanonicalMIMEHeaderKey(cfg.Server.RequestIDHeader)
	}

	responseStrip := make([]string, 0, len(cfg.Headers.ResponseHeaders.Strip))
	for _, name := range cfg.Headers.ResponseHeaders.Strip {
		responseStrip = append(responseStrip, textproto.CanonicalMIMEHeaderKey(name))
	}
	responseSet := make([]headerKV, 0, len(cfg.Headers.ResponseHeaders.Set))
	for name, value := range cfg.Headers.ResponseHeaders.Set {
		responseSet = append(responseSet, headerKV{name: textproto.CanonicalMIMEHeaderKey(name), value: value})
	}
	sort.Slice(responseSet, func(i, j int) bool { return responseSet[i].name < responseSet[j].name })

	bufferPool := newCopyBufferPool()
	routes := make([]compiledRoute, 0, len(cfg.Routes))
	for _, rc := range cfg.Routes {
		routePath := rc.Path
		routeMetrics := m.Route(routePath)
		transport, err := newRouteTransport(routePath, rc, routeMetrics, cache)
		if err != nil {
			return nil, err
		}
		rp := &httputil.ReverseProxy{
			Transport:  transport,
			BufferPool: bufferPool,
		}
		preserveHost := rc.PreservesHost()
		if fast := transport.fastTarget; fast != nil {
			target := fast.url
			rp.Director = func(req *http.Request) {
				req.URL.Scheme = target.Scheme
				req.URL.Host = target.Host
				if !preserveHost {
					req.Host = target.Host
				}
			}
		} else {
			rp.Director = func(req *http.Request) {
				// The routeTransport replaces scheme/host (and joins any target base path)
				// per attempt so it can load-balance and retry across upstreams.
				req.URL.Scheme = "http"
				req.URL.Host = "gorp-upstream.invalid"
			}
		}
		errLimiter := newErrorLogLimiter(defaultErrorLogWindow)
		rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			status, code := proxyErrorResponse(err)
			if status == http.StatusRequestEntityTooLarge {
				routeMetrics.IncRejected("body_too_large")
			} else {
				routeMetrics.IncUpstreamError()
			}
			if emit, suppressed := errLimiter.allow(); emit {
				attrs := []any{"route", routePath, "error", err}
				if suppressed > 0 {
					attrs = append(attrs, "suppressed", suppressed)
				}
				logger.Warn("upstream proxy error", attrs...)
			}
			writeJSON(w, status, map[string]string{"error": code})
		}
		var allowed map[string]struct{}
		if rc.HeaderAllowlist != nil {
			allowed = compileAllowlist(rc.HeaderAllowlist)
		} else {
			allowed = globalAllowed
		}
		cr := compiledRoute{
			path:                 rc.Path,
			config:               rc,
			requiresAuth:         rc.RequiresAuth(),
			forwardAuthorization: rc.ForwardAuthorization,
			errorLogLimiter:      errLimiter,
			allowedIssuers:       stringSet(rc.AllowedIssuers),
			allowedAudiences:     stringSet(rc.AllowedAudiences),
			requiredScopes:       append([]string(nil), rc.RequiredScopes...),
			allowedHeaders:       allowed,
			maxInFlight:          int64(rc.MaxInFlight),
			inflight:             &atomic.Int64{},
			requestTimeout:       rc.RequestTimeout.Duration,
			proxy:                rp,
			transport:            transport,
			metrics:              routeMetrics,
		}
		routes = append(routes, cr)
	}
	sort.SliceStable(routes, func(i, j int) bool {
		return len(routes[i].path) > len(routes[j].path)
	})
	routesBySegment := make(map[string][]*compiledRoute)
	for i := range routes {
		seg := firstPathSegment(routes[i].path)
		routesBySegment[seg] = append(routesBySegment[seg], &routes[i])
	}

	var prefix [4]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		copy(prefix[:], []byte(strconv.FormatInt(time.Now().UnixNano(), 36)))
	}

	sampleEvery := uint64(0)
	if cfg.Logging.AccessLogSampleRate > 0 {
		if cfg.Logging.AccessLogSampleRate >= 1 {
			sampleEvery = 1
		} else {
			sampleEvery = uint64(1 / cfg.Logging.AccessLogSampleRate)
			if sampleEvery == 0 {
				sampleEvery = 1
			}
		}
	}

	var rateLimiter *IPRateLimiter
	if cfg.Server.RateLimitPerSecond > 0 {
		if sharedLimiter != nil {
			rateLimiter = sharedLimiter
		} else {
			rateLimiter = NewIPRateLimiter(cfg.Server.RateLimitPerSecond, float64(cfg.Server.Burst), time.Now)
		}
	}

	return &Handler{
		routes:               routes,
		routesBySegment:      routesBySegment,
		verifier:             verifier,
		metrics:              m,
		unmatchedMetrics:     m.Route("unmatched"),
		logger:               logger,
		allowedHeaders:       globalAllowed,
		rateLimiter:          rateLimiter,
		globalMaxInFlight:    int64(cfg.Server.MaxInFlight),
		maxRequestBodyBytes:  cfg.Server.MaxRequestBodyBytes,
		maxURLLength:         cfg.Server.MaxURLLength,
		requestIDHeader:      requestIDHeader,
		tokenHeader:          tokenHeader,
		identity:             identity,
		reservedHeaders:      reserved,
		reservedNormalized:   reservedNormalized,
		extraHeaderNames:     extraNames,
		responseStrip:        responseStrip,
		responseSet:          responseSet,
		bufferPool:           bufferPool,
		reqIDPrefix:          hex.EncodeToString(prefix[:]),
		accessLogSampleEvery: sampleEvery,
	}, nil
}

// TargetHealth is a point-in-time snapshot of one upstream target's passive
// health. DownUntil and DownFor are set only while the target is cooling down.
type TargetHealth struct {
	URL       string `json:"url"`
	Healthy   bool   `json:"healthy"`
	DownUntil string `json:"down_until,omitempty"`
	DownFor   string `json:"down_for,omitempty"`
}

// RouteHealth is a point-in-time snapshot of a route's passive upstream health
// and half-open probe gate state.
type RouteHealth struct {
	Targets       []TargetHealth `json:"targets"`
	ProbeInFlight bool           `json:"probe_in_flight"`
}

// RouteHealth returns a snapshot of passive upstream health keyed by configured
// route path.
func (h *Handler) RouteHealth() map[string]RouteHealth {
	out := make(map[string]RouteHealth)
	if h == nil {
		return out
	}
	now := time.Now()
	for i := range h.routes {
		r := &h.routes[i]
		if r.transport == nil {
			continue
		}
		out[r.path] = r.transport.healthSnapshot(now)
	}
	return out
}

func (t *routeTransport) healthSnapshot(now time.Time) RouteHealth {
	snapshot := RouteHealth{
		Targets:       make([]TargetHealth, 0, len(t.targets)),
		ProbeInFlight: t.probeInFlight.Load(),
	}
	for _, target := range t.targets {
		th := TargetHealth{URL: target.url.String()}
		down := target.downUntil.Load()
		if down != 0 && now.UnixNano() < down {
			until := time.Unix(0, down).UTC()
			th.Healthy = false
			th.DownUntil = until.Format(time.RFC3339Nano)
			th.DownFor = until.Sub(now).Round(time.Millisecond).String()
		} else {
			th.Healthy = true
		}
		snapshot.Targets = append(snapshot.Targets, th)
	}
	return snapshot
}

// CloseIdleConnections closes idle upstream connections held by this handler.
func (h *Handler) CloseIdleConnections() {
	if h == nil {
		return
	}
	for i := range h.routes {
		if h.routes[i].transport != nil {
			h.routes[i].transport.CloseIdleConnections()
		}
	}
}

// ServeHTTP handles an incoming proxy request.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	requestID := h.nextRequestID(r.Header)
	rec := &statusRecorder{
		ResponseWriter:  w,
		handler:         h,
		requestIDHeader: h.requestIDHeader,
		requestID:       requestID,
	}

	// Resolve the route up front (skipping dot-segment paths) so the rate
	// limiter can gate every request, including unmatched and dot-segment
	// floods. The route is used for metrics labeling here; no route work runs
	// until after the limiter check.
	dotSegment := hasDotSegment(r.URL.Path)
	var route *compiledRoute
	if !dotSegment {
		route = h.match(r.URL.Path)
	}
	if route != nil {
		routePath := route.path
		defer func() {
			duration := time.Since(start)
			status := rec.statusCode()
			route.metrics.ObserveRequest(r.Method, status, duration)
			route.metrics.AddResponseBytes(rec.bytes)
			h.maybeLogAccess(routePath, r, requestID, status, duration, rec.bytes)
		}()
	} else {
		defer func() {
			duration := time.Since(start)
			status := rec.statusCode()
			h.unmatchedMetrics.ObserveRequest(r.Method, status, duration)
			h.maybeLogAccess("unmatched", r, requestID, status, duration, rec.bytes)
		}()
	}

	// Rate limiting is a server-level control: it runs before route rejection,
	// request limits, authentication, and upstream work, keyed by the direct
	// TCP peer IP (never client-supplied X-Forwarded-For). Unmatched and
	// dot-segment floods are limited too and counted under route "unmatched".
	if h.rateLimiter != nil && !h.rateLimiter.Allow(clientIP(r.RemoteAddr)) {
		routeMetrics := h.unmatchedMetrics
		if route != nil {
			routeMetrics = route.metrics
		}
		routeMetrics.IncRejected("rate_limited")
		rec.Header().Set("Retry-After", "1")
		writeJSON(rec, http.StatusTooManyRequests, map[string]string{
			"error":  "too_many_requests",
			"reason": "rate_limited",
		})
		return
	}

	if dotSegment {
		writeJSON(rec, http.StatusBadRequest, map[string]string{"error": "bad_request", "reason": "dot_segment"})
		return
	}
	if route == nil {
		writeJSON(rec, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}

	limited := h.applyRequestLimits(rec, r, route.metrics)
	if limited == nil {
		return
	}
	r = limited

	// Concurrency limiting: global then per-route.
	if !h.acquireGlobal() {
		route.metrics.IncRejected(auth.ReasonOverloaded)
		rejectOverloaded(rec)
		return
	}
	defer h.releaseGlobal()
	if !route.acquireInflight() {
		route.metrics.IncRejected(auth.ReasonOverloaded)
		rejectOverloaded(rec)
		return
	}
	defer route.releaseInflight()
	route.metrics.InflightInc()
	defer route.metrics.InflightDec()

	if route.requestTimeout > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), route.requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
	}

	var identity *auth.Identity
	if route.requiresAuth {
		token, tokenErr := extractToken(r.Header, h.tokenHeader)
		if tokenErr != nil {
			h.metrics.IncAuthFailure("", "", tokenErr.Reason)
			writeAuthError(rec, tokenErr)
			return
		}
		var err error
		identity, err = h.verifier.Verify(r.Context(), token)
		if err != nil {
			var authErr *auth.AuthError
			if errors.As(err, &authErr) {
				writeAuthError(rec, authErr)
			} else {
				writeAuthError(rec, &auth.AuthError{
					Status:  http.StatusUnauthorized,
					Reason:  auth.ReasonInvalidToken,
					Message: "token verification failed",
				})
			}
			return
		}
		if len(route.allowedIssuers) > 0 {
			if _, ok := route.allowedIssuers[identity.Issuer]; !ok {
				h.metrics.IncAuthFailure(identity.Issuer, identity.Algorithm, auth.ReasonIssuerNotAllowed)
				writeAuthError(rec, &auth.AuthError{Status: http.StatusForbidden, Reason: auth.ReasonIssuerNotAllowed, Message: "token issuer is not allowed for this route"})
				return
			}
		}
		if len(route.allowedAudiences) > 0 && !hasAnyString(identity.Audiences, route.allowedAudiences) {
			h.metrics.IncAuthFailure(identity.Issuer, identity.Algorithm, auth.ReasonAudienceNotAllowed)
			writeAuthError(rec, &auth.AuthError{Status: http.StatusForbidden, Reason: auth.ReasonAudienceNotAllowed, Message: "token audience is not allowed for this route"})
			return
		}
		if !identity.HasScopes(route.requiredScopes) {
			h.metrics.IncAuthFailure(identity.Issuer, identity.Algorithm, auth.ReasonInsufficientScope)
			writeJSON(rec, http.StatusForbidden, map[string]string{
				"error":  "forbidden",
				"reason": auth.ReasonInsufficientScope,
			})
			return
		}
	}

	// Preserve only the first Authorization value when this route opts in.
	// If authentication used the configured token header, preserve that header instead.
	// Authenticated routes have already rejected multiple credential values above.
	var forwardedHeader string
	var forwardedValues []string

	if route.forwardAuthorization {
		forwardedHeader = "Authorization"
		values := r.Header.Values(forwardedHeader)
		if len(values) == 0 && route.requiresAuth && h.tokenHeader != "" {
			forwardedHeader = h.tokenHeader
			values = r.Header.Values(forwardedHeader)
		}
		if len(values) > 0 {
			forwardedValues = values[:1]
		}
	}

	// Never trust client-supplied identity or authorization headers by default.
	h.stripTrustedHeaders(r.Header)
	if route.allowedHeaders != nil {
		pruneHeaders(r.Header, route.allowedHeaders)
	}
	if r.Trailer != nil {
		h.stripTrustedHeaders(r.Trailer)
		if route.allowedHeaders != nil {
			pruneHeaders(r.Trailer, route.allowedHeaders)
		}
	}

	if len(forwardedValues) > 0 {
		r.Header[forwardedHeader] = forwardedValues
	}
	if h.requestIDHeader != "" && requestID != "" {
		r.Header.Set(h.requestIDHeader, requestID)
	}
	if identity != nil {
		h.injectIdentityHeaders(r.Header, identity)
	}
	route.proxy.ServeHTTP(rec, r)
}

func (h *Handler) applyRequestLimits(rec *statusRecorder, r *http.Request, routeMetrics *metrics.RouteMetrics) *http.Request {
	if h.maxURLLength > 0 {
		uriLen := len(r.RequestURI)
		if uriLen == 0 {
			uriLen = len(r.URL.RequestURI())
		}
		if uriLen > h.maxURLLength {
			routeMetrics.IncRejected("uri_too_long")
			writeJSON(rec, http.StatusRequestURITooLong, map[string]string{"error": "uri_too_long"})
			return nil
		}
	}
	if h.maxRequestBodyBytes > 0 {
		if r.ContentLength > h.maxRequestBodyBytes {
			routeMetrics.IncRejected("body_too_large")
			writeJSON(rec, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return nil
		}
		if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
			r.Body = http.MaxBytesReader(rec, r.Body, h.maxRequestBodyBytes)
		}
	}
	return r
}

// firstPathSegment returns the first segment of a slash-rooted path
// ("" for "/" or "").
func firstPathSegment(path string) string {
	rest := strings.TrimPrefix(path, "/")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[:i]
	}
	return rest
}

func routeMatches(r *compiledRoute, path string) bool {
	return r.path == "/" || path == r.path || strings.HasPrefix(path, r.path+"/")
}

// hasDotSegment reports whether the decoded request path contains a "." or
// ".." segment. Segments are split on '/' and '\' (for Windows-flavored
// upstreams), and any ";..." path-parameter suffix is ignored so forms like
// "..;" are caught. Filenames such as "report..pdf" are not dot segments.
func hasDotSegment(path string) bool {
	start := 0
	for i := 0; i <= len(path); i++ {
		if i == len(path) || path[i] == '/' || path[i] == '\\' {
			seg := path[start:i]
			if semi := strings.IndexByte(seg, ';'); semi >= 0 {
				seg = seg[:semi]
			}
			if seg == "." || seg == ".." {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func (h *Handler) match(path string) *compiledRoute {
	if h.routesBySegment == nil {
		// Defensive fallback for handlers not built via New.
		for i := range h.routes {
			if routeMatches(&h.routes[i], path) {
				return &h.routes[i]
			}
		}
		return nil
	}
	// Any non-root matching route shares the path's first segment (exact
	// match, or prefix ending at a segment boundary), so only that bucket
	// needs scanning; the "" bucket (root/fallback routes) is checked last,
	// preserving longest-prefix-wins overall.
	seg := firstPathSegment(path)
	for _, r := range h.routesBySegment[seg] {
		if routeMatches(r, path) {
			return r
		}
	}
	if seg != "" {
		for _, r := range h.routesBySegment[""] {
			if routeMatches(r, path) {
				return r
			}
		}
	}
	return nil
}

func (h *Handler) acquireGlobal() bool {
	n := h.globalInflight.Add(1)
	if h.globalMaxInFlight > 0 && n > h.globalMaxInFlight {
		h.globalInflight.Add(-1)
		return false
	}
	h.metrics.GlobalInflightInc()
	return true
}

func (h *Handler) releaseGlobal() {
	h.globalInflight.Add(-1)
	h.metrics.GlobalInflightDec()
}

func (r *compiledRoute) acquireInflight() bool {
	n := r.inflight.Add(1)
	if r.maxInFlight > 0 && n > r.maxInFlight {
		r.inflight.Add(-1)
		return false
	}
	return true
}

func (r *compiledRoute) releaseInflight() {
	r.inflight.Add(-1)
}

func rejectOverloaded(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"error":  "service_unavailable",
		"reason": auth.ReasonOverloaded,
	})
}

func extractToken(headers http.Header, tokenHeader string) (string, *auth.AuthError) {
	authorization := headers.Values("Authorization")
	var customValues []string
	if tokenHeader != "" {
		customValues = headers.Values(tokenHeader)
	}

	if len(authorization)+len(customValues) > 1 {
		return "", &auth.AuthError{
			Status:  http.StatusUnauthorized,
			Reason:  auth.ReasonInvalidToken,
			Message: "multiple token header values are not allowed",
		}
	}

	switch {
	case len(customValues) == 1:
		if token := strings.TrimSpace(customValues[0]); token != "" {
			return token, nil
		}

	case len(authorization) == 1:
		parts := strings.Fields(authorization[0])
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return parts[1], nil
		}

		if len(parts) > 0 {
			return "", &auth.AuthError{
				Status:  http.StatusUnauthorized,
				Reason:  auth.ReasonInvalidToken,
				Message: "authorization header must use the Bearer scheme",
			}
		}
	}

	return "", &auth.AuthError{
		Status:  http.StatusUnauthorized,
		Reason:  auth.ReasonMissingToken,
		Message: "authorization token is required",
	}
}

func (h *Handler) stripTrustedHeaders(hdr http.Header) {
	for k := range hdr {
		if isTrustedHeaderName(k) {
			delete(hdr, k)
			continue
		}
		if _, reserved := h.reservedHeaders[k]; reserved {
			delete(hdr, k)
			continue
		}
		// Header keys from net/http are canonical, but defensively handle
		// programmatically-built non-canonical keys.
		if c := textproto.CanonicalMIMEHeaderKey(k); c != k {
			if _, reserved := h.reservedHeaders[c]; reserved {
				delete(hdr, k)
				continue
			}
		}
		// CGI-style upstreams normalize '-' and '_' to the same env var, so
		// a client-supplied X_Gorp_Subject can collide with the injected
		// X-Gorp-Subject. Strip underscore/dash variants of trusted and
		// reserved names (in either direction) as well.
		if isTrustedHeaderNameNormalized(k) || h.collidesReservedNormalized(k) {
			delete(hdr, k)
		}
	}
}

// normalizeHeaderCollisionName lowercases s and folds '_' to '-', producing
// the comparison form used for dash/underscore collision checks.
func normalizeHeaderCollisionName(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c == '_':
			b[i] = '-'
		case 'A' <= c && c <= 'Z':
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// normalizedHeaderEqual reports whether raw key a equals the already
// normalized (lowercase, '-' separators) name b under '_'->'-' folding and
// ASCII case folding, without allocating.
func normalizedHeaderEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca := a[i]
		if ca == '_' {
			ca = '-'
		} else if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if ca != b[i] {
			return false
		}
	}
	return true
}

func isTrustedHeaderNameNormalized(k string) bool {
	if len(k) >= len("x-gorp-") && normalizedHeaderEqual(k[:len("x-gorp-")], "x-gorp-") {
		return true
	}
	return normalizedHeaderEqual(k, "authorization") || normalizedHeaderEqual(k, "proxy-authorization")
}

func (h *Handler) collidesReservedNormalized(k string) bool {
	for name := range h.reservedNormalized {
		if len(name) == len(k) && normalizedHeaderEqual(k, name) {
			return true
		}
	}
	return false
}

func isTrustedHeaderName(k string) bool {
	if len(k) >= 7 && strings.EqualFold(k[:7], "x-gorp-") {
		return true
	}
	switch len(k) {
	case len("Authorization"):
		return strings.EqualFold(k, "Authorization")
	case len("Proxy-Authorization"):
		return strings.EqualFold(k, "Proxy-Authorization")
	default:
		return false
	}
}

func pruneHeaders(h http.Header, allowed map[string]struct{}) {
	for k := range h {
		if _, ok := allowed[k]; ok {
			continue
		}
		if c := textproto.CanonicalMIMEHeaderKey(k); c != k {
			if _, ok := allowed[c]; ok {
				continue
			}
		}
		delete(h, k)
	}
}

func compileAllowlist(names []string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(names))
	for _, name := range names {
		allowed[textproto.CanonicalMIMEHeaderKey(name)] = struct{}{}
	}
	return allowed
}

func (h *Handler) injectIdentityHeaders(hdr http.Header, id *auth.Identity) {
	set := func(name, value string) {
		if name != "" {
			hdr.Set(name, sanitizeHeaderValue(value))
		}
	}
	set(h.identity.authenticated, "true")
	set(h.identity.subject, id.Subject)
	set(h.identity.issuer, id.Issuer)
	if id.ClientID != "" {
		set(h.identity.clientID, id.ClientID)
	}
	if len(id.Audiences) > 0 {
		set(h.identity.audience, strings.Join(id.Audiences, " "))
	}
	if len(id.Scopes) > 0 {
		set(h.identity.scope, strings.Join(id.Scopes, " "))
	}
	set(h.identity.tokenExpiry, id.TokenExpiry.UTC().Format(time.RFC3339))
	for header, value := range id.ExtraHeaders {
		if _, ok := h.extraHeaderNames[header]; ok {
			set(header, value)
		}
	}
}

func (h *Handler) applyResponseHeaders(hdr http.Header, requestIDHeader, requestID string) {
	for _, name := range h.responseStrip {
		hdr.Del(name)
	}
	for _, kv := range h.responseSet {
		hdr.Set(kv.name, kv.value)
	}
	if requestIDHeader != "" && requestID != "" {
		hdr.Set(requestIDHeader, requestID)
	}
}

func (h *Handler) nextRequestID(in http.Header) string {
	if h.requestIDHeader == "" {
		return ""
	}
	if values := in.Values(h.requestIDHeader); len(values) > 0 {
		v := strings.TrimSpace(values[0])
		if v != "" && len(v) <= 128 && !hasControlChars(v) {
			return v
		}
	}
	return h.reqIDPrefix + "-" + strconv.FormatUint(h.reqIDCounter.Add(1), 16)
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeHeaderValue(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}

func (h *Handler) maybeLogAccess(route string, r *http.Request, requestID string, status int, duration time.Duration, bytes int64) {
	if h.accessLogSampleEvery == 0 {
		return
	}
	if h.accessLogCounter.Add(1)%h.accessLogSampleEvery != 0 {
		return
	}
	h.logger.Info("access",
		"request_id", requestID,
		"route", route,
		"method", r.Method,
		"status", status,
		"duration_ms", float64(duration.Microseconds())/1000,
		"bytes", bytes,
	)
}

func stringSet(values []string) map[string]struct{} {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[v] = struct{}{}
	}
	return out
}

func hasAnyString(values []string, allowed map[string]struct{}) bool {
	for _, v := range values {
		if _, ok := allowed[v]; ok {
			return true
		}
	}
	return false
}

func writeAuthError(w http.ResponseWriter, e *auth.AuthError) {
	status := e.Status
	if status == 0 {
		status = http.StatusUnauthorized
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	errorName := "unauthorized"
	switch status {
	case http.StatusForbidden:
		errorName = "forbidden"
	case http.StatusUnauthorized:
	default:
		if status >= 400 && status < 500 {
			errorName = "client_error"
		}
	}
	reason := e.Reason
	if reason == "" {
		reason = auth.ReasonInvalidToken
	}
	writeJSON(w, status, map[string]string{"error": errorName, "reason": reason})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func proxyErrorResponse(err error) (int, string) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return http.StatusRequestEntityTooLarge, "payload_too_large"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout, "gateway_timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return http.StatusGatewayTimeout, "gateway_timeout"
	}
	return http.StatusBadGateway, "bad_gateway"
}

type statusRecorder struct {
	http.ResponseWriter
	handler         *Handler
	requestIDHeader string
	requestID       string
	status          int
	wrote           bool
	bytes           int64
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wrote {
		return
	}
	// Informational responses other than 101 Switching Protocols may precede
	// the final response. Forward them without latching status/wrote or
	// applying final-response headers, which belong on the final response.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		r.ResponseWriter.WriteHeader(code)
		return
	}
	if code >= 200 && r.handler != nil {
		r.handler.applyResponseHeaders(r.Header(), r.requestIDHeader, r.requestID)
	}
	r.status = code
	r.wrote = true
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *statusRecorder) statusCode() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// routeTransport load-balances across route upstreams with passive health
// tracking and bounded retries for bodyless idempotent requests.
// errAllUpstreamsDown is returned (surfacing as 502 bad_gateway) when all
// targets are down and no half-open probe is currently admitted.
var errAllUpstreamsDown = errors.New("all upstream targets are down")

type routeTransport struct {
	routePath    string
	targets      []*upstreamTarget
	rr           atomic.Uint64
	base         *http.Transport
	retries      int
	cooldown     time.Duration
	metrics      *metrics.RouteMetrics
	preserveHost bool
	// baseShared reports whether base is owned by a TransportCache (shared
	// across routes/generations); shared transports are not closed by
	// CloseIdleConnections — the cache evicts and closes them.
	baseShared bool
	fastTarget *upstreamTarget // single simple target with no retries: avoid per-request URL cloning
	// Half-open probe gate state, used only when every target is down.
	probeInFlight atomic.Bool
	lastProbeNano atomic.Int64
}

type upstreamTarget struct {
	url       *url.URL
	downUntil atomic.Int64
}

func (u *upstreamTarget) markDown(now time.Time, cooldown time.Duration) {
	if cooldown <= 0 {
		return
	}
	u.downUntil.Store(now.Add(cooldown).UnixNano())
}

func (u *upstreamTarget) markUp() {
	u.downUntil.Store(0)
}

func (u *upstreamTarget) healthy(now time.Time) bool {
	down := u.downUntil.Load()
	return down == 0 || now.UnixNano() >= down
}

func newRouteTransport(routePath string, rc config.RouteConfig, m *metrics.RouteMetrics, cache *TransportCache) (*routeTransport, error) {
	upstreamURLs := rc.EffectiveUpstreams()
	targets := make([]*upstreamTarget, 0, len(upstreamURLs))
	for _, raw := range upstreamURLs {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("parse upstream %q: %w", raw, err)
		}
		targets = append(targets, &upstreamTarget{url: u})
	}
	makeBase := func() *http.Transport {
		base := http.DefaultTransport.(*http.Transport).Clone()
		base.ResponseHeaderTimeout = upstreamTimeoutOrDefault(rc)
		base.MaxIdleConns = maxIdleConnsOrDefault(rc)
		base.MaxIdleConnsPerHost = maxIdleConnsPerHostOrDefault(rc)
		base.MaxConnsPerHost = rc.MaxConnsPerHost
		return base
	}
	var base *http.Transport
	sharedBase := cache != nil
	if sharedBase {
		base = cache.getOrCreate(TransportKey(rc), makeBase)
	} else {
		base = makeBase()
	}
	cooldown := rc.UpstreamCooldown.Duration
	if cooldown <= 0 {
		cooldown = defaultUpstreamCooldown
	}
	retries := rc.Retries
	if retries < 0 {
		retries = 0
	}
	if retries > maxRetries {
		retries = maxRetries
	}
	rt := &routeTransport{
		routePath:    routePath,
		targets:      targets,
		base:         base,
		retries:      retries,
		cooldown:     cooldown,
		metrics:      m,
		preserveHost: rc.PreservesHost(),
		baseShared:   sharedBase,
	}
	if len(targets) == 1 && retries == 0 && (targets[0].url.Path == "" || targets[0].url.Path == "/") && targets[0].url.RawQuery == "" {
		rt.fastTarget = targets[0]
	}
	return rt, nil
}

func (t *routeTransport) CloseIdleConnections() {
	if t != nil && t.base != nil && !t.baseShared {
		t.base.CloseIdleConnections()
	}
}

func (t *routeTransport) pickTarget(now time.Time) *upstreamTarget {
	start := int((t.rr.Add(1) - 1) % uint64(len(t.targets)))
	for i := 0; i < len(t.targets); i++ {
		target := t.targets[(start+i)%len(t.targets)]
		if target.healthy(now) {
			return target
		}
	}
	// All targets are marked down; allow a half-open attempt on the next one.
	return t.targets[start]
}

func (t *routeTransport) allTargetsDown(now time.Time) bool {
	for _, target := range t.targets {
		if target.healthy(now) {
			return false
		}
	}
	return true
}

// tryAcquireProbe admits a single half-open probe attempt when all targets
// are down, at most one per cooldown window. It returns false quickly when a
// probe is already in flight or the window since the last probe has not
// elapsed, so concurrent requests fail fast instead of piling half-open
// attempts onto dead upstreams.
func (t *routeTransport) tryAcquireProbe(now time.Time) bool {
	if t.probeInFlight.Load() {
		return false
	}
	if last := t.lastProbeNano.Load(); last != 0 && t.cooldown > 0 && now.Sub(time.Unix(0, last)) < t.cooldown {
		return false
	}
	if !t.probeInFlight.CompareAndSwap(false, true) {
		return false
	}
	// Re-check the window after acquiring: a previous probe holder may have
	// recorded its start between our first check and the CAS.
	if last := t.lastProbeNano.Load(); last != 0 && t.cooldown > 0 && now.Sub(time.Unix(0, last)) < t.cooldown {
		t.probeInFlight.Store(false)
		return false
	}
	t.lastProbeNano.Store(now.UnixNano())
	return true
}

func (t *routeTransport) releaseProbe() {
	t.probeInFlight.Store(false)
}

// probeRoundTrip makes the single admitted half-open attempt. A successful
// attempt marks the target up and normal rotation resumes.
func (t *routeTransport) probeRoundTrip(req *http.Request) (*http.Response, error) {
	if t.fastTarget != nil {
		start := time.Now()
		resp, err := t.base.RoundTrip(req)
		t.metrics.ObserveUpstream(time.Since(start))
		if err != nil {
			t.fastTarget.markDown(time.Now(), t.cooldown)
			return nil, err
		}
		t.fastTarget.markUp()
		return resp, nil
	}
	target := t.pickTarget(time.Now())
	outreq := rewriteTarget(req, target.url, t.preserveHost)
	start := time.Now()
	resp, err := t.base.RoundTrip(outreq)
	t.metrics.ObserveUpstream(time.Since(start))
	if err != nil {
		target.markDown(time.Now(), t.cooldown)
		return nil, err
	}
	target.markUp()
	return resp, nil
}

func (t *routeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if len(t.targets) == 0 {
		return nil, errAllUpstreamsDown
	}
	if t.allTargetsDown(time.Now()) {
		if !t.tryAcquireProbe(time.Now()) {
			return nil, errAllUpstreamsDown
		}
		defer t.releaseProbe()
		return t.probeRoundTrip(req)
	}
	if t.fastTarget != nil {
		start := time.Now()
		resp, err := t.base.RoundTrip(req)
		t.metrics.ObserveUpstream(time.Since(start))
		if err != nil {
			t.fastTarget.markDown(time.Now(), t.cooldown)
			return nil, err
		}
		t.fastTarget.markUp()
		return resp, nil
	}
	attempts := 1
	if t.retries > 0 && canRetryRequest(req) {
		attempts += t.retries
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		target := t.pickTarget(time.Now())
		outreq := rewriteTarget(req, target.url, t.preserveHost)
		start := time.Now()
		resp, err := t.base.RoundTrip(outreq)
		t.metrics.ObserveUpstream(time.Since(start))
		if err != nil {
			target.markDown(time.Now(), t.cooldown)
			lastErr = err
			continue
		}
		target.markUp()
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream target available")
	}
	return nil, lastErr
}

func canRetryRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
	default:
		return false
	}
	return req.Body == nil || req.Body == http.NoBody
}

func rewriteTarget(req *http.Request, target *url.URL, preserveHost bool) *http.Request {
	out := new(http.Request)
	*out = *req
	if !preserveHost {
		out.Host = target.Host
	}
	u := *req.URL
	u.Scheme = target.Scheme
	u.Host = target.Host
	if target.Path != "" && target.Path != "/" {
		u.Path, u.RawPath = joinURLPath(target, req.URL)
	}
	if target.RawQuery != "" {
		if u.RawQuery == "" {
			u.RawQuery = target.RawQuery
		} else {
			u.RawQuery = target.RawQuery + "&" + u.RawQuery
		}
	}
	out.URL = &u
	return out
}

func joinURLPath(a, b *url.URL) (path, rawpath string) {
	if a.RawPath == "" && b.RawPath == "" {
		return singleJoiningSlash(a.Path, b.Path), ""
	}
	apath := a.EscapedPath()
	bpath := b.EscapedPath()
	aslash := strings.HasSuffix(apath, "/")
	bslash := strings.HasPrefix(bpath, "/")
	switch {
	case aslash && bslash:
		return a.Path + b.Path[1:], apath + bpath[1:]
	case !aslash && !bslash:
		return a.Path + "/" + b.Path, apath + "/" + bpath
	}
	return a.Path + b.Path, apath + bpath
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
