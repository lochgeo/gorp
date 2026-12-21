// Package metrics defines Gorp's Prometheus metrics.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/lochgeo/gorp/internal/algset"
)

// Metrics holds Gorp's Prometheus collectors. A nil *Metrics is safe to use.
type Metrics struct {
	registry                *prometheus.Registry
	requests                *prometheus.CounterVec
	requestDuration         *prometheus.HistogramVec
	responseBytes           *prometheus.CounterVec
	inflight                *prometheus.GaugeVec
	inflightGlobal          prometheus.Gauge
	authFailures            *prometheus.CounterVec
	rejected                *prometheus.CounterVec
	jwksRefreshes           *prometheus.CounterVec
	jwksCachedKeys          *prometheus.GaugeVec
	jwksAge                 *prometheus.GaugeVec
	jwksLastSuccess         *prometheus.GaugeVec
	upstreamErrors          *prometheus.CounterVec
	upstreamDuration        *prometheus.HistogramVec
	configReloads           *prometheus.CounterVec
	configLastReloadSuccess prometheus.Gauge
	configGeneration        prometheus.Gauge
	buildInfo               *prometheus.GaugeVec
	verifiedCacheHits       *prometheus.CounterVec
	verifiedCacheMisses     *prometheus.CounterVec
	verifiedCacheEvictions  *prometheus.CounterVec
	verifiedCacheEntries    prometheus.Gauge
	verifiedCacheBytes      prometheus.Gauge
}

// New creates a new isolated Prometheus registry and registers Gorp metrics.
func New(version string) *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		registry: reg,
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_http_requests_total",
			Help: "Total HTTP requests handled by Gorp.",
		}, []string{"route", "method", "status"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gorp_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		responseBytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_http_response_bytes_total",
			Help: "Total response body bytes written.",
		}, []string{"route"}),
		inflight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gorp_inflight_requests",
			Help: "Current in-flight proxy requests per route.",
		}, []string{"route"}),
		inflightGlobal: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gorp_inflight_requests_global",
			Help: "Current in-flight proxy requests across all routes.",
		}),
		authFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_auth_failures_total",
			Help: "Total authentication and authorization failures.",
		}, []string{"issuer", "alg", "reason"}),
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_requests_rejected_total",
			Help: "Total requests rejected before proxying due to overload or limits.",
		}, []string{"route", "reason"}),
		jwksRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_jwks_refreshes_total",
			Help: "Total JWKS refresh attempts by result.",
		}, []string{"issuer", "result"}),
		jwksCachedKeys: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gorp_jwks_cached_keys",
			Help: "Number of public keys currently cached for an issuer.",
		}, []string{"issuer"}),
		jwksAge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gorp_jwks_age_seconds",
			Help: "Seconds since the last successful JWKS refresh for an issuer.",
		}, []string{"issuer"}),
		jwksLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gorp_jwks_last_success_timestamp_seconds",
			Help: "Unix timestamp of the last successful JWKS refresh.",
		}, []string{"issuer"}),
		upstreamErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_upstream_errors_total",
			Help: "Total upstream proxy errors.",
		}, []string{"route"}),
		upstreamDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gorp_upstream_request_duration_seconds",
			Help:    "Upstream round-trip attempt duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		configReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_config_reloads_total",
			Help: "Total configuration reload attempts by result.",
		}, []string{"result"}),
		configLastReloadSuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gorp_config_last_reload_success_timestamp_seconds",
			Help: "Unix timestamp of the last successful configuration reload.",
		}),
		configGeneration: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gorp_config_generation",
			Help: "Current in-memory configuration generation.",
		}),
		buildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gorp_build_info",
			Help: "Gorp build information.",
		}, []string{"version"}),
		verifiedCacheHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_verified_token_cache_hits_total",
			Help: "Total verified-token cache hits by issuer (only when token.verified_cache is enabled).",
		}, []string{"issuer"}),
		verifiedCacheMisses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_verified_token_cache_misses_total",
			Help: "Total verified-token cache misses by issuer (only when token.verified_cache is enabled).",
		}, []string{"issuer"}),
		verifiedCacheEvictions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gorp_verified_token_cache_evictions_total",
			Help: "Total verified-token cache evictions by issuer (only when token.verified_cache is enabled).",
		}, []string{"issuer"}),
		verifiedCacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gorp_verified_token_cache_entries",
			Help: "Current number of entries in the verified-token cache.",
		}),
		verifiedCacheBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gorp_verified_token_cache_bytes",
			Help: "Current estimated bytes held by the verified-token cache.",
		}),
	}
	reg.MustRegister(
		m.requests,
		m.requestDuration,
		m.responseBytes,
		m.inflight,
		m.inflightGlobal,
		m.authFailures,
		m.rejected,
		m.jwksRefreshes,
		m.jwksCachedKeys,
		m.jwksAge,
		m.jwksLastSuccess,
		m.upstreamErrors,
		m.upstreamDuration,
		m.configReloads,
		m.configLastReloadSuccess,
		m.configGeneration,
		m.buildInfo,
		m.verifiedCacheHits,
		m.verifiedCacheMisses,
		m.verifiedCacheEvictions,
		m.verifiedCacheEntries,
		m.verifiedCacheBytes,
		prometheus.NewGoCollector(),
		prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
	)
	m.buildInfo.WithLabelValues(version).Set(1)
	return m
}

// Handler returns the Prometheus exposition handler for this registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// Registry returns the underlying registry (useful for tests).
func (m *Metrics) Registry() *prometheus.Registry {
	if m == nil {
		return nil
	}
	return m.registry
}

// RouteMetrics holds pre-resolved metric children for a single route.
// A nil *RouteMetrics is safe to use.
type RouteMetrics struct {
	metrics          *Metrics
	route            string
	requestDuration  prometheus.Observer
	responseBytes    prometheus.Counter
	inflight         prometheus.Gauge
	upstreamErrors   prometheus.Counter
	upstreamDuration prometheus.Observer
}

// Route resolves and returns cached label children for route-scoped metrics.
func (m *Metrics) Route(route string) *RouteMetrics {
	if m == nil {
		return nil
	}
	return &RouteMetrics{
		metrics:          m,
		route:            route,
		requestDuration:  m.requestDuration.WithLabelValues(route),
		responseBytes:    m.responseBytes.WithLabelValues(route),
		inflight:         m.inflight.WithLabelValues(route),
		upstreamErrors:   m.upstreamErrors.WithLabelValues(route),
		upstreamDuration: m.upstreamDuration.WithLabelValues(route),
	}
}

// ObserveRequest records an HTTP request count and duration for this route.
func (r *RouteMetrics) ObserveRequest(method string, status int, d time.Duration) {
	if r == nil || r.metrics == nil {
		return
	}
	r.metrics.requests.WithLabelValues(r.route, methodLabel(method), statusLabel(status)).Inc()
	r.requestDuration.Observe(d.Seconds())
}

// AddResponseBytes records response body bytes written for this route.
func (r *RouteMetrics) AddResponseBytes(n int64) {
	if r == nil || n <= 0 {
		return
	}
	r.responseBytes.Add(float64(n))
}

// InflightInc increments the in-flight gauge for this route.
func (r *RouteMetrics) InflightInc() {
	if r == nil {
		return
	}
	r.inflight.Inc()
}

// InflightDec decrements the in-flight gauge for this route.
func (r *RouteMetrics) InflightDec() {
	if r == nil {
		return
	}
	r.inflight.Dec()
}

// IncRejected records a request rejected before proxying for this route.
func (r *RouteMetrics) IncRejected(reason string) {
	if r == nil || r.metrics == nil {
		return
	}
	r.metrics.rejected.WithLabelValues(r.route, reason).Inc()
}

// IncUpstreamError records an upstream proxy error for this route.
func (r *RouteMetrics) IncUpstreamError() {
	if r == nil {
		return
	}
	r.upstreamErrors.Inc()
}

// ObserveUpstream records one upstream round-trip attempt duration for this route.
func (r *RouteMetrics) ObserveUpstream(d time.Duration) {
	if r == nil {
		return
	}
	r.upstreamDuration.Observe(d.Seconds())
}

// ObserveRequest records an HTTP request count and duration.
func (m *Metrics) ObserveRequest(route, method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	m.requests.WithLabelValues(route, methodLabel(method), statusLabel(status)).Inc()
	m.requestDuration.WithLabelValues(route).Observe(d.Seconds())
}

// methodLabel bounds the attacker-controlled HTTP method label to a known set
// of methods and "OTHER".
func methodLabel(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

var statusLabels = func() [600]string {
	var labels [600]string
	for i := 1; i < len(labels); i++ {
		labels[i] = strconv.Itoa(i)
	}
	return labels
}()

func statusLabel(status int) string {
	if status <= 0 {
		return "unknown"
	}
	if status < len(statusLabels) {
		return statusLabels[status]
	}
	return strconv.Itoa(status)
}

// AddResponseBytes records response body bytes written for a route.
func (m *Metrics) AddResponseBytes(route string, n int64) {
	if m == nil || n <= 0 {
		return
	}
	m.responseBytes.WithLabelValues(route).Add(float64(n))
}

// InflightInc increments the in-flight gauge for a route.
func (m *Metrics) InflightInc(route string) {
	if m == nil {
		return
	}
	m.inflight.WithLabelValues(route).Inc()
}

// InflightDec decrements the in-flight gauge for a route.
func (m *Metrics) InflightDec(route string) {
	if m == nil {
		return
	}
	m.inflight.WithLabelValues(route).Dec()
}

// GlobalInflightInc increments the global in-flight gauge.
func (m *Metrics) GlobalInflightInc() {
	if m == nil {
		return
	}
	m.inflightGlobal.Inc()
}

// GlobalInflightDec decrements the global in-flight gauge.
func (m *Metrics) GlobalInflightDec() {
	if m == nil {
		return
	}
	m.inflightGlobal.Dec()
}

// IncAuthFailure records an authentication or authorization failure.
func (m *Metrics) IncAuthFailure(issuer, alg, reason string) {
	if m == nil {
		return
	}
	m.authFailures.WithLabelValues(issuer, algLabel(alg), reason).Inc()
}

// algLabel bounds the attacker-controlled pre-policy JWS alg label to known
// supported algorithms and "unknown".
func algLabel(alg string) string {
	if algset.IsSupported(alg) {
		return alg
	}
	return "unknown"
}

// IncRejected records a request rejected before proxying (overload or limits).
func (m *Metrics) IncRejected(route, reason string) {
	if m == nil {
		return
	}
	m.rejected.WithLabelValues(route, reason).Inc()
}

// ObserveJWKS records a JWKS refresh result and the resulting cached key count.
func (m *Metrics) ObserveJWKS(issuer string, success bool, keyCount int) {
	if m == nil {
		return
	}
	if success {
		m.jwksRefreshes.WithLabelValues(issuer, "success").Inc()
		m.jwksCachedKeys.WithLabelValues(issuer).Set(float64(keyCount))
		return
	}
	m.jwksRefreshes.WithLabelValues(issuer, "error").Inc()
}

// ObserveJWKSNotModified records a conditional JWKS refresh that returned 304.
func (m *Metrics) ObserveJWKSNotModified(issuer string, keyCount int) {
	if m == nil {
		return
	}
	m.jwksRefreshes.WithLabelValues(issuer, "not_modified").Inc()
	m.jwksCachedKeys.WithLabelValues(issuer).Set(float64(keyCount))
}

// SetJWKSMetrics updates JWKS age and last-success gauges for an issuer.
func (m *Metrics) SetJWKSMetrics(issuer string, ageSeconds float64, lastSuccess time.Time) {
	if m == nil {
		return
	}
	if ageSeconds < 0 {
		ageSeconds = 0
	}
	m.jwksAge.WithLabelValues(issuer).Set(ageSeconds)
	m.jwksLastSuccess.WithLabelValues(issuer).Set(float64(lastSuccess.UnixNano()) / 1e9)
}

// IncUpstreamError records an upstream proxy error for a route.
func (m *Metrics) IncUpstreamError(route string) {
	if m == nil {
		return
	}
	m.upstreamErrors.WithLabelValues(route).Inc()
}

// ObserveUpstream records one upstream round-trip attempt duration.
func (m *Metrics) ObserveUpstream(route string, d time.Duration) {
	if m == nil {
		return
	}
	m.upstreamDuration.WithLabelValues(route).Observe(d.Seconds())
}

// IncConfigReload records a configuration reload result.
func (m *Metrics) IncConfigReload(success bool) {
	if m == nil {
		return
	}
	if success {
		m.configReloads.WithLabelValues("success").Inc()
		m.configLastReloadSuccess.SetToCurrentTime()
		return
	}
	m.configReloads.WithLabelValues("error").Inc()
}

// SetConfigGeneration records the current configuration generation.
func (m *Metrics) SetConfigGeneration(generation float64) {
	if m == nil {
		return
	}
	m.configGeneration.Set(generation)
}

// IncVerifiedCacheHit records a verified-token cache hit for an issuer.
// The issuer label is a configured issuer (cache lookups run only after
// issuer/policy scoping), never token-derived data.
func (m *Metrics) IncVerifiedCacheHit(issuer string) {
	if m == nil {
		return
	}
	m.verifiedCacheHits.WithLabelValues(issuer).Inc()
}

// IncVerifiedCacheMiss records a verified-token cache miss for an issuer.
func (m *Metrics) IncVerifiedCacheMiss(issuer string) {
	if m == nil {
		return
	}
	m.verifiedCacheMisses.WithLabelValues(issuer).Inc()
}

// IncVerifiedCacheEviction records a verified-token cache eviction for an issuer.
func (m *Metrics) IncVerifiedCacheEviction(issuer string) {
	if m == nil {
		return
	}
	m.verifiedCacheEvictions.WithLabelValues(issuer).Inc()
}

// SetVerifiedCacheSize records the current verified-token cache size.
func (m *Metrics) SetVerifiedCacheSize(entries int, bytes int64) {
	if m == nil {
		return
	}
	m.verifiedCacheEntries.Set(float64(entries))
	m.verifiedCacheBytes.Set(float64(bytes))
}
