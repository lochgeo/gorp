package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

const (
	maxJWKSBytes             = 1 << 20
	maxJWKSRedirects         = 3
	jwksRefreshJitterPercent = 15
	// minCacheControlMaxAge keeps a tiny positive Cache-Control max-age from
	// scheduling a JWKS fetch on every 15s background tick.
	minCacheControlMaxAge = 30 * time.Second
	// maxCacheControlMaxAge is the largest duration representable by
	// time.Duration; larger max-age values are clamped to it to avoid overflow.
	maxCacheControlMaxAge = time.Duration(1<<63 - 1)
)

// ErrUnknownKey indicates that no key with the requested kid is cached.
var ErrUnknownKey = errors.New("unknown key id")

// JWKSRequest describes a conditional JWKS fetch.
type JWKSRequest struct {
	URL          string
	ETag         string
	LastModified string
}

// JWKSFetchResult is the outcome of a JWKS fetch.
type JWKSFetchResult struct {
	KeySet       *jose.JSONWebKeySet // nil when NotModified is true
	NotModified  bool
	ETag         string
	LastModified string
	CacheMaxAge  time.Duration // from Cache-Control max-age, zero when absent
}

// JWKSSource fetches a JWKS document from a URL.
type JWKSSource interface {
	Fetch(ctx context.Context, req JWKSRequest) (*JWKSFetchResult, error)
}

// HTTPJWKSSource fetches JWKS over HTTP(S) with conditional requests.
type HTTPJWKSSource struct {
	Client *http.Client
}

// NewJWKSHTTPClient returns an HTTP client for JWKS fetches with a strict
// same-origin redirect policy.
func NewJWKSHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: jwksRedirectPolicy(nil),
	}
}

func (s *HTTPJWKSSource) fetchClient() *http.Client {
	if s.Client == nil {
		return NewJWKSHTTPClient(5 * time.Second)
	}
	// Preserve the caller's transport/timeout/jar but always enforce the
	// JWKS redirect policy (composed with any caller-provided check).
	return &http.Client{
		Transport:     s.Client.Transport,
		Jar:           s.Client.Jar,
		Timeout:       s.Client.Timeout,
		CheckRedirect: jwksRedirectPolicy(s.Client.CheckRedirect),
	}
}

func jwksRedirectPolicy(base func(req *http.Request, via []*http.Request) error) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > maxJWKSRedirects {
			return fmt.Errorf("jwks redirect rejected: stopped after %d redirects", maxJWKSRedirects)
		}
		if len(via) == 0 {
			return errors.New("jwks redirect rejected: missing redirect chain")
		}
		origin := via[0].URL
		if origin == nil || req.URL == nil {
			return errors.New("jwks redirect rejected: missing URL")
		}
		if origin.Scheme == "https" && req.URL.Scheme == "http" {
			return errors.New("jwks redirect rejected: https to http downgrade is not allowed")
		}
		if (req.URL.Scheme != "http" && req.URL.Scheme != "https") || !sameOrigin(origin, req.URL) {
			return fmt.Errorf("jwks redirect rejected: cross-origin redirect from %s to %s is not allowed", origin.Redacted(), req.URL.Redacted())
		}
		if base != nil {
			return base(req, via)
		}
		return nil
	}
}

func sameOrigin(a, b *url.URL) bool {
	as, ah, ap := originParts(a)
	bs, bh, bp := originParts(b)
	return as == bs && strings.EqualFold(ah, bh) && ap == bp
}

func originParts(u *url.URL) (scheme, host, port string) {
	scheme = strings.ToLower(u.Scheme)
	host = strings.ToLower(u.Hostname())
	port = u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme, host, port
}

// Fetch performs an HTTP GET (optionally conditional) and parses a public JWKS document.
func (s *HTTPJWKSSource) Fetch(ctx context.Context, jreq JWKSRequest) (*JWKSFetchResult, error) {
	client := s.fetchClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jreq.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("create jwks request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if jreq.ETag != "" {
		req.Header.Set("If-None-Match", jreq.ETag)
	}
	if jreq.LastModified != "" {
		req.Header.Set("If-Modified-Since", jreq.LastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	result := &JWKSFetchResult{
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		CacheMaxAge:  parseCacheMaxAge(resp.Header.Get("Cache-Control")),
	}
	if result.ETag == "" {
		result.ETag = jreq.ETag
	}
	if result.LastModified == "" {
		result.LastModified = jreq.LastModified
	}
	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		result.NotModified = true
		return result, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("fetch jwks: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: read body: %w", err)
	}
	if len(body) > maxJWKSBytes {
		return nil, fmt.Errorf("fetch jwks: response exceeds %d bytes", maxJWKSBytes)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("fetch jwks: parse: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, fmt.Errorf("fetch jwks: no keys found")
	}
	for i := range set.Keys {
		if !set.Keys[i].IsPublic() {
			return nil, fmt.Errorf("fetch jwks: key %d is not public", i)
		}
		if !set.Keys[i].Valid() {
			return nil, fmt.Errorf("fetch jwks: key %d is invalid", i)
		}
	}
	result.KeySet = &set
	return result, nil
}

func parseCacheMaxAge(cacheControl string) time.Duration {
	if cacheControl == "" {
		return 0
	}
	const maxSeconds = int64(maxCacheControlMaxAge) / int64(time.Second)
	for _, part := range strings.Split(cacheControl, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if !strings.HasPrefix(part, "max-age=") {
			continue
		}
		secs, err := strconv.ParseInt(strings.Trim(strings.TrimPrefix(part, "max-age="), `"`), 10, 64)
		if err == nil && secs > 0 {
			if secs > maxSeconds {
				return maxCacheControlMaxAge
			}
			return time.Duration(secs) * time.Second
		}
	}
	return 0
}

// JWKSOptions controls JWKS caching and refresh behavior.
type JWKSOptions struct {
	TTL           time.Duration
	Cooldown      time.Duration
	RetryInterval time.Duration
	FetchTimeout  time.Duration
	MinRSABits    int
	Now           func() time.Time
	// Jitter returns a uniform random value in [0, 1]. When nil, math/rand/v2
	// is used. Tests can inject a deterministic function.
	Jitter func() float64
}

// DefaultJWKSOptions returns production defaults.
func DefaultJWKSOptions() JWKSOptions {
	return JWKSOptions{
		TTL:           5 * time.Minute,
		Cooldown:      10 * time.Second,
		RetryInterval: 5 * time.Second,
		FetchTimeout:  5 * time.Second,
		MinRSABits:    config.DefaultMinRSABits,
		Now:           time.Now,
		Jitter:        rand.Float64,
	}
}

func (o JWKSOptions) withDefaults() JWKSOptions {
	if o.TTL <= 0 {
		o.TTL = 5 * time.Minute
	}
	if o.Cooldown <= 0 {
		o.Cooldown = 10 * time.Second
	}
	if o.RetryInterval <= 0 {
		o.RetryInterval = 5 * time.Second
	}
	if o.FetchTimeout <= 0 {
		o.FetchTimeout = 5 * time.Second
	}
	if o.MinRSABits <= 0 {
		o.MinRSABits = config.DefaultMinRSABits
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Jitter == nil {
		o.Jitter = rand.Float64
	}
	return o
}

// IssuerSpec identifies an issuer and its JWKS endpoint for the cache manager.
type IssuerSpec struct {
	Issuer          string
	JWKSURL         string
	RefreshInterval time.Duration
	RefreshTimeout  time.Duration
	MaxKeyAge       time.Duration
}

// PreparedKey holds a JWK plus precomputed algorithm validation results.
type PreparedKey struct {
	JWK       jose.JSONWebKey
	Algorithm string
	Key       any
	valid     map[string]*AuthError
}

// Validate returns the precomputed validation error for alg, or nil when valid.
func (p *PreparedKey) Validate(alg string) *AuthError {
	if p.valid == nil {
		return nil
	}
	if err, ok := p.valid[alg]; ok {
		return err
	}
	// prepareKey covers every supported alg (for the JWK's declared alg,
	// or all of them when the JWK has none), so a missing entry means the
	// key must not be used for this alg; fail closed rather than open.
	return authError(ReasonUnsupportedAlg, "key is not usable for this algorithm")
}

func prepareKey(jwk jose.JSONWebKey, minRSABits int) PreparedKey {
	p := PreparedKey{JWK: jwk, Algorithm: jwk.Algorithm, Key: jwk.Key, valid: make(map[string]*AuthError)}
	if jwk.Algorithm != "" {
		if _, ok := algset.ToJOSE(jwk.Algorithm); ok {
			p.valid[jwk.Algorithm] = validateKeyForAlg(jwk.Algorithm, jwk.Key, minRSABits)
		}
		return p
	}
	// Keys without a JWK "alg" member may be used for any compatible algorithm.
	for _, alg := range algset.Supported {
		p.valid[alg] = validateKeyForAlg(alg, jwk.Key, minRSABits)
	}
	return p
}

// IssuerStatus is a snapshot of one issuer's JWKS cache state for admin/metrics.
type IssuerStatus struct {
	Issuer              string   `json:"issuer"`
	JWKSURL             string   `json:"jwks_url"`
	Ready               bool     `json:"ready"`
	KeyCount            int      `json:"key_count"`
	Kids                []string `json:"kids"`
	LastSuccess         string   `json:"last_success,omitempty"`
	LastAttempt         string   `json:"last_attempt,omitempty"`
	LastError           string   `json:"last_error,omitempty"`
	NextRefresh         string   `json:"next_refresh,omitempty"`
	ETag                bool     `json:"etag"`
	LastResult          string   `json:"last_result,omitempty"`
	SecondsUntilRefresh float64  `json:"seconds_until_refresh,omitempty"`
}

// IssuerJWKS caches the public keys of a single issuer.
type IssuerJWKS struct {
	issuer  string
	jwksURL string
	source  JWKSSource
	opts    JWKSOptions
	metrics *metrics.Metrics

	maxKeyAge time.Duration

	refreshMu sync.Mutex

	mu          sync.RWMutex
	keys        map[string]PreparedKey
	loaded      bool
	fetchedAt   time.Time
	nextRefresh time.Time
	lastAttempt time.Time
	lastSuccess time.Time
	lastErr     error
	lastResult  string
	etag        string
	lastMod     string
}

// NewIssuerJWKS creates a JWKS cache for one issuer.
func NewIssuerJWKS(spec IssuerSpec, source JWKSSource, opts JWKSOptions, m *metrics.Metrics) *IssuerJWKS {
	if spec.RefreshInterval > 0 {
		opts.TTL = spec.RefreshInterval
	}
	if spec.RefreshTimeout > 0 {
		opts.FetchTimeout = spec.RefreshTimeout
	}
	maxKeyAge := spec.MaxKeyAge
	if maxKeyAge < 0 {
		maxKeyAge = 0
	}
	return &IssuerJWKS{
		issuer:    spec.Issuer,
		jwksURL:   spec.JWKSURL,
		source:    source,
		opts:      opts.withDefaults(),
		metrics:   m,
		maxKeyAge: maxKeyAge,
		keys:      make(map[string]PreparedKey),
	}
}

// Issuer returns the issuer string.
func (c *IssuerJWKS) Issuer() string { return c.issuer }

// Ready reports whether this issuer has a loaded, non-stale JWKS.
func (c *IssuerJWKS) Ready() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.usableLocked(c.opts.Now())
}

// Usable reports whether this issuer's cached keys may currently be used:
// loaded, and (when max_key_age is configured) the last successful refresh
// is within max_key_age, judged on this cache's own clock — the same check
// Lookup applies. Used to gate verified-token cache hits so the cache
// cannot extend trust beyond the existing fail-closed staleness bound.
func (c *IssuerJWKS) Usable() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.usableLocked(c.opts.Now())
}

// usableLocked reports whether cached keys may be used at now. A configured
// maxKeyAge fails closed once the last successful refresh is too old.
func (c *IssuerJWKS) usableLocked(now time.Time) bool {
	if !c.loaded {
		return false
	}
	if c.maxKeyAge > 0 && now.Sub(c.lastSuccess) > c.maxKeyAge {
		return false
	}
	return true
}

// LastError returns the most recent refresh error, if any.
func (c *IssuerJWKS) LastError() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr
}

// Refresh unconditionally fetches and replaces the cached JWKS (conditional request when possible).
func (c *IssuerJWKS) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	return c.refreshLocked(ctx)
}

func (c *IssuerJWKS) refreshLocked(ctx context.Context) error {
	attempt := c.opts.Now()
	c.mu.RLock()
	etag := c.etag
	lastMod := c.lastMod
	c.mu.RUnlock()

	c.mu.Lock()
	c.lastAttempt = attempt
	c.mu.Unlock()

	fetchCtx, cancel := context.WithTimeout(ctx, c.opts.FetchTimeout)
	defer cancel()
	result, err := c.source.Fetch(fetchCtx, JWKSRequest{URL: c.jwksURL, ETag: etag, LastModified: lastMod})
	now := c.opts.Now()
	if err != nil {
		c.mu.Lock()
		c.recordRefreshErrorLocked(now, err)
		c.mu.Unlock()
		c.metrics.ObserveJWKS(c.issuer, false, 0)
		return err
	}

	if result.NotModified {
		c.mu.Lock()
		if !c.loaded {
			err := errors.New("jwks returned 304 without a cached document")
			c.recordRefreshErrorLocked(now, err)
			c.mu.Unlock()
			c.metrics.ObserveJWKS(c.issuer, false, 0)
			return err
		}
		c.etag = result.ETag
		c.lastMod = result.LastModified
		c.lastAttempt = now
		c.lastSuccess = now
		c.lastErr = nil
		c.lastResult = "not_modified"
		c.nextRefresh = c.nextRefreshDeadline(now, result.CacheMaxAge)
		keyCount := len(c.keys)
		c.mu.Unlock()
		c.metrics.ObserveJWKSNotModified(c.issuer, keyCount)
		return nil
	}

	keys, err := prepareKeys(result.KeySet, c.opts.MinRSABits)
	if err != nil {
		err = fmt.Errorf("jwks for %s: %w", c.issuer, err)
		c.mu.Lock()
		c.recordRefreshErrorLocked(now, err)
		c.mu.Unlock()
		c.metrics.ObserveJWKS(c.issuer, false, 0)
		return err
	}

	c.mu.Lock()
	c.keys = keys
	c.loaded = true
	c.fetchedAt = now
	c.lastAttempt = now
	c.lastSuccess = now
	c.lastErr = nil
	c.lastResult = "success"
	c.etag = result.ETag
	c.lastMod = result.LastModified
	c.nextRefresh = c.nextRefreshDeadline(now, result.CacheMaxAge)
	c.mu.Unlock()
	c.metrics.ObserveJWKS(c.issuer, true, len(keys))
	return nil
}

// recordRefreshErrorLocked records a failed refresh and schedules the next
// retry with the same symmetrical jitter band as regular refreshes.
func (c *IssuerJWKS) recordRefreshErrorLocked(now time.Time, err error) {
	c.lastErr = err
	c.lastResult = "error"
	c.nextRefresh = now.Add(jitteredDuration(c.opts.RetryInterval, c.opts.Jitter))
}

// nextRefreshDeadline returns the jittered next refresh time after a
// successful fetch. Cache-Control max-age may shorten the configured TTL but
// never lengthen it, tiny positive values are floored unless the TTL is
// already shorter, jitter is symmetric (+/-15%) and never schedules in the
// past, and the deadline is capped so a configured max_key_age is never
// exceeded.
func (c *IssuerJWKS) nextRefreshDeadline(now time.Time, cacheMaxAge time.Duration) time.Time {
	base := c.opts.TTL
	if cacheMaxAge > 0 {
		effective := cacheMaxAge
		if effective < minCacheControlMaxAge {
			effective = minCacheControlMaxAge
		}
		if effective < base {
			base = effective
		}
	}
	delay := jitteredDuration(base, c.opts.Jitter)
	if c.maxKeyAge > 0 && delay > c.maxKeyAge {
		delay = c.maxKeyAge
	}
	return now.Add(delay)
}

// jitteredDuration returns base adjusted by a symmetric +/-15% jitter using
// jitter() in [0, 1). The jitter span is bounded so the result is always
// positive and never schedules a refresh in the past.
func jitteredDuration(base time.Duration, jitter func() float64) time.Duration {
	if base <= 0 || jitter == nil {
		return base
	}
	// span = floor(base * 15%) without overflowing time.Duration.
	span := time.Duration((int64(base)/100)*jwksRefreshJitterPercent + (int64(base)%100)*jwksRefreshJitterPercent/100)
	r := jitter()
	if r < 0 {
		r = 0
	} else if r > 1 {
		r = 1
	}
	offset := time.Duration((2*r - 1) * float64(span))
	minDelay := base - span
	maxDelay := base + span
	delay := base + offset
	if delay < minDelay {
		delay = minDelay
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if delay < time.Nanosecond {
		delay = time.Nanosecond
	}
	return delay
}

func prepareKeys(set *jose.JSONWebKeySet, minRSABits int) (map[string]PreparedKey, error) {
	keys := make(map[string]PreparedKey, len(set.Keys))
	for _, key := range set.Keys {
		if key.KeyID == "" {
			continue
		}
		if !key.IsPublic() {
			return nil, fmt.Errorf("contains non-public key %q", key.KeyID)
		}
		if !key.Valid() {
			return nil, fmt.Errorf("contains invalid key %q", key.KeyID)
		}
		if _, dup := keys[key.KeyID]; dup {
			return nil, fmt.Errorf("has duplicate kid %q", key.KeyID)
		}
		keys[key.KeyID] = prepareKey(key, minRSABits)
	}
	if len(keys) == 0 {
		return nil, errors.New("contains no usable keys with kid")
	}
	return keys, nil
}

// MaybeRefresh refreshes the JWKS when it is missing, stale, or due for retry.
// nextRefresh stores the next scheduled refresh on success and the jittered
// retry deadline after a failure.
func (c *IssuerJWKS) MaybeRefresh(ctx context.Context) error {
	c.mu.RLock()
	nextRefresh := c.nextRefresh
	c.mu.RUnlock()

	now := c.opts.Now()
	if !nextRefresh.IsZero() && now.Before(nextRefresh) {
		return nil
	}

	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	c.mu.RLock()
	nextRefresh = c.nextRefresh
	c.mu.RUnlock()
	now = c.opts.Now()
	if !nextRefresh.IsZero() && now.Before(nextRefresh) {
		return nil
	}
	return c.refreshLocked(ctx)
}

// refreshOnUnknownKid refreshes the cache if the cooldown has elapsed. It
// never waits behind an in-flight refresh: concurrent unknown-kid lookups fail
// fast with ErrUnknownKey and the next request can retry once the refresh
// completes.
func (c *IssuerJWKS) refreshOnUnknownKid(ctx context.Context) error {
	if !c.refreshMu.TryLock() {
		return ErrUnknownKey
	}
	defer c.refreshMu.Unlock()

	c.mu.RLock()
	lastAttempt := c.lastAttempt
	c.mu.RUnlock()
	if !lastAttempt.IsZero() && c.opts.Now().Sub(lastAttempt) < c.opts.Cooldown {
		return nil
	}
	return c.refreshLocked(ctx)
}

// Lookup returns the prepared cached key for kid, refreshing once on an unknown kid.
// When maxKeyAge is configured and the cache is stale, lookups fail closed as
// unknown until a successful refresh restores the cache.
func (c *IssuerJWKS) Lookup(ctx context.Context, kid string) (PreparedKey, error) {
	now := c.opts.Now()
	c.mu.RLock()
	if c.loaded && c.maxKeyAge > 0 && now.Sub(c.lastSuccess) > c.maxKeyAge {
		c.mu.RUnlock()
		return PreparedKey{}, ErrUnknownKey
	}
	key, ok := c.keys[kid]
	c.mu.RUnlock()
	if ok {
		return key, nil
	}
	_ = c.refreshOnUnknownKid(ctx)
	c.mu.RLock()
	now = c.opts.Now()
	if c.loaded && c.maxKeyAge > 0 && now.Sub(c.lastSuccess) > c.maxKeyAge {
		c.mu.RUnlock()
		return PreparedKey{}, ErrUnknownKey
	}
	key, ok = c.keys[kid]
	c.mu.RUnlock()
	if !ok {
		return PreparedKey{}, ErrUnknownKey
	}
	return key, nil
}

// PreparedKeys returns a snapshot of the prepared keys cached for this issuer,
// sorted by key ID.
func (c *IssuerJWKS) PreparedKeys() []PreparedKey {
	c.mu.RLock()
	defer c.mu.RUnlock()
	keys := make([]PreparedKey, 0, len(c.keys))
	for _, key := range c.keys {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].JWK.KeyID < keys[j].JWK.KeyID })
	return keys
}

// Status returns a diagnostic snapshot of the cache.
func (c *IssuerJWKS) Status() IssuerStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := c.opts.Now()
	st := IssuerStatus{
		Issuer:     c.issuer,
		JWKSURL:    c.jwksURL,
		Ready:      c.usableLocked(now),
		KeyCount:   len(c.keys),
		ETag:       c.etag != "",
		LastResult: c.lastResult,
		Kids:       make([]string, 0, len(c.keys)),
	}
	for kid := range c.keys {
		st.Kids = append(st.Kids, kid)
	}
	if !c.lastSuccess.IsZero() {
		st.LastSuccess = c.lastSuccess.UTC().Format(time.RFC3339)
		st.SecondsUntilRefresh = 0
	}
	if !c.lastAttempt.IsZero() {
		st.LastAttempt = c.lastAttempt.UTC().Format(time.RFC3339)
	}
	if c.lastErr != nil {
		st.LastError = c.lastErr.Error()
	}
	if !c.nextRefresh.IsZero() {
		st.NextRefresh = c.nextRefresh.UTC().Format(time.RFC3339)
		st.SecondsUntilRefresh = c.nextRefresh.Sub(now).Seconds()
		if st.SecondsUntilRefresh < 0 {
			st.SecondsUntilRefresh = 0
		}
	}
	return st
}

// ObserveMetrics updates age/last-success gauges for this issuer.
func (c *IssuerJWKS) ObserveMetrics() {
	c.mu.RLock()
	lastSuccess := c.lastSuccess
	loaded := c.loaded
	c.mu.RUnlock()
	if !loaded || lastSuccess.IsZero() {
		return
	}
	c.metrics.SetJWKSMetrics(c.issuer, c.opts.Now().Sub(lastSuccess).Seconds(), lastSuccess)
}

// JWKSManager manages per-issuer JWKS caches.
type JWKSManager struct {
	caches  map[string]*IssuerJWKS
	order   []string
	metrics *metrics.Metrics
}

// NewJWKSManager creates a cache manager for the supplied issuers.
func NewJWKSManager(specs []IssuerSpec, source JWKSSource, opts JWKSOptions, m *metrics.Metrics) *JWKSManager {
	mgr := &JWKSManager{
		caches:  make(map[string]*IssuerJWKS, len(specs)),
		order:   make([]string, 0, len(specs)),
		metrics: m,
	}
	for _, spec := range specs {
		mgr.caches[spec.Issuer] = NewIssuerJWKS(spec, source, opts, m)
		mgr.order = append(mgr.order, spec.Issuer)
	}
	return mgr
}

// Start performs the initial JWKS fetch for every issuer concurrently.
func (m *JWKSManager) Start(ctx context.Context) map[string]error {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs = make(map[string]error)
	)
	for _, issuer := range m.order {
		cache := m.caches[issuer]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := cache.Refresh(ctx); err != nil {
				mu.Lock()
				errs[issuer] = err
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errs
}

// Run periodically refreshes caches until ctx is canceled. Due issuers are
// refreshed concurrently so one slow issuer does not delay the others.
func (m *JWKSManager) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var wg sync.WaitGroup
			for _, issuer := range m.order {
				cache := m.caches[issuer]
				wg.Add(1)
				go func() {
					defer wg.Done()
					_ = cache.MaybeRefresh(ctx)
				}()
			}
			wg.Wait()
		}
	}
}

// Lookup returns the prepared key for issuer/kid, fetching on unknown kid.
func (m *JWKSManager) Lookup(ctx context.Context, issuer, kid string) (PreparedKey, error) {
	cache, ok := m.caches[issuer]
	if !ok {
		return PreparedKey{}, ErrUnknownKey
	}
	return cache.Lookup(ctx, kid)
}

// Usable reports whether the issuer's cached keys may currently be used
// (loaded and, when configured, within max_key_age on the manager's clock).
// Unknown issuers and a nil manager are not usable.
func (m *JWKSManager) Usable(issuer string) bool {
	if m == nil {
		return false
	}
	cache, ok := m.caches[issuer]
	if !ok {
		return false
	}
	return cache.Usable()
}

// Ready reports whether every configured issuer has a loaded JWKS.
func (m *JWKSManager) Ready() bool {
	for _, issuer := range m.order {
		if !m.caches[issuer].Ready() {
			return false
		}
	}
	return true
}

// Issuers returns configured issuer names in stable order.
func (m *JWKSManager) Issuers() []string {
	out := make([]string, len(m.order))
	copy(out, m.order)
	return out
}

// IssuerCache exposes a cache for testing and diagnostics.
func (m *JWKSManager) IssuerCache(issuer string) *IssuerJWKS {
	return m.caches[issuer]
}

// Status returns diagnostic snapshots for all issuers.
func (m *JWKSManager) Status() []IssuerStatus {
	out := make([]IssuerStatus, 0, len(m.order))
	for _, issuer := range m.order {
		out = append(out, m.caches[issuer].Status())
	}
	return out
}

// ObserveMetrics updates JWKS age/last-success gauges for all issuers.
func (m *JWKSManager) ObserveMetrics() {
	for _, issuer := range m.order {
		m.caches[issuer].ObserveMetrics()
	}
}
