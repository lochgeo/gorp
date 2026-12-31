// Package config loads and validates Gorp's YAML configuration.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lochgeo/gorp/internal/algset"
)

// Duration is a time.Duration that unmarshals from YAML strings such as "30s".
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a duration string from a YAML scalar.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// Config is Gorp's complete runtime configuration.
type Config struct {
	Server  ServerConfig   `yaml:"server"`
	Metrics MetricsConfig  `yaml:"metrics"`
	Admin   AdminConfig    `yaml:"admin"`
	Logging LoggingConfig  `yaml:"logging"`
	Token   TokenConfig    `yaml:"token"`
	Headers HeadersConfig  `yaml:"headers"`
	Issuers []IssuerConfig `yaml:"issuers"`
	Routes  []RouteConfig  `yaml:"routes"`

	// HeaderAllowlist is the normalized inline Headers.Allowlist. When
	// HeaderAllowlistConfigured is true, only these inbound client headers
	// (plus Gorp-injected identity headers) are forwarded upstream.
	HeaderAllowlist           []string `yaml:"-"`
	HeaderAllowlistConfigured bool     `yaml:"-"`
	// LoadSignature is the SHA-256 hex digest over the exact config file
	// bytes read while loading. It is set by Load and LoadWithFiles for
	// hot-reload change detection.
	LoadSignature string `yaml:"-"`
}

// ServerConfig configures the public proxy listener and request limits.
type ServerConfig struct {
	Listen string `yaml:"listen"`
	// HTTP2Enabled serves HTTP/2 prior knowledge (h2c) alongside HTTP/1.1
	// on the proxy listener. False (default) keeps the listener HTTP/1.1
	// only. Startup-only: hot reload cannot change it.
	HTTP2Enabled        bool     `yaml:"http2_enabled"`
	MaxHeaderBytes      int      `yaml:"max_header_bytes"`
	MaxRequestBodyBytes int64    `yaml:"max_request_body_bytes"`
	MaxURLLength        int      `yaml:"max_url_length"`
	MaxInFlight         int      `yaml:"max_in_flight"`
	RateLimitPerSecond  float64  `yaml:"rate_limit_per_second"`
	Burst               int      `yaml:"burst"`
	RequestIDHeader     string   `yaml:"request_id_header"`
	DrainDelay          Duration `yaml:"drain_delay"`
	ShutdownTimeout     Duration `yaml:"shutdown_timeout"`
	ReadHeaderTimeout   Duration `yaml:"read_header_timeout"`
	IdleTimeout         Duration `yaml:"idle_timeout"`
	ReadTimeout         Duration `yaml:"read_timeout"`
	WriteTimeout        Duration `yaml:"write_timeout"`
}

// MetricsConfig configures the metrics and operational health listener.
type MetricsConfig struct {
	Listen string `yaml:"listen"`
}

// AdminConfig configures the optional admin/control listener.
type AdminConfig struct {
	Listen       string `yaml:"listen"`
	PprofEnabled bool   `yaml:"pprof_enabled"`
}

// LoggingConfig configures optional request logging and the startup log level.
type LoggingConfig struct {
	Level               string  `yaml:"level"`
	AccessLogSampleRate float64 `yaml:"access_log_sample_rate"`
}

// ParseLogLevel parses a configured log level name into a slog.Level.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (expected debug, info, warn, or error)", raw)
	}
}

// DefaultMinRSABits is the default minimum accepted RSA key size.
const DefaultMinRSABits = 2048

// MinimumAllowedRSABits is the lowest explicit RSA key size that may be configured.
const MinimumAllowedRSABits = 2048

// Defaults for the opt-in verified-token cache. A zero field in
// VerifiedCacheConfig means "use the default" (see Effective* methods).
const (
	DefaultVerifiedCacheMaxEntries = 10000
	DefaultVerifiedCacheMaxBytes   = 16 << 20 // 16777216
	DefaultVerifiedCacheTTL        = 30 * time.Second
)

// VerifiedCacheConfig configures the opt-in cache of successful token
// verifications. It is disabled by default; enabling it bounds a key-rotation
// /revocation lag to the configured TTL (clamped to token expiry) in exchange
// for skipping signature re-verification of token-reusing workloads.
type VerifiedCacheConfig struct {
	Enabled    bool     `yaml:"enabled"`
	MaxEntries int      `yaml:"max_entries"`
	MaxBytes   int64    `yaml:"max_bytes"`
	TTL        Duration `yaml:"ttl"`
}

// EffectiveMaxEntries returns MaxEntries, or the default when unset (<= 0).
func (c VerifiedCacheConfig) EffectiveMaxEntries() int {
	if c.MaxEntries <= 0 {
		return DefaultVerifiedCacheMaxEntries
	}
	return c.MaxEntries
}

// EffectiveMaxBytes returns MaxBytes, or the default when unset (<= 0).
func (c VerifiedCacheConfig) EffectiveMaxBytes() int64 {
	if c.MaxBytes <= 0 {
		return DefaultVerifiedCacheMaxBytes
	}
	return c.MaxBytes
}

// EffectiveTTL returns the configured TTL cap, or the default when unset (<= 0).
func (c VerifiedCacheConfig) EffectiveTTL() time.Duration {
	if c.TTL.Duration <= 0 {
		return DefaultVerifiedCacheTTL
	}
	return c.TTL.Duration
}

// TokenConfig configures token extraction, verification limits, and the global algorithm allowlist.
type TokenConfig struct {
	Header        string              `yaml:"header"`
	ClockSkew     Duration            `yaml:"clock_skew"`
	MaxLifetime   Duration            `yaml:"max_lifetime"`
	MaxSizeBytes  int                 `yaml:"max_size_bytes"`
	MinRSABits    int                 `yaml:"min_rsa_bits"`
	Algorithms    []string            `yaml:"algorithms"`
	VerifiedCache VerifiedCacheConfig `yaml:"verified_cache"`
}

// EffectiveMinRSABits returns the configured RSA floor, or the default when unset.
func (t TokenConfig) EffectiveMinRSABits() int {
	if t.MinRSABits == 0 {
		return DefaultMinRSABits
	}
	return t.MinRSABits
}

// IssuerConfig configures one trusted token issuer.
type IssuerConfig struct {
	Issuer          string   `yaml:"issuer"`
	JWKSURL         string   `yaml:"jwks_url"`
	Audiences       []string `yaml:"audiences"`
	Algorithms      []string `yaml:"algorithms"`
	RefreshInterval Duration `yaml:"refresh_interval"`
	RefreshTimeout  Duration `yaml:"refresh_timeout"`
	MaxKeyAge       Duration `yaml:"max_key_age"`
}

// RouteConfig configures one proxied route prefix.
type RouteConfig struct {
	Path                 string   `yaml:"path"`
	Upstream             string   `yaml:"upstream"`
	Upstreams            []string `yaml:"upstreams"`
	Auth                 *bool    `yaml:"auth"`
	ForwardAuthorization bool     `yaml:"forward_authorization"`
	PreserveHost         *bool    `yaml:"preserve_host"`
	RequiredScopes       []string `yaml:"required_scopes"`
	AllowedIssuers       []string `yaml:"allowed_issuers"`
	AllowedAudiences     []string `yaml:"allowed_audiences"`
	HeaderAllowlist      []string `yaml:"header_allowlist"`
	UpstreamTimeout      Duration `yaml:"upstream_timeout"`
	RequestTimeout       Duration `yaml:"request_timeout"`
	UpstreamCooldown     Duration `yaml:"upstream_cooldown"`
	Retries              int      `yaml:"retries"`
	MaxInFlight          int      `yaml:"max_in_flight"`
	MaxIdleConns         int      `yaml:"max_idle_conns"`
	MaxIdleConnsHost     int      `yaml:"max_idle_conns_per_host"`
	MaxConnsPerHost      int      `yaml:"max_conns_per_host"`
}

// HeadersConfig configures inbound header handling, identity headers, and response headers.
type HeadersConfig struct {
	// Allowlist is the inline global inbound header allowlist. Nil means
	// not configured (pass-through); an explicit empty list means
	// configured with no client headers forwarded.
	Allowlist       []string              `yaml:"allowlist"`
	Identity        IdentityHeadersConfig `yaml:"identity"`
	ResponseHeaders ResponseHeadersConfig `yaml:"response_headers"`
}

// IdentityHeadersConfig configures the identity headers Gorp injects upstream.
type IdentityHeadersConfig struct {
	Authenticated string            `yaml:"authenticated"`
	Subject       string            `yaml:"subject"`
	Issuer        string            `yaml:"issuer"`
	ClientID      string            `yaml:"client_id"`
	Audience      string            `yaml:"audience"`
	Scope         string            `yaml:"scope"`
	TokenExpiry   string            `yaml:"token_expiry"`
	ExtraClaims   map[string]string `yaml:"extra_claims"` // header name -> JWT claim name
}

// ResponseHeadersConfig configures response header hygiene.
type ResponseHeadersConfig struct {
	Strip []string          `yaml:"strip"`
	Set   map[string]string `yaml:"set"`
}

// RequiresAuth reports whether the route requires a verified token. Defaults to true.
func (r RouteConfig) RequiresAuth() bool {
	return r.Auth == nil || *r.Auth
}

// PreservesHost reports whether the incoming Host header is forwarded to the
// upstream. Defaults to true for compatibility with host-based routing.
func (r RouteConfig) PreservesHost() bool {
	return r.PreserveHost == nil || *r.PreserveHost
}

// EffectiveHeaderAllowlist returns the global inbound header allowlist and
// whether one is configured. Loaded configs populate HeaderAllowlist from
// the inline Headers.Allowlist during Load/Validate; the inline field is
// also honored directly so hand-built configs behave the same. An explicit
// empty list counts as configured.
func (c *Config) EffectiveHeaderAllowlist() ([]string, bool) {
	if c == nil {
		return nil, false
	}
	if c.HeaderAllowlistConfigured {
		return c.HeaderAllowlist, true
	}
	if c.Headers.Allowlist != nil {
		return c.Headers.Allowlist, true
	}
	return nil, false
}

// EffectiveUpstreams returns the configured upstream URLs for a route.
func (r RouteConfig) EffectiveUpstreams() []string {
	if r.Upstream != "" {
		return []string{r.Upstream}
	}
	return r.Upstreams
}

// Default returns configuration defaults before YAML decoding.
func Default() Config {
	return Config{
		Server: ServerConfig{
			Listen:              ":8080",
			MaxHeaderBytes:      1 << 20,
			MaxRequestBodyBytes: 10 << 20,
			MaxURLLength:        8192,
			RequestIDHeader:     "X-Request-Id",
			ShutdownTimeout:     Duration{Duration: 10 * time.Second},
			ReadHeaderTimeout:   Duration{Duration: 10 * time.Second},
			IdleTimeout:         Duration{Duration: 120 * time.Second},
		},
		Metrics: MetricsConfig{Listen: ":9090"},
		Logging: LoggingConfig{Level: "info"},
		Token: TokenConfig{
			ClockSkew:    Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			MinRSABits:   DefaultMinRSABits,
			VerifiedCache: VerifiedCacheConfig{
				Enabled:    false,
				MaxEntries: DefaultVerifiedCacheMaxEntries,
				MaxBytes:   DefaultVerifiedCacheMaxBytes,
				TTL:        Duration{Duration: DefaultVerifiedCacheTTL},
			},
		},
		Headers: HeadersConfig{
			Identity: IdentityHeadersConfig{
				Authenticated: "X-Gorp-Authenticated",
				Subject:       "X-Gorp-Subject",
				Issuer:        "X-Gorp-Issuer",
				ClientID:      "X-Gorp-Client-Id",
				Audience:      "X-Gorp-Audience",
				Scope:         "X-Gorp-Scope",
				TokenExpiry:   "X-Gorp-Token-Expiry",
			},
		},
	}
}

// File is a watched file path and the exact contents read from it (or the
// error encountered while reading it).
type File struct {
	Path string
	Data []byte
	Err  error
}

// Signature returns a deterministic SHA-256 hex digest over an ordered list of
// files, used for hot-reload change detection.
func Signature(files ...File) string {
	h := sha256.New()
	for _, f := range files {
		if f.Path == "" {
			continue
		}
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		if f.Err != nil {
			h.Write([]byte("ERR:" + f.Err.Error()))
		} else {
			h.Write(f.Data)
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Load reads, parses, applies environment overrides, and validates a config file.
func Load(path string) (*Config, error) {
	cfg, _, err := LoadWithFiles(path)
	return cfg, err
}

// LoadWithFiles is like Load but also returns the exact config file read
// while loading, so callers can record a change-detection signature for the
// bytes actually loaded. On error the returned files still include the
// config file entry when it was read or attempted.
func LoadWithFiles(path string) (*Config, []File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		files := []File{{Path: path, Err: err}}
		return nil, files, fmt.Errorf("read config %q: %w", path, err)
	}
	files := []File{{Path: path, Data: data}}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	cfg := Default()
	if err := dec.Decode(&cfg); err != nil {
		return nil, files, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := ensureSingleYAMLDocument(dec); err != nil {
		return nil, files, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.ApplyEnv(); err != nil {
		return nil, files, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, files, fmt.Errorf("invalid config %q: %w", path, err)
	}
	cfg.LoadSignature = Signature(files...)
	return &cfg, files, nil
}

// errMultipleYAMLDocuments is returned when a YAML file contains a second
// document after the first one.
var errMultipleYAMLDocuments = errors.New("multiple YAML documents are not supported; remove the extra document after ---")

// ensureSingleYAMLDocument verifies that dec contains no document after the
// one already decoded. It returns nil when the stream is exhausted (io.EOF).
func ensureSingleYAMLDocument(dec *yaml.Decoder) error {
	var trailing yaml.Node
	switch err := dec.Decode(&trailing); {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return fmt.Errorf("trailing YAML document: %w", err)
	default:
		return errMultipleYAMLDocuments
	}
}

var nonAllowlistableHeaders = map[string]struct{}{
	"authorization":       {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"proxy-connection":    {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"proxy-connection":    {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

// normalizeHeaderCollisionName lowercases s and folds '_' to '-', mirroring
// the proxy's runtime dash/underscore collision normalization.
func normalizeHeaderCollisionName(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "_", "-")
}

func isGorpReservedHeaderName(name string) bool {
	return strings.HasPrefix(normalizeHeaderCollisionName(name), "x-gorp-")
}

func isNonAllowlistableHeaderName(name string) bool {
	_, reserved := nonAllowlistableHeaders[normalizeHeaderCollisionName(name)]
	return reserved
}

func normalizeAllowlist(names []string) ([]string, error) {
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for i, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			return nil, fmt.Errorf("entry %d is empty", i)
		}
		if !validHeaderFieldName(name) {
			return nil, fmt.Errorf("entry %d %q is not a valid HTTP header name", i, raw)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if isGorpReservedHeaderName(canonical) {
			return nil, fmt.Errorf("entry %q is reserved for Gorp identity headers", raw)
		}
		if isNonAllowlistableHeaderName(canonical) {
			return nil, fmt.Errorf("entry %q is an authorization or hop-by-hop header and cannot be allowlisted", raw)
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func validHeaderFieldName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return len(name) > 0
}

func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// ApplyEnv applies supported GORP_* environment variable overrides.
func (c *Config) ApplyEnv() error {
	if v, ok := os.LookupEnv("GORP_SERVER_LISTEN"); ok {
		c.Server.Listen = v
	}
	if v, ok := os.LookupEnv("GORP_SERVER_HTTP2_ENABLED"); ok {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("GORP_SERVER_HTTP2_ENABLED: must be a boolean: %w", err)
		}
		c.Server.HTTP2Enabled = parsed
	}
	if v, ok := os.LookupEnv("GORP_METRICS_LISTEN"); ok {
		c.Metrics.Listen = v
	}
	if v, ok := os.LookupEnv("GORP_ADMIN_LISTEN"); ok {
		c.Admin.Listen = v
	}
	if v, ok := os.LookupEnv("GORP_LOG_LEVEL"); ok {
		if _, err := ParseLogLevel(v); err != nil {
			return fmt.Errorf("GORP_LOG_LEVEL: %w", err)
		}
		c.Logging.Level = v
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_CLOCK_SKEW"); ok {
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("GORP_TOKEN_CLOCK_SKEW: %w", err)
		}
		c.Token.ClockSkew = Duration{Duration: parsed}
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_MAX_SIZE_BYTES"); ok {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("GORP_TOKEN_MAX_SIZE_BYTES: must be a positive integer")
		}
		c.Token.MaxSizeBytes = parsed
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_MIN_RSA_BITS"); ok {
		parsed, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("GORP_TOKEN_MIN_RSA_BITS: must be an integer")
		}
		c.Token.MinRSABits = parsed
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_VERIFIED_CACHE_ENABLED"); ok {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("GORP_TOKEN_VERIFIED_CACHE_ENABLED: must be a boolean: %w", err)
		}
		c.Token.VerifiedCache.Enabled = parsed
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES"); ok {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES: must be a positive integer")
		}
		c.Token.VerifiedCache.MaxEntries = parsed
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES"); ok {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES: must be a positive integer")
		}
		c.Token.VerifiedCache.MaxBytes = parsed
	}
	if v, ok := os.LookupEnv("GORP_TOKEN_VERIFIED_CACHE_TTL"); ok {
		parsed, err := time.ParseDuration(v)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("GORP_TOKEN_VERIFIED_CACHE_TTL: must be a positive duration")
		}
		c.Token.VerifiedCache.TTL = Duration{Duration: parsed}
	}
	return nil
}

// Validate checks configuration invariants and canonicalizes header names.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.Listen) == "" {
		return fmt.Errorf("server.listen must not be empty")
	}
	if strings.TrimSpace(c.Metrics.Listen) == "" {
		return fmt.Errorf("metrics.listen must not be empty")
	}
	if c.Server.MaxHeaderBytes < 0 {
		return fmt.Errorf("server.max_header_bytes must not be negative")
	}
	if c.Server.MaxRequestBodyBytes < 0 {
		return fmt.Errorf("server.max_request_body_bytes must not be negative")
	}
	if c.Server.MaxURLLength < 0 {
		return fmt.Errorf("server.max_url_length must not be negative")
	}
	if c.Server.MaxInFlight < 0 {
		return fmt.Errorf("server.max_in_flight must not be negative")
	}
	if math.IsNaN(c.Server.RateLimitPerSecond) || math.IsInf(c.Server.RateLimitPerSecond, 0) || c.Server.RateLimitPerSecond < 0 {
		return fmt.Errorf("server.rate_limit_per_second must be a finite non-negative number")
	}
	if c.Server.Burst < 0 {
		return fmt.Errorf("server.burst must not be negative")
	}
	if c.Server.RateLimitPerSecond > 0 && c.Server.Burst <= 0 {
		return fmt.Errorf("server.burst must be positive when server.rate_limit_per_second is set")
	}
	if c.Server.RequestIDHeader != "" {
		name := strings.TrimSpace(c.Server.RequestIDHeader)
		if !validHeaderFieldName(name) {
			return fmt.Errorf("server.request_id_header %q is not a valid HTTP header name", c.Server.RequestIDHeader)
		}
		if isGorpReservedHeaderName(name) || isNonAllowlistableHeaderName(name) {
			return fmt.Errorf("server.request_id_header %q is reserved", c.Server.RequestIDHeader)
		}
		c.Server.RequestIDHeader = textproto.CanonicalMIMEHeaderKey(name)
	}
	if c.Server.DrainDelay.Duration < 0 {
		return fmt.Errorf("server.drain_delay must not be negative")
	}
	if c.Server.ShutdownTimeout.Duration <= 0 {
		return fmt.Errorf("server.shutdown_timeout must be positive")
	}
	if c.Server.ReadHeaderTimeout.Duration <= 0 {
		return fmt.Errorf("server.read_header_timeout must be positive")
	}
	if c.Server.IdleTimeout.Duration < 0 {
		return fmt.Errorf("server.idle_timeout must not be negative")
	}
	if c.Server.ReadTimeout.Duration < 0 {
		return fmt.Errorf("server.read_timeout must not be negative")
	}
	if c.Server.WriteTimeout.Duration < 0 {
		return fmt.Errorf("server.write_timeout must not be negative")
	}

	if c.Admin.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Admin.Listen); err != nil {
			return fmt.Errorf("admin.listen must be host:port: %w", err)
		}
	} else if c.Admin.PprofEnabled {
		return fmt.Errorf("admin.pprof_enabled requires admin.listen")
	}
	if _, err := ParseLogLevel(c.Logging.Level); err != nil {
		return fmt.Errorf("logging.level: %w", err)
	}
	c.Logging.Level = strings.ToLower(strings.TrimSpace(c.Logging.Level))
	if c.Logging.AccessLogSampleRate < 0 || c.Logging.AccessLogSampleRate > 1 {
		return fmt.Errorf("logging.access_log_sample_rate must be between 0 and 1")
	}

	if c.Token.Header != "" {
		name := strings.TrimSpace(c.Token.Header)
		if !validHeaderFieldName(name) {
			return fmt.Errorf("token.header %q is not a valid HTTP header name", c.Token.Header)
		}
		if isNonAllowlistableHeaderName(name) || strings.EqualFold(name, "Host") {
			return fmt.Errorf("token.header %q is reserved", name)
		}
		if normalizeHeaderCollisionName(name) == normalizeHeaderCollisionName(c.Server.RequestIDHeader) {
			return fmt.Errorf("token.header %q collides with server.request_id_header", name)
		}

		c.Token.Header = textproto.CanonicalMIMEHeaderKey(name)
	}

	if c.Token.ClockSkew.Duration < 0 {
		return fmt.Errorf("token.clock_skew must not be negative")
	}
	if c.Token.MaxLifetime.Duration < 0 {
		return fmt.Errorf("token.max_lifetime must not be negative")
	}
	if c.Token.MaxSizeBytes <= 0 {
		return fmt.Errorf("token.max_size_bytes must be positive")
	}
	if c.Token.MinRSABits < 0 || (c.Token.MinRSABits > 0 && c.Token.MinRSABits < MinimumAllowedRSABits) {
		return fmt.Errorf("token.min_rsa_bits must be at least %d (or 0 for the default %d)", MinimumAllowedRSABits, DefaultMinRSABits)
	}
	if c.Token.VerifiedCache.MaxEntries < 0 {
		return fmt.Errorf("token.verified_cache.max_entries must not be negative (0 uses the default %d)", DefaultVerifiedCacheMaxEntries)
	}
	if c.Token.VerifiedCache.MaxBytes < 0 {
		return fmt.Errorf("token.verified_cache.max_bytes must not be negative (0 uses the default %d)", DefaultVerifiedCacheMaxBytes)
	}
	if c.Token.VerifiedCache.TTL.Duration < 0 {
		return fmt.Errorf("token.verified_cache.ttl must not be negative (0 uses the default %s)", DefaultVerifiedCacheTTL)
	}
	global, err := validateAlgorithmList("token.algorithms", c.Token.Algorithms)
	if err != nil {
		return err
	}
	if len(c.Issuers) == 0 {
		return fmt.Errorf("at least one issuer must be configured")
	}
	seenIssuers := make(map[string]struct{}, len(c.Issuers))
	for i, iss := range c.Issuers {
		prefix := fmt.Sprintf("issuers[%d]", i)
		if strings.TrimSpace(iss.Issuer) == "" {
			return fmt.Errorf("%s.issuer must not be empty", prefix)
		}
		if _, dup := seenIssuers[iss.Issuer]; dup {
			return fmt.Errorf("%s.issuer %q is duplicated", prefix, iss.Issuer)
		}
		seenIssuers[iss.Issuer] = struct{}{}
		if err := validateHTTPURL(prefix+".jwks_url", iss.JWKSURL); err != nil {
			return err
		}
		if len(iss.Audiences) == 0 {
			return fmt.Errorf("%s.audiences must not be empty", prefix)
		}
		seenAud := make(map[string]struct{}, len(iss.Audiences))
		for j, aud := range iss.Audiences {
			if strings.TrimSpace(aud) == "" {
				return fmt.Errorf("%s.audiences[%d] must not be empty", prefix, j)
			}
			if _, dup := seenAud[aud]; dup {
				return fmt.Errorf("%s.audiences[%d] %q is duplicated", prefix, j, aud)
			}
			seenAud[aud] = struct{}{}
		}
		if len(iss.Algorithms) == 0 {
			return fmt.Errorf("%s.algorithms must not be empty; algorithm policy is issuer-specific", prefix)
		}
		issuerAlgs, err := validateAlgorithmList(prefix+".algorithms", iss.Algorithms)
		if err != nil {
			return err
		}
		for alg := range issuerAlgs {
			if _, ok := global[alg]; !ok {
				return fmt.Errorf("%s.algorithms contains %q which is not in token.algorithms", prefix, alg)
			}
		}
		if iss.RefreshInterval.Duration < 0 {
			return fmt.Errorf("%s.refresh_interval must not be negative", prefix)
		}
		if iss.RefreshTimeout.Duration < 0 {
			return fmt.Errorf("%s.refresh_timeout must not be negative", prefix)
		}
		if iss.MaxKeyAge.Duration < 0 {
			return fmt.Errorf("%s.max_key_age must not be negative", prefix)
		}
	}

	if err := c.validateHeaders(); err != nil {
		return err
	}

	if len(c.Routes) == 0 {
		return fmt.Errorf("at least one route must be configured")
	}
	seenPaths := make(map[string]struct{}, len(c.Routes))
	for i := range c.Routes {
		r := &c.Routes[i]
		prefix := fmt.Sprintf("routes[%d]", i)
		if err := validateRoutePath(r.Path); err != nil {
			return fmt.Errorf("%s.path: %w", prefix, err)
		}
		if _, dup := seenPaths[r.Path]; dup {
			return fmt.Errorf("%s.path %q is duplicated", prefix, r.Path)
		}
		seenPaths[r.Path] = struct{}{}
		if r.Upstream != "" && len(r.Upstreams) > 0 {
			return fmt.Errorf("%s: use either upstream or upstreams, not both", prefix)
		}
		upstreams := r.EffectiveUpstreams()
		if len(upstreams) == 0 {
			return fmt.Errorf("%s must configure upstream or upstreams", prefix)
		}
		seenUpstreams := make(map[string]struct{}, len(upstreams))
		for j, up := range upstreams {
			if err := validateHTTPURL(fmt.Sprintf("%s.upstreams[%d]", prefix, j), up); err != nil {
				return err
			}
			if _, dup := seenUpstreams[up]; dup {
				return fmt.Errorf("%s.upstreams[%d] %q is duplicated", prefix, j, up)
			}
			seenUpstreams[up] = struct{}{}
		}
		if !r.RequiresAuth() && len(r.RequiredScopes) > 0 {
			return fmt.Errorf("%s.required_scopes cannot be set when auth is false", prefix)
		}
		if !r.RequiresAuth() && (len(r.AllowedIssuers) > 0 || len(r.AllowedAudiences) > 0) {
			return fmt.Errorf("%s.allowed_issuers/allowed_audiences cannot be set when auth is false", prefix)
		}
		for j, scope := range r.RequiredScopes {
			if strings.TrimSpace(scope) == "" {
				return fmt.Errorf("%s.required_scopes[%d] must not be empty", prefix, j)
			}
		}
		for j, issuer := range r.AllowedIssuers {
			if strings.TrimSpace(issuer) == "" {
				return fmt.Errorf("%s.allowed_issuers[%d] must not be empty", prefix, j)
			}
			if _, ok := seenIssuers[issuer]; !ok {
				return fmt.Errorf("%s.allowed_issuers[%d] %q is not a configured issuer", prefix, j, issuer)
			}
		}
		for j, aud := range r.AllowedAudiences {
			if strings.TrimSpace(aud) == "" {
				return fmt.Errorf("%s.allowed_audiences[%d] must not be empty", prefix, j)
			}
		}
		if r.HeaderAllowlist != nil {
			normalized, err := normalizeAllowlist(r.HeaderAllowlist)
			if err != nil {
				return fmt.Errorf("%s.header_allowlist: %w", prefix, err)
			}
			r.HeaderAllowlist = normalized
		}
		if r.UpstreamTimeout.Duration < 0 {
			return fmt.Errorf("%s.upstream_timeout must not be negative", prefix)
		}
		if r.RequestTimeout.Duration < 0 {
			return fmt.Errorf("%s.request_timeout must not be negative", prefix)
		}
		if r.UpstreamCooldown.Duration < 0 {
			return fmt.Errorf("%s.upstream_cooldown must not be negative", prefix)
		}
		if r.Retries < 0 || r.Retries > 3 {
			return fmt.Errorf("%s.retries must be between 0 and 3", prefix)
		}
		if r.MaxInFlight < 0 {
			return fmt.Errorf("%s.max_in_flight must not be negative", prefix)
		}
		if r.MaxIdleConns < 0 || r.MaxIdleConnsHost < 0 || r.MaxConnsPerHost < 0 {
			return fmt.Errorf("%s connection pool limits must not be negative", prefix)
		}
	}
	return nil
}

func (c *Config) validateHeaders() error {
	if c.Headers.Allowlist != nil {
		normalized, err := normalizeAllowlist(c.Headers.Allowlist)
		if err != nil {
			return fmt.Errorf("headers.allowlist: %w", err)
		}
		c.Headers.Allowlist = normalized
		c.HeaderAllowlist = normalized
		c.HeaderAllowlistConfigured = true
	}
	id := &c.Headers.Identity
	fields := []struct {
		name  string
		value *string
	}{
		{"authenticated", &id.Authenticated},
		{"subject", &id.Subject},
		{"issuer", &id.Issuer},
		{"client_id", &id.ClientID},
		{"audience", &id.Audience},
		{"scope", &id.Scope},
		{"token_expiry", &id.TokenExpiry},
	}
	identityNames := make(map[string]struct{}, len(fields)+len(id.ExtraClaims))
	for _, f := range fields {
		name := strings.TrimSpace(*f.value)
		if name == "" {
			return fmt.Errorf("headers.identity.%s must not be empty", f.name)
		}
		if !validHeaderFieldName(name) {
			return fmt.Errorf("headers.identity.%s %q is not a valid HTTP header name", f.name, name)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if isNonAllowlistableHeaderName(canonical) {
			return fmt.Errorf("headers.identity.%s %q is reserved", f.name, name)
		}
		normalized := normalizeHeaderCollisionName(canonical)
		if _, dup := identityNames[normalized]; dup {
			return fmt.Errorf("headers.identity header %q is duplicated after dash/underscore normalization", canonical)
		}
		identityNames[normalized] = struct{}{}
		*f.value = canonical
	}
	extra := make(map[string]string, len(id.ExtraClaims))
	for rawHeader, claim := range id.ExtraClaims {
		header := strings.TrimSpace(rawHeader)
		if !validHeaderFieldName(header) {
			return fmt.Errorf("headers.identity.extra_claims %q is not a valid HTTP header name", rawHeader)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(header)
		if isNonAllowlistableHeaderName(canonical) {
			return fmt.Errorf("headers.identity.extra_claims %q is reserved", rawHeader)
		}
		normalized := normalizeHeaderCollisionName(canonical)
		if _, dup := identityNames[normalized]; dup {
			return fmt.Errorf("headers.identity.extra_claims header %q collides with another identity header after dash/underscore normalization", canonical)
		}
		claim = strings.TrimSpace(claim)
		if claim == "" || strings.ContainsAny(claim, " \t\r\n") {
			return fmt.Errorf("headers.identity.extra_claims[%q] has an invalid claim name", rawHeader)
		}
		identityNames[normalized] = struct{}{}
		extra[canonical] = claim
	}
	id.ExtraClaims = extra

	if c.Token.Header != "" && slices.ContainsFunc(c.Routes, func(route RouteConfig) bool {
		return route.RequiresAuth() && route.ForwardAuthorization
	}) {
		name := normalizeHeaderCollisionName(c.Token.Header)
		if name == "x-forwarded-for" {
			return fmt.Errorf("token.header %q is managed by the proxy and cannot be forwarded", c.Token.Header)
		}
		if _, collision := identityNames[name]; collision {
			return fmt.Errorf("token.header %q collides with a headers.identity header after dash/underscore normalization", c.Token.Header)
		}
	}

	if c.Server.RequestIDHeader != "" {
		if _, collision := identityNames[normalizeHeaderCollisionName(c.Server.RequestIDHeader)]; collision {
			return fmt.Errorf("server.request_id_header %q collides with a headers.identity header after dash/underscore normalization", c.Server.RequestIDHeader)
		}
	}

	stripSet := make(map[string]struct{}, len(c.Headers.ResponseHeaders.Strip))
	strip := make([]string, 0, len(c.Headers.ResponseHeaders.Strip))
	for i, raw := range c.Headers.ResponseHeaders.Strip {
		name := strings.TrimSpace(raw)
		if !validHeaderFieldName(name) {
			return fmt.Errorf("headers.response_headers.strip[%d] %q is not a valid HTTP header name", i, raw)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if _, dup := stripSet[canonical]; dup {
			continue
		}
		stripSet[canonical] = struct{}{}
		strip = append(strip, canonical)
	}
	c.Headers.ResponseHeaders.Strip = strip
	set := make(map[string]string, len(c.Headers.ResponseHeaders.Set))
	for rawHeader, value := range c.Headers.ResponseHeaders.Set {
		header := strings.TrimSpace(rawHeader)
		if !validHeaderFieldName(header) {
			return fmt.Errorf("headers.response_headers.set %q is not a valid HTTP header name", rawHeader)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(header)
		if _, hop := hopByHopHeaders[strings.ToLower(canonical)]; hop {
			return fmt.Errorf("headers.response_headers.set %q is a hop-by-hop header", rawHeader)
		}
		if !validHeaderValue(value) {
			return fmt.Errorf("headers.response_headers.set[%q] has an invalid header value", rawHeader)
		}
		set[canonical] = value
	}
	c.Headers.ResponseHeaders.Set = set
	return nil
}

func validateAlgorithmList(field string, algs []string) (map[string]struct{}, error) {
	if len(algs) == 0 {
		return nil, fmt.Errorf("%s must not be empty", field)
	}
	out := make(map[string]struct{}, len(algs))
	for i, alg := range algs {
		alg = strings.TrimSpace(alg)
		if alg == "" {
			return nil, fmt.Errorf("%s[%d] must not be empty", field, i)
		}
		if !algset.IsSupported(alg) {
			return nil, fmt.Errorf("%s[%d] %q is not supported", field, i, alg)
		}
		if _, dup := out[alg]; dup {
			return nil, fmt.Errorf("%s[%d] %q is duplicated", field, i, alg)
		}
		out[alg] = struct{}{}
	}
	return out, nil
}

func validateRoutePath(path string) error {
	if path == "" || !strings.HasPrefix(path, "/") {
		return fmt.Errorf("must start with /")
	}
	if strings.ContainsAny(path, "?#") {
		return fmt.Errorf("must not contain query or fragment characters")
	}
	if len(path) > 1 && strings.HasSuffix(path, "/") {
		return fmt.Errorf("must not end with / unless it is the root path")
	}
	return nil
}

func validateHTTPURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s must be an absolute URL", field)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s must use http or https", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain userinfo (embedded credentials)", field)
	}
	if u.Fragment != "" {
		return fmt.Errorf("%s must not contain a fragment", field)
	}
	return nil
}
