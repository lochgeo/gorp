package config

import (
	"strings"
	"testing"
	"time"
)

const verifiedCacheYAML = `
server:
  listen: ":8080"
metrics:
  listen: ":9090"
token:
  clock_skew: 30s
  max_size_bytes: 12288
  algorithms: [PS256, ES256]
  verified_cache:
    enabled: true
    max_entries: 123
    max_bytes: 456789
    ttl: 45s
issuers:
  - issuer: "http://localhost:9001"
    jwks_url: "http://localhost:9001/.well-known/jwks.json"
    audiences: [resource-api]
    algorithms: [PS256, ES256]
routes:
  - path: "/"
    upstream: "http://localhost:9002"
`

func TestVerifiedCacheLoadAndDefaults(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, verifiedCacheYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	vc := cfg.Token.VerifiedCache
	if !vc.Enabled || vc.MaxEntries != 123 || vc.MaxBytes != 456789 || vc.TTL.Duration != 45*time.Second {
		t.Fatalf("verified_cache = %+v, want enabled 123/456789/45s", vc)
	}
	if vc.EffectiveMaxEntries() != 123 || vc.EffectiveMaxBytes() != 456789 || vc.EffectiveTTL() != 45*time.Second {
		t.Fatalf("effective = %d/%d/%s, want configured values", vc.EffectiveMaxEntries(), vc.EffectiveMaxBytes(), vc.EffectiveTTL())
	}

	// Absent block: disabled with documented defaults.
	cfg, err = Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load valid: %v", err)
	}
	vc = cfg.Token.VerifiedCache
	if vc.Enabled {
		t.Fatalf("verified_cache should default to disabled: %+v", vc)
	}
	if vc.EffectiveMaxEntries() != DefaultVerifiedCacheMaxEntries ||
		vc.EffectiveMaxBytes() != DefaultVerifiedCacheMaxBytes ||
		vc.EffectiveTTL() != DefaultVerifiedCacheTTL {
		t.Fatalf("effective defaults = %d/%d/%s, want %d/%d/%s",
			vc.EffectiveMaxEntries(), vc.EffectiveMaxBytes(), vc.EffectiveTTL(),
			DefaultVerifiedCacheMaxEntries, DefaultVerifiedCacheMaxBytes, DefaultVerifiedCacheTTL)
	}
	// Zero values mean "use default" for hand-built configs too.
	var zero VerifiedCacheConfig
	if zero.EffectiveMaxEntries() != DefaultVerifiedCacheMaxEntries ||
		zero.EffectiveMaxBytes() != DefaultVerifiedCacheMaxBytes ||
		zero.EffectiveTTL() != DefaultVerifiedCacheTTL {
		t.Fatalf("zero effective = %d/%d/%s", zero.EffectiveMaxEntries(), zero.EffectiveMaxBytes(), zero.EffectiveTTL())
	}
}

func TestVerifiedCacheValidationRejectsNegatives(t *testing.T) {
	base, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(c *Config)
		want   string
	}{
		{"max_entries", func(c *Config) { c.Token.VerifiedCache.MaxEntries = -1 }, "token.verified_cache.max_entries"},
		{"max_bytes", func(c *Config) { c.Token.VerifiedCache.MaxBytes = -1 }, "token.verified_cache.max_bytes"},
		{"ttl", func(c *Config) { c.Token.VerifiedCache.TTL = Duration{Duration: -time.Second} }, "token.verified_cache.ttl"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *base
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestVerifiedCacheEnvOverrides(t *testing.T) {
	t.Setenv("GORP_TOKEN_VERIFIED_CACHE_ENABLED", "true")
	t.Setenv("GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES", "777")
	t.Setenv("GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES", "8888")
	t.Setenv("GORP_TOKEN_VERIFIED_CACHE_TTL", "15s")
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	vc := cfg.Token.VerifiedCache
	if !vc.Enabled || vc.MaxEntries != 777 || vc.MaxBytes != 8888 || vc.TTL.Duration != 15*time.Second {
		t.Fatalf("env verified_cache = %+v, want true/777/8888/15s", vc)
	}

	t.Setenv("GORP_TOKEN_VERIFIED_CACHE_ENABLED", "not-a-bool")
	if _, err := Load(writeTempConfig(t, validYAML)); err == nil || !strings.Contains(err.Error(), "GORP_TOKEN_VERIFIED_CACHE_ENABLED") {
		t.Fatalf("bad bool env error = %v, want env name", err)
	}
}
