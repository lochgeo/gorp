package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validYAML = `
server:
  listen: ":8080"
metrics:
  listen: ":9090"
token:
  clock_skew: 30s
  max_size_bytes: 12288
  algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]
issuers:
  - issuer: "http://localhost:9001"
    jwks_url: "http://localhost:9001/.well-known/jwks.json"
    audiences: [resource-api]
    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]
routes:
  - path: "/health"
    upstream: "http://localhost:9002"
    auth: false
  - path: "/"
    upstream: "http://localhost:9002"
`

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gorp.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoadValidConfig(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Listen != ":8080" || cfg.Metrics.Listen != ":9090" {
		t.Fatalf("unexpected listeners: %+v %+v", cfg.Server, cfg.Metrics)
	}
	if cfg.Token.ClockSkew.Duration != 30*time.Second {
		t.Fatalf("clock skew = %v", cfg.Token.ClockSkew.Duration)
	}
	if cfg.Token.MaxSizeBytes != 12288 {
		t.Fatalf("max size = %d", cfg.Token.MaxSizeBytes)
	}
	if cfg.Token.MinRSABits != DefaultMinRSABits || cfg.Token.EffectiveMinRSABits() != 3072 {
		t.Fatalf("min rsa bits = %d (effective %d), want default %d", cfg.Token.MinRSABits, cfg.Token.EffectiveMinRSABits(), DefaultMinRSABits)
	}
	if len(cfg.Issuers) != 1 || len(cfg.Routes) != 2 {
		t.Fatalf("unexpected counts: issuers=%d routes=%d", len(cfg.Issuers), len(cfg.Routes))
	}
	if cfg.Routes[0].RequiresAuth() {
		t.Fatal("health route should not require auth")
	}
	if !cfg.Routes[1].RequiresAuth() {
		t.Fatal("root route should require auth by default")
	}
}

func TestLoadWithFilesSignature(t *testing.T) {
	path := writeTempConfig(t, validYAML)
	cfg, files, err := LoadWithFiles(path)
	if err != nil {
		t.Fatalf("LoadWithFiles: %v", err)
	}
	if len(files) != 1 || files[0].Path != path || files[0].Err != nil || string(files[0].Data) != validYAML {
		t.Fatalf("unexpected config files: %+v", files)
	}
	if cfg.LoadSignature == "" || cfg.LoadSignature != Signature(files...) {
		t.Fatalf("LoadSignature = %q, want %q", cfg.LoadSignature, Signature(files...))
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.LoadSignature != cfg.LoadSignature {
		t.Fatalf("Load signature = %q, LoadWithFiles signature = %q", loaded.LoadSignature, cfg.LoadSignature)
	}

	// Allowlist bytes are part of the loaded files/signature.
	configPath := writeConfigWithAllowlist(t, "allowlist.yaml", "- Accept\n")
	cfg, files, err = LoadWithFiles(configPath)
	if err != nil {
		t.Fatalf("LoadWithFiles allowlist: %v", err)
	}
	allowlistPath := filepath.Join(filepath.Dir(configPath), "allowlist.yaml")
	if len(files) != 2 || files[1].Path != allowlistPath || string(files[1].Data) != "- Accept\n" {
		t.Fatalf("unexpected files with allowlist: %+v", files)
	}
	if cfg.LoadSignature != Signature(files...) {
		t.Fatalf("allowlist LoadSignature mismatch")
	}

	// Failed loads still report the config file bytes that were read.
	badPath := writeTempConfig(t, "not: [valid")
	if _, files, err := LoadWithFiles(badPath); err == nil || len(files) != 1 || files[0].Path != badPath || files[0].Err != nil {
		t.Fatalf("failed LoadWithFiles files = %+v, err = %v", files, err)
	}
}

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "gorp.example.yaml"))
	if err != nil {
		t.Fatalf("Load example config: %v", err)
	}
	if len(cfg.Token.Algorithms) != 9 {
		t.Fatalf("example config algorithms = %d, want 9", len(cfg.Token.Algorithms))
	}
	if !cfg.HeaderAllowlistConfigured || len(cfg.HeaderAllowlist) == 0 {
		t.Fatalf("example config header allowlist not loaded: %v", cfg.HeaderAllowlist)
	}
	if cfg.Headers.Identity.Subject != "X-Gorp-Subject" {
		t.Fatalf("default identity header not preserved: %q", cfg.Headers.Identity.Subject)
	}
	if cfg.Headers.ResponseHeaders.Set["X-Content-Type-Options"] != "nosniff" {
		t.Fatalf("example response headers not parsed: %v", cfg.Headers.ResponseHeaders.Set)
	}
	if len(cfg.Routes) != 3 || cfg.Routes[1].MaxInFlight != 500 || cfg.Routes[1].Retries != 1 {
		t.Fatalf("example route policies not parsed: %+v", cfg.Routes)
	}
	if cfg.Server.DrainDelay.Duration != 2*time.Second || cfg.Admin.Listen != "127.0.0.1:9091" {
		t.Fatalf("example lifecycle settings not parsed: %+v %+v", cfg.Server, cfg.Admin)
	}
}

func TestApplyEnvOverrides(t *testing.T) {
	t.Setenv("GORP_SERVER_LISTEN", "127.0.0.1:18080")
	t.Setenv("GORP_METRICS_LISTEN", "127.0.0.1:19090")
	t.Setenv("GORP_TOKEN_CLOCK_SKEW", "45s")
	t.Setenv("GORP_TOKEN_MAX_SIZE_BYTES", "4096")

	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1:18080" || cfg.Metrics.Listen != "127.0.0.1:19090" {
		t.Fatalf("env listeners not applied: %+v %+v", cfg.Server, cfg.Metrics)
	}
	if cfg.Token.ClockSkew.Duration != 45*time.Second {
		t.Fatalf("env clock skew = %v", cfg.Token.ClockSkew.Duration)
	}
	if cfg.Token.MaxSizeBytes != 4096 {
		t.Fatalf("env max size = %d", cfg.Token.MaxSizeBytes)
	}
}

func TestApplyEnvInvalid(t *testing.T) {
	t.Setenv("GORP_TOKEN_CLOCK_SKEW", "soon")
	if _, err := Load(writeTempConfig(t, validYAML)); err == nil {
		t.Fatal("expected error for invalid GORP_TOKEN_CLOCK_SKEW")
	}
}

func TestLoadRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "unknown field",
			content: validYAML + "\nbogus: true\n",
			want:    "field bogus not found",
		},
		{
			name:    "invalid duration",
			content: strings.Replace(validYAML, "clock_skew: 30s", "clock_skew: soon", 1),
			want:    "invalid duration",
		},
		{
			name:    "none algorithm",
			content: strings.Replace(validYAML, "algorithms: [PS256,", "algorithms: [none, PS256,", 1),
			want:    "not supported",
		},
		{
			name:    "hmac algorithm",
			content: strings.Replace(validYAML, "algorithms: [PS256,", "algorithms: [HS256, PS256,", 1),
			want:    "not supported",
		},
		{
			name:    "issuer missing algorithms",
			content: strings.Replace(validYAML, "    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]\nroutes:", "routes:", 1),
			want:    "must not be empty",
		},
		{
			name: "unsupported issuer algorithm",
			content: strings.Replace(validYAML,
				"    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]",
				"    algorithms: [PS512]", 1),
			want: "not supported",
		},
		{
			name: "issuer algorithm missing from global",
			content: strings.Replace(
				strings.Replace(validYAML,
					"  algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]",
					"  algorithms: [PS256]", 1),
				"    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]",
				"    algorithms: [PS256, ES256]", 1),
			want: "not in token.algorithms",
		},
		{
			name:    "duplicate path",
			content: strings.Replace(validYAML, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/health\"\n    upstream: \"http://localhost:9002\"\n  - path: \"/\"\n    upstream: \"http://localhost:9002\"", 1),
			want:    "duplicated",
		},
		{
			name:    "path trailing slash",
			content: strings.Replace(validYAML, "  - path: \"/\"", "  - path: \"/api/\"", 1),
			want:    "must not end with /",
		},
		{
			name:    "bad upstream scheme",
			content: strings.Replace(validYAML, "upstream: \"http://localhost:9002\"", "upstream: \"ftp://localhost:9002\"", 1),
			want:    "must use http or https",
		},
		{
			name:    "public route with scopes",
			content: strings.Replace(validYAML, "    auth: false\n", "    auth: false\n    required_scopes: [read]\n", 1),
			want:    "required_scopes cannot be set",
		},
		{
			name:    "no routes",
			content: validYAML[:strings.Index(validYAML, "routes:")],
			want:    "at least one route",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTempConfig(t, tc.content))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func writeConfigWithAllowlist(t *testing.T, allowlistName, allowlistContent string) string {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "gorp.yaml")
	content := validYAML + "\nheaders:\n  allowlist_file: " + allowlistName + "\n"
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if allowlistContent != "" {
		if err := os.WriteFile(filepath.Join(dir, allowlistName), []byte(allowlistContent), 0o600); err != nil {
			t.Fatalf("write allowlist: %v", err)
		}
	}
	return configPath
}

func TestHeaderAllowlistYAMLSequence(t *testing.T) {
	path := writeConfigWithAllowlist(t, "allowlist.yaml", "- content-type\n- Accept\n- X-Request-Id\n- x-request-id\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeaderAllowlistConfigured {
		t.Fatal("allowlist should be configured")
	}
	want := []string{"Content-Type", "Accept", "X-Request-Id"}
	if len(cfg.HeaderAllowlist) != len(want) {
		t.Fatalf("allowlist = %v, want %v", cfg.HeaderAllowlist, want)
	}
	for i := range want {
		if cfg.HeaderAllowlist[i] != want[i] {
			t.Fatalf("allowlist = %v, want %v", cfg.HeaderAllowlist, want)
		}
	}
}

func TestHeaderAllowlistJSONObject(t *testing.T) {
	path := writeConfigWithAllowlist(t, "allowlist.json", `{"allowed_headers": ["Accept", "x-custom-header"]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeaderAllowlistConfigured || len(cfg.HeaderAllowlist) != 2 {
		t.Fatalf("allowlist = %v configured=%v", cfg.HeaderAllowlist, cfg.HeaderAllowlistConfigured)
	}
	if cfg.HeaderAllowlist[0] != "Accept" || cfg.HeaderAllowlist[1] != "X-Custom-Header" {
		t.Fatalf("unexpected normalized allowlist: %v", cfg.HeaderAllowlist)
	}
}

func TestHeaderAllowlistEmptyList(t *testing.T) {
	path := writeConfigWithAllowlist(t, "allowlist.yaml", "[]\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeaderAllowlistConfigured || len(cfg.HeaderAllowlist) != 0 {
		t.Fatalf("empty allowlist should be configured with zero entries: %v configured=%v", cfg.HeaderAllowlist, cfg.HeaderAllowlistConfigured)
	}
}

func TestHeaderAllowlistEnvOverride(t *testing.T) {
	dir := t.TempDir()
	allowlistPath := filepath.Join(dir, "env-allowlist.yaml")
	if err := os.WriteFile(allowlistPath, []byte("allowed_headers: [Accept, X-Env-Header]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GORP_HEADERS_ALLOWLIST_FILE", allowlistPath)
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeaderAllowlistConfigured || len(cfg.HeaderAllowlist) != 2 || cfg.HeaderAllowlist[1] != "X-Env-Header" {
		t.Fatalf("env allowlist not applied: %v configured=%v", cfg.HeaderAllowlist, cfg.HeaderAllowlistConfigured)
	}
}

func TestHeaderAllowlistErrors(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		content string
		want    string
	}{
		{"missing file", "missing.yaml", "", "read allowlist"},
		{"invalid yaml", "bad.yaml", "[", "parse allowlist"},
		{"empty file", "empty.yaml", "\n", "is empty"},
		{"scalar", "scalar.yaml", "Accept\n", "must be a YAML/JSON list"},
		{"unknown mapping key", "unknown.json", `{"other": ["Accept"]}`, "not found"},
		{"missing allowed_headers key", "missing-key.yaml", "other: []\n", "not found"},
		{"invalid header name", "invalid.yaml", "- Bad Header\n", "not a valid HTTP header name"},
		{"invalid colon", "colon.yaml", "- \"X-Foo: bar\"\n", "not a valid HTTP header name"},
		{"reserved identity header", "reserved.yaml", "- X-Gorp-Subject\n", "reserved"},
		{"reserved identity header underscore", "reserved-underscore.yaml", "- X_Gorp_Subject\n", "reserved"},
		{"reserved identity header lowercase underscore", "reserved-lower.yaml", "- x_gorp_tenant\n", "reserved"},
		{"proxy authorization underscore", "proxy-auth.yaml", "- Proxy_Authorization\n", "cannot be allowlisted"},
		{"authorization", "auth.yaml", "- Authorization\n", "cannot be allowlisted"},
		{"connection", "connection.yaml", "- Connection\n", "cannot be allowlisted"},
		{"transfer encoding", "te.yaml", "- Transfer-Encoding\n", "cannot be allowlisted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigWithAllowlist(t, tc.file, tc.content)
			_, err := Load(path)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestLoadRejectsTrailingYAMLDocument(t *testing.T) {
	path := writeTempConfig(t, validYAML+"\n---\nserver:\n  listen: \":9999\"\n")
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for trailing YAML document")
	}
	if !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("error = %q, want substring %q", err.Error(), "multiple YAML documents")
	}
	if !strings.Contains(err.Error(), filepath.Base(path)) {
		t.Fatalf("error = %q, want offending file %q", err.Error(), filepath.Base(path))
	}
}

func TestHeaderAllowlistRejectsTrailingYAMLDocument(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"sequence", "- Accept\n---\n- Content-Type\n"},
		{"mapping", "allowed_headers: [Accept]\n---\nallowed_headers: [Content-Type]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			configPath := writeConfigWithAllowlist(t, "allowlist.yaml", tc.content)
			allowlistPath := filepath.Join(filepath.Dir(configPath), "allowlist.yaml")
			_, err := Load(configPath)
			if err == nil {
				t.Fatal("expected error for trailing YAML document in allowlist")
			}
			if !strings.Contains(err.Error(), "multiple YAML documents") {
				t.Fatalf("error = %q, want substring %q", err.Error(), "multiple YAML documents")
			}
			if !strings.Contains(err.Error(), filepath.Base(allowlistPath)) {
				t.Fatalf("error = %q, want offending file %q", err.Error(), filepath.Base(allowlistPath))
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error for missing config file")
	}
}

func TestDefaultConfigValues(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.MaxHeaderBytes != 1<<20 || cfg.Server.MaxRequestBodyBytes != 10<<20 || cfg.Server.MaxURLLength != 8192 {
		t.Fatalf("unexpected server limits: %+v", cfg.Server)
	}
	if cfg.Server.RequestIDHeader != "X-Request-Id" || cfg.Server.ShutdownTimeout.Duration != 10*time.Second {
		t.Fatalf("unexpected server defaults: %+v", cfg.Server)
	}
	if cfg.Headers.Identity.Subject != "X-Gorp-Subject" || cfg.Headers.Identity.ClientID != "X-Gorp-Client-Id" {
		t.Fatalf("unexpected identity defaults: %+v", cfg.Headers.Identity)
	}
	if cfg.Token.MaxLifetime.Duration != 0 {
		t.Fatalf("max_lifetime should default to 0 (disabled), got %v", cfg.Token.MaxLifetime.Duration)
	}
}

func TestURLUserinfoAndFragmentRejected(t *testing.T) {
	// Loopback http URLs (as in validYAML) load fine.
	if _, err := Load(writeTempConfig(t, validYAML)); err != nil {
		t.Fatalf("loopback http config should load: %v", err)
	}
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			"jwks userinfo",
			strings.Replace(validYAML, `jwks_url: "http://localhost:9001/.well-known/jwks.json"`, `jwks_url: "http://user:pass@localhost:9001/.well-known/jwks.json"`, 1),
			"userinfo",
		},
		{
			"jwks fragment",
			strings.Replace(validYAML, `jwks_url: "http://localhost:9001/.well-known/jwks.json"`, `jwks_url: "http://localhost:9001/.well-known/jwks.json#fragment"`, 1),
			"fragment",
		},
		{
			"upstream userinfo",
			strings.Replace(validYAML, `upstream: "http://localhost:9002"`, `upstream: "http://user:pass@localhost:9002"`, 1),
			"userinfo",
		},
		{
			"upstream fragment",
			strings.Replace(validYAML, `upstream: "http://localhost:9002"`, `upstream: "http://localhost:9002#fragment"`, 1),
			"fragment",
		},
		{
			"upstreams list userinfo",
			strings.Replace(validYAML, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstreams: [\"http://user:pass@localhost:9002\"]", 1),
			"userinfo",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(writeTempConfig(t, tc.content)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestMaxLifetimeConfig(t *testing.T) {
	content := strings.Replace(validYAML, "  clock_skew: 30s\n", "  clock_skew: 30s\n  max_lifetime: 20m\n", 1)
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Token.MaxLifetime.Duration != 20*time.Minute {
		t.Fatalf("max_lifetime = %v, want 20m", cfg.Token.MaxLifetime.Duration)
	}
	content = strings.Replace(validYAML, "  clock_skew: 30s\n", "  clock_skew: 30s\n  max_lifetime: -1s\n", 1)
	if _, err := Load(writeTempConfig(t, content)); err == nil || !strings.Contains(err.Error(), "max_lifetime") {
		t.Fatalf("expected negative max_lifetime error, got %v", err)
	}
}

func TestRouteLevelPoliciesAndHeaderOverrides(t *testing.T) {
	content := strings.Replace(validYAML, `routes:
  - path: "/health"
    upstream: "http://localhost:9002"
    auth: false
  - path: "/"
    upstream: "http://localhost:9002"
`, `routes:
  - path: "/health"
    upstream: "http://localhost:9002"
    auth: false
  - path: "/api"
    upstreams: ["http://localhost:9002", "http://localhost:9003"]
    auth: true
    allowed_issuers: ["http://localhost:9001"]
    allowed_audiences: [resource-api]
    required_scopes: [read]
    header_allowlist: []
    upstream_timeout: 5s
    request_timeout: 10s
    upstream_cooldown: 2s
    retries: 2
    max_in_flight: 50
    max_idle_conns: 10
    max_idle_conns_per_host: 5
    max_conns_per_host: 20
  - path: "/"
    upstream: "http://localhost:9002"
    header_allowlist: [x-request-id]
`, 1)
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	api := cfg.Routes[1]
	if len(api.EffectiveUpstreams()) != 2 || api.MaxInFlight != 50 || api.Retries != 2 || api.UpstreamTimeout.Duration != 5*time.Second {
		t.Fatalf("route policy not loaded: %+v", api)
	}
	if api.HeaderAllowlist == nil || len(api.HeaderAllowlist) != 0 {
		t.Fatalf("explicit empty route allowlist should be non-nil empty: %#v", api.HeaderAllowlist)
	}
	if got := cfg.Routes[2].HeaderAllowlist; got == nil || len(got) != 1 || got[0] != "X-Request-Id" {
		t.Fatalf("route allowlist not canonicalized: %#v", got)
	}
}

func TestAdvancedConfigValidationErrors(t *testing.T) {
	base := validYAML
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"both upstream and upstreams", strings.Replace(base, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    upstreams: [\"http://localhost:9003\"]", 1), "either upstream or upstreams"},
		{"duplicate upstreams", strings.Replace(base, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstreams: [\"http://localhost:9002\", \"http://localhost:9002\"]", 1), "duplicated"},
		{"allowed issuer not configured", strings.Replace(base, "    auth: false\n", "    auth: false\n", 1) + "", ""},
		{"retries too high", strings.Replace(base, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    retries: 4", 1), "retries must be between 0 and 3"},
		{"negative max in flight", strings.Replace(base, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    max_in_flight: -1", 1), "max_in_flight"},
		{"negative server limit", strings.Replace(base, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  max_url_length: -1", 1), "max_url_length"},
		{"reserved request id header", strings.Replace(base, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  request_id_header: Authorization", 1), "reserved"},
		{"invalid request id header", strings.Replace(base, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  request_id_header: \"Bad Header\"", 1), "not a valid HTTP header name"},
		{"pprof without admin", strings.Replace(base, "metrics:\n  listen: \":9090\"", "metrics:\n  listen: \":9090\"\nadmin:\n  pprof_enabled: true", 1), "requires admin.listen"},
		{"invalid admin listen", strings.Replace(base, "metrics:\n  listen: \":9090\"", "metrics:\n  listen: \":9090\"\nadmin:\n  listen: localhost", 1), "host:port"},
		{"access log rate too high", strings.Replace(base, "metrics:\n  listen: \":9090\"", "metrics:\n  listen: \":9090\"\nlogging:\n  access_log_sample_rate: 1.5", 1), "between 0 and 1"},
		{"reserved identity header", strings.Replace(base, "token:\n", "headers:\n  identity:\n    subject: Authorization\ntoken:\n", 1), "reserved"},
		{"duplicate identity header", strings.Replace(base, "token:\n", "headers:\n  identity:\n    subject: X-Same\n    client_id: x-same\ntoken:\n", 1), "duplicated"},
		{"bad extra claim header", strings.Replace(base, "token:\n", "headers:\n  identity:\n    extra_claims:\n      \"Bad Header\": tenant\ntoken:\n", 1), "not a valid HTTP header name"},
		{"bad extra claim name", strings.Replace(base, "token:\n", "headers:\n  identity:\n    extra_claims:\n      X-Tenant: \"bad claim\"\ntoken:\n", 1), "invalid claim name"},
		{"extra claim collides", strings.Replace(base, "token:\n", "headers:\n  identity:\n    extra_claims:\n      X-Gorp-Subject: tenant\ntoken:\n", 1), "collides"},
		{"bad response strip", strings.Replace(base, "token:\n", "headers:\n  response_headers:\n    strip: [\"Bad Header\"]\ntoken:\n", 1), "not a valid HTTP header name"},
		{"hop by hop response set", strings.Replace(base, "token:\n", "headers:\n  response_headers:\n    set:\n      Connection: close\ntoken:\n", 1), "hop-by-hop"},
		{"bad response header value", strings.Replace(base, "token:\n", "headers:\n  response_headers:\n    set:\n      X-Test: \"bad\\nvalue\"\ntoken:\n", 1), "invalid header value"},
		{"route allowlist reserved", strings.Replace(base, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    header_allowlist: [Authorization]", 1), "cannot be allowlisted"},
		{"negative refresh interval", strings.Replace(base, "    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]\nroutes:", "    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]\n    refresh_interval: -1s\nroutes:", 1), "refresh_interval"},
	}
	for _, tc := range cases {
		if tc.want == "" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTempConfig(t, tc.content))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestForwardAuthorizationConfig(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Routes[0].ForwardAuthorization || cfg.Routes[1].ForwardAuthorization {
		t.Fatal("forward_authorization should default to false")
	}

	content := strings.Replace(validYAML, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    forward_authorization: true", 1)
	cfg, err = Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load with forward_authorization: %v", err)
	}
	if !cfg.Routes[1].ForwardAuthorization {
		t.Fatal("forward_authorization was not parsed")
	}
}

func TestMinRSABitsConfig(t *testing.T) {
	withValue := func(value string) string {
		return strings.Replace(validYAML, "  max_size_bytes: 12288\n", "  max_size_bytes: 12288\n  min_rsa_bits: "+value+"\n", 1)
	}

	cfg, err := Load(writeTempConfig(t, withValue("2048")))
	if err != nil {
		t.Fatalf("Load min_rsa_bits=2048: %v", err)
	}
	if cfg.Token.MinRSABits != 2048 || cfg.Token.EffectiveMinRSABits() != 2048 {
		t.Fatalf("min_rsa_bits = %d (effective %d), want 2048", cfg.Token.MinRSABits, cfg.Token.EffectiveMinRSABits())
	}

	cfg, err = Load(writeTempConfig(t, withValue("0")))
	if err != nil {
		t.Fatalf("Load min_rsa_bits=0: %v", err)
	}
	if cfg.Token.EffectiveMinRSABits() != DefaultMinRSABits {
		t.Fatalf("effective min_rsa_bits for 0 = %d, want %d", cfg.Token.EffectiveMinRSABits(), DefaultMinRSABits)
	}

	for _, tc := range []struct {
		name  string
		value string
		want  string
	}{
		{"negative", "-1", "min_rsa_bits"},
		{"below minimum", "2047", "min_rsa_bits"},
		{"small", "1024", "min_rsa_bits"},
		{"non-numeric", `"3072"`, "cannot unmarshal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTempConfig(t, withValue(tc.value)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	t.Run("env override", func(t *testing.T) {
		t.Setenv("GORP_TOKEN_MIN_RSA_BITS", "2048")
		cfg, err := Load(writeTempConfig(t, validYAML))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Token.EffectiveMinRSABits() != 2048 {
			t.Fatalf("env min_rsa_bits = %d, want 2048", cfg.Token.EffectiveMinRSABits())
		}
		t.Setenv("GORP_TOKEN_MIN_RSA_BITS", "not-a-number")
		if _, err := Load(writeTempConfig(t, validYAML)); err == nil || !strings.Contains(err.Error(), "GORP_TOKEN_MIN_RSA_BITS") {
			t.Fatalf("expected env parse error, got %v", err)
		}
	})
}

func TestPreserveHostConfig(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, r := range cfg.Routes {
		if !r.PreservesHost() {
			t.Fatalf("route %q should default preserve_host=true", r.Path)
		}
	}
	content := strings.Replace(validYAML,
		"  - path: \"/\"\n    upstream: \"http://localhost:9002\"",
		"  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    preserve_host: false", 1)
	cfg, err = Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load with preserve_host false: %v", err)
	}
	if cfg.Routes[1].PreservesHost() {
		t.Fatal("preserve_host: false was not parsed")
	}
}

func TestIssuerMaxKeyAgeConfig(t *testing.T) {
	content := strings.Replace(validYAML,
		"    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]\nroutes:",
		"    algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87]\n    max_key_age: 24h\nroutes:", 1)
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuers[0].MaxKeyAge.Duration != 24*time.Hour {
		t.Fatalf("max_key_age = %v, want 24h", cfg.Issuers[0].MaxKeyAge.Duration)
	}
	bad := strings.Replace(content, "    max_key_age: 24h", "    max_key_age: -1s", 1)
	if _, err := Load(writeTempConfig(t, bad)); err == nil || !strings.Contains(err.Error(), "max_key_age") {
		t.Fatalf("expected negative max_key_age error, got %v", err)
	}
}

func TestRateLimitConfig(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.RateLimitPerSecond != 0 || cfg.Server.Burst != 0 {
		t.Fatalf("rate limit should default to disabled: rate=%v burst=%d", cfg.Server.RateLimitPerSecond, cfg.Server.Burst)
	}

	content := strings.Replace(validYAML, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  rate_limit_per_second: 25.5\n  burst: 50", 1)
	cfg, err = Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load with rate limit: %v", err)
	}
	if cfg.Server.RateLimitPerSecond != 25.5 || cfg.Server.Burst != 50 {
		t.Fatalf("rate limit not parsed: rate=%v burst=%d", cfg.Server.RateLimitPerSecond, cfg.Server.Burst)
	}

	cases := []struct {
		name string
		edit string
		want string
	}{
		{"negative rate", "  rate_limit_per_second: -1\n", "rate_limit_per_second"},
		{"nan rate", "  rate_limit_per_second: .nan\n", "rate_limit_per_second"},
		{"inf rate", "  rate_limit_per_second: .inf\n", "rate_limit_per_second"},
		{"negative burst", "  burst: -1\n", "burst"},
		{"positive rate with zero burst", "  rate_limit_per_second: 10\n", "burst must be positive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := strings.Replace(validYAML, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n"+tc.edit, 1)
			_, err := Load(writeTempConfig(t, content))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestServerReadWriteTimeoutConfig(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.ReadTimeout.Duration != 0 || cfg.Server.WriteTimeout.Duration != 0 {
		t.Fatalf("read/write timeouts should default to disabled: read=%v write=%v", cfg.Server.ReadTimeout.Duration, cfg.Server.WriteTimeout.Duration)
	}

	content := strings.Replace(validYAML, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  read_timeout: 45s\n  write_timeout: 90s", 1)
	cfg, err = Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load with timeouts: %v", err)
	}
	if cfg.Server.ReadTimeout.Duration != 45*time.Second || cfg.Server.WriteTimeout.Duration != 90*time.Second {
		t.Fatalf("timeouts not parsed: read=%v write=%v", cfg.Server.ReadTimeout.Duration, cfg.Server.WriteTimeout.Duration)
	}

	for _, tc := range []struct{ edit, want string }{
		{"  read_timeout: -1s\n", "read_timeout"},
		{"  write_timeout: -1s\n", "write_timeout"},
	} {
		content := strings.Replace(validYAML, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n"+tc.edit, 1)
		if _, err := Load(writeTempConfig(t, content)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %s negative error containing %q, got %v", tc.edit, tc.want, err)
		}
	}
}

func TestLogLevelConfig(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Logging.Level != "info" {
		t.Fatalf("default logging.level = %q, want info", cfg.Logging.Level)
	}

	for raw, want := range map[string]slog.Level{
		"debug":     slog.LevelDebug,
		"info":      slog.LevelInfo,
		"warn":      slog.LevelWarn,
		"error":     slog.LevelError,
		"WARN":      slog.LevelWarn,
		"  Debug  ": slog.LevelDebug,
	} {
		got, err := ParseLogLevel(raw)
		if err != nil {
			t.Fatalf("ParseLogLevel(%q): %v", raw, err)
		}
		if got != want {
			t.Fatalf("ParseLogLevel(%q) = %v, want %v", raw, got, want)
		}
	}
	if _, err := ParseLogLevel("verbose"); err == nil || !strings.Contains(err.Error(), "invalid log level") {
		t.Fatalf("ParseLogLevel(verbose) error = %v, want invalid log level", err)
	}

	content := strings.Replace(validYAML, "metrics:\n  listen: \":9090\"", "metrics:\n  listen: \":9090\"\nlogging:\n  level: WARN", 1)
	cfg, err = Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load logging.level=WARN: %v", err)
	}
	if cfg.Logging.Level != "warn" {
		t.Fatalf("logging.level = %q, want normalized warn", cfg.Logging.Level)
	}

	bad := strings.Replace(validYAML, "metrics:\n  listen: \":9090\"", "metrics:\n  listen: \":9090\"\nlogging:\n  level: verbose", 1)
	if _, err := Load(writeTempConfig(t, bad)); err == nil || !strings.Contains(err.Error(), "logging.level") || !strings.Contains(err.Error(), "invalid log level") {
		t.Fatalf("expected logging.level validation error, got %v", err)
	}

	t.Run("env override", func(t *testing.T) {
		t.Setenv("GORP_LOG_LEVEL", "debug")
		cfg, err := Load(writeTempConfig(t, content))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Logging.Level != "debug" {
			t.Fatalf("env logging.level = %q, want debug", cfg.Logging.Level)
		}
	})
	t.Run("env invalid", func(t *testing.T) {
		t.Setenv("GORP_LOG_LEVEL", "loud")
		_, err := Load(writeTempConfig(t, validYAML))
		if err == nil || !strings.Contains(err.Error(), "GORP_LOG_LEVEL") || !strings.Contains(err.Error(), "invalid log level") {
			t.Fatalf("expected GORP_LOG_LEVEL validation error, got %v", err)
		}
	})
}

func TestHeaderNormalizationCollisionValidation(t *testing.T) {
	base := validYAML
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			"normalized duplicate identity headers",
			strings.Replace(base, "token:\n", "headers:\n  identity:\n    subject: X-Custom-Subject\n    client_id: x_custom_subject\ntoken:\n", 1),
			"duplicated",
		},
		{
			"identity header collides with extra claim under normalization",
			strings.Replace(base, "token:\n", "headers:\n  identity:\n    subject: X-Custom-Subject\n    extra_claims:\n      X_Custom_Subject: tenant_id\ntoken:\n", 1),
			"collides",
		},
		{
			"normalized duplicate extra claim headers",
			strings.Replace(base, "token:\n", "headers:\n  identity:\n    extra_claims:\n      X-Tenant-Id: tenant_id\n      x_tenant_id: tenant\ntoken:\n", 1),
			"collides",
		},
		{
			"request id header collides with identity header under normalization",
			strings.Replace(
				strings.Replace(base, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  request_id_header: X_Custom_Subject", 1),
				"token:\n", "headers:\n  identity:\n    subject: X-Custom-Subject\ntoken:\n", 1),
			"request_id_header",
		},
		{
			"request id header collides with extra claim under normalization",
			strings.Replace(
				strings.Replace(base, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  request_id_header: X_Custom_Tenant", 1),
				"token:\n", "headers:\n  identity:\n    extra_claims:\n      X-Custom_Tenant: tenant_id\ntoken:\n", 1),
			"request_id_header",
		},
		{
			"reserved request id header normalized",
			strings.Replace(base, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  request_id_header: X_Gorp_Request_Id", 1),
			"reserved",
		},
		{
			"identity header reserved under normalization",
			strings.Replace(base, "token:\n", "headers:\n  identity:\n    subject: Proxy_Authorization\ntoken:\n", 1),
			"reserved",
		},
		{
			"extra claim reserved under normalization",
			strings.Replace(base, "token:\n", "headers:\n  identity:\n    extra_claims:\n      Transfer_Encoding: te\ntoken:\n", 1),
			"reserved",
		},
		{
			"route allowlist reserved under normalization",
			strings.Replace(base, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    header_allowlist: [X_Gorp_Subject]", 1),
			"reserved",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeTempConfig(t, tc.content))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestHeaderUnderscoreNamesWithoutCollisionAllowed(t *testing.T) {
	content := strings.Replace(validYAML, "server:\n  listen: \":8080\"", "server:\n  listen: \":8080\"\n  request_id_header: X_Request_Id", 1)
	content = strings.Replace(content, "token:\n", "headers:\n  identity:\n    subject: X_Subject_Id\n    extra_claims:\n      X_Tenant_Id: tenant_id\ntoken:\n", 1)
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load with unique underscore header names: %v", err)
	}
	if cfg.Server.RequestIDHeader != "X_request_id" || cfg.Headers.Identity.Subject != "X_subject_id" {
		t.Fatalf("underscore header names were not canonicalized as expected: request_id=%q subject=%q", cfg.Server.RequestIDHeader, cfg.Headers.Identity.Subject)
	}
	if _, ok := cfg.Headers.Identity.ExtraClaims["X_tenant_id"]; !ok {
		t.Fatalf("extra claim underscore header missing: %v", cfg.Headers.Identity.ExtraClaims)
	}

	allowlistPath := writeConfigWithAllowlist(t, "allowlist.yaml", "- X_Custom_Header\n")
	cfg, err = Load(allowlistPath)
	if err != nil {
		t.Fatalf("Load allowlist with underscore header name: %v", err)
	}
	if len(cfg.HeaderAllowlist) != 1 || cfg.HeaderAllowlist[0] != "X_custom_header" {
		t.Fatalf("unexpected allowlist: %v", cfg.HeaderAllowlist)
	}
}

func TestRouteAllowedIssuerMustBeConfigured(t *testing.T) {
	content := strings.Replace(validYAML, "  - path: \"/\"\n    upstream: \"http://localhost:9002\"", "  - path: \"/\"\n    upstream: \"http://localhost:9002\"\n    allowed_issuers: [\"http://unknown-issuer\"]", 1)
	_, err := Load(writeTempConfig(t, content))
	if err == nil || !strings.Contains(err.Error(), "not a configured issuer") {
		t.Fatalf("error = %v, want configured issuer error", err)
	}
	content = strings.Replace(validYAML, "    auth: false\n", "    auth: false\n    allowed_issuers: [\"http://localhost:9001\"]\n", 1)
	_, err = Load(writeTempConfig(t, content))
	if err == nil || !strings.Contains(err.Error(), "cannot be set when auth is false") {
		t.Fatalf("error = %v, want auth false error", err)
	}
}
