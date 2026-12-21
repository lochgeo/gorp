package config

import (
	"strings"
	"testing"
)

func TestHeaderAllowlistInline(t *testing.T) {
	content := validYAML + "\nheaders:\n  allowlist:\n    - content-type\n    - Accept\n    - X-Request-Id\n    - x-request-id\n"
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeaderAllowlistConfigured {
		t.Fatal("inline allowlist should be configured")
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
	if got, ok := cfg.EffectiveHeaderAllowlist(); !ok || len(got) != len(want) {
		t.Fatalf("effective allowlist = %v, %v", got, ok)
	}
	// The inline field itself is normalized in place.
	if len(cfg.Headers.Allowlist) != len(want) || cfg.Headers.Allowlist[0] != "Content-Type" {
		t.Fatalf("inline allowlist = %v, want normalized %v", cfg.Headers.Allowlist, want)
	}
}

func TestHeaderAllowlistInlineEmptyList(t *testing.T) {
	content := validYAML + "\nheaders:\n  allowlist: []\n"
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeaderAllowlistConfigured || len(cfg.HeaderAllowlist) != 0 {
		t.Fatalf("empty inline allowlist should be configured with zero entries: %v configured=%v",
			cfg.HeaderAllowlist, cfg.HeaderAllowlistConfigured)
	}
	if _, ok := cfg.EffectiveHeaderAllowlist(); !ok {
		t.Fatal("effective allowlist should report configured for explicit []")
	}
}

func TestHeaderAllowlistFileFieldRemoved(t *testing.T) {
	// Clean cutover: the separate allowlist file field no longer exists and
	// strict decoding rejects it as an unknown field.
	content := validYAML + "\nheaders:\n  allowlist_file: allowlist.yaml\n"
	_, err := Load(writeTempConfig(t, content))
	if err == nil || !strings.Contains(err.Error(), "field allowlist_file not found") {
		t.Fatalf("error = %v, want unknown field allowlist_file rejection", err)
	}
}

func TestHeaderAllowlistAbsentIsNotConfigured(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := cfg.EffectiveHeaderAllowlist(); ok {
		t.Fatal("absent allowlist must not report configured (pass-through mode)")
	}
}

func TestHeaderAllowlistInlineInvalidEntries(t *testing.T) {
	cases := []struct {
		name    string
		entries string
		want    string
	}{
		{"authorization", "[Authorization]", "cannot be allowlisted"},
		{"reserved identity", "[X-Gorp-Subject]", "reserved"},
		{"invalid header name", `["Bad Header"]`, "not a valid HTTP header name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := validYAML + "\nheaders:\n  allowlist: " + tc.entries + "\n"
			_, err := Load(writeTempConfig(t, content))
			if err == nil || !strings.Contains(err.Error(), "headers.allowlist") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want headers.allowlist ... %q", err, tc.want)
			}
		})
	}
}
