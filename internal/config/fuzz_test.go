package config

import (
	"strings"
	"testing"
)

func FuzzNormalizeAllowlist(f *testing.F) {
	for _, seed := range []string{"Content-Type", "X-Request-Id", "Authorization", "X-Gorp-Subject", "Bad Header", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		out, err := normalizeAllowlist([]string{name})
		if err != nil {
			return
		}
		if len(out) != 1 || !validHeaderFieldName(out[0]) {
			t.Fatalf("unexpected normalized allowlist: %#v", out)
		}
		lower := strings.ToLower(out[0])
		if strings.HasPrefix(lower, "x-gorp-") {
			t.Fatalf("reserved header accepted: %q", out[0])
		}
		if _, reserved := nonAllowlistableHeaders[lower]; reserved {
			t.Fatalf("non-allowlistable header accepted: %q", out[0])
		}
	})
}
