package proxy

import (
	"net/http"
	"net/textproto"
	"testing"
)

func FuzzExtractToken(f *testing.F) {
	for _, seed := range []string{"", "Bearer abc", "Basic abc", "Bearer", "bearer a b", "Bearer a b", "\x00"} {
		f.Add(seed, false)
	}
	f.Add("a.b.c", true)

	f.Fuzz(func(t *testing.T, value string, useCustomHeader bool) {
		const customHeader = "X-Access-Token"
		name := "Authorization"
		if useCustomHeader {
			name = customHeader
		}

		token, err := extractToken(http.Header{name: {value}}, customHeader)
		if err == nil {
			if token == "" {
				t.Fatal("nil error with empty token")
			}
			return
		}

		if err.Status != http.StatusUnauthorized || err.Reason == "" {
			t.Fatalf("unexpected error: %+v", err)
		}
	})
}

func FuzzPruneHeadersAndSanitize(f *testing.F) {
	f.Add("X-Request-Id", "abc", "X-Drop")
	f.Add("Authorization", "Bearer x", "Connection")
	f.Add("Bad Header", "val\r\nX-Evil: 1", "")
	f.Fuzz(func(t *testing.T, name, value, other string) {
		hdr := http.Header{}
		if name != "" {
			hdr[name] = []string{value}
		}
		if other != "" {
			hdr[other] = []string{"x"}
		}
		allowed := map[string]struct{}{}
		if name != "" {
			allowed[textproto.CanonicalMIMEHeaderKey(name)] = struct{}{}
		}
		pruneHeaders(hdr, allowed)
		for k := range hdr {
			if _, ok := allowed[textproto.CanonicalMIMEHeaderKey(k)]; !ok {
				t.Fatalf("header %q was not pruned", k)
			}
		}
		clean := sanitizeHeaderValue(value)
		if hasControlChars(clean) {
			t.Fatalf("sanitizeHeaderValue left control chars: %q", clean)
		}
	})
}
