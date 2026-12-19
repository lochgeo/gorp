package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lochgeo/gorp/internal/config"
)

// signCompactES256 signs header/payload with the test ES256 key, with full
// control over the protected header so malformed crit/b64 combinations can be
// exercised independently of what a signer library is willing to emit.
func signCompactES256(t *testing.T, k *testKey, header map[string]any, payload []byte, unencoded bool) string {
	t.Helper()
	header["alg"] = "ES256"
	header["kid"] = k.kid
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	if unencoded {
		encodedPayload = string(payload)
	}
	input := encodedHeader + "." + encodedPayload
	sum := sha256.Sum256([]byte(input))
	priv, ok := k.signerKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("ES256 test key has type %T", k.signerKey)
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// nonCanonicalTail rewrites the final character of a raw base64url segment so
// its decoded bytes are unchanged but its unused trailing bits are non-zero.
// The second result is false when the segment length leaves no trailing bits.
func nonCanonicalTail(segment string) (string, bool) {
	trailing := 0
	switch len(segment) % 4 {
	case 2:
		trailing = 4
	case 3:
		trailing = 2
	default:
		return segment, false
	}
	idx := strings.IndexByte(b64urlAlphabet, segment[len(segment)-1])
	if idx < 0 {
		return segment, false
	}
	mask := (1 << trailing) - 1
	if idx&mask != 0 {
		return segment, false
	}
	return segment[:len(segment)-1] + string(b64urlAlphabet[idx|1]), true
}

func TestVerifyUsesReceivedSegments(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	payload, err := json.Marshal(baseClaims(h.issuer()))
	if err != nil {
		t.Fatal(err)
	}
	token := signCompactES256(t, h.keys["ES256"], map[string]any{"typ": "JWT"}, payload, false)
	ctx := context.Background()

	// The canonical token still verifies.
	if _, err := h.verifier.Verify(ctx, token); err != nil {
		t.Fatalf("canonical token rejected: %v", err)
	}

	segments := strings.Split(token, ".")
	checked := 0
	for i, name := range []string{"header", "payload", "signature"} {
		mutated, ok := nonCanonicalTail(segments[i])
		if !ok {
			continue
		}
		checked++
		// The mutation must preserve the decoded bytes: only the signing
		// input (the received ASCII) differs.
		before, _ := base64.RawURLEncoding.DecodeString(segments[i])
		after, _ := base64.RawURLEncoding.DecodeString(mutated)
		if string(before) != string(after) {
			t.Fatalf("nonCanonicalTail changed decoded %s bytes", name)
		}
		mutatedSegments := append([]string(nil), segments...)
		mutatedSegments[i] = mutated
		_, err := h.verifier.Verify(ctx, strings.Join(mutatedSegments, "."))
		if err == nil {
			t.Fatalf("non-canonical %s segment was accepted", name)
		}
		authErr, ok := err.(*AuthError)
		if !ok || authErr.Reason != ReasonInvalidToken {
			t.Fatalf("non-canonical %s: got %v, want invalid token", name, err)
		}
	}
	if checked == 0 {
		t.Fatal("no segment had trailing bits to mutate")
	}
}

func TestRFC7797UnencodedPayload(t *testing.T) {
	// A compact unencoded payload cannot contain '.', so use a dot-free issuer
	// while keeping the JWKS endpoint on the httptest server.
	h := newTestHarness(t, func(cfg *config.Config) {
		cfg.Issuers[0].Issuer = "http://localhost:1"
	}, nil)
	claims, err := json.Marshal(baseClaims(h.issuer()))
	if err != nil {
		t.Fatal(err)
	}
	// Protected header exactly as specified by RFC 7797 §4.2: b64=false
	// marked critical, with the raw JSON as the payload segment.
	token := signCompactES256(t, h.keys["ES256"], map[string]any{
		"typ": "JWT", "b64": false, "crit": []string{"b64"},
	}, claims, true)
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !strings.HasPrefix(parts[1], "{") {
		t.Fatalf("expected raw JSON payload segment, got %q", token)
	}

	id, err := h.verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("RFC 7797 token rejected: %v", err)
	}
	if id.Subject != "lochan" || id.Issuer != h.issuer() {
		t.Fatalf("identity = %+v", id)
	}

	// A modified raw payload invalidates the signature.
	parts[1] = strings.Replace(parts[1], "lochan", "attacker", 1)
	if _, err := h.verifier.Verify(context.Background(), strings.Join(parts, ".")); err == nil {
		t.Fatal("tampered unencoded payload was accepted")
	}
}

func TestJWSCriticalHeaderValidation(t *testing.T) {
	// Unencoded payloads cannot contain '.', so use a dot-free issuer.
	h := newTestHarness(t, func(cfg *config.Config) {
		cfg.Issuers[0].Issuer = "http://localhost:1"
	}, nil)
	ctx := context.Background()
	claims, err := json.Marshal(baseClaims(h.issuer()))
	if err != nil {
		t.Fatal(err)
	}
	k := h.keys["ES256"]

	tests := []struct {
		name   string
		header map[string]any
		// unencoded controls whether the payload segment is raw JSON.
		unencoded bool
		wantOK    bool
	}{
		{name: "valid b64=false", header: map[string]any{"b64": false, "crit": []string{"b64"}}, unencoded: true, wantOK: true},
		{name: "empty crit", header: map[string]any{"crit": []string{}}, unencoded: false},
		{name: "duplicate crit", header: map[string]any{"b64": false, "crit": []string{"b64", "b64"}}, unencoded: true},
		{name: "registered crit name", header: map[string]any{"crit": []string{"alg"}}, unencoded: false},
		{name: "crit names itself", header: map[string]any{"crit": []string{"crit"}}, unencoded: false},
		{name: "unknown critical", header: map[string]any{"crit": []string{"exp"}}, unencoded: false},
		{name: "b64 true in crit", header: map[string]any{"b64": true, "crit": []string{"b64"}}, unencoded: false},
		{name: "b64 listed but absent", header: map[string]any{"crit": []string{"b64"}}, unencoded: true},
		{name: "b64 false without crit", header: map[string]any{"b64": false}, unencoded: true},
		{name: "b64 not boolean", header: map[string]any{"b64": "false"}, unencoded: true},
		{name: "crit not array", header: map[string]any{"crit": "b64"}, unencoded: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			token := signCompactES256(t, k, tc.header, claims, tc.unencoded)
			_, err := h.verifier.Verify(ctx, token)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("token rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("malformed crit/b64 token was accepted")
			}
			if authErr, ok := err.(*AuthError); !ok || authErr.Reason != ReasonInvalidToken {
				t.Fatalf("got %v, want invalid token", err)
			}
		})
	}
}
