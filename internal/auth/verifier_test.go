package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

func newHarnessWithJWKS(t *testing.T, jwks []jose.JSONWebKey, allowed []string) (*Verifier, *jwksServer) {
	t.Helper()
	return newHarnessWithJWKSAndOptions(t, jwks, allowed, DefaultJWKSOptions())
}

func newHarnessWithJWKSAndOptions(t *testing.T, jwks []jose.JSONWebKey, allowed []string, opts JWKSOptions) (*Verifier, *jwksServer) {
	t.Helper()
	server := newJWKSServer(jwks)
	t.Cleanup(server.Close)
	cfg := &config.Config{
		Server:  config.ServerConfig{Listen: ":8080"},
		Metrics: config.MetricsConfig{Listen: ":9090"},
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			MinRSABits:   opts.MinRSABits,
			Algorithms:   append([]string(nil), allowed...),
		},
		Issuers: []config.IssuerConfig{{
			Issuer:     server.URL(),
			JWKSURL:    server.URL() + "/.well-known/jwks.json",
			Audiences:  []string{"resource-api"},
			Algorithms: append([]string(nil), allowed...),
		}},
		Routes: []config.RouteConfig{{Path: "/", Upstream: "http://127.0.0.1:9002"}},
	}
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{
		Issuer:  server.URL(),
		JWKSURL: server.URL() + "/.well-known/jwks.json",
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, opts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	errs := mgr.Start(ctx)
	cancel()
	if len(errs) != 0 {
		t.Fatalf("initial JWKS fetch failed: %v", errs)
	}
	return NewVerifier(cfg, mgr, time.Now, m), server
}

func TestVerifyValidTokensAllAlgorithms(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	for _, alg := range algset.Supported {
		t.Run(alg, func(t *testing.T) {
			k := h.keys[alg]
			claims := baseClaims(h.issuer())
			token := signToken(t, k, claims)
			id, err := h.verifier.Verify(context.Background(), token)
			if err != nil {
				t.Fatalf("Verify(%s): %v", alg, err)
			}
			if id.Subject != "lochan" || id.Issuer != h.issuer() || id.ClientID != "test-client" {
				t.Fatalf("unexpected identity: %+v", id)
			}
			if len(id.Audiences) != 1 || id.Audiences[0] != "resource-api" {
				t.Fatalf("audiences = %v", id.Audiences)
			}
			if len(id.Scopes) != 2 || id.Scopes[0] != "read" || id.Scopes[1] != "write" {
				t.Fatalf("scopes = %v", id.Scopes)
			}
			if id.Algorithm != alg || id.KeyID != k.kid {
				t.Fatalf("algorithm/key = %s/%s, want %s/%s", id.Algorithm, id.KeyID, alg, k.kid)
			}
			wantExp := time.Unix(claims["exp"].(int64), 0).UTC()
			if !id.TokenExpiry.Equal(wantExp) {
				t.Fatalf("expiry = %v, want %v", id.TokenExpiry, wantExp)
			}
		})
	}
}

func TestPerIssuerAlgorithmPolicy(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config) {
		cfg.Issuers[0].Algorithms = []string{"PS256"}
	}, nil)
	if _, err := h.verifier.Verify(context.Background(), signToken(t, h.keys["PS256"], baseClaims(h.issuer()))); err != nil {
		t.Fatalf("PS256 should be allowed: %v", err)
	}
	_, err := h.verifier.Verify(context.Background(), signToken(t, h.keys["ES256"], baseClaims(h.issuer())))
	requireAuthError(t, err, ReasonUnsupportedAlg)

	// Even if an issuer lists ES256, the global allowlist remains an upper bound.
	globalOnly := newTestHarness(t, func(cfg *config.Config) {
		cfg.Token.Algorithms = []string{"PS256"}
		cfg.Issuers[0].Algorithms = []string{"PS256", "ES256"}
	}, nil)
	_, err = globalOnly.verifier.Verify(context.Background(), signToken(t, globalOnly.keys["ES256"], baseClaims(globalOnly.issuer())))
	requireAuthError(t, err, ReasonUnsupportedAlg)
}

func TestClaimsValidationNegative(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	k := h.keys["PS256"]
	now := time.Now().UTC()
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-5 * time.Minute).Unix() }, ReasonExpired},
		{"not yet valid", func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() }, ReasonNotYetValid},
		{"iat in future", func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() }, ReasonNotYetValid},
		{"wrong audience", func(c map[string]any) { c["aud"] = "other-api" }, ReasonWrongAudience},
		{"wrong audience array", func(c map[string]any) { c["aud"] = []string{"a", "b"} }, ReasonWrongAudience},
		{"missing subject", func(c map[string]any) { delete(c, "sub") }, ReasonInvalidClaims},
		{"blank subject", func(c map[string]any) { c["sub"] = "   " }, ReasonInvalidClaims},
		{"subject with control chars", func(c map[string]any) { c["sub"] = "evil\r\nX-Evil: 1" }, ReasonInvalidClaims},
		{"missing expiry", func(c map[string]any) { delete(c, "exp") }, ReasonInvalidClaims},
		{"expiry wrong type", func(c map[string]any) { c["exp"] = "tomorrow" }, ReasonInvalidClaims},
		{"missing audience", func(c map[string]any) { delete(c, "aud") }, ReasonInvalidClaims},
		{"empty audience array", func(c map[string]any) { c["aud"] = []string{} }, ReasonInvalidClaims},
		{"scope wrong type", func(c map[string]any) { c["scope"] = 42 }, ReasonInvalidClaims},
		{"scope with control chars", func(c map[string]any) { c["scope"] = "read\nwrite" }, ReasonInvalidClaims},
		{"client id with control chars", func(c map[string]any) { c["client_id"] = "client\r\nX-Evil: 1" }, ReasonInvalidClaims},
		{"unknown issuer", func(c map[string]any) { c["iss"] = "https://wrong-issuer.invalid" }, ReasonUnknownIssuer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseClaims(h.issuer())
			tc.mutate(claims)
			_, err := h.verifier.Verify(context.Background(), signToken(t, k, claims))
			requireAuthError(t, err, tc.want)
		})
	}
}

func TestClaimsValidVariants(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	k := h.keys["PS256"]

	t.Run("audience array and scope string", func(t *testing.T) {
		claims := baseClaims(h.issuer())
		claims["aud"] = []string{"other", "resource-api"}
		claims["scope"] = "read write admin"
		delete(claims, "client_id")
		claims["azp"] = "azp-client"
		id, err := h.verifier.Verify(context.Background(), signToken(t, k, claims))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if len(id.Audiences) != 2 || id.Audiences[1] != "resource-api" {
			t.Fatalf("audiences = %v", id.Audiences)
		}
		if len(id.Scopes) != 3 || id.Scopes[2] != "admin" {
			t.Fatalf("scopes = %v", id.Scopes)
		}
		if id.ClientID != "azp-client" {
			t.Fatalf("client id = %q", id.ClientID)
		}
	})

	t.Run("clock skew accepted", func(t *testing.T) {
		claims := baseClaims(h.issuer())
		claims["exp"] = time.Now().Add(-10 * time.Second).Unix()
		if _, err := h.verifier.Verify(context.Background(), signToken(t, k, claims)); err != nil {
			t.Fatalf("token within 30s skew should be valid: %v", err)
		}
	})

	t.Run("clock skew exceeded", func(t *testing.T) {
		strict := newTestHarness(t, func(cfg *config.Config) {
			cfg.Token.ClockSkew = config.Duration{Duration: 5 * time.Second}
		}, nil)
		claims := baseClaims(strict.issuer())
		claims["exp"] = time.Now().Add(-10 * time.Second).Unix()
		_, err := strict.verifier.Verify(context.Background(), signToken(t, strict.keys["PS256"], claims))
		requireAuthError(t, err, ReasonExpired)
	})
}

func TestMaxLifetime(t *testing.T) {
	const cap = 10 * time.Minute
	h := newTestHarness(t, func(cfg *config.Config) {
		cfg.Token.MaxLifetime = config.Duration{Duration: cap}
	}, nil)
	k := h.keys["PS256"]
	now := time.Now().UTC()
	claimsWith := func(iat, exp time.Time, includeIat bool) map[string]any {
		c := baseClaims(h.issuer())
		c["nbf"] = now.Add(-time.Minute).Unix()
		c["exp"] = exp.Unix()
		if includeIat {
			c["iat"] = iat.Unix()
		} else {
			delete(c, "iat")
		}
		return c
	}

	// Exactly at the cap passes.
	if _, err := h.verifier.Verify(context.Background(), signToken(t, k, claimsWith(now, now.Add(cap), true))); err != nil {
		t.Fatalf("exact cap should pass: %v", err)
	}
	// Clock skew tolerance at the boundary passes.
	if _, err := h.verifier.Verify(context.Background(), signToken(t, k, claimsWith(now, now.Add(cap+30*time.Second), true))); err != nil {
		t.Fatalf("cap + clock_skew should pass: %v", err)
	}
	// Beyond the cap + clock skew is rejected with the distinct reason.
	_, err := h.verifier.Verify(context.Background(), signToken(t, k, claimsWith(now, now.Add(cap+time.Minute), true)))
	requireAuthError(t, err, ReasonTokenTooLongLived)

	// Missing iat is rejected when the cap is enabled.
	_, err = h.verifier.Verify(context.Background(), signToken(t, k, claimsWith(now, now.Add(5*time.Minute), false)))
	requireAuthError(t, err, ReasonInvalidClaims)

	// Distinct reason is recorded in auth failure metrics.
	rec := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	want := `gorp_auth_failures_total{alg="PS256",issuer="` + h.issuer() + `",reason="token_too_long_lived"} 1`
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("missing metric %q\n%s", want, rec.Body.String())
	}

	// Disabled (0) keeps prior behavior: iat optional and long lifetimes accepted.
	disabled := newTestHarness(t, nil, nil)
	disabledClaims := baseClaims(disabled.issuer())
	disabledClaims["nbf"] = now.Add(-time.Minute).Unix()
	disabledClaims["exp"] = now.Add(2 * time.Hour).Unix()
	delete(disabledClaims, "iat")
	if _, err := disabled.verifier.Verify(context.Background(), signToken(t, disabled.keys["PS256"], disabledClaims)); err != nil {
		t.Fatalf("disabled max_lifetime should allow missing iat/long-lived token: %v", err)
	}
}

func TestExtraClaimHeaders(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config) {
		cfg.Headers.Identity.ExtraClaims = map[string]string{
			"X-Gorp-Tenant":  "tenant_id",
			"X-Gorp-Roles":   "roles",
			"X-Gorp-Missing": "missing_claim",
		}
	}, nil)
	k := h.keys["PS256"]

	claims := baseClaims(h.issuer())
	claims["tenant_id"] = "acme"
	claims["roles"] = []string{"admin", "ops"}
	id, err := h.verifier.Verify(context.Background(), signToken(t, k, claims))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.ExtraHeaders["X-Gorp-Tenant"] != "acme" || id.ExtraHeaders["X-Gorp-Roles"] != "admin ops" {
		t.Fatalf("unexpected extra headers: %v", id.ExtraHeaders)
	}
	if _, ok := id.ExtraHeaders["X-Gorp-Missing"]; ok {
		t.Fatalf("missing claim should be omitted: %v", id.ExtraHeaders)
	}

	claims["tenant_id"] = 123
	id, err = h.verifier.Verify(context.Background(), signToken(t, k, claims))
	if err != nil || id.ExtraHeaders["X-Gorp-Tenant"] != "123" {
		t.Fatalf("numeric extra claim: id=%+v err=%v", id, err)
	}

	claims["tenant_id"] = map[string]any{"nested": true}
	_, err = h.verifier.Verify(context.Background(), signToken(t, k, claims))
	requireAuthError(t, err, ReasonInvalidClaims)

	claims["tenant_id"] = "bad\r\nX-Evil: 1"
	_, err = h.verifier.Verify(context.Background(), signToken(t, k, claims))
	requireAuthError(t, err, ReasonInvalidClaims)
}

func TestTokenStructureAndSignatureFailures(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	k := h.keys["PS256"]
	valid := signToken(t, k, baseClaims(h.issuer()))

	t.Run("tampered signature", func(t *testing.T) {
		_, err := h.verifier.Verify(context.Background(), tamperSignature(t, valid))
		requireAuthError(t, err, ReasonBadSignature)
	})
	t.Run("tampered signature all algorithms", func(t *testing.T) {
		for _, alg := range algset.Supported {
			token := tamperSignature(t, signToken(t, h.keys[alg], baseClaims(h.issuer())))
			_, err := h.verifier.Verify(context.Background(), token)
			requireAuthError(t, err, ReasonBadSignature)
		}
	})
	t.Run("tampered payload", func(t *testing.T) {
		_, err := h.verifier.Verify(context.Background(), tamperPayload(t, valid))
		requireAuthError(t, err, ReasonBadSignature)
	})
	t.Run("unknown kid", func(t *testing.T) {
		token := signTokenWithKid(t, k, "unknown-kid", baseClaims(h.issuer()))
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonUnknownKid)
	})
	t.Run("missing kid", func(t *testing.T) {
		token := signTokenWithoutKid(t, k, baseClaims(h.issuer()))
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonInvalidToken)
	})
	t.Run("token too large", func(t *testing.T) {
		_, err := h.verifier.Verify(context.Background(), strings.Repeat("a", 12289))
		requireAuthError(t, err, ReasonTokenTooLarge)
	})
	t.Run("malformed tokens", func(t *testing.T) {
		for _, token := range []string{"a", "a.b", "a.b.c", "!!!.@@@.###", "eyJhbGciOiJQUzI1NiJ9.@@@.c2ln"} {
			_, err := h.verifier.Verify(context.Background(), token)
			requireAuthError(t, err, ReasonInvalidToken)
		}
	})
	t.Run("missing issuer claim", func(t *testing.T) {
		claims := baseClaims(h.issuer())
		delete(claims, "iss")
		_, err := h.verifier.Verify(context.Background(), signToken(t, k, claims))
		requireAuthError(t, err, ReasonInvalidToken)
	})
	t.Run("alg none rejected", func(t *testing.T) {
		token := rawToken(t, map[string]any{"alg": "none", "kid": k.kid}, baseClaims(h.issuer()))
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonUnsupportedAlg)
	})
	t.Run("hmac alg rejected", func(t *testing.T) {
		token := rawToken(t, map[string]any{"alg": "HS256", "kid": k.kid}, baseClaims(h.issuer()))
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonUnsupportedAlg)
	})
	t.Run("unknown supported-family alg rejected", func(t *testing.T) {
		token := rawToken(t, map[string]any{"alg": "PS512", "kid": k.kid}, baseClaims(h.issuer()))
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonUnsupportedAlg)
	})
	t.Run("token empty", func(t *testing.T) {
		_, err := h.verifier.Verify(context.Background(), "")
		requireAuthError(t, err, ReasonInvalidToken)
	})
}

func TestAuthFailureMetricBoundsUnknownAlg(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	randomAlgs := []string{"EVIL-ALG-1", "EVIL-ALG-2", "RANDOM", "HS256", "none", "PS512"}
	for _, alg := range randomAlgs {
		token := rawToken(t, map[string]any{"alg": alg, "kid": h.keys["PS256"].kid}, baseClaims(h.issuer()))
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonUnsupportedAlg)
	}
	// Malformed payload path also uses the raw pre-policy header alg.
	headerBytes, err := json.Marshal(map[string]any{"alg": "EVIL-MALFORMED", "kid": "x"})
	if err != nil {
		t.Fatal(err)
	}
	malformed := base64.RawURLEncoding.EncodeToString(headerBytes) + ".@@@.c2ln"
	_, err = h.verifier.Verify(context.Background(), malformed)
	requireAuthError(t, err, ReasonInvalidToken)

	rec := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	wantUnsupported := `gorp_auth_failures_total{alg="unknown",issuer="` + h.issuer() + `",reason="unsupported_alg"} ` + strconv.Itoa(len(randomAlgs))
	if !strings.Contains(body, wantUnsupported) {
		t.Fatalf("missing bounded unknown-alg metric %q\n%s", wantUnsupported, body)
	}
	wantMalformed := `gorp_auth_failures_total{alg="unknown",issuer="",reason="invalid_token"} 1`
	if !strings.Contains(body, wantMalformed) {
		t.Fatalf("missing bounded malformed-payload metric %q\n%s", wantMalformed, body)
	}
	for _, alg := range append(append([]string{}, randomAlgs...), "EVIL-MALFORMED") {
		if strings.Contains(body, `alg="`+alg+`"`) {
			t.Fatalf("metrics output contains unbounded attacker alg label %q:\n%s", alg, body)
		}
	}
}

func rawToken(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb) + ".c2ln"
}

func TestKeyValidation(t *testing.T) {
	t.Run("weak RSA key rejected", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		kid := "weak-rsa"
		jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: "PS256", Use: "sig"}
		verifier, _ := newHarnessWithJWKS(t, []jose.JSONWebKey{jwk}, []string{"PS256"})
		key := &testKey{alg: "PS256", kid: kid, joseAlg: jose.PS256, signerKey: priv}
		token := signToken(t, key, baseClaims(verifierIssuer(verifier)))
		_, err = verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonWeakKey)
	})

	t.Run("2048-bit RSA key floor", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		for _, alg := range []string{"PS256", "PS384", "RS256"} {
			joseAlg, ok := algset.ToJOSE(alg)
			if !ok {
				t.Fatalf("unsupported test algorithm %s", alg)
			}
			kid := "rsa2048-" + strings.ToLower(alg)
			jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: alg, Use: "sig"}
			key := &testKey{alg: alg, kid: kid, joseAlg: joseAlg, signerKey: priv, publicKey: &priv.PublicKey}

			t.Run(alg+"/accepted at default 2048 floor", func(t *testing.T) {
				verifier, server := newHarnessWithJWKS(t, []jose.JSONWebKey{jwk}, []string{alg})
				token := signToken(t, key, baseClaims(server.URL()))
				id, err := verifier.Verify(context.Background(), token)
				if err != nil {
					t.Fatalf("Verify(%s) at default floor: %v", alg, err)
				}
				if id.Algorithm != alg || id.Subject != "lochan" {
					t.Fatalf("unexpected identity: %+v", id)
				}
			})

			t.Run(alg+"/rejected when min_rsa_bits is 3072", func(t *testing.T) {
				opts := DefaultJWKSOptions()
				opts.MinRSABits = 3072
				verifier, server := newHarnessWithJWKSAndOptions(t, []jose.JSONWebKey{jwk}, []string{alg}, opts)
				token := signToken(t, key, baseClaims(server.URL()))
				_, err := verifier.Verify(context.Background(), token)
				requireAuthError(t, err, ReasonWeakKey)
			})

			t.Run(alg+"/accepted when min_rsa_bits is 2048", func(t *testing.T) {
				opts := DefaultJWKSOptions()
				opts.MinRSABits = 2048
				verifier, server := newHarnessWithJWKSAndOptions(t, []jose.JSONWebKey{jwk}, []string{alg}, opts)
				token := signToken(t, key, baseClaims(server.URL()))
				id, err := verifier.Verify(context.Background(), token)
				if err != nil {
					t.Fatalf("Verify(%s) with min_rsa_bits=2048: %v", alg, err)
				}
				if id.Algorithm != alg || id.Subject != "lochan" {
					t.Fatalf("unexpected identity: %+v", id)
				}
			})
		}
	})

	t.Run("key algorithm mismatch rejected", func(t *testing.T) {
		keys := allTestKeys(t)
		k := keys["PS256"]
		jwk := k.jwk
		jwk.Algorithm = "PS384"
		verifier, server := newHarnessWithJWKS(t, []jose.JSONWebKey{jwk}, []string{"PS256"})
		token := signToken(t, k, baseClaims(server.URL()))
		_, err := verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonKeyAlgorithmMismatch)
	})

	t.Run("key use mismatch rejected", func(t *testing.T) {
		keys := allTestKeys(t)
		k := keys["PS256"]
		jwk := k.jwk
		jwk.Use = "enc"
		verifier, server := newHarnessWithJWKS(t, []jose.JSONWebKey{jwk}, []string{"PS256"})
		token := signToken(t, k, baseClaims(server.URL()))
		_, err := verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonInvalidToken)
	})
}

// manualES256Token builds a compact JWS by hand (bypassing go-jose's
// signer) so tests can emit headers a JOSE signer would not produce
// (crit/b64 variants). When signingInput is non-empty it is signed
// instead of the canonical header.payload input; the returned token
// still uses the canonical segments.
func manualES256Token(t *testing.T, h *testHarness, header map[string]any, claims map[string]any, signingInput string) string {
	t.Helper()
	k := h.keys["ES256"]
	priv, ok := k.signerKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("ES256 signer key type %T, want *ecdsa.PrivateKey", k.signerKey)
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	headSeg, payloadSeg := enc(headerBytes), enc(payloadBytes)
	input := headSeg + "." + payloadSeg
	if signingInput != "" {
		input = signingInput
	}
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + enc(sig)
}

func TestVerifyRejectsCritAndB64Headers(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	k := h.keys["ES256"]
	claims := baseClaims(h.issuer())

	t.Run("unsupported crit extension", func(t *testing.T) {
		header := map[string]any{
			"alg": "ES256", "kid": k.kid, "typ": "JWT",
			"crit": []string{"exp"}, "exp": 123,
		}
		token := manualES256Token(t, h, header, claims, "")
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonInvalidToken)
	})

	t.Run("crit b64 false signed over segment text", func(t *testing.T) {
		// An RFC 7797-style signer signs headerB64 + "." + payloadSegment
		// (treating the segment text as the unencoded payload). Gorp does
		// not support crit/b64 and must fail closed.
		header := map[string]any{
			"alg": "ES256", "kid": k.kid, "typ": "JWT",
			"crit": []string{"b64"}, "b64": false,
		}
		headerBytes, _ := json.Marshal(header)
		payloadBytes, _ := json.Marshal(claims)
		enc := base64.RawURLEncoding.EncodeToString
		signingInput := enc(headerBytes) + "." + enc(payloadBytes)
		token := manualES256Token(t, h, header, claims, signingInput)
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonInvalidToken)
	})

	t.Run("explicit b64 true", func(t *testing.T) {
		header := map[string]any{
			"alg": "ES256", "kid": k.kid, "typ": "JWT", "b64": true,
		}
		token := manualES256Token(t, h, header, claims, "")
		_, err := h.verifier.Verify(context.Background(), token)
		requireAuthError(t, err, ReasonInvalidToken)
	})
}

func TestVerifyRejectsNonCanonicalSegmentEncoding(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	token := signToken(t, h.keys["ES256"], baseClaims(h.issuer()))
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	mutate := func(seg string) (string, bool) {
		if len(seg)%4 == 0 {
			return "", false
		}
		last := seg[len(seg)-1]
		idx := strings.IndexByte(alphabet, last)
		if idx < 0 {
			return "", false
		}
		mutated := seg[:len(seg)-1] + string(alphabet[idx^1])
		orig, err1 := base64.RawURLEncoding.DecodeString(seg)
		mut, err2 := base64.RawURLEncoding.DecodeString(mutated)
		if err1 != nil || err2 != nil || string(orig) != string(mut) {
			return "", false
		}
		return mutated, true
	}
	for segIdx := range 2 { // try header, then payload segment
		if mutated, ok := mutate(parts[segIdx]); ok {
			parts[segIdx] = mutated
			_, err := h.verifier.Verify(context.Background(), strings.Join(parts, "."))
			requireAuthError(t, err, ReasonInvalidToken)
			return
		}
	}
	t.Fatal("neither header nor payload segment allowed trailing-bits mutation")
}

func TestVerifyRejectsNonCanonicalSignatureSegment(t *testing.T) {
	h := newTestHarness(t, nil, nil)
	token := signToken(t, h.keys["ES256"], baseClaims(h.issuer()))
	if _, err := h.verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	sig := parts[2]
	// ES256 signatures are 64 bytes -> 86 raw-base64url chars (%4==2), so
	// the final character carries 4 unused trailing bits.
	if len(sig)%4 != 2 {
		t.Fatalf("signature segment length %d, want %%4==2 for trailing-bits mutation", len(sig))
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	idx := strings.IndexByte(alphabet, sig[len(sig)-1])
	if idx < 0 {
		t.Fatal("last signature character not in base64url alphabet")
	}
	mutatedSig := sig[:len(sig)-1] + string(alphabet[idx^1])
	orig, err1 := base64.RawURLEncoding.DecodeString(sig)
	mut, err2 := base64.RawURLEncoding.DecodeString(mutatedSig)
	if err1 != nil || err2 != nil || string(orig) != string(mut) {
		t.Fatal("trailing-bits mutation did not decode to identical signature bytes")
	}
	cases := map[string]string{
		"trailing bits flip": parts[0] + "." + parts[1] + "." + mutatedSig,
		"embedded newline":   parts[0] + "." + parts[1] + "." + sig[:4] + "\n" + sig[4:],
	}
	for name, mutated := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := h.verifier.Verify(context.Background(), mutated)
			requireAuthError(t, err, ReasonInvalidToken)
		})
	}
}

func TestCanonicalBase64URLSegment(t *testing.T) {
	cases := []struct {
		seg  string
		want bool
	}{
		{"", true},
		{"QQ", true},      // "A", len%4==2, trailing bits zero
		{"QUE", true},     // "AA", len%4==3, trailing bits zero
		{"QUFB", true},    // "AAA", len%4==0
		{"QR", false},     // len%4==2, non-zero trailing bits
		{"QUF", false},    // len%4==3, non-zero trailing bits
		{"QUFBQQ", true},  // len%4==2 canonical
		{"QUFBQR", false}, // len%4==2 non-canonical
		{"QU\nFB", false}, // newline tolerated by the decoder, rejected here
		{"QUFB=", false},  // padding is not raw base64url
		{"QUFB+", false},  // standard-alphabet char
	}
	for _, tc := range cases {
		if got := canonicalBase64URLSegment(tc.seg); got != tc.want {
			t.Errorf("canonicalBase64URLSegment(%q) = %v, want %v", tc.seg, got, tc.want)
		}
	}
}

// verifierIssuer extracts the configured issuer from a verifier's JWKS manager.
func verifierIssuer(v *Verifier) string {
	if v.jwks != nil && len(v.jwks.order) > 0 {
		return v.jwks.order[0]
	}
	return ""
}
