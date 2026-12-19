package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

type testKey struct {
	alg       string
	kid       string
	joseAlg   jose.SignatureAlgorithm
	signerKey any
	publicKey any
	jwk       jose.JSONWebKey
}

var (
	testKeysOnce sync.Once
	cachedKeys   map[string]*testKey
	cachedKeysEr error
)

func allTestKeys(t testing.TB) map[string]*testKey {
	t.Helper()
	testKeysOnce.Do(func() {
		cachedKeys, cachedKeysEr = generateTestKeys()
	})
	if cachedKeysEr != nil {
		t.Fatalf("generate test keys: %v", cachedKeysEr)
	}
	return cachedKeys
}

func generateTestKeys() (map[string]*testKey, error) {
	keys := make(map[string]*testKey, len(algset.Supported))
	add := func(alg string, priv any, pub any) error {
		joseAlg, ok := algset.ToJOSE(alg)
		if !ok {
			return fmt.Errorf("unsupported algorithm %s", alg)
		}
		kid := alg + "-test"
		jwk := jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: alg, Use: "sig"}
		if !jwk.Valid() {
			return fmt.Errorf("generated invalid JWK for %s", alg)
		}
		keys[alg] = &testKey{
			alg:       alg,
			kid:       kid,
			joseAlg:   joseAlg,
			signerKey: priv,
			publicKey: pub,
			jwk:       jwk,
		}
		return nil
	}
	for _, alg := range []string{"PS256", "PS384", "RS256"} {
		priv, err := rsa.GenerateKey(rand.Reader, config.DefaultMinRSABits)
		if err != nil {
			return nil, err
		}
		if err := add(alg, priv, &priv.PublicKey); err != nil {
			return nil, err
		}
	}
	for _, item := range []struct {
		alg   string
		curve elliptic.Curve
	}{
		{"ES256", elliptic.P256()},
		{"ES384", elliptic.P384()},
	} {
		priv, err := ecdsa.GenerateKey(item.curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := add(item.alg, priv, &priv.PublicKey); err != nil {
			return nil, err
		}
	}
	for _, item := range []struct {
		alg    string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	} {
		priv, err := mldsa.GenerateKey(item.params)
		if err != nil {
			return nil, err
		}
		if err := add(item.alg, priv, priv.PublicKey()); err != nil {
			return nil, err
		}
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := add("EdDSA", edPriv, edPub); err != nil {
		return nil, err
	}
	return keys, nil
}

type jwksServer struct {
	mu   sync.Mutex
	keys []jose.JSONWebKey
	hits atomic.Int32
	srv  *httptest.Server
}

func newJWKSServer(keys []jose.JSONWebKey) *jwksServer {
	j := &jwksServer{keys: append([]jose.JSONWebKey(nil), keys...)}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		j.hits.Add(1)
		j.mu.Lock()
		set := jose.JSONWebKeySet{Keys: append([]jose.JSONWebKey(nil), j.keys...)}
		j.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	return j
}

func (j *jwksServer) SetKeys(keys []jose.JSONWebKey) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys = append([]jose.JSONWebKey(nil), keys...)
}

func (j *jwksServer) URL() string { return j.srv.URL }
func (j *jwksServer) Close()      { j.srv.Close() }

type testHarness struct {
	keys     map[string]*testKey
	server   *jwksServer
	cfg      *config.Config
	mgr      *JWKSManager
	verifier *Verifier
	metrics  *metrics.Metrics
}

func newTestHarness(t testing.TB, mutate func(*config.Config), opts *JWKSOptions) *testHarness {
	t.Helper()
	keys := allTestKeys(t)
	all := make([]jose.JSONWebKey, 0, len(algset.Supported))
	for _, alg := range algset.Supported {
		all = append(all, keys[alg].jwk)
	}
	server := newJWKSServer(all)
	t.Cleanup(server.Close)

	cfg := &config.Config{
		Server:  config.ServerConfig{Listen: ":8080"},
		Metrics: config.MetricsConfig{Listen: ":9090"},
		Token: config.TokenConfig{
			ClockSkew:    config.Duration{Duration: 30 * time.Second},
			MaxSizeBytes: 12288,
			Algorithms:   append([]string(nil), algset.Supported...),
		},
		Issuers: []config.IssuerConfig{{
			Issuer:     server.URL(),
			JWKSURL:    server.URL() + "/.well-known/jwks.json",
			Audiences:  []string{"resource-api"},
			Algorithms: append([]string(nil), algset.Supported...),
		}},
		Routes: []config.RouteConfig{{Path: "/", Upstream: "http://127.0.0.1:9002"}},
	}
	if mutate != nil {
		mutate(cfg)
	}
	jwksOpts := DefaultJWKSOptions()
	if opts != nil {
		jwksOpts = *opts
	}
	m := metrics.New("test")
	mgr := NewJWKSManager([]IssuerSpec{{
		Issuer:  cfg.Issuers[0].Issuer,
		JWKSURL: cfg.Issuers[0].JWKSURL,
	}}, &HTTPJWKSSource{Client: &http.Client{Timeout: 5 * time.Second}}, jwksOpts, m)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	errs := mgr.Start(ctx)
	cancel()
	if len(errs) != 0 {
		t.Fatalf("initial JWKS fetch failed: %v", errs)
	}
	return &testHarness{
		keys:     keys,
		server:   server,
		cfg:      cfg,
		mgr:      mgr,
		verifier: NewVerifier(cfg, mgr, time.Now, m),
		metrics:  m,
	}
}

func (h *testHarness) issuer() string { return h.cfg.Issuers[0].Issuer }

func baseClaims(issuer string) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"iss":       issuer,
		"sub":       "lochan",
		"aud":       "resource-api",
		"exp":       now.Add(15 * time.Minute).Unix(),
		"nbf":       now.Add(-time.Minute).Unix(),
		"iat":       now.Unix(),
		"scope":     []string{"read", "write"},
		"client_id": "test-client",
	}
}

func signToken(t testing.TB, k *testKey, claims map[string]any) string {
	t.Helper()
	return signTokenWithKid(t, k, k.kid, claims)
}

func signTokenWithKid(t testing.TB, k *testKey, kid string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid)
	return signWithOptions(t, k, opts, claims)
}

func signTokenWithoutKid(t testing.TB, k *testKey, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	return signWithOptions(t, k, opts, claims)
}

func signWithOptions(t testing.TB, k *testKey, opts *jose.SignerOptions, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: k.joseAlg, Key: k.signerKey}, opts)
	if err != nil {
		t.Fatalf("new signer %s: %v", k.alg, err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign %s: %v", k.alg, err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("compact %s: %v", k.alg, err)
	}
	return compact
}

func tamperSignature(t testing.TB, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not compact JWS")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		t.Fatalf("decode signature: %v", err)
	}
	sig[0] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	return strings.Join(parts, ".")
}

func tamperPayload(t testing.TB, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	claims["sub"] = "attacker"
	changed, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	parts[1] = base64.RawURLEncoding.EncodeToString(changed)
	return strings.Join(parts, ".")
}

func requireAuthError(t *testing.T, err error, wantReason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected auth error %q, got nil", wantReason)
	}
	authErr, ok := err.(*AuthError)
	if !ok {
		t.Fatalf("expected *AuthError, got %T: %v", err, err)
	}
	if authErr.Status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", authErr.Status)
	}
	if authErr.Reason != wantReason {
		t.Fatalf("reason = %q, want %q (message: %s)", authErr.Reason, wantReason, authErr.Message)
	}
}
