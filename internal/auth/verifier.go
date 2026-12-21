package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

type issuerPolicy struct {
	issuer    string
	audiences map[string]struct{}
	allowed   map[string]struct{}
}

// Verifier validates compact JWS access tokens against configured issuers.
type Verifier struct {
	jwks        *JWKSManager
	metrics     *metrics.Metrics
	policies    map[string]*issuerPolicy
	skew        time.Duration
	maxLifetime time.Duration
	maxSize     int
	now         func() time.Time
	extraClaims map[string]string
	// verifiedCache is nil unless token.verified_cache.enabled is set.
	verifiedCache *verifiedTokenCache
}

// NewVerifier builds a verifier from validated configuration and a JWKS manager.
func NewVerifier(cfg *config.Config, jwks *JWKSManager, now func() time.Time, m *metrics.Metrics) *Verifier {
	if now == nil {
		now = time.Now
	}
	global := make(map[string]struct{}, len(cfg.Token.Algorithms))
	for _, alg := range cfg.Token.Algorithms {
		if algset.IsSupported(alg) {
			global[alg] = struct{}{}
		}
	}
	policies := make(map[string]*issuerPolicy, len(cfg.Issuers))
	for _, iss := range cfg.Issuers {
		effective := make(map[string]struct{})
		for _, alg := range iss.Algorithms {
			if _, ok := global[alg]; ok && algset.IsSupported(alg) {
				effective[alg] = struct{}{}
			}
		}
		policy := &issuerPolicy{
			issuer:    iss.Issuer,
			audiences: make(map[string]struct{}, len(iss.Audiences)),
			allowed:   make(map[string]struct{}, len(effective)),
		}
		for _, aud := range iss.Audiences {
			policy.audiences[aud] = struct{}{}
		}
		for _, alg := range algset.Supported {
			if _, ok := effective[alg]; !ok {
				continue
			}
			policy.allowed[alg] = struct{}{}
		}
		policies[iss.Issuer] = policy
	}
	extraClaims := make(map[string]string, len(cfg.Headers.Identity.ExtraClaims))
	for header, claim := range cfg.Headers.Identity.ExtraClaims {
		extraClaims[header] = claim
	}
	v := &Verifier{
		jwks:        jwks,
		metrics:     m,
		policies:    policies,
		skew:        cfg.Token.ClockSkew.Duration,
		maxLifetime: cfg.Token.MaxLifetime.Duration,
		maxSize:     cfg.Token.MaxSizeBytes,
		now:         now,
		extraClaims: extraClaims,
	}
	if cfg.Token.VerifiedCache.Enabled {
		v.verifiedCache = newVerifiedTokenCache(cfg.Token.VerifiedCache, policyGeneration(cfg, policies), m)
	}
	return v
}

// VerifiedCacheStats returns a counts-only snapshot of the verified-token
// cache, or Enabled=false when the cache is not configured.
func (v *Verifier) VerifiedCacheStats() VerifiedCacheStats {
	if v == nil || v.verifiedCache == nil {
		return VerifiedCacheStats{Enabled: false}
	}
	return v.verifiedCache.stats()
}

func (v *Verifier) failure(issuer, alg, reason, message string) *AuthError {
	v.metrics.IncAuthFailure(issuer, alg, reason)
	return &AuthError{
		Status:    http.StatusUnauthorized,
		Reason:    reason,
		Message:   message,
		Algorithm: alg,
	}
}

// Verify parses, cryptographically verifies, and validates a compact JWS token.
func (v *Verifier) Verify(ctx context.Context, token string) (*Identity, error) {
	if token == "" {
		return nil, v.failure("", "", ReasonInvalidToken, "token is empty")
	}
	if len(token) > v.maxSize {
		return nil, v.failure("", "", ReasonTokenTooLarge, "token exceeds maximum allowed size")
	}
	dot1 := strings.IndexByte(token, '.')
	if dot1 < 0 {
		return nil, v.failure("", "", ReasonInvalidToken, "token is not a compact JWS")
	}
	dot2 := strings.IndexByte(token[dot1+1:], '.')
	if dot2 < 0 {
		return nil, v.failure("", "", ReasonInvalidToken, "token is not a compact JWS")
	}
	dot2 += dot1 + 1
	if strings.IndexByte(token[dot2+1:], '.') >= 0 {
		return nil, v.failure("", "", ReasonInvalidToken, "token is not a compact JWS")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(token[:dot1])
	if err != nil {
		return nil, v.failure("", "", ReasonInvalidToken, "token header is not valid base64url")
	}
	var header struct {
		Algorithm string          `json:"alg"`
		KeyID     string          `json:"kid"`
		Critical  json.RawMessage `json:"crit"`
		B64       json.RawMessage `json:"b64"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Algorithm == "" {
		return nil, v.failure("", header.Algorithm, ReasonInvalidToken, "token header is invalid")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(token[dot1+1 : dot2])
	if err != nil {
		return nil, v.failure("", header.Algorithm, ReasonInvalidToken, "token payload is not valid base64url")
	}
	var unverified struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payloadBytes, &unverified); err != nil || unverified.Issuer == "" {
		return nil, v.failure("", header.Algorithm, ReasonInvalidToken, "token payload has no issuer")
	}

	policy, ok := v.policies[unverified.Issuer]
	if !ok {
		return nil, v.failure("", header.Algorithm, ReasonUnknownIssuer, "token issuer is not configured")
	}
	if _, ok := policy.allowed[header.Algorithm]; !ok {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonUnsupportedAlg, "token algorithm is not allowed for this issuer")
	}

	// RFC 7797 unencoded-payload (b64) and crit extensions are not
	// supported: fail closed on their presence instead of interpreting
	// them under divergent signing-input semantics. Verification below
	// signs over the exact received header segment, so any crit/b64
	// extension would need dedicated handling we deliberately do not do.
	if len(header.Critical) > 0 || len(header.B64) > 0 {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonInvalidToken, "unsupported crit/b64 header extension")
	}
	// Reject non-canonical base64url segments (characters outside the URL
	// alphabet, or non-zero trailing bits in the final character). For
	// header/payload this keeps the rejection reason stable as
	// invalid_token instead of bad_signature (verification signs over the
	// exact received segments). The signature segment is included even
	// though its bytes are not part of the signing input: the decoder
	// tolerates newlines and ignores trailing bits there, so without this
	// check one valid token could be re-encoded into unbounded distinct
	// strings that each verify and each take a new verified-cache key.
	if !canonicalBase64URLSegment(token[:dot1]) || !canonicalBase64URLSegment(token[dot1+1:dot2]) || !canonicalBase64URLSegment(token[dot2+1:]) {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonInvalidToken, "token segments are not canonically encoded")
	}

	// Verified-token cache lookup: only after size limits and issuer/policy
	// scoping above, and only for a token byte-identical to one admitted by
	// a full successful verification under this policy generation. A hit
	// skips JWKS lookup and signature/claims verification; route-level
	// authorization in the proxy still runs per request on the returned
	// identity. Hits are served only while the issuer's keys are usable
	// (within max_key_age when configured), so the cache cannot extend
	// trust beyond the fail-closed staleness bound.
	var cacheKey verifiedCacheKey
	if v.verifiedCache != nil {
		cacheKey = v.verifiedCache.keyFor(token, policy.issuer)
		nowPeek := v.now()
		if v.jwks.Usable(policy.issuer) {
			if cached, ok := v.verifiedCache.get(cacheKey, nowPeek); ok {
				return cached, nil
			}
		} else {
			v.verifiedCache.recordMiss(policy.issuer)
		}
	}

	// The header parse and policy checks above are authoritative: the
	// signature is verified directly with stdlib crypto over the exact
	// received signing input (token[:dot2], RFC 7515 Section 5.2), which
	// avoids re-parsing and re-encoding the token per verification.
	alg := header.Algorithm
	kid := header.KeyID
	if kid == "" {
		return nil, v.failure(policy.issuer, alg, ReasonInvalidToken, "token key id is missing")
	}
	signature, err := base64.RawURLEncoding.DecodeString(token[dot2+1:])
	if err != nil {
		return nil, v.failure(policy.issuer, alg, ReasonInvalidToken, "token JWS is invalid")
	}

	prepared, err := v.jwks.Lookup(ctx, policy.issuer, kid)
	if err != nil {
		if errors.Is(err, ErrUnknownKey) {
			return nil, v.failure(policy.issuer, alg, ReasonUnknownKid, "token key id is unknown")
		}
		return nil, v.failure(policy.issuer, alg, ReasonUnknownKid, "unable to resolve token key")
	}
	key := prepared.JWK
	if key.Algorithm != "" && key.Algorithm != alg {
		return nil, v.failure(policy.issuer, alg, ReasonKeyAlgorithmMismatch, "key algorithm does not match token algorithm")
	}
	if key.Use != "" && key.Use != "sig" {
		return nil, v.failure(policy.issuer, alg, ReasonInvalidToken, "key is not a signing key")
	}
	if keyErr := prepared.Validate(alg); keyErr != nil {
		return nil, v.failure(policy.issuer, alg, keyErr.Reason, keyErr.Message)
	}

	if !verifySignature(alg, prepared.Key, token[:dot2], signature) {
		return nil, v.failure(policy.issuer, alg, ReasonBadSignature, "token signature verification failed")
	}

	now := v.now()
	identity, claimErr := parseAndValidateClaims(payloadBytes, policy.issuer, policy.audiences, v.skew, v.maxLifetime, now, v.extraClaims)
	if claimErr != nil {
		claimErr.Algorithm = alg
		v.metrics.IncAuthFailure(policy.issuer, alg, claimErr.Reason)
		return nil, claimErr
	}
	identity.Algorithm = alg
	identity.KeyID = kid
	if v.verifiedCache != nil {
		// Admit successes only (every failure path above returned).
		// TTL is clamped to the token's accepted validity window so a
		// cached entry can never outlive exp+clock_skew; an already
		// expired-at-boundary token (deadline <= now) is not stored,
		// but the verified identity is still returned for this request.
		deadline := now.Add(v.verifiedCache.ttl)
		if expDeadline := identity.TokenExpiry.Add(v.skew); expDeadline.Before(deadline) {
			deadline = expDeadline
		}
		if deadline.After(now) {
			v.verifiedCache.put(cacheKey, identity, deadline)
		}
	}
	return identity, nil
}

const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

var base64URLValues = func() (table [256]int8) {
	for i := range table {
		table[i] = -1
	}
	for i := 0; i < len(base64URLAlphabet); i++ {
		table[base64URLAlphabet[i]] = int8(i)
	}
	return table
}()

// canonicalBase64URLSegment reports whether seg is the canonical
// raw-base64url encoding of its decoded bytes: only URL-alphabet
// characters (the decoder additionally tolerates newlines, which this
// rejects), and zero trailing bits in the final character when the
// segment length leaves unused bits (length % 4 == 2 or 3).
func canonicalBase64URLSegment(seg string) bool {
	for i := 0; i < len(seg); i++ {
		if base64URLValues[seg[i]] < 0 {
			return false
		}
	}
	if len(seg) == 0 {
		return true
	}
	last := base64URLValues[seg[len(seg)-1]]
	switch len(seg) % 4 {
	case 2:
		return last&0x0f == 0
	case 3:
		return last&0x03 == 0
	default:
		return true
	}
}

// RFC 7518 requires the PSS salt length to equal the hash length;
// enforce it instead of accepting any salt length.
var (
	pssOptionsSHA256 = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	pssOptionsSHA384 = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384}
)

// verifySignature checks signature over the exact received signing input
// with stdlib crypto. prepared.Validate has already ensured the key type
// matches alg, but assertions are repeated so a mismatch fails closed.
func verifySignature(alg string, key any, signingInput string, signature []byte) bool {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		digest := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature) == nil
	case "PS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		digest := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPSS(pub, crypto.SHA256, digest[:], signature, pssOptionsSHA256) == nil
	case "PS384":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		digest := sha512.Sum384([]byte(signingInput))
		return rsa.VerifyPSS(pub, crypto.SHA384, digest[:], signature, pssOptionsSHA384) == nil
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub == nil || len(signature) != 64 {
			return false
		}
		digest := sha256.Sum256([]byte(signingInput))
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(pub, digest[:], r, s)
	case "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub == nil || len(signature) != 96 {
			return false
		}
		digest := sha512.Sum384([]byte(signingInput))
		r := new(big.Int).SetBytes(signature[:48])
		s := new(big.Int).SetBytes(signature[48:])
		return ecdsa.Verify(pub, digest[:], r, s)
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(pub, []byte(signingInput), signature)
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		return mldsa.Verify(pub, []byte(signingInput), signature, nil) == nil
	default:
		return false
	}
}

func validateKeyForAlg(alg string, key any, minRSABits int) *AuthError {
	if minRSABits <= 0 {
		minRSABits = config.DefaultMinRSABits
	}
	switch alg {
	case "PS256", "PS384", "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return authError(ReasonInvalidToken, "key type does not match algorithm")
		}
		if pub.N == nil || pub.N.BitLen() < minRSABits {
			return authError(ReasonWeakKey, fmt.Sprintf("RSA key is weaker than %d bits", minRSABits))
		}
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve != elliptic.P256() {
			return authError(ReasonInvalidToken, "key type or curve does not match ES256")
		}
	case "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve != elliptic.P384() {
			return authError(ReasonInvalidToken, "key type or curve does not match ES384")
		}
	case "ML-DSA-44":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil || pub.Parameters() != mldsa.MLDSA44() {
			return authError(ReasonInvalidToken, "key type or parameters do not match ML-DSA-44")
		}
	case "ML-DSA-65":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil || pub.Parameters() != mldsa.MLDSA65() {
			return authError(ReasonInvalidToken, "key type or parameters do not match ML-DSA-65")
		}
	case "ML-DSA-87":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil || pub.Parameters() != mldsa.MLDSA87() {
			return authError(ReasonInvalidToken, "key type or parameters do not match ML-DSA-87")
		}
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return authError(ReasonInvalidToken, "key type does not match EdDSA")
		}
	default:
		return authError(ReasonUnsupportedAlg, "unsupported algorithm")
	}
	return nil
}
