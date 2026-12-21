package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

type issuerPolicy struct {
	issuer      string
	audiences   map[string]struct{}
	allowed     map[string]jose.SignatureAlgorithm
	allowedJOSE []jose.SignatureAlgorithm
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
			allowed:   make(map[string]jose.SignatureAlgorithm, len(effective)),
		}
		for _, aud := range iss.Audiences {
			policy.audiences[aud] = struct{}{}
		}
		for _, alg := range algset.Supported {
			if _, ok := effective[alg]; !ok {
				continue
			}
			joseAlg, ok := algset.ToJOSE(alg)
			if !ok {
				continue
			}
			policy.allowed[alg] = joseAlg
			policy.allowedJOSE = append(policy.allowedJOSE, joseAlg)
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
	// them under divergent signing-input semantics. go-jose independently
	// rejects unsupported crit values at ParseSigned; this gate also
	// covers crit:["b64"] forms go-jose would otherwise process.
	if len(header.Critical) > 0 || len(header.B64) > 0 {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonInvalidToken, "unsupported crit/b64 header extension")
	}
	// Reject non-canonical base64url segments (non-zero trailing bits in
	// the final character). The signature covers the exact received
	// encoding (RFC 7515 Section 5.2); go-jose re-encodes decoded bytes
	// when verifying, which would otherwise accept malleated segments
	// that decode to the same header/payload.
	if base64.RawURLEncoding.EncodeToString(headerBytes) != token[:dot1] ||
		base64.RawURLEncoding.EncodeToString(payloadBytes) != token[dot1+1:dot2] {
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

	// Parse and sanitize the JWS with go-jose (per-issuer alg allowlist,
	// crit handling, header validation). The peek above only selected the
	// issuer policy from untrusted claims; ParseSigned is the authoritative
	// parse, and Verify below is the only signature-verification path.
	jwsObj, err := jose.ParseSigned(token, policy.allowedJOSE)
	if err != nil {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonInvalidToken, "token JWS is invalid")
	}
	if len(jwsObj.Signatures) != 1 {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonInvalidToken, "token must contain exactly one signature")
	}
	hdr := jwsObj.Signatures[0].Header
	alg := hdr.Algorithm
	if alg == "" {
		alg = header.Algorithm
	}
	if _, ok := policy.allowed[alg]; !ok {
		return nil, v.failure(policy.issuer, alg, ReasonUnsupportedAlg, "token algorithm is not allowed for this issuer")
	}
	kid := hdr.KeyID
	if kid == "" {
		kid = header.KeyID
	}
	if kid == "" {
		return nil, v.failure(policy.issuer, alg, ReasonInvalidToken, "token key id is missing")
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

	payload, err := jwsObj.Verify(prepared.Key)
	if err != nil {
		return nil, v.failure(policy.issuer, alg, ReasonBadSignature, "token signature verification failed")
	}

	now := v.now()
	identity, claimErr := parseAndValidateClaims(payload, policy.issuer, policy.audiences, v.skew, v.maxLifetime, now, v.extraClaims)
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
