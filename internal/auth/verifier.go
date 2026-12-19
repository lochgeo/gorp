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
	return &Verifier{
		jwks:        jwks,
		metrics:     m,
		policies:    policies,
		skew:        cfg.Token.ClockSkew.Duration,
		maxLifetime: cfg.Token.MaxLifetime.Duration,
		maxSize:     cfg.Token.MaxSizeBytes,
		now:         now,
		extraClaims: extraClaims,
	}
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

	// Strict decoding rejects non-canonical base64url (non-zero trailing
	// bits). The received segments are used verbatim as the signing input, so
	// an encoding that a signer did not produce must not be accepted.
	strictURL := base64.RawURLEncoding.Strict()
	headerBytes, err := strictURL.DecodeString(token[:dot1])
	if err != nil {
		return nil, v.failure("", "", ReasonInvalidToken, "token header is not valid base64url")
	}
	header, b64, err := parseJWSHeader(headerBytes)
	if err != nil {
		return nil, v.failure("", "", ReasonInvalidToken, "token header is invalid: "+err.Error())
	}
	alg := header.Algorithm

	payloadSegment := token[dot1+1 : dot2]
	var payloadBytes []byte
	if b64 {
		payloadBytes, err = strictURL.DecodeString(payloadSegment)
		if err != nil {
			return nil, v.failure("", alg, ReasonInvalidToken, "token payload is not valid base64url")
		}
	} else {
		// RFC 7797 §5.2: with b64=false the raw segment is the payload. The
		// compact serialization already rules out '.'; require printable
		// ASCII so the segment cannot be reinterpreted in transit.
		for i := 0; i < len(payloadSegment); i++ {
			if payloadSegment[i] < 0x20 || payloadSegment[i] > 0x7e {
				return nil, v.failure("", alg, ReasonInvalidToken, "token payload has invalid unencoded characters")
			}
		}
		payloadBytes = []byte(payloadSegment)
	}
	var unverified struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payloadBytes, &unverified); err != nil || unverified.Issuer == "" {
		return nil, v.failure("", alg, ReasonInvalidToken, "token payload has no issuer")
	}

	policy, ok := v.policies[unverified.Issuer]
	if !ok {
		return nil, v.failure("", header.Algorithm, ReasonUnknownIssuer, "token issuer is not configured")
	}
	if _, ok := policy.allowed[header.Algorithm]; !ok {
		return nil, v.failure(policy.issuer, header.Algorithm, ReasonUnsupportedAlg, "token algorithm is not allowed for this issuer")
	}

	signature, err := strictURL.DecodeString(token[dot2+1:])
	if err != nil {
		return nil, v.failure(policy.issuer, alg, ReasonInvalidToken, "token JWS is invalid")
	}
	if _, ok := policy.allowed[alg]; !ok {
		return nil, v.failure(policy.issuer, alg, ReasonUnsupportedAlg, "token algorithm is not allowed for this issuer")
	}
	kid := header.KeyID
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

	// Signing input is the exact received "header.payload" ASCII, whether the
	// payload segment is base64url-encoded or an RFC 7797 raw payload.
	if !verifyJWS(alg, prepared.Key, token[:dot2], signature) {
		return nil, v.failure(policy.issuer, alg, ReasonBadSignature, "token signature verification failed")
	}

	identity, claimErr := parseAndValidateClaims(payloadBytes, policy.issuer, policy.audiences, v.skew, v.maxLifetime, v.now(), v.extraClaims)
	if claimErr != nil {
		claimErr.Algorithm = alg
		v.metrics.IncAuthFailure(policy.issuer, alg, claimErr.Reason)
		return nil, claimErr
	}
	identity.Algorithm = alg
	identity.KeyID = kid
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
