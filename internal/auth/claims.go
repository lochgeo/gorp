package auth

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"time"
)

// Authentication failure reason labels used in responses, logs, and metrics.
const (
	ReasonMissingToken         = "missing_token"
	ReasonTokenTooLarge        = "token_too_large"
	ReasonInvalidToken         = "invalid_token"
	ReasonUnknownIssuer        = "unknown_issuer"
	ReasonWrongIssuer          = "wrong_issuer"
	ReasonUnsupportedAlg       = "unsupported_alg"
	ReasonUnknownKid           = "unknown_kid"
	ReasonKeyAlgorithmMismatch = "key_algorithm_mismatch"
	ReasonWeakKey              = "weak_key"
	ReasonBadSignature         = "bad_signature"
	ReasonExpired              = "expired"
	ReasonNotYetValid          = "not_yet_valid"
	ReasonWrongAudience        = "wrong_audience"
	ReasonTokenTooLongLived    = "token_too_long_lived"
	ReasonInvalidClaims        = "invalid_claims"
	ReasonInsufficientScope    = "insufficient_scope"
	ReasonIssuerNotAllowed     = "issuer_not_allowed"
	ReasonAudienceNotAllowed   = "audience_not_allowed"
	ReasonOverloaded           = "overloaded"
)

// AuthError describes an authentication or authorization failure.
type AuthError struct {
	Status    int
	Reason    string
	Message   string
	Algorithm string
}

func (e *AuthError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Reason
}

func authError(reason, message string) *AuthError {
	return &AuthError{
		Status:  http.StatusUnauthorized,
		Reason:  reason,
		Message: message,
	}
}

// Identity is the validated identity derived from a token.
type Identity struct {
	Subject      string
	Issuer       string
	ClientID     string
	Audiences    []string
	Scopes       []string
	TokenExpiry  time.Time
	Algorithm    string
	KeyID        string
	ExtraHeaders map[string]string

	// validFrom is the earliest instant (in verifier time, skew-adjusted)
	// at which nbf/iat checks pass, or the zero time when neither claim is
	// present. It is only used by the verified-token cache to re-check the
	// time window on a hit; it is never exposed.
	validFrom time.Time
}

// HasScopes reports whether the identity contains every required scope.
func (id *Identity) HasScopes(required []string) bool {
	if len(required) == 0 {
		return true
	}
	have := make(map[string]struct{}, len(id.Scopes))
	for _, s := range id.Scopes {
		have[s] = struct{}{}
	}
	for _, req := range required {
		if _, ok := have[req]; !ok {
			return false
		}
	}
	return true
}

type rawClaims struct {
	Issuer     string          `json:"iss"`
	Subject    string          `json:"sub"`
	Audience   json.RawMessage `json:"aud"`
	Expiry     *float64        `json:"exp"`
	NotBefore  *float64        `json:"nbf"`
	IssuedAt   *float64        `json:"iat"`
	Scope      json.RawMessage `json:"scope"`
	ClientID   string          `json:"client_id"`
	Authorized string          `json:"azp"`
}

func parseAndValidateClaims(payload []byte, expectedIssuer string, allowedAudiences map[string]struct{}, skew, maxLifetime time.Duration, now time.Time, extraClaims map[string]string) (*Identity, *AuthError) {
	var raw rawClaims
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, authError(ReasonInvalidClaims, "token payload is not valid JSON claims")
	}
	if raw.Issuer != expectedIssuer {
		return nil, authError(ReasonWrongIssuer, "token issuer does not match configuration")
	}
	if strings.TrimSpace(raw.Subject) == "" || hasControl(raw.Subject) {
		return nil, authError(ReasonInvalidClaims, "token subject is missing or invalid")
	}
	if raw.Expiry == nil {
		return nil, authError(ReasonInvalidClaims, "token expiry is missing")
	}
	exp, ok := numericDate(*raw.Expiry)
	if !ok {
		return nil, authError(ReasonInvalidClaims, "token expiry is invalid")
	}
	if now.After(exp.Add(skew)) {
		return nil, authError(ReasonExpired, "token is expired")
	}
	var validFrom time.Time
	if raw.NotBefore != nil {
		nbf, ok := numericDate(*raw.NotBefore)
		if !ok {
			return nil, authError(ReasonInvalidClaims, "token not-before is invalid")
		}
		if now.Add(skew).Before(nbf) {
			return nil, authError(ReasonNotYetValid, "token is not yet valid")
		}
		if vf := nbf.Add(-skew); vf.After(validFrom) {
			validFrom = vf
		}
	}
	var issuedAt time.Time
	hasIssuedAt := raw.IssuedAt != nil
	if hasIssuedAt {
		iat, ok := numericDate(*raw.IssuedAt)
		if !ok {
			return nil, authError(ReasonInvalidClaims, "token issued-at is invalid")
		}
		if now.Add(skew).Before(iat) {
			return nil, authError(ReasonNotYetValid, "token issued-at is in the future")
		}
		issuedAt = iat
		if vf := iat.Add(-skew); vf.After(validFrom) {
			validFrom = vf
		}
	}
	if maxLifetime > 0 {
		if !hasIssuedAt {
			return nil, authError(ReasonInvalidClaims, "token issued-at is required when max_lifetime is configured")
		}
		if exp.Sub(issuedAt) > maxLifetime+skew {
			return nil, authError(ReasonTokenTooLongLived, "token lifetime exceeds the configured maximum")
		}
	}

	audiences, ok := parseAudiences(raw.Audience)
	if !ok {
		return nil, authError(ReasonInvalidClaims, "token audience is missing or invalid")
	}
	for _, aud := range audiences {
		if hasControl(aud) {
			return nil, authError(ReasonInvalidClaims, "token audience contains invalid characters")
		}
	}
	matchedAudience := false
	for _, aud := range audiences {
		if _, ok := allowedAudiences[aud]; ok {
			matchedAudience = true
			break
		}
	}
	if !matchedAudience {
		return nil, authError(ReasonWrongAudience, "token audience is not allowed")
	}

	scopes, ok := parseScopes(raw.Scope)
	if !ok {
		return nil, authError(ReasonInvalidClaims, "token scope is invalid")
	}
	for _, scope := range scopes {
		if hasControl(scope) {
			return nil, authError(ReasonInvalidClaims, "token scope contains invalid characters")
		}
	}

	clientID := raw.ClientID
	if clientID == "" {
		clientID = raw.Authorized
	}
	if hasControl(clientID) {
		return nil, authError(ReasonInvalidClaims, "token client_id contains invalid characters")
	}

	identity := &Identity{
		Subject:     raw.Subject,
		Issuer:      raw.Issuer,
		ClientID:    clientID,
		Audiences:   audiences,
		Scopes:      scopes,
		TokenExpiry: exp,
		validFrom:   validFrom,
	}
	if len(extraClaims) > 0 {
		var all map[string]json.RawMessage
		if err := json.Unmarshal(payload, &all); err != nil {
			return nil, authError(ReasonInvalidClaims, "token payload is not valid JSON claims")
		}
		for header, claim := range extraClaims {
			rawValue, ok := all[claim]
			if !ok || len(rawValue) == 0 || string(rawValue) == "null" {
				continue
			}
			value, ok := claimValueToString(rawValue)
			if !ok || hasControl(value) {
				return nil, authError(ReasonInvalidClaims, "token extra claim is invalid")
			}
			if value == "" {
				continue
			}
			if identity.ExtraHeaders == nil {
				identity.ExtraHeaders = make(map[string]string, len(extraClaims))
			}
			identity.ExtraHeaders[header] = value
		}
	}
	return identity, nil
}

func claimValueToString(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", false
	}
	switch raw[0] {
	case '"':
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", false
		}
		return value, true
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return "", false
		}
		parts := make([]string, 0, len(items))
		for _, item := range items {
			value, ok := claimValueToString(item)
			if !ok {
				return "", false
			}
			parts = append(parts, value)
		}
		return strings.Join(parts, " "), true
	case 't':
		if string(raw) == "true" {
			return "true", true
		}
	case 'f':
		if string(raw) == "false" {
			return "false", true
		}
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		// json.Number preserves the original numeric literal.
		return string(raw), true
	}
	return "", false
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func numericDate(v float64) (time.Time, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return time.Time{}, false
	}
	sec := math.Floor(v)
	nsec := int64(math.Round((v - sec) * float64(time.Second)))
	return time.Unix(int64(sec), nsec).UTC(), true
}

func parseAudiences(raw json.RawMessage) ([]string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, false
	}
	switch raw[0] {
	case '"':
		var single string
		if err := json.Unmarshal(raw, &single); err != nil || single == "" {
			return nil, false
		}
		return []string{single}, true
	case '[':
		var many []string
		if err := json.Unmarshal(raw, &many); err != nil || len(many) == 0 {
			return nil, false
		}
		for _, aud := range many {
			if aud == "" {
				return nil, false
			}
		}
		return many, true
	default:
		return nil, false
	}
}

func parseScopes(raw json.RawMessage) ([]string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, true
	}
	switch raw[0] {
	case '"':
		var single string
		if err := json.Unmarshal(raw, &single); err != nil {
			return nil, false
		}
		return splitScopes(single), true
	case '[':
		var many []string
		if err := json.Unmarshal(raw, &many); err != nil {
			return nil, false
		}
		var out []string
		for _, item := range many {
			out = appendScopeFields(out, item)
		}
		return dedupe(out), true
	default:
		return nil, false
	}
}

func splitScopes(s string) []string {
	return dedupe(appendScopeFields(nil, s))
}

func appendScopeFields(out []string, s string) []string {
	start := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', ',', '\t':
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		default:
			if start < 0 {
				start = i
			}
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	if len(in) <= 8 {
		for _, s := range in {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			duplicate := false
			for _, existing := range out {
				if existing == s {
					duplicate = true
					break
				}
			}
			if !duplicate {
				out = append(out, s)
			}
		}
		return out
	}
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
