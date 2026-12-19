package auth

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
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
	if raw.NotBefore != nil {
		nbf, ok := numericDate(*raw.NotBefore)
		if !ok {
			return nil, authError(ReasonInvalidClaims, "token not-before is invalid")
		}
		if now.Add(skew).Before(nbf) {
			return nil, authError(ReasonNotYetValid, "token is not yet valid")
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", false
	}
	return claimScalar(value)
}

func claimScalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := claimScalar(item)
			if !ok {
				return "", false
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, " "), true
	default:
		return "", false
	}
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
	if len(raw) == 0 {
		return nil, false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single == "" {
			return nil, false
		}
		return []string{single}, true
	}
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
}

func parseScopes(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return splitScopes(single), true
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, false
	}
	var out []string
	for _, item := range many {
		out = append(out, splitScopes(item)...)
	}
	return dedupe(out), true
}

func splitScopes(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})
	return dedupe(fields)
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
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
