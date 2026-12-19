package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"math/big"
)

type jwsHeader struct {
	Algorithm string          `json:"alg"`
	KeyID     string          `json:"kid"`
	Critical  json.RawMessage `json:"crit"`
	B64       json.RawMessage `json:"b64"`
}

// registeredJWSHeaders are the protected-header parameters defined by RFC
// 7515. RFC 7515 §4.1.11 forbids listing them in "crit": a recipient is
// already required to understand them, so such a list is malformed.
var registeredJWSHeaders = map[string]struct{}{
	"alg": {}, "jku": {}, "jwk": {}, "kid": {}, "x5u": {}, "x5c": {},
	"x5t": {}, "x5t#S256": {}, "typ": {}, "cty": {}, "crit": {},
}

// parseJWSHeader decodes and validates a compact JWS protected header,
// including the "crit" and "b64" rules from RFC 7515 and RFC 7797. It returns
// the decoded header and whether the payload segment is base64url-encoded.
func parseJWSHeader(headerBytes []byte) (*jwsHeader, bool, error) {
	var header jwsHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, false, fmt.Errorf("invalid header JSON: %w", err)
	}
	if header.Algorithm == "" {
		return nil, false, fmt.Errorf("missing alg")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &fields); err != nil {
		return nil, false, fmt.Errorf("header is not a JSON object: %w", err)
	}

	b64 := true
	if raw, ok := fields["b64"]; ok {
		if string(raw) == "null" {
			return nil, false, fmt.Errorf("b64 must be a boolean")
		}
		if err := json.Unmarshal(raw, &b64); err != nil {
			return nil, false, fmt.Errorf("b64 must be a boolean")
		}
	}

	critListsB64 := false
	if raw, ok := fields["crit"]; ok {
		var crit []string
		if err := json.Unmarshal(raw, &crit); err != nil {
			return nil, false, fmt.Errorf("crit must be an array of strings")
		}
		if len(crit) == 0 {
			return nil, false, fmt.Errorf("crit must not be empty")
		}
		seen := make(map[string]struct{}, len(crit))
		for _, name := range crit {
			if name == "" {
				return nil, false, fmt.Errorf("crit contains an empty name")
			}
			if _, dup := seen[name]; dup {
				return nil, false, fmt.Errorf("crit lists %q more than once", name)
			}
			seen[name] = struct{}{}
			if _, registered := registeredJWSHeaders[name]; registered {
				return nil, false, fmt.Errorf("crit must not list registered parameter %q", name)
			}
			if name != "b64" {
				return nil, false, fmt.Errorf("unsupported critical header %q", name)
			}
			critListsB64 = true
		}
		if critListsB64 {
			if _, present := fields["b64"]; !present {
				return nil, false, fmt.Errorf("crit lists b64 but the header has no b64")
			}
			if b64 {
				return nil, false, fmt.Errorf("b64 must be false when listed in crit")
			}
		}
	}
	// RFC 7797 §6: a recipient that does not understand "b64" must reject
	// the JWS rather than misinterpret the payload, so b64=false is only
	// accepted when it is explicitly marked critical.
	if !b64 && !critListsB64 {
		return nil, false, fmt.Errorf("b64=false must be listed in crit")
	}
	return &header, b64, nil
}

// verifyJWS verifies a compact JWS over the exact received signing input,
// which is the ASCII string "encodedHeader.encodedPayload". RFC 7515 §5.2
// defines the signing input from the received segments; re-encoding decoded
// bytes would accept non-canonical encodings and costs an allocation per
// verification. Callers must already have validated the segments.
func verifyJWS(alg string, key any, signingInput string, signature []byte) bool {
	input := []byte(signingInput)

	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		sum := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], signature) == nil
	case "PS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		sum := sha256.Sum256(input)
		return rsa.VerifyPSS(pub, crypto.SHA256, sum[:], signature, nil) == nil
	case "PS384":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub == nil {
			return false
		}
		sum := sha512.Sum384(input)
		return rsa.VerifyPSS(pub, crypto.SHA384, sum[:], signature, nil) == nil
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve != elliptic.P256() || len(signature) != 64 {
			return false
		}
		sum := sha256.Sum256(input)
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(pub, sum[:], r, s)
	case "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve != elliptic.P384() || len(signature) != 96 {
			return false
		}
		sum := sha512.Sum384(input)
		r := new(big.Int).SetBytes(signature[:48])
		s := new(big.Int).SetBytes(signature[48:])
		return ecdsa.Verify(pub, sum[:], r, s)
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(pub, input, signature)
	case "ML-DSA-44":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil || pub.Parameters() != mldsa.MLDSA44() {
			return false
		}
		return mldsa.Verify(pub, input, signature, nil) == nil
	case "ML-DSA-65":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil || pub.Parameters() != mldsa.MLDSA65() {
			return false
		}
		return mldsa.Verify(pub, input, signature, nil) == nil
	case "ML-DSA-87":
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub == nil || pub.Parameters() != mldsa.MLDSA87() {
			return false
		}
		return mldsa.Verify(pub, input, signature, nil) == nil
	default:
		return false
	}
}
