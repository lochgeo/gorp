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
	"encoding/base64"
	"encoding/json"
	"math/big"
)

type jwsHeader struct {
	Algorithm string          `json:"alg"`
	KeyID     string          `json:"kid"`
	Critical  json.RawMessage `json:"crit"`
	B64       json.RawMessage `json:"b64"`
}

// verifyJWS verifies a compact JWS signature over the canonical base64url
// encoding of the decoded protected header and payload.
func verifyJWS(alg string, key any, headerBytes, payloadBytes, signature []byte, b64 bool) bool {
	headerLen := base64.RawURLEncoding.EncodedLen(len(headerBytes))
	payloadLen := 0
	if b64 {
		payloadLen = base64.RawURLEncoding.EncodedLen(len(payloadBytes))
	} else {
		payloadLen = len(payloadBytes)
	}
	input := make([]byte, headerLen+1+payloadLen)
	base64.RawURLEncoding.Encode(input, headerBytes)
	input[headerLen] = '.'
	if b64 {
		base64.RawURLEncoding.Encode(input[headerLen+1:], payloadBytes)
	} else {
		copy(input[headerLen+1:], payloadBytes)
	}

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

// jwsHeaderB64 validates critical headers and returns whether the payload is
// base64url encoded, matching go-jose's supported "b64" extension.
func jwsHeaderB64(header *jwsHeader) (bool, bool) {
	b64 := true
	if len(header.Critical) > 0 {
		var crit []string
		if err := json.Unmarshal(header.Critical, &crit); err != nil {
			return true, false
		}
		for _, name := range crit {
			if name != "b64" {
				return true, false
			}
		}
	}
	if len(header.B64) > 0 {
		var decoded bool
		if err := json.Unmarshal(header.B64, &decoded); err == nil {
			b64 = decoded
		}
	}
	return b64, true
}
