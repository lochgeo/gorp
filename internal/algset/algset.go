// Package algset defines the JWS signature algorithms supported by Gorp.
package algset

import "github.com/go-jose/go-jose/v4"

// Supported lists the only signature algorithms Gorp accepts, in stable order.
var Supported = []string{
	"PS256",
	"PS384",
	"RS256",
	"ES256",
	"ES384",
	"ML-DSA-44",
	"ML-DSA-65",
	"ML-DSA-87",
	"EdDSA",
}

var supportedSet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(Supported))
	for _, alg := range Supported {
		set[alg] = struct{}{}
	}
	return set
}()

// IsSupported reports whether alg is in Gorp's supported algorithm set.
func IsSupported(alg string) bool {
	_, ok := supportedSet[alg]
	return ok
}

// ToJOSE maps a Gorp algorithm name to a go-jose SignatureAlgorithm.
func ToJOSE(alg string) (jose.SignatureAlgorithm, bool) {
	switch alg {
	case "PS256":
		return jose.PS256, true
	case "PS384":
		return jose.PS384, true
	case "RS256":
		return jose.RS256, true
	case "ES256":
		return jose.ES256, true
	case "ES384":
		return jose.ES384, true
	case "ML-DSA-44":
		return jose.MLDSA44, true
	case "ML-DSA-65":
		return jose.MLDSA65, true
	case "ML-DSA-87":
		return jose.MLDSA87, true
	case "EdDSA":
		return jose.EdDSA, true
	default:
		return "", false
	}
}
