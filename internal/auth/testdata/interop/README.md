# JOSE interoperability fixtures

`vectors.json` contains compact-JWS tokens and a public JWKS generated entirely
by the independent JavaScript [`jose`](https://github.com/panva/jose) stack
(not go-jose; Gorp verifies with stdlib crypto and uses go-jose only to parse JWKS documents). It covers every supported algorithm:
`PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`,
`ML-DSA-87`, and `EdDSA`.

## Provenance

- Generator: `generate.mjs` in this directory
- Producer: Node.js `v26.13.1` running `jose` `6.3.1`
- Algorithm coverage: all nine supported algorithms; ML-DSA JWKs use the
  RFC 9964 `kty: "AKP"` encoding produced by `jose`; RSA keys are generated
  at 3072 bits so the fixture verifies under Gorp's default
  `token.min_rsa_bits` floor (3072)
- Valid vectors: one token + matching public JWK per algorithm with fixed
  issuer `https://interop.issuer.example`, audience `interop-api`, and
  `exp` fixed to `2100-01-01T00:00:00Z` so fixtures do not expire quickly
- Negative vectors: two per cryptographic family (RSA, ECDSA, ML-DSA, EdDSA):
  - `*_wrong_kid`: validly signed token for a `kid` absent from the JWKS ->
    expected `unknown_kid`
  - `*_alg_key_mismatch`: token whose header `alg` differs from the resolved
    JWK's declared `alg` -> expected `key_algorithm_mismatch`

Only public JWKs and signed tokens are committed. The RSA/EC/ML-DSA/Ed25519
private keys are generated fresh by `generate.mjs` on each run, used only to
sign the throwaway test tokens, and discarded; they are not committed and must
never be used outside tests.

## Regenerate

Requires Node.js with npm (fixture generated with Node `v26.13.1`). From this
directory:

```sh
npm install --no-package-lock --ignore-scripts
node generate.mjs
```

This rewrites `vectors.json`. Because fresh throwaway key pairs are generated
each run, token and JWK values change; keep the fixture's structural fields
(algorithm list, issuer/audience, expected claims/reasons) stable.

`go test ./internal/auth/...` automatically runs `TestInteropVectorsFromJose`
against the committed fixture; no Node.js installation is needed for Go tests
or CI.
