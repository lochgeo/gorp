# Authentication

Gorp verifies compact JWS access tokens locally using public keys fetched from each configured issuer's JWKS endpoint. It does not call introspection endpoints, and the verified token is not forwarded upstream by default — routes can opt in with `forward_authorization: true` to pass the original `Authorization` header unchanged while still receiving identity headers. This page documents token requirements, claims validation, algorithms, keys, JWKS refresh behavior, failure reasons, and testing techniques.

## Trust model

- Gorp trusts the **issuer string** configured in `issuers[]` and the keys published at that issuer's `jwks_url`.
- A request to a route with `auth: true` (the default) must carry `Authorization: Bearer <compact JWS>`.
- Gorp verifies the signature and validates claims. On success it derives an identity and injects trusted headers upstream (see [Headers](headers.md)).
- By default the client's `Authorization` header is stripped before proxying (`forward_authorization: false`). Upstreams authenticate requests by trusting the injected identity headers and the network boundary; they should not be exposed directly to clients. Set `forward_authorization: true` on a route only when its upstream also needs the original bearer token (see [Forwarding authorization](headers.md#forwarding-authorization)).
- Gorp never holds signing private keys.

## Token format requirements

- **Compact JWS only:** three base64url parts `header.payload.signature`; JWS JSON serialization and JWE are rejected (`invalid_token`).
- **Exactly one signature.**
- **Protected header:** `alg` must be present and allowed for the token's issuer; `kid` must be present and non-empty (Gorp requires an explicit key ID). `typ` is not required or checked. Unsupported or malformed critical headers cause parse failure (`invalid_token`).
- **Maximum size:** `token.max_size_bytes` (default 12288 bytes) applies to the token string, excluding `"Bearer "`. Larger tokens fail with `token_too_large`.
- The token's `alg` must match the JWK's `alg` when the JWK declares one; if the JWK omits `alg`, the key is pre-validated against compatible algorithms.

### Signing input and critical headers

Gorp verifies over the **exact received segments**: the signing input is the ASCII string `header.payload` as it appeared on the wire (RFC 7515 §5.2). It does not re-encode decoded header/payload bytes. Each segment must be canonical base64url: encodings with non-zero unused trailing bits are rejected as `invalid_token`, even when they decode to the same bytes as a canonical token.

The `crit` (critical) protected header is validated before verification:

- it must be a non-empty array of strings, with no duplicate names;
- it must not name registered parameters (`alg`, `kid`, `typ`, `crit`, …);
- every name must be understood by Gorp — currently only `b64` (RFC 7797);
- a listed name must actually be present in the protected header, and `b64` must be `false` when listed.

`b64: false` selects the RFC 7797 unencoded-payload option: the payload segment is used verbatim as the JWS payload and as the signing input, and its claims are parsed from those raw bytes. It is only accepted when marked critical (`crit: ["b64"]`), and the raw segment must be printable ASCII without a `.` (the compact serialization's delimiter). Note that RFC 7797 forbids `b64: false` for JWTs; it is supported here for general compact-JWS interoperability, but normal Gorp access tokens should omit `b64` entirely.

## Supported algorithms

| JWS `alg` | Key type and requirements | Notes |
|---|---|---|
| `PS256` | RSA ≥ `token.min_rsa_bits` (default 3072) | RSASSA-PSS with SHA-256. Common default for workforce/OIDC IdPs. |
| `PS384` | RSA ≥ `token.min_rsa_bits` (default 3072) | RSASSA-PSS with SHA-384. |
| `RS256` | RSA ≥ `token.min_rsa_bits` (default 3072) | RSASSA-PKCS1-v1_5 with SHA-256; compatibility option. |
| `ES256` | ECDSA P-256 | Compact tokens, fast verification, common default. |
| `ES384` | ECDSA P-384 | Larger signature; slightly more CPU than ES256. |
| `ML-DSA-44` | `crypto/mldsa` ML-DSA-44 (`kty: "AKP"`, RFC 9964) | FIPS 204 post-quantum; requires Go 1.27+ (Gorp is built/tested with Go 1.27.5). |
| `ML-DSA-65` | ML-DSA-65 | Primary PQC test algorithm; larger signatures/tokens. |
| `ML-DSA-87` | ML-DSA-87 | Strongest ML-DSA parameter set; highest verification cost and largest tokens. |
| `EdDSA` | Ed25519 (`kty: "OKP"`, `crv: "Ed25519"`) | Optional addition; fast with small keys/tokens. |

Rejected regardless of configuration: `none`, `HS256`/`HS384`/`HS512` and any HMAC algorithm, `RS1`, weak RSA keys (below `token.min_rsa_bits`), unknown algorithms, and algorithms absent from the effective issuer policy.

> **Upgrade note - RSA floor tightened to 3072 bits:** the default minimum RSA key size is **3072 bits** (`token.min_rsa_bits`, allowed range 2048+). Deployments whose issuer still publishes 2048-bit RSA keys must set `token.min_rsa_bits: 2048` explicitly; otherwise requests signed with those keys fail closed with `401 weak_key`.

> Gorp supports EdDSA in code and tests, but the local `gorp-lab` key generator currently ships the original eight algorithms (RSA/ECDSA/ML-DSA). Use your own issuer keys or extend the lab if you want to exercise EdDSA locally.

> **FIPS note:** ML-DSA support implements the FIPS 204 algorithm (using Go's `crypto/mldsa`); Gorp itself is not a FIPS 140-3 validated cryptographic module.

**Algorithm policy is layered:** a token algorithm is accepted only when it appears in **both** `token.algorithms` and the matching issuer's `algorithms`. Configuration validation already rejects issuer algorithms outside the global list, and the verifier computes the intersection at runtime anyway.

## Claims reference

Numeric dates (`exp`, `nbf`, `iat`) must be JSON numbers, not strings. Fractional seconds are accepted. Allowed leeway is `token.clock_skew` (default `30s`).

| Claim | Required | Accepted shape | Validation and failure |
|---|---|---|---|
| `iss` | Yes | string | Selects issuer config (exact match); unknown value → `401 unknown_issuer`. Post-verification mismatch is defensively checked as `wrong_issuer`. |
| `sub` | Yes | string | Must be non-empty after trimming and contain no control characters, else `401 invalid_claims`. |
| `aud` | Yes | string or non-empty array of non-empty strings | At least one value must be in the issuer's `audiences`, else `401 wrong_audience`. Missing/empty/wrong type → `invalid_claims`. |
| `exp` | Yes | number (Unix seconds) | Expired when `now > exp + clock_skew` → `401 expired`. Missing/invalid type → `invalid_claims`. |
| `nbf` | No | number | Valid only when `now + clock_skew >= nbf`, else `401 not_yet_valid`. Invalid type → `invalid_claims`. |
| `iat` | No | number | Must not be in the future beyond `clock_skew`, else `401 not_yet_valid`. Invalid type → `invalid_claims`. Required when `token.max_lifetime` is set. |
| `scope` | No | space/comma/tab-separated string, or array of strings | Split into unique tokens; control characters or wrong types → `invalid_claims`. Missing means no scopes. |
| `client_id` | No | string | Mapped to `X-Gorp-Client-Id` by default. Falls back to `azp` if absent. Control characters → `invalid_claims`. |
| arbitrary claims | No | string, number, bool, array of scalars | Only read when referenced by `headers.identity.extra_claims`. Missing, `null`, or empty string → header omitted. Objects/control characters → `invalid_claims`. |

Unknown claims are ignored. Duplicate JSON keys are not explicitly rejected; standard JSON decoding behavior applies, so keep issuer payloads canonical.

### Token lifetime cap

By default Gorp does not bound total token lifetime (`token.max_lifetime: 0s`). Set `token.max_lifetime` to a finite duration as defense in depth against long-lived compromised tokens:

- `iat` becomes **required**; missing or invalid `iat` fails with `401 invalid_claims`.
- Tokens with `exp - iat > max_lifetime + token.clock_skew` fail with `401 token_too_long_lived` (also counted in `gorp_auth_failures_total{reason="token_too_long_lived"}`).
- Tokens whose lifetime equals the cap, or exceeds it only by up to `clock_skew`, are accepted (single grace window to absorb minor issuer clock/rounding differences).

Choose a value aligned with your issuer's access-token TTLs — for example, if access tokens are issued with a 15-minute lifetime, a cap of 20–30 minutes (at most ~2x the expected lifetime) blocks accidentally or maliciously long-lived tokens while allowing normal issuance. Do not set the cap below the TTL your issuer actually issues. See [Configuration reference](configuration.md#token) for field details.

### Extra claims example

```yaml
headers:
  identity:
    extra_claims:
      X-Gorp-Tenant: tenant_id
      X-Gorp-Roles: roles
```

Token payload:

```json
{
  "iss": "https://idp.example.com",
  "sub": "u-1042",
  "aud": "api",
  "exp": 1790000900,
  "tenant_id": "acme",
  "roles": ["admin", "billing"]
}
```

Upstream receives:

```text
X-Gorp-Tenant: acme
X-Gorp-Roles: admin billing
```

Numbers and booleans become decimal/`true`/`false` strings; arrays are joined with single spaces. These headers are injected after inbound header filtering, so clients cannot spoof them.

## JWK requirements

Gorp fetches a standard `{"keys":[...]}` JWKS document. During refresh:

- The entire document must consist of **public** keys (`IsPublic()`), valid JWKs, and at least one key with a non-empty `kid`. JWKS containing private key material is rejected.
- Keys without a `kid` are ignored (if no usable keys remain, the refresh fails).
- Duplicate `kid`s fail the refresh.
- For each key, Gorp precomputes whether it is valid for its declared `alg` (or all compatible algorithms if `alg` is omitted):
  - RSA keys need at least `token.min_rsa_bits` bits (default 3072; `weak_key` otherwise)
  - `ES256` requires a P-256 key; `ES384` requires P-384
  - `ML-DSA-*` requires matching parameter set
  - `EdDSA` requires an Ed25519 public key
- At request time, JWK `use` must be empty or `sig`; other values are rejected as `invalid_token`. If JWK `alg` is set, it must equal the token header `alg` (`key_algorithm_mismatch`).

Example JWKS entries:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "rsa-ps256-001",
      "use": "sig",
      "alg": "PS256",
      "n": "...",
      "e": "AQAB"
    },
    {
      "kty": "EC",
      "kid": "ec-es256-001",
      "use": "sig",
      "alg": "ES256",
      "crv": "P-256",
      "x": "...",
      "y": "..."
    },
    {
      "kty": "AKP",
      "kid": "mldsa-65-001",
      "use": "sig",
      "alg": "ML-DSA-65",
      "pub": "..."
    }
  ]
}
```

## Failure matrix

All authentication/authorization errors are JSON with `error` and `reason`. Every `401` from the proxy handler includes `WWW-Authenticate: Bearer error="invalid_token"`. Failures are counted in `gorp_auth_failures_total{issuer,alg,reason}`: `issuer` may be empty when not yet known, and `alg` is a supported algorithm or `unknown` for unsupported/missing header values. Overload and limit errors are listed for completeness; their behavior is in [Routing and resilience](routing-and-resilience.md).

| Condition | Status | `error` | `reason` |
|---|---:|---|---|
| No `Authorization` header | 401 | `unauthorized` | `missing_token` |
| Malformed `Authorization` scheme / empty bearer / multiple `Authorization` values / not compact 3-part JWS / missing `kid` / invalid JSON / non-canonical base64url / unsupported or malformed `crit`/`b64` | 401 | `unauthorized` | `invalid_token` |
| Token longer than `token.max_size_bytes` | 401 | `unauthorized` | `token_too_large` |
| `iss` does not match any configured issuer | 401 | `unauthorized` | `unknown_issuer` |
| Post-claim issuer mismatch (defensive) | 401 | `unauthorized` | `wrong_issuer` |
| `alg` not allowed for this issuer (including `none`, HMAC, unknown) | 401 | `unauthorized` | `unsupported_alg` |
| `kid` not found in issuer's cached JWKS (after one allowed refresh) | 401 | `unauthorized` | `unknown_kid` |
| JWK `alg` does not equal token `alg` | 401 | `unauthorized` | `key_algorithm_mismatch` |
| RSA key below `token.min_rsa_bits` (default 3072 bits; lowest configurable 2048) | 401 | `unauthorized` | `weak_key` |
| Key type/curve/parameters do not match `alg` | 401 | `unauthorized` | `invalid_token` |
| Signature verification fails | 401 | `unauthorized` | `bad_signature` |
| Token expired beyond clock skew | 401 | `unauthorized` | `expired` |
| `nbf` (or `iat`) is in the future beyond clock skew | 401 | `unauthorized` | `not_yet_valid` |
| None of the token audiences is in issuer `audiences` | 401 | `unauthorized` | `wrong_audience` |
| Missing/invalid `sub`, `exp`, `aud`, invalid claim types, control characters, object extra claim, missing `iat` when `max_lifetime` is set | 401 | `unauthorized` | `invalid_claims` |
| `exp - iat` exceeds `token.max_lifetime + token.clock_skew` | 401 | `unauthorized` | `token_too_long_lived` |
| Valid token missing any route `required_scopes` | 403 | `forbidden` | `insufficient_scope` |
| Valid token issuer not in route `allowed_issuers` | 403 | `forbidden` | `issuer_not_allowed` |
| Valid token has no audience in route `allowed_audiences` | 403 | `forbidden` | `audience_not_allowed` |
| Concurrency limit reached | 503 | `service_unavailable` | `overloaded` (`Retry-After: 1`) |
| Path unmatched | 404 | `not_found` | — (no `reason` field) |
| URL longer than `server.max_url_length` | 414 | `uri_too_long` | — |
| Request body exceeds `server.max_request_body_bytes` | 413 | `payload_too_large` | — |
| Upstream timeout or request timeout | 504 | `gateway_timeout` | — |
| Upstream transport failure after retries | 502 | `bad_gateway` | — |

Example error body:

```json
{"error":"unauthorized","reason":"expired"}
```

Route policy checks happen **after** full token verification, so a valid token from a trusted issuer but forbidden on a route receives `403` without extra cryptographic work.

## JWKS behavior and rotation

- **Startup:** every issuer's JWKS is fetched concurrently (one fetch per issuer) before readiness can become `ready`. Failures are logged; the API stays unready (`503 jwks_unavailable`) while the background loop retries (every 15s).
- **Caching:** keys are indexed by `kid` and pre-validated. Requests never fetch JWKS unless an unknown `kid` arrives.
- **Conditional refresh:** Gorp sends `If-None-Match` / `If-Modified-Since` when it has `ETag` / `Last-Modified` values. `304 Not Modified` is a successful refresh (`result="not_modified"`) and keeps the current keys.
- **Refresh schedule:** the base interval is `issuers[].refresh_interval` (default 5m). A positive `Cache-Control: max-age` may **shorten** that interval but never lengthen it: the effective base is `min(max(max-age, 30s), refresh_interval)` (tiny positive values are floored at 30s unless the configured TTL is shorter, and overflowing max-age values are clamped safely). Each successful refresh schedules the next attempt with symmetric **±15% jitter** (multiplicative, so it never schedules in the past) to avoid synchronized refreshes across replicas. When `max_key_age` is configured, the jittered deadline is capped at `lastSuccess + max_key_age` so the schedule never exceeds the staleness bound. The background ticker wakes every 15s, so effective refresh granularity is up to ~15s after the deadline.
- **Failures:** the old key set stays active on fetch/parse failure; failures are counted in `gorp_jwks_refreshes_total{issuer,result="error"}` and exposed via `/admin/jwks`. Retries are gated by a jittered `RetryInterval` (default 5s ±15%; ~4.25-5.75s) and also require a background pass, which retries both loaded and not-yet-loaded caches after the backoff.
- **Key staleness cap (`max_key_age`):** optional per-issuer bound (default `0s` = unbounded) on how long cached keys remain usable without a successful refresh. Once `now - lastSuccess > max_key_age`, lookups fail closed as `401 unknown_kid`, `Ready()`/readiness becomes false (`503 jwks_unavailable`), and `/admin/jwks` reports `ready: false`. A successful refresh restores service immediately. This trades availability during long IdP/JWKS outages for bounded revocation staleness (keys rotated out by the issuer cannot remain accepted forever if refresh is blocked); set a finite value such as 24h–7d appropriate to your refresh interval and token lifetime.
- **Unknown `kid`:** on a valid-looking token with an unknown `kid`, Gorp performs one synchronous refresh if at least 10s have passed since the last attempt (cooldown). If another refresh (unknown-kid or background) is already in flight, concurrent unknown-kid lookups fail fast with `unknown_kid` instead of queuing behind the refresh; a later request retries after the in-flight refresh completes. Repeated bogus `kid`s cannot force a fetch per request or pile up goroutines during a slow fetch.
- **Fetch limits:** 1 MiB response body, per-fetch timeout `refresh_timeout` (default 5s), HTTP client timeout 15s. Redirects are permitted only within the same origin (scheme, host, and port as the configured `jwks_url`), at most 3 hops, and `https -> http` downgrades are always rejected; rejected redirects fail the refresh (surfaced via logs, `gorp_jwks_refreshes_total{result="error"}`, and `/admin/jwks`).
- **Reload requirement:** during hot reload, all issuers' initial fetches (performed concurrently) must succeed or the reload is rejected and the previous state stays active.

### Planned key rotation

1. Add the new key to the issuer JWKS **alongside** the current key(s). Both keys are now published with distinct `kid`s.
2. Switch token signing at the issuer to the new `kid`.
3. Gorp discovers the new key on its next scheduled refresh, or immediately on the first token with the new `kid` (subject to the 10s unknown-`kid` cooldown). No restart is needed.
4. Keep the old key published until all tokens signed with it have expired (max token lifetime + clock skew).
5. Remove the old key from JWKS. Gorp stops accepting it after the next successful JWKS refresh (bounded by `min(max-age, refresh_interval)`; lower `refresh_interval` or have the issuer send a shorter max-age if you need faster removal propagation).

**Revocation semantics:** Gorp is a local verifier. Removing a key from JWKS stops future tokens signed by it once caches refresh, but already-issued tokens stay valid until `exp` (or until keys are removed from the cache). Use short token lifetimes for sensitive scopes; there is no per-token revocation list or introspection check in v0.1.

**Emergency issues:** set a shorter `refresh_interval` (a shorter `Cache-Control: max-age` can also shorten the effective interval down to the 30s floor) for faster propagation. There is no admin "purge keys" endpoint; you can hot reload a config that temporarily narrows the issuer's `algorithms` or rotates the issuer/audience policy, or restart pods.

## Testing tokens and negative cases

The companion lab repository ([`lochgeo/gorp-lab`](https://github.com/lochgeo/gorp-lab), `token-gen`) generates valid and deliberately invalid tokens for local verification. Clone it next to Gorp (`make lab-up` in `gorp-lab` builds `../gorp` automatically). Common commands:

```sh
# Valid ML-DSA-65 token with default issuer/audience/scope
TOKEN=$(cd gorp-lab && go run ./token-gen --alg ML-DSA-65)

# Include tenant_id=acme for extra_claims mapping
TOKEN=$(cd gorp-lab && go run ./token-gen --alg ES256 --tenant-id acme \
  --sub alice --aud orders-api --scope "orders:read orders:write")

# Negative variants (signature is still valid unless --invalid-signature)
go run ./token-gen --alg ML-DSA-65 --invalid-signature
go run ./token-gen --alg PS256 --expired
go run ./token-gen --alg ES256 --not-yet-valid
go run ./token-gen --alg ES256 --wrong-audience
go run ./token-gen --alg ML-DSA-65 --wrong-issuer
```

Manual checks against a running lab (`make lab-up`):

```sh
curl -i -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/whoami
curl -i http://127.0.0.1:8080/whoami                                   # 401 missing_token
curl -i -H "Authorization: Basic abc" http://127.0.0.1:8080/whoami      # 401 invalid_token
curl -s -H "Authorization: Bearer $(cd gorp-lab && go run ./token-gen --alg PS256 --invalid-signature)" \
  -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/whoami         # 401 bad_signature
```

Useful debugging endpoints while testing:

```sh
curl -s http://127.0.0.1:9091/admin/jwks | jq
curl -s http://127.0.0.1:9090/metrics | grep '^gorp_auth_failures_total'
```

The lab `token-gen` rejects unsupported algorithms (`none`, `HS256`, `RS1`, unknown) with a non-zero exit and empty stdout; use a small Go/script test if you need to craft malformed tokens that the generator intentionally refuses.

**Independent JOSE interop vectors:** `internal/auth/testdata/interop/` contains tokens and a JWKS generated by the independent JavaScript `jose` library (not go-jose) for all nine supported algorithms, plus negative wrong-`kid` / algorithm-key mismatch vectors. `go test ./internal/auth/...` runs them via `TestInteropVectorsFromJose`; see the fixture `README.md` and `generate.mjs` for provenance and regeneration.

## Enterprise issuer patterns

- **One issuer per environment/tenant boundary:** simpler policy and independent key rotation; use route `allowed_issuers` to bind paths to the right issuer and route `allowed_audiences` to narrow APIs.
- **Shared issuer, multiple audiences:** typical for an internal IdP issuing tokens for many APIs. Configure all accepted API audiences on the issuer and enforce narrower audiences per route.
- **Multiple issuers:** workforce IdP plus partner/customer IdP(s). Each issuer has its own `jwks_url`, algorithms, audiences, and refresh cadence. See [Multi-issuer workforce and partners](recipes/multi-issuer-workforce-and-partners.md).
- **Audience and scope naming:** treat `aud` as the resource API identifier and `scope` as fine-grained permissions. Gorp has no scope hierarchy; require every needed scope explicitly on the route.
- **Clock skew:** 30s is a reasonable default. Reduce to 5–10s only if your IdP and nodes have reliable time sync; raising it beyond 60s extends the effective validity of expired tokens.
- **PQC migration:** overlap classical and ML-DSA keys/algorithm allowlists, then narrow per route. See [Post-quantum migration](recipes/pqc-migration.md).
