# Recipe: Post-quantum migration (ML-DSA)

> **Terminology:** EdDSA (Ed25519) is a fast, compact **classical** signature algorithm supported by Gorp, but it is **not** post-quantum. The post-quantum options in Gorp are ML-DSA-44, ML-DSA-65, and ML-DSA-87 (FIPS 204, Go 1.27 `crypto/mldsa`, RFC 9964 JWK `kty: "AKP"`).

## Scenario

A bank wants to migrate bearer tokens from RSA/ECDSA to ML-DSA without a flag day. Requirements:

- Continue accepting `PS256`/`ES256` tokens while the IdP starts issuing ML-DSA tokens.
- Make ML-DSA-65 the primary PQC algorithm; optionally use ML-DSA-87 for high-assurance routes and ML-DSA-44 where token size matters.
- Understand and budget the CPU and bandwidth cost; avoid breaking clients with larger tokens.
- Keep an overlap window for old keys, and be able to roll back quickly.
- Scale capacity as PQC tokens become the majority.

Reference configuration: [`examples/pqc-migration.yaml`](../examples/pqc-migration.yaml).

## How Gorp handles mixed classical + PQC tokens

- `algorithms` on the issuer lists **all** currently accepted JWS algorithms (classical + ML-DSA). The JWS protected header `alg` selects the verification path and the JWK `alg`/`kid` selects the key.
- The JWKS publishes separate keys per algorithm with distinct `kid`s. Gorp pre-validates each key at refresh (ML-DSA public key parameters must match the JWK's `alg`).
- ML-DSA signatures are much larger than ECDSA: roughly 2.4 KB (ML-DSA-44), 3.3 KB (ML-DSA-65), and 4.6 KB (ML-DSA-87) raw, which become larger base64url strings inside the compact JWS. Raise `token.max_size_bytes` above the default 12288; the example uses **24576**. Gorp returns `401 token_too_large` when a valid token exceeds the cap.
- Algorithm policy is **per issuer**, not per route. You cannot say “`/api/pqc-pilot` accepts only ML-DSA” while the same issuer is also used by classical routes, unless you use a distinct issuer value/audience/realm. In the example the pilot route is separated by audience and scope while the issuer allows both classical and PQC algorithms. For strict per-route algorithm pinning, have the IdP issue pilot tokens under a separate `iss` (and add a second issuer entry with only ML-DSA algorithms), or split Gorp instances. Tightening the issuer's `algorithms` list to only ML-DSA is the final step once classical traffic is gone.

## Phased rollout plan

### Phase 0 — Sizing and client readiness

1. Inventory token lifetimes, max claim sizes, and client libraries. Ensure clients can send headers/tokens up to ~8–10 KB (reverse proxies, ingress header limits, service meshes, and some HTTP clients default lower).
2. Measure current gateway CPU and latency with [Performance and sizing](../performance.md). Local per-request CPU measurements: ES256 ~0.60 ms, PS256 ~0.83 ms, ML-DSA-65 ~0.94 ms, ML-DSA-87 ~1.58 ms (2,000 RPS loopback spot check); verifier microbenchmarks: ES256 ~113 µs, ML-DSA-65 ~249 µs, ML-DSA-87 ~386 µs.
3. Budget larger tokens on the network (request header bytes) and at ingress; confirm `server.max_header_bytes` is comfortable (1 MiB default is plenty; do not confuse token size with header size).

### Phase 1 — Publish overlapping keys and algorithms

1. IdP generates ML-DSA key(s), publishes them in JWKS alongside existing RSA/EC keys with distinct `kid`s and `alg` values.
   - AKP JWK example: `{"kty":"AKP","kid":"mldsa-65-2026-01","use":"sig","alg":"ML-DSA-65","pub":"..."}`.
   - Refer to RFC 9964 for AKP serialization; Gorp/go-jose rejects ML-DSA AKP keys without a valid `alg`/`pub`.
2. Update Gorp config (example file `docs/examples/pqc-migration.yaml`):

```yaml
token:
  clock_skew: 30s
  max_size_bytes: 24576
  algorithms: [PS256, ES256, ML-DSA-44, ML-DSA-65, ML-DSA-87, EdDSA]

issuers:
  - issuer: "https://idp.pqc-transition.example.com"
    jwks_url: "https://idp.pqc-transition.example.com/.well-known/jwks.json"
    audiences: [bank-api, pqc-pilot-api]
    algorithms: [PS256, ES256, ML-DSA-44, ML-DSA-65, ML-DSA-87, EdDSA]
    refresh_interval: 2m
    refresh_timeout: 5s
```

3. Validate with `--check-config`, reload/rollout. Confirm `/admin/jwks` shows the new `kid`s and `key_count` increased.
4. Track JWKS refresh at 2m and unknown-`kid` refresh (10s cooldown) so the first ML-DSA token can be accepted immediately after cooldown even before the next scheduled refresh.

### Phase 2 — Pilot route and token audience

The example separates a pilot audience and scopes:

```yaml
routes:
  - path: "/api/pqc-pilot"
    upstreams: ["http://pqc-pilot-1.internal:9000", "http://pqc-pilot-2.internal:9000"]
    auth: true
    allowed_issuers: ["https://idp.pqc-transition.example.com"]
    allowed_audiences: [pqc-pilot-api]
    required_scopes: [pqc:read]
    header_allowlist: [Accept, Content-Type, X-Request-Id]
    upstream_timeout: 5s
    request_timeout: 15s
    retries: 1
    max_in_flight: 250
    max_idle_conns_per_host: 64

  - path: "/api/classic"
    upstreams: ["http://api-1.internal:9000", "http://api-2.internal:9000"]
    auth: true
    allowed_issuers: ["https://idp.pqc-transition.example.com"]
    allowed_audiences: [bank-api]
    required_scopes: [api:read]
    header_allowlist: [Accept, Accept-Encoding, Content-Type, X-Request-Id]
    upstream_timeout: 2s
    request_timeout: 6s
    retries: 2
    max_in_flight: 600
```

1. Pilot clients request tokens with `aud: pqc-pilot-api` and `alg: ML-DSA-65` (or 44/87).
2. Run the negative/positive matrix:
   - ML-DSA-65 token to `/api/pqc-pilot` → 200
   - Old PS256/ES256 token to `/api/pqc-pilot` → note: it will still pass if it carries `pqc-pilot-api` and `pqc:read` because the issuer allows both; control this at the IdP by only issuing the pilot audience to PQC clients, or create a separate issuer string for strict algorithm enforcement.
   - ML-DSA token with wrong audience → 401 `wrong_audience`
   - Oversized token → 401 `token_too_large` (tune `max_size_bytes`)
   - Wrong/unknown `kid` → 401 `unknown_kid` (after cooldown refresh)
   - Malformed/corrupt ML-DSA signature → 401 `bad_signature`
3. Load test the pilot using the lab's ML-DSA token generator:
   ```sh
   make lab-up
   make load-mldsa65 RATE=1000 DURATION=10s CONCURRENCY=100
   make load-mldsa87 RATE=1000 DURATION=10s CONCURRENCY=100
   ```
   Compare achieved RPS/latency and CPU with `make load-ecc` and update Kubernetes CPU limits/replica counts if needed. Remember ML-DSA-87 is the most expensive; if pilot latency/cost is too high, keep ML-DSA-87 for low-volume high-assurance routes and use ML-DSA-65 broadly.

### Phase 3 — Expand traffic gradually

1. Increase the share of clients requesting ML-DSA-65 tokens (IdP policy or client rollout: 5% → 25% → 50% → 100%), watching:
   - `gorp_http_requests_total` status 4xx, `gorp_auth_failures_total{reason=~"token_too_large|unsupported_alg|bad_signature|unknown_kid"}`
   - p95/p99 proxy latency and upstream attempt latency
   - CPU throttling (`container_cpu_cfs_throttled_seconds_total`) and CPU usage vs limits
   - request header/body bytes at ingress/load balancer
2. Scale Gorp horizontally or vertically if CPU approaches 70% of limit or throttling appears. Use [Performance and sizing](../performance.md): mixed CPU rises from ~0.6–0.8 ms (ECDSA/RSA) to ~1.0–1.6 ms per request (ML-DSA-65/87), so the same pod count serves fewer RPS.
3. Verify all routes at 100% PQC: auth failures zero (other than expected negative tests), p99 within SLO, overload rejections absent.

### Phase 4 — Decommission classical algorithms

Wait at least **max token lifetime + clock skew + JWKS/refresh propagation time** after the last classical token was issued. Then:

1. Remove `PS256` and `ES256` from both `token.algorithms` and the issuer's `algorithms` via config save/hot reload (or rollout). Tokens still signed classically now fail with `401 unsupported_alg`.
2. Remove old classical keys from JWKS. Gorp drops them at the next successful refresh (`refresh_interval: 2m` or `Cache-Control: max-age`).
3. Keep a rollback plan: retain the old config revision and old private keys offline; rolling back requires re-adding the algorithm list and republishing the old public key in JWKS.

> Gorp has no per-algorithm success counter; to know classical issuance has stopped, rely on your IdP issuance metrics/client inventory, not Gorp. Auth failure metrics only show rejected tokens.

## Rollback plan

- **During pilot/expansion:** keep both classical and PQC keys in JWKS and both algorithms in allowlists until decommission. Rollback is simply directing clients/the IdP back to classical tokens; no Gorp change is needed while overlap exists.
- **After decommission:** restore the previous config (re-add algorithm names) via hot reload or rollout, republish the old classical public key in JWKS, update IdP policy, and wait for refresh. Keep old keys available for the documented rollback window (for example 30 days) then archive/destroy per key-management policy.

## Advanced variations

- **Strict per-route algorithm separation:** register a second issuer entry with a distinct `iss` (for example `https://idp.pqc.example.com`) whose `algorithms` is only ML-DSA, and add it to the PQC route's `allowed_issuers`. Tokens for that issuer must use that `iss` value; verify your IdP can emit it (often a separate authorization server/realm or token profile).
- **Hybrid/dual-token clients:** if clients must send classical and PQC credentials simultaneously, have upstreams or an outer component choose; Gorp accepts one compact JWS per request. A common pattern is separate routes or a client migration window rather than sending two tokens.
- **EdDSA as a performance bridge:** if you want smaller/faster tokens while PQC clients mature, add `EdDSA` (Ed25519 JWK `kty: "OKP"`, `crv: "Ed25519"`, `alg: "EdDSA"`). It is classical, not quantum-resistant; do not present it as PQC compliance.
- **ML-DSA-87 high-assurance routes:** issue ML-DSA-87 tokens only for high-value audiences/scopes; keep `max_size_bytes` high enough (e.g. 32768) and budget roughly 1.6 ms CPU/request on the reference laptop, scaling pods accordingly.
