# Verified-token cache evaluation

**Decision: no-go for v0.1 (deferred); implemented for v0.2 as opt-in, default off.** The v0.1 decision below stands for v0.1: full compact-JWS verification on every authenticated request remains the default and only behaviour unless an operator explicitly enables `token.verified_cache`. In v0.2 the maintainer accepted the bounded revocation/rotation lag for operators who opt in (see [What's coming in v0.2](roadmap.md#verified-token-cache-opt-in-default-off)), implemented with the safeguards in the "Conditions to revisit" checklist: SHA-256(token)+issuer+policy-generation keys, successes only, TTL clamped to `min(cap, exp + clock_skew − now)` with no sliding renewal, hard entry/byte caps with LRU eviction, `max_key_age` gating on hits, hit/miss/eviction counters only, per-request route policy enforcement, and an empty cache on hot reload. The decision and its rationale are also recorded in the [tuning checklist](performance.md#tuning-checklist).

This page records the evaluation requested for an optional, default-off cache of successful verifications: profile evidence, a hit-rate model, the memory bound, and the security trade-off. It is intended to prevent revisiting the idea without new evidence.

## What was evaluated

A bounded cache of *successful* verifications in front of `auth.Verifier.Verify`:

- **Key:** SHA-256 of the compact token (never the raw token), scoped by issuer and verification-policy generation.
- **Value:** an identity snapshot (subject, issuer, audiences, scopes, client ID, expiry, configured extra claims).
- **TTL:** `min(remaining token validity, configured cap)`, for example 30-60 seconds; expired tokens are never cached.
- **Admission:** successful verifications only; invalid, expired, weak-key, or otherwise rejected tokens always go through full verification and are never cached.
- **Bounds and visibility:** hard maximum entry count with eviction, and hit/miss/eviction counters only (no token hashes or identity values in logs, metrics, or admin endpoints).
- **Default:** off (opt-in) if ever implemented; per-request route policy (allowed issuers/audiences, required scopes) would still be evaluated from the cached identity on every request.

## Profile evidence

### Available measurements

Isolated saturation profiling at 10K/15K RPS from issue #44 is not yet available: the current 10,000 RPS offered-load experiment ran Gorp, the load generator, and the upstream on the same 6-core/12-thread laptop and peaked around ~3,400 RPS. That run cannot attribute CPU share to verification at the saturation knee, so the numbers below are local microbenchmarks and end-to-end spot checks, not an isolated saturation profile.

Verifier microbenchmarks from [Performance and sizing](performance.md#verifier-microbenchmarks) (2026-12-19, AMD Ryzen 5 4600H, Go 1.27.5, go-jose verifier; RSA keys were the then-default 3072-bit):

| Algorithm | Time per verify | Bytes allocated | Allocations | Verify-only CPU at 10K RPS |
|---|---:|---:|---:|---:|
| ES256 | 96.8 µs | 9,694 B | 132 | ~0.97 cores |
| EdDSA | 87.3 µs | 8,361 B | 110 | ~0.87 cores |
| PS256 | 226.8 µs | 53,303 B | 209 | ~2.27 cores |
| PS384 | 237.9 µs | 53,545 B | 209 | ~2.38 cores |
| RS256 | 207.2 µs | 53,485 B | 205 | ~2.07 cores |
| ES384 | 761.7 µs | 10,297 B | 140 | ~7.62 cores |
| ML-DSA-44 | 171.9 µs | 14,884 B | 110 | ~1.72 cores |
| ML-DSA-65 | 252.1 µs | 16,429 B | 110 | ~2.52 cores |
| ML-DSA-87 | 393.6 µs | 19,523 B | 110 | ~3.94 cores |

"Verify-only CPU at 10K RPS" is `time_per_verify × 10,000` CPU-seconds per wall-clock second, assuming 100% of requests are valid and verified. An equal-weight mix across all nine algorithms averages ~270.6 µs per verify, or ~2.71 cores at 10,000 RPS before any HTTP, proxying, metrics, or upstream work.

End-to-end measurements on the same shared laptop (which include HTTP/proxy/upstream work and are not isolated) put total Gorp CPU per authenticated request at roughly 0.60 ms (ES256), 0.83 ms (PS256), 0.94 ms (ML-DSA-65), and 1.58 ms (ML-DSA-87), with a mixed workload at ~1.31 ms. Against those numbers, verification is roughly 16-27% of measured per-request CPU (ES256 ~16%, PS256 ~27%, ML-DSA-65 ~27%, ML-DSA-87 ~25%, mixed ~21%). A perfect cache would remove most of that share but cannot remove HTTP, header, metrics, copy, or upstream cost.

### What is still missing

Before adopting a cache, issue #44 must produce an isolated profile (separate load generator and upstream hosts/pods) at 10K and 15K offered RPS with per-algorithm mixes, reporting where CPU is actually spent at the saturation knee: JWS parse vs. signature verification vs. HTTP/proxy/upstream work. Without that profile we cannot show that verification is the limiting cost, or that caching changes the achievable throughput or replica count enough to justify its risks.

## Cache hit-rate model

Invalid tokens are never cached, so cache benefits apply only to valid-token traffic; an invalid-token flood still pays full verification cost and is handled by rate/admission limits instead.

For a client reusing one token at rate `r` requests/second with a sliding cache cap `C` seconds, one verification is needed per `C`-second window while the token is valid, so the steady-state hit fraction is:

```text
h = 1 - 1/(r × C)     for r × C >= 1   (otherwise h = 0)
```

If the token expires sooner than the cap (`L < C`), replace `C` with `L`. Single-use tokens (a new token per request) have `h = 0` regardless of cap.

| Requests/second per client (`r`) | Hit rate, `C = 30s` | Hit rate, `C = 60s` |
|---:|---:|---:|
| 0.1 (6/min) | 66.7% | 83.3% |
| 1 | 96.7% | 98.3% |
| 10 | 99.7% | 99.8% |
| 100 | 99.97% | 99.98% |

Real fleets mix traffic classes, and overall hit rate is the valid-request-weighted average:

- Service-to-service clients reusing a 5-minute token at 1-10 req/s: ~96-99% hit rate during the token lifetime with a 30s cap.
- Browser/mobile clients that refresh tokens frequently but make a few requests per minute: moderate to low hit rate.
- Clients minting a fresh token per request or using short-lived one-shot tokens: 0% hit rate.
- Invalid/expired token traffic: 0% hit rate and no verification savings.

For example, a 90%/10% split between high-reuse clients (96.7%) and one-shot tokens (0%) yields ~87% overall hit rate; if the split is 50/50 it drops to ~48%. The benefit therefore depends entirely on the real token-reuse distribution, which should be measured on production traffic or a representative lab profile before implementation.

## Memory bound

Per-entry memory is the SHA-256 key (32 B), policy identifier, expiry/TTL timestamps, and the identity snapshot (strings and slices for subject, issuer, client ID, audiences, scopes, and any configured extra claims), plus Go map/eviction overhead: roughly 0.3-1 KiB per typical small-claims token, but identity strings can approach `token.max_size_bytes` (12 KiB default) if extra claims or long values are configured. Worst-case memory is therefore bounded by `max_entries × ~max_identity_size`, not by a small constant: 100,000 entries at ~1 KiB is tens of MiB (already comparable to Gorp's ~22 MiB laptop working set), while worst-case 12 KiB identities would be over 1 GiB. Any implementation would need a conservative entry cap, expiry sweeps, size accounting, and a flood benchmark; the cache also gives an attacker holding valid tokens a way to cause eviction churn.

## Security analysis

Caching successful verification changes two security guarantees that the current design makes explicitly:

- **Revocation and key-rotation lag.** A token verified before a JWKS update stays accepted from cache for up to the cache TTL (bounded by the 30-60s cap and token expiry) even if its signing key is removed from the issuer's JWKS. Normal JWKS refresh already introduces `refresh_interval`/max-age propagation; the cache adds up to `C` on top of that, and emergency key removal is no longer immediate for cached tokens.
- **`max_key_age` fail-closed weakening.** Today, once the last successful JWKS refresh is older than `max_key_age`, key lookups fail closed immediately (`401 unknown_kid`) and readiness reports `jwks_unavailable`. With a cache, previously verified tokens could continue to be accepted for up to `C` beyond the `max_key_age` boundary unless entries are also invalidated when keys become stale. Effective staleness tolerance becomes roughly `max_key_age + C`.
- **Validity window clamping.** Cache TTL must be clamped to the verifier's accepted expiry window (`exp + clock_skew - now`) so a cached entry can never outlive the token's allowed validity; `nbf`/`iat`/`max_lifetime` and claims are evaluated at admission and the claims cannot change for the same token hash.
- **Policy changes.** Issuer removal, algorithm removal, audience changes, `extra_claims` mapping changes, or stricter token limits must invalidate or be part of the cache key (policy generation). Route-level policies (`allowed_issuers`, `allowed_audiences`, `required_scopes`, header handling) must still be enforced on every request from the cached identity; only cryptographic/claims verification is skipped.
- **No failure caching.** Failed verification results must never be cached (prevents poisoning and keeps error handling identical). Cache lookup should happen after token size limits and issuer/policy scoping; cache hits must not bypass route authorization checks.
- **Data handling and leakage.** Keys must be SHA-256(token) only, never raw tokens; token hashes, subjects, claims, and identities must never appear in logs, Prometheus labels, `/admin/status`, or `/admin/jwks` (counts only). Memory still holds identity claims (potentially PII) until TTL expiry; heap dumps would expose those snapshots though not raw bearer tokens. Lookup timing should not expose whether a token hash exists beyond normal response differences, and cache metrics need bounded labels (global/issuer, no token-derived labels). The cache also does nothing for invalid-token floods, so it is not a DoS defense.

## Go/no-go decision

**No-go for v0.1 (deferred); full verification remains the default and only behavior.** Rationale:

1. **Missing isolated saturation evidence.** Issue #44 has not yet produced the separate loadgen/upstream saturation profile needed to show that verification limits throughput at 10K/15K RPS. Available numbers show verification is meaningful (~1-4 cores verify-only at 10K RPS depending on algorithm; ~16-27% of shared-laptop per-request CPU) but not dominant enough, and not measured in isolation, to justify a security trade-off now.
2. **Security cost vs. simple invariant.** The current guarantee is simple: every request is verified against the currently trusted JWKS, with immediate failure closed beyond `max_key_age`. A cache adds up to 30-60s revocation/rotation lag, weakens `max_key_age` fail-closed bounds, adds policy-generation invalidation complexity, and raises worst-case memory to `max_entries × identity size`.
3. **Uncertain benefit.** Hit rate is high only for clients reusing long-lived tokens at high rates and zero for one-shot tokens or invalid traffic; the actual valid-token reuse distribution has not been measured. A default-off feature with uncertain benefit and real security/complexity cost is not warranted.
4. **Cheaper levers first.** Algorithm mix (ES256/EdDSA are much cheaper than ES384/ML-DSA-87), CPU/replica sizing based on #44's isolated numbers, connection reuse, and token-size hygiene should be exhausted before caching verification results.

### Conditions to revisit

Reopen this evaluation only if all of the following hold:

- An isolated #44 saturation run (or equivalent production profile) shows verification is a material CPU bottleneck at the target RPS/algorithm mix, with measured CPU share and p99 impact.
- A representative token-reuse model shows a meaningful hit rate (for example, most valid requests reuse tokens within the cap) and estimates the expected CPU saved per request including hashing/lookup overhead.
- Security owners explicitly accept the bounded revocation/rotation/`max_key_age` lag and the memory/data-handling model above.

If revisited, implement it as an opt-in config option defaulting to off, with: SHA-256(token)+issuer+policy-generation keys (never raw tokens), successes only, TTL clamped to `min(cap, exp + clock_skew - now)`, hard entry/size bounds with eviction, metrics limited to hit/miss/evict counts, per-request route policy enforcement, invalidation/flush on policy reload, and tests/benchmarks covering TTL/exp clamping, rotation lag bound, failure non-caching, bounded memory under a valid-token flood, and CPU/request delta.
