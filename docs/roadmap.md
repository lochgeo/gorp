# What's coming in v0.2

This page describes the planned direction for the **v0.2.x** series. Nothing here is shipped in v0.1: configuration snippets are illustrative (field names may change before release, and `--check-config` will reject them until they do), and ordering within the series may move as profiling lands. The theme, in one line: **performance first** — measured in allocations and memory on the hot path — plus HTTP/2 ingress, an opt-in verified-token cache, and one breaking hardening change to header forwarding.

## Goals for the series

1. **Allocations and memory are the headline perf work.** v0.1's authenticated hot path is allocation-heavy for its size: the verifier microbenchmarks record roughly 8.4–19.5 KB and 110–140 allocations per verification depending on algorithm (see [Performance and sizing](performance.md#verifier-microbenchmarks)), and the authenticated proxy path allocates per request for header filtering, identity injection, metrics, and request-ID handling. On small CPU limits that allocation churn is GC pressure and cache misses paid on every request. v0.2 targets demonstrably lower `B/op` and `allocs/op` on the verifier and proxy benchmarks, and bounded, measured memory growth under load — including with the new cache enabled.
2. **HTTP/2 ingress without taking on TLS.** Serve HTTP/2 over cleartext (h2c) on the proxy listener so clients and ingresses that speak HTTP/2 can use it end-to-end inside the trusted boundary, while TLS termination stays where it is today: in front of Gorp. Gorp still never holds certificates or private keys.
3. **An opt-in verified-token cache.** Ship the cache evaluated in [Verified-token cache evaluation](verified-token-cache-evaluation.md) as a default-off option, with the safeguards from that evaluation built in from day one (see below). The v0.1 no-go decision stands for v0.1; for v0.2 the maintainer has accepted the bounded revocation/rotation lag for operators who opt in, in exchange for removing most signature-verification CPU for token-reusing workloads.
4. **Make header forwarding explicit (breaking).** Fulfil the promise already documented in [Configuration](configuration.md) and [Headers](headers.md): a config must declare its forwarding intent — an allowlist, or an explicit pass-through opt-in — instead of silently passing non-reserved client headers through with only a warning.

Explicitly **not** in v0.2.x, so the surface stays small: TLS termination, token introspection, JWE, WAF/body inspection, response caching, weighted or least-connections balancing, active upstream health checks, and clustered/distributed state or rate limiting. Those remain governed by the [scope and non-goals](README.md#scope-and-non-goals-v01), minus the HTTP/2 item below.

## Performance: allocations and memory first

Performance is the gating criterion for the series, not a cleanup task at the end. Concretely:

- **Re-baseline first.** Refresh `benchmarks/baseline.txt` and the tables in [Performance and sizing](performance.md) against v0.1 code on the reference environment, so every v0.2 change is measured against a like-for-like baseline (the current baseline predates some of the verifier numbers in the performance page).
- **Verifier hot path.** Reduce per-verification allocations: fewer JSON/base64 passes over header and payload (the payload is decoded once today when no extra claims are configured — keep it that way and extend the same discipline to the configured case), less allocation in RSA/ECDSA/ML-DSA verification wrappers, and no per-request key preparation (prepared keys are already cached at JWKS load; nothing key-shaped should be rebuilt per request).
- **Proxy hot path.** Extend the existing single-upstream fast path where it can be done safely, cut allocations in header filtering/identity injection and metrics label resolution, and avoid request clones and buffer churn on multi-upstream and retry paths. Route matching is already near-free (~42 ns/op, 0 allocs); it is not where the work is.
- **Memory bounds stay hard.** Every new in-memory structure ships with a cap and a flood test: the verified-token cache gets both an entry cap and a byte cap (identity snapshots can approach `token.max_size_bytes` each), transport pools and the rate limiter stay bounded, and heap growth under a valid-token flood is benchmarked, not assumed.
- **Regression gates tighten.** The benchmark workflow already fails on statistically significant regressions (`sec/op` +25%, `B/op` +10%, `allocs/op` +10%). For v0.2 the allocation thresholds are the point of the exercise: results are reported per benchmark in the workflow summary, and the headline tables in [Performance and sizing](performance.md) are updated with before/after numbers at release time. CPU per request is tracked alongside allocations — an allocation win bought with a CPU regression is not a win.
- **Isolated saturation profile (#44).** The separate-host load-generator/upstream profiling that issue #44 calls for is still the missing evidence for where CPU goes at the saturation knee. v0.2 work is sequenced so hot-path changes are validated against that profile where it matters most (cache sizing and defaults, HTTP/2 overhead), rather than against the shared-laptop numbers alone.

Exit criterion for the perf work: the published verifier and proxy benchmark tables show lower `B/op` and `allocs/op` than the refreshed v0.1 baseline on the same environment, with no `sec/op` regression beyond the workflow thresholds, and process memory under load is reported next to the throughput numbers — not just RPS.

## HTTP/2 and h2c ingress

- The proxy listener gains HTTP/2 support over cleartext (h2c) for use inside the trusted network boundary, behind the TLS-terminating ingress as today. HTTP/1.1 behaviour, including the WebSocket upgrade path in pass-through mode, is unchanged.
- This removes the v0.1 "no HTTP/2, h2c, or gRPC ingress" limitation for downstream HTTP/2 traffic and makes gRPC forwarding possible in principle (it needs HTTP/2 end-to-end). gRPC-specific handling — trailers, streaming, metadata-carried tokens — is evaluated during the series and lands only when it can be covered end-to-end by tests through the real handler, the same bar the `101 Switching Protocols` echo test sets today.
- Metrics and admin listeners are expected to stay HTTP/1.1 in v0.2; they are scraping/loopback surfaces, not client traffic.
- HTTP/2 overhead is measured and published like everything else in the series: if h2c costs more CPU or allocations per request than HTTP/1.1 on the same workload, the numbers say so in [Performance and sizing](performance.md) rather than being hidden behind a headline RPS.

## Verified-token cache (opt-in, default off)

The cache skips cryptographic re-verification for tokens already verified successfully, while every other check that makes Gorp safe keeps running per request. The design constraints from the [evaluation](verified-token-cache-evaluation.md) are requirements, not options:

- **Keys:** SHA-256 of the compact token, scoped by issuer and verification-policy generation — never the raw token, and no token hashes, subjects, or identities in logs, metrics labels, or admin output (hit/miss/eviction counters only).
- **Admission:** successful verifications only. Invalid, expired, or weak-key tokens are never cached and always pay full verification.
- **TTL:** clamped to `min(configured cap, exp + clock_skew − now)`; expired tokens are never served from cache. The cap example in the evaluation is 30–60 s, and the lag it adds on top of JWKS refresh is documented for operators.
- **Fail-closed preserved:** a cache hit is served only while the issuer's keys are within `max_key_age` (when configured), so the cache cannot extend trust beyond the existing staleness bound; policy changes flush or re-scope entries via the policy generation.
- **Authorization still per request:** route-level `allowed_issuers` / `allowed_audiences` / `required_scopes` and header handling are evaluated from the cached identity on every request; only signature/claims verification is skipped.
- **Bounds:** hard entry cap *and* byte cap with eviction, sized for the worst-case identity (up to `token.max_size_bytes`), with a valid-token flood benchmark proving memory stays bounded and eviction churn does not become a DoS amplifier.

Implemented as an opt-in, default-off option (the snippets above describe the shipped behaviour):

```yaml
token:
  verified_cache:
    enabled: false       # default off; strict --check-config accepts these fields
    max_entries: 10000   # 0 = default
    max_bytes: 16777216  # 0 = default
    ttl: 30s             # cap; each entry is clamped to min(ttl, exp + clock_skew − admission)
```

Cache hits additionally require the issuer's keys to be usable at lookup time (within `max_key_age` when configured), entries are scoped by SHA-256(token) + issuer + a verification-policy fingerprint, a hot reload starts from an empty cache, and `/admin/status` plus `gorp_verified_token_cache_*` metrics expose counts only.

## Breaking change: explicit header forwarding intent

v0.1 warns at startup/reload when no allowlist is configured but forwards non-reserved client headers anyway. In v0.2 (breaking changes are permitted in `0.x`), a configuration must state its intent one way or another:

- configure `headers.allowlist` (and/or route-level allowlists), or
- explicitly opt in to pass-through (the documented example name is `headers.mode: passthrough`).

`--check-config` and `--check-config-deep` will reject configs that declare neither, so the failure happens at deploy-gating time, not at 3 a.m. Migration notes, updated examples, and the strict-PCI recipes will be adjusted in the same release. WebSocket upgrades in pass-through mode are unaffected.

## Sequencing within v0.2.x

1. **Baseline and hot-path allocation work** (verifier and proxy), with refreshed benchmark tables — the foundation everything else is measured against.
2. **HTTP/2/h2c ingress** on the proxy listener, with HTTP/1.1-vs-HTTP/2 comparison numbers published; gRPC forwarding follows only with end-to-end coverage.
3. **Verified-token cache** behind the opt-in flag, landing with its flood/memory benchmarks and the security properties above; recommended cap/entry defaults are set from the isolated #44 profile and token-reuse measurements, not from the shared-laptop numbers.
4. **Header-forwarding hardening** with migration guidance in the changelog and example configs.

Each step updates [Performance and sizing](performance.md), the configuration reference, and `benchmarks/baseline.txt` in the same change, so the docs never describe a benchmark or a config knob that the code does not have.

## What success looks like

- Lower `B/op` and `allocs/op` on the verifier and authenticated-proxy benchmarks versus the refreshed v0.1 baseline, with CPU per verified request no worse — published, side by side, in [Performance and sizing](performance.md).
- HTTP/2 (h2c) client traffic served by the proxy listener inside the trusted boundary; HTTP/1.1 clients unaffected; no TLS private keys anywhere near Gorp.
- Token-reusing workloads can opt in to the verified-token cache and measurably cut verification CPU, with memory hard-bounded and the revocation-lag trade-off documented where operators will see it.
- No config silently forwards unfiltered client headers anymore: pass-through is a declared choice that `--check-config` can enforce.
