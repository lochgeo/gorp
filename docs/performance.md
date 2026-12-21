# Performance and sizing

This page collects measured numbers, the methodology behind them, and a practical sizing model for Kubernetes. Treat local numbers as a starting point for capacity planning, not a guarantee: CPU model, container CPU limits/throttling, token size, algorithm mix, network topology, TLS termination, and upstream latency all move the result.

## What the request path costs

Per proxied authenticated request, Gorp does work in four buckets:

1. **HTTP server / proxy plumbing** — request parsing, route match, header filtering, request ID, response copy, metrics observations.
2. **JWS verification** — JSON/base64 decoding, signature verification with the selected algorithm, claims validation.
3. **Feature policies** — issuer/audience/scope checks, identity header injection, extra claims extraction (only when configured), response header strip/set.
4. **Transport** — connection reuse, request write, response header/body copy; TLS if an upstream is `https://` (handshake amortized over keep-alive connections).

Algorithm choice is the largest controllable CPU factor: ML-DSA signatures are larger to parse and verify than ECDSA, and ML-DSA-87 is the most expensive supported algorithm.

## Local benchmark environment

The measurements on this page were taken on:

- Windows development laptop, AMD Ryzen 5 4600H (6 cores / 12 logical processors), Go 1.27.5
- `gorp` proxy + [`gorp-lab`](https://github.com/lochgeo/gorp-lab) resource server + `gorp-lab` load generator on the same machine over loopback
- Plain HTTP (no TLS), synthetic small claims, pre-generated token pools (tokens are **not** signed per request)
- Gorp at v0.1.0 (December 2026): go-jose based verifier, sharded per-IP rate limiter, deep `--check-config` — tables below were refreshed with runs against this code. The verifier microbenchmarks therefore predate the direct stdlib verifier (which roughly quarters per-verification bytes/allocations; see the darwin baseline in `benchmarks/`) and will be refreshed on this reference machine in a follow-up.

Because all three processes share CPU, these numbers are conservative relative to a dedicated Gorp pod with remote load generator and upstreams — but they also exclude real network/CNI/TLS costs.

## End-to-end benchmark: 1,000 RPS, 5s per scenario

From `make benchmark` (`results/benchmark.csv` in the `gorp-lab` repository), with 100 concurrent requests unless noted. Every scenario completed with **0 errors**.

| Scenario | Algorithm | RPS | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---:|---:|---:|---:|
| baseline-no-token (`/health`) | NONE | 1000.11 | 0.000 | 0.573 | 0.768 |
| PS256 | PS256 | 1000.02 | 0.530 | 1.071 | 1.587 |
| PS384 | PS384 | 1000.02 | 0.532 | 1.296 | 1.656 |
| RS256 | RS256 | 1000.01 | 0.532 | 1.082 | 1.599 |
| ES256 | ES256 | 1000.01 | 0.531 | 1.050 | 1.117 |
| ES384 | ES384 | 999.99 | 1.145 | 2.083 | 2.465 |
| ML-DSA-44 | ML-DSA-44 | 1000.07 | 0.530 | 1.078 | 1.596 |
| ML-DSA-65 | ML-DSA-65 | 999.91 | 0.536 | 1.115 | 1.621 |
| ML-DSA-87 | ML-DSA-87 | 999.92 | 1.051 | 1.639 | 2.163 |
| mixed (9 algorithms) | MIXED | 1000.05 | 0.541 | 1.606 | 2.139 |
| mixed, concurrency 100 | MIXED | 999.83 | 0.541 | 1.592 | 2.108 |
| mixed, concurrency 500 | MIXED | 1000.00 | 0.538 | 1.592 | 2.101 |
| mixed, concurrency 1000 | MIXED | 999.89 | 0.539 | 1.590 | 2.103 |
| mixed, max conns/host 50 | MIXED | 1000.05 | 0.534 | 1.564 | 1.645 |
| mixed, max conns/host 200 | MIXED | 1000.05 | 0.535 | 1.572 | 1.779 |

At 1,000 RPS the gateway is far from saturation; latency is dominated by HTTP/loopback/token verification and stays in the low milliseconds even with 1,000 concurrent requests (because the generator only keeps as many requests in flight as the arrival rate and latency imply).

## CPU cost per request

Measured by running a 2,000 RPS, 10-second, 200-concurrency load against the mixed/selected workload and reading Gorp's process CPU time delta (20,000 completed requests per run, 0 errors). Lab RSA keys are 3072-bit (PS256/RS256) and 4096-bit (PS384), so the RSA rows reflect those sizes regardless of the 2048-bit `token.min_rsa_bits` default:

| Workload | Gorp CPU per request (approx.) | Notes |
|---|---:|---|
| ES256 only | ~0.57 ms | Fastest supported classical path |
| PS256 only | ~1.10 ms | RSA-3072 verification + larger parse cost than ES256 |
| ML-DSA-65 only | ~1.05 ms | Post-quantum verification |
| ML-DSA-87 only | ~1.25 ms | Largest signatures and highest verification cost |
| Mixed 9-algorithm equal-weight | ~1.06 ms | Weighted average of the nine lab algorithms |
| EdDSA (microbenchmark only) | ~0.45–0.50 ms equivalent | Microbenchmark verify ~81µs vs ES256 ~101µs, scaled by the ES256 end-to-end cost |

These numbers include the full Gorp process work: HTTP proxy, metrics label observations, in-flight atomics, request ID generation, header filtering, identity injection, verification, and response copying. Measurements have normal laptop noise (±10–15%); remeasure on your hardware/container platform for authoritative capacity planning.

### Verifier microbenchmarks

`make bench` (Go benchmarks, `-benchmem`) isolates `auth.Verifier.Verify` including parsing, JWKS lookup, prepared key validation, signature verification, and claims checks. The table below is from a fresh local `go test -run '^$' -bench BenchmarkVerify -benchmem -count=3 ./internal/auth` run on 2026-12-19 against v0.1.0 code on the laptop above (medians of 3), using the test-harness key sizes: RSA **2048-bit** (the current `token.min_rsa_bits` default) for PS256/PS384/RS256, ECDSA P-256 (ES256) / P-384 (ES384), Ed25519 (EdDSA), and the ML-DSA parameter sets for ML-DSA-44/65/87.

| Algorithm | Time per verify | Bytes allocated | Allocations |
|---|---:|---:|---:|
| PS256 | ~64.1 µs | ~10,283 B | 125 |
| PS384 | ~61.5 µs | ~10,521 B | 125 |
| RS256 | ~59.7 µs | ~10,331 B | 121 |
| ES256 | ~100.9 µs | ~9,697 B | 132 |
| ES384 | ~798.1 µs | ~10,299 B | 140 |
| ML-DSA-44 | ~175.7 µs | ~14,883 B | 110 |
| ML-DSA-65 | ~256.7 µs | ~16,435 B | 110 |
| ML-DSA-87 | ~395.4 µs | ~19,511 B | 110 |
| EdDSA | ~81.2 µs | ~8,357 B | 110 |

(ES384 uses P-384, which is noticeably slower than P-256 on this CPU. At 3072-bit harness keys the RSA rows previously measured ~207–238 µs and ~53 KB per verify; the 2048-bit default is roughly 4× cheaper. These microbenchmarks run in isolation; full proxy CPU per request above includes HTTP, metrics, and copy overhead. Absolute times vary with hardware and load; use the regression workflow below for commit-to-commit comparisons.)

Run them yourself:

```sh
cd gorp
make bench
# or: go test -run '^$' -bench . -benchmem ./internal/auth ./internal/proxy
```

## Saturation and memory

- On this single shared laptop, an equal-weight mixed workload offered at 10,000 RPS with concurrency 100 peaked around **~3,400 RPS with 0 errors** in a 3-second run when Gorp, the load generator, and the resource server all competed for the same 6 cores/12 threads. That number reflects the shared machine, not a Kubernetes pod ceiling.
- Offering 10,000 RPS with concurrency 500 on the same machine saturated it and produced load-generator timeouts; this is expected when a single laptop runs every component.
- ML-DSA-65 saturation sweep (December 2026, 10s runs, concurrency 500): clean to 5,000 RPS (p99 ~4–5 ms); latency knee at ~6,000 RPS (p99 ~41 ms, still 0 errors); borderline/bistable at 6,500–7,000 RPS in 5s bursts; hard failure by 7,500 RPS (4.5% errors, achieved capped ~7,070 RPS) and collapse at 8,000 RPS (achieved ~5,033 RPS, p50 ~61 ms). A no-auth baseline stayed clean at 8,000 RPS (p99 ~1.2 ms), so the break is verification CPU on the shared machine. (Windows loadgen runs above ~6,000 RPS for 10s also hit a generator-side `thread exhaustion` limit; the 5s bursts above that rate avoid it.)
- All-algorithm spot check at 5,000 RPS (10s, concurrency 500): every algorithm held the rate with 0 errors except ML-DSA-87 (1 transport error, p99 ~94 ms) and fat-PS384 (below). EdDSA had the cleanest tail (p99 ~1.9 ms).
- Fat-JWT spot check (1 KiB synthetic `app_data` claim per token, same 5,000 RPS shape): negligible change for most algorithms (e.g. fat-ES256 p99 ~2.3 ms, fat-ML-DSA-65 ~4.7 ms, fat-EdDSA ~2.2 ms), but tail amplification for the already CPU-edge paths — fat-ES384 p99 ~107 ms (vs ~16 ms unfat) and fat-PS384 ~37 ms with 12 errors in 50,000.
- Memory: after benchmark traffic Gorp's Windows process showed roughly **~22 MB working set / ~56 MB private bytes**. The 1Gi memory request in the reference manifest is far above steady-state needs; Go GC grows heap with concurrency and buffer sizes, so allow modest headroom rather than 4Gi limits.

## Kubernetes sizing model

CPU semantics matter more than the arithmetic:

- **`requests.cpu`** is the scheduler reservation/guaranteed share under contention; it does **not** cap usage.
- **`limits.cpu`** is a hard CFS quota per pod. With a `400m` limit, a pod can consume at most 0.4 CPU on average per 100ms period and will be throttled at the quota, which shows up as p99 spikes when saturated.
- For the reference manifest (`2 pods × 100m request / 400m limit`): each pod can burst to 0.4 CPU if the node is idle, so two pods give at most **0.8 CPU** total; under heavy node contention they are guaranteed only 0.2 CPU total.

Theoretical ceiling per pod from CPU cost: `pod_cpu / cpu_seconds_per_request`. Planning numbers below apply ~30–40% headroom on top of the theoretical ceiling.

| Workload | CPU ms/request | Theoretical RPS @ 0.1 CPU/pod | @ 0.4 CPU/pod | 2 pods @ 0.4 limit (ceiling) | Planning range, 2 pods @ 400m limit |
|---|---:|---:|---:|---:|---:|
| ES256 only | 0.57 | ~175 | ~702 | ~1,404 | ~850–1,000 RPS |
| PS256 only | 1.10 | ~91 | ~364 | ~727 | ~440–510 RPS |
| ML-DSA-65 only | 1.05 | ~96 | ~383 | ~766 | ~460–540 RPS |
| ML-DSA-87 only | 1.25 | ~80 | ~321 | ~643 | ~390–450 RPS |
| Mixed 9 algorithms | 1.06 | ~94 | ~377 | ~754 | ~450–530 RPS |

If pods are squeezed to roughly their 100m requests under contention, divide the 400m column by four (~80–175 RPS per workload per pod; e.g. mixed ~94 RPS/pod ceiling, ~190 RPS total before headroom).

### Sizing formula

```
required_vCPU = target_RPS * cpu_seconds_per_request / target_utilization
replicas      = ceil(required_vCPU / per_pod_cpu_budget)
```

Use `target_utilization` around `0.6–0.7` so CPU bursts, GC, and retries have headroom. `per_pod_cpu_budget` should respect the CPU limit (or a lower sustained budget you choose to avoid throttling).

Examples with mixed traffic (`cpu_seconds_per_request = 0.001061`):

| Target | CPU at 100% | vCPU at 70% util | Pods at 400m limit | Pods at 1 CPU limit |
|---:|---:|---:|---:|---:|
| 500 RPS | 0.53 CPU | ~0.76 | 2 pods | 1 pod (use ≥2 for HA) |
| 1,000 RPS | 1.06 CPU | ~1.52 | 4 pods | 2 pods |
| 2,000 RPS | 2.12 CPU | ~3.03 | 8 pods | 4 pods |
| 3,000 RPS | 3.18 CPU | ~4.55 | 12 pods | 5 pods |

The reference 2-pod × 400m deployment should be planned for **roughly 450–530 mixed RPS** end-to-end (up to ~750 on a quiet node). To exceed that, raise CPU limits per pod (for example 1 CPU per pod gives theoretical ~943 mixed RPS/pod) and/or add replicas, then validate in-cluster.

Use `server.max_in_flight` and `routes[].max_in_flight` to keep queues bounded when traffic exceeds capacity; requests beyond the cap get fast `503 overloaded` responses instead of long tail latency.

## Tuning checklist

1. **Algorithm mix:** ES256 and EdDSA are cheapest; ML-DSA-87 is the most expensive supported algorithm (~395 µs verify vs ~101 µs for ES256 in the microbenchmarks above) and produces much larger tokens. Size for the worst expected mix.
2. **Token size:** keep claims small; `max_size_bytes` only caps abuse, it does not shrink normal tokens. ML-DSA-87 tokens are several KB before headers.
3. **Connection reuse:** keep `max_idle_conns_per_host` high enough for peak concurrency (default 128). Avoid very low `max_conns_per_host` unless the upstream needs protection.
4. **Retries:** keep `retries: 0` for non-idempotent routes; retries on GET routes add load when upstreams are slow. Use short `upstream_timeout` with `request_timeout` budgeted across attempts.
5. **Timeouts:** set upstream and request timeouts below client/ingress timeouts so Gorp fails cleanly instead of holding concurrency slots.
6. **Concurrency limits:** set route and global `max_in_flight` below saturation so overload produces controlled 503s rather than p99 explosion.
7. **Access logs:** keep `logging.access_log_sample_rate` at `0` or small (`0.01` or less) for high RPS; use metrics and sampled logs instead of full request logging.
8. **Headers:** enable header allowlists and avoid passing unnecessary large headers; header filtering is cheap, but network and upstream parsing are not free.
9. **Response hygiene:** strip/set only what you need; the work is negligible per header, but huge response header sets are still copied by Go's proxy.
10. **Hot reload and admin:** file watching hashes two small files every 2s — negligible. pprof is disabled by default; don't leave it on unless profiling.
11. **Kubernetes CPU limits:** prefer fewer throttled pods with realistic limits over many pods pinned at 400m; watch `container_cpu_cfs_throttled_seconds_total` and p99 latency.
12. **Load generator placement:** do not run the load generator on the same CPU-starved node as Gorp; measure from a separate node/namespace with realistic TLS/ingress/network path.
13. **Verified-token cache (opt-in, default off in v0.2):** `token.verified_cache` caches successful verifications only, with entry lifetime clamped to `min(ttl, exp + clock_skew − admission)` (no sliding renewal), hard entry/byte caps with LRU eviction, hits gated on issuer keys being within `max_key_age`, and hit/miss/eviction counters (`gorp_verified_token_cache_*`) as the only visibility. Verification is ~16-27% of shared-laptop per-request CPU, so token-reusing workloads can save most of that share, but caching adds up to the TTL cap of revocation/key-rotation lag for opt-in operators and gives zero benefit for one-shot or invalid-token traffic. Rationale, hit-rate model, and the security analysis are recorded in [Verified-token cache evaluation](verified-token-cache-evaluation.md); configure it via the [`token` reference](configuration.md#token).

## Benchmark methodology

The lab is intentionally a separate repository: [`https://github.com/lochgeo/gorp-lab`](https://github.com/lochgeo/gorp-lab). Clone the two repositories side by side; `make lab-up` in `gorp-lab` builds Gorp from the sibling `../gorp` checkout (or set `GORP_BIN=/path/to/gorp`):

```sh
git clone https://github.com/lochgeo/gorp.git
git clone https://github.com/lochgeo/gorp-lab.git
cd gorp-lab
make lab-up
make benchmark                     # default: 1000 RPS, 5s, concurrency 100/500/1000
make load-rsa RATE=2000 DURATION=10s CONCURRENCY=200
make load-ecc
make load-mldsa65
make load-mixed
make lab-down
```

`gorp-lab/loadgen`:

- Pre-generates a pool of valid tokens per selected algorithm **before** the timed run; it never signs per request. Token TTL is extended to cover the run.
- Dispatches at a controlled target rate (absolute schedule), with a concurrency semaphore; if slots are busy it waits (actual throughput can fall below target and latency grows, which is what you want to observe).
- Records p50/p95/p99 latency (milliseconds, nearest-rank over completed attempts including errors), status counts, error counts, actual RPS (`completed / elapsed`), and optional per-algorithm breakdown for mixed runs.
- Writes optional JSON (`--json-out`) and CSV (`--csv-out`) summaries; `make benchmark` aggregates the scenario CSV.

For cluster testing, place the load generator on a separate node or run multiple generator processes, and include your real ingress/TLS/DNS path plus realistic token sizes and upstream latency. Compare Gorp's process/container CPU (`container_cpu_usage_seconds_total`) against achieved RPS to derive your own `cpu_seconds_per_request`, then apply the sizing formula above.

## Benchmark regression tracking

A scheduled/manual workflow (`.github/workflows/benchmarks.yml`; Mondays 06:00 UTC and `workflow_dispatch`) tracks microbenchmark regressions against the committed baseline in `benchmarks/baseline.txt`:

- Runs `go test -run '^$' -bench . -benchmem -benchtime=1s -count=6 ./internal/auth ./internal/proxy` with `GOMAXPROCS=4`.
- Compares the fresh run with `benchstat -ignore goos,goarch,cpu -alpha 0.05` so a runner with a different CPU model/core count can be compared against the baseline (the `-4` GOMAXPROCS suffix keeps benchmark names aligned).
- Fails when a statistically significant regression exceeds the thresholds: `sec/op` **+25%**, `B/op` **+10%**, or `allocs/op` **+10%** (overridable via `BENCH_MAX_TIME_REGRESSION_PCT`, `BENCH_MAX_BYTES_REGRESSION_PCT`, and `BENCH_MAX_ALLOCS_REGRESSION_PCT`). The benchstat report is written to the job summary, and `benchmarks/baseline.txt`, `current.txt`, `report.txt`, and `comparison.csv` are uploaded as the `benchmark-results` artifact.

### Refreshing the baseline

Refresh `benchmarks/baseline.txt` when test keys, dependencies/toolchain, benchmark definitions, or the reference environment change, or when an intentional performance trade-off is accepted:

```sh
GOMAXPROCS=4 go test -run '^$' -bench . -benchmem -benchtime=1s -count=6 ./internal/auth ./internal/proxy > benchmarks/baseline.txt
```

Run the command on the reference laptop described above, or download `current.txt` from a green workflow run on `ubuntu-latest` and commit it as the baseline. Keep `GOMAXPROCS=4`, `-benchtime=1s`, and `-count=6` in sync with the workflow, commit the refreshed file (for example `perf(bench): refresh benchmark baseline`), and explain the reason in the PR description.

Alongside the Windows reference baseline, `benchmarks/baseline-darwin-arm64.txt` holds the same invocation captured on darwin/arm64 (Apple M4) for local comparisons on Apple Silicon — refresh it with the same command, substituting the output path, and keep it in sync when benchmarks or the toolchain change. CI continues to gate against `benchmarks/baseline.txt` only: `sec/op` is not comparable across machines, so compare darwin runs against the darwin baseline (its `B/op` and `allocs/op` columns also remain meaningful against the Windows baseline).

## Reproducibility notes

- All local numbers above are from this workspace's 6-core/12-thread laptop on Windows; Linux containers on server CPUs may be faster or slower depending on frequency and throttling. Re-run `make benchmark` and the CPU spot check on the target platform.
- `make bench` microbenchmarks are deterministic enough to track regressions across commits; the Benchmarks workflow compares them against `benchmarks/baseline.txt` with benchstat (see [Benchmark regression tracking](#benchmark-regression-tracking)).
- CI runs `go test -race ./...`, fuzz smoke (`FuzzVerifierVerify`), and a benchmark smoke (`-benchtime=100ms`) on Linux. Use CI for correctness/regression signals and a dedicated load environment for capacity numbers.
