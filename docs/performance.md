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
- Latest code includes all 13 operational enhancements (metrics, request IDs, allowlists, admin, etc.)

Because all three processes share CPU, these numbers are conservative relative to a dedicated Gorp pod with remote load generator and upstreams — but they also exclude real network/CNI/TLS costs.

## End-to-end benchmark: 1,000 RPS, 5s per scenario

From `make benchmark` (`results/benchmark.csv` in the `gorp-lab` repository), with 100 concurrent requests unless noted. Every scenario completed with **0 errors**.

| Scenario | Algorithm | RPS | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---:|---:|---:|---:|
| baseline-no-token (`/health`) | NONE | 999.94 | 0.519 | 0.596 | 1.085 |
| PS256 | PS256 | 999.95 | 0.531 | 1.074 | 1.591 |
| PS384 | PS384 | 1000.05 | 0.531 | 1.563 | 1.695 |
| RS256 | RS256 | 999.99 | 0.529 | 1.063 | 1.579 |
| ES256 | ES256 | 1000.07 | 0.530 | 1.051 | 1.226 |
| ES384 | ES384 | 999.92 | 1.107 | 2.130 | 2.684 |
| ML-DSA-44 | ML-DSA-44 | 1000.04 | 0.532 | 1.115 | 1.637 |
| ML-DSA-65 | ML-DSA-65 | 999.98 | 0.531 | 1.126 | 1.635 |
| ML-DSA-87 | ML-DSA-87 | 999.94 | 1.046 | 1.621 | 2.181 |
| mixed (8 algorithms) | MIXED | 1000.04 | 0.544 | 1.588 | 2.102 |
| mixed, concurrency 100 | MIXED | 1000.06 | 0.535 | 1.579 | 2.096 |
| mixed, concurrency 500 | MIXED | 999.90 | 0.539 | 1.606 | 2.163 |
| mixed, concurrency 1000 | MIXED | 999.92 | 0.535 | 1.576 | 2.087 |
| mixed, max conns/host 50 | MIXED | 1000.05 | 0.540 | 1.604 | 2.163 |
| mixed, max conns/host 200 | MIXED | 999.97 | 0.535 | 1.583 | 2.107 |

At 1,000 RPS the gateway is far from saturation; latency is dominated by HTTP/loopback/token verification and stays in the low milliseconds even with 1,000 concurrent requests (because the generator only keeps as many requests in flight as the arrival rate and latency imply).

## CPU cost per request

Measured by running a 2,000 RPS, 5-second, 50-concurrency load against the mixed/selected workload and reading Gorp's process CPU time delta (10,000 requests per run):

| Workload | Gorp CPU per request (approx.) | Notes |
|---|---:|---|
| ES256 only | ~0.60 ms | Fastest supported classical path |
| PS256 only | ~0.83 ms | RSA verification + larger parse cost than ES256 |
| ML-DSA-65 only | ~0.94 ms | Post-quantum verification |
| ML-DSA-87 only | ~1.58 ms | Largest signatures and highest verification cost |
| Mixed 8-algorithm equal-weight | ~1.31 ms | Weighted average of the eight lab algorithms |
| EdDSA (microbenchmark only) | ~0.55–0.65 ms equivalent | Microbenchmark verify ~87µs vs ES256 ~97µs |

These numbers include the full Gorp process work: HTTP proxy, metrics label observations, in-flight atomics, request ID generation, header filtering, identity injection, verification, and response copying. Measurements have normal laptop noise (±10–15%); remeasure on your hardware/container platform for authoritative capacity planning.

### Verifier microbenchmarks

`make bench` (Go benchmarks, `-benchmem`) isolates `auth.Verifier.Verify` including parsing, JWKS lookup, prepared key validation, signature verification, and claims checks. The table below is from a fresh local `go test -run '^$' -bench BenchmarkVerify -benchmem ./internal/auth` run on 2026-12-19 against the go-jose-based verifier on the laptop above, using the test-harness key sizes: RSA **3072-bit** (the harness size at measurement time; the `token.min_rsa_bits` default has since returned to 2048) for PS256/PS384/RS256, ECDSA P-256 (ES256) / P-384 (ES384), Ed25519 (EdDSA), and the ML-DSA parameter sets for ML-DSA-44/65/87.

| Algorithm | Time per verify | Bytes allocated | Allocations |
|---|---:|---:|---:|
| PS256 | ~226.8 µs | ~53,303 B | 209 |
| PS384 | ~237.9 µs | ~53,545 B | 209 |
| RS256 | ~207.2 µs | ~53,485 B | 205 |
| ES256 | ~96.8 µs | ~9,694 B | 132 |
| ES384 | ~761.7 µs | ~10,297 B | 140 |
| ML-DSA-44 | ~171.9 µs | ~14,884 B | 110 |
| ML-DSA-65 | ~252.1 µs | ~16,429 B | 110 |
| ML-DSA-87 | ~393.6 µs | ~19,523 B | 110 |
| EdDSA | ~87.3 µs | ~8,361 B | 110 |

(ES384 uses P-384, which is noticeably slower than P-256 on this CPU. RSA rows are larger than in older 2048-bit-key releases because these rows were measured with 3072-bit harness keys and verification goes through go-jose (the default RSA floor has since returned to 2048-bit). These microbenchmarks run in isolation; full proxy CPU per request above includes HTTP, metrics, and copy overhead. Absolute times vary with hardware and load; use the regression workflow below for commit-to-commit comparisons.)

Run them yourself:

```sh
cd gorp
make bench
# or: go test -run '^$' -bench . -benchmem ./internal/auth ./internal/proxy
```

## Saturation and memory

- On this single shared laptop, an equal-weight mixed workload offered at 10,000 RPS with concurrency 100 peaked around **~3,400 RPS with 0 errors** in a 3-second run when Gorp, the load generator, and the resource server all competed for the same 6 cores/12 threads. That number reflects the shared machine, not a Kubernetes pod ceiling.
- Offering 10,000 RPS with concurrency 500 on the same machine saturated it and produced load-generator timeouts; this is expected when a single laptop runs every component.
- Memory: after benchmark traffic Gorp's Windows process showed roughly **~22 MB working set / ~56 MB private bytes**. The 1Gi memory request in the reference manifest is far above steady-state needs; Go GC grows heap with concurrency and buffer sizes, so allow modest headroom rather than 4Gi limits.

## Kubernetes sizing model

CPU semantics matter more than the arithmetic:

- **`requests.cpu`** is the scheduler reservation/guaranteed share under contention; it does **not** cap usage.
- **`limits.cpu`** is a hard CFS quota per pod. With a `400m` limit, a pod can consume at most 0.4 CPU on average per 100ms period and will be throttled at the quota, which shows up as p99 spikes when saturated.
- For the reference manifest (`2 pods × 100m request / 400m limit`): each pod can burst to 0.4 CPU if the node is idle, so two pods give at most **0.8 CPU** total; under heavy node contention they are guaranteed only 0.2 CPU total.

Theoretical ceiling per pod from CPU cost: `pod_cpu / cpu_seconds_per_request`. Planning numbers below apply ~30–40% headroom on top of the theoretical ceiling.

| Workload | CPU ms/request | Theoretical RPS @ 0.1 CPU/pod | @ 0.4 CPU/pod | 2 pods @ 0.4 limit (ceiling) | Planning range, 2 pods @ 400m limit |
|---|---:|---:|---:|---:|---:|
| ES256 only | 0.60 | ~166 | ~663 | ~1,326 | ~800–1,100 RPS |
| PS256 only | 0.83 | ~121 | ~485 | ~970 | ~600–800 RPS |
| ML-DSA-65 only | 0.94 | ~107 | ~427 | ~854 | ~550–700 RPS |
| ML-DSA-87 only | 1.58 | ~63 | ~254 | ~508 | ~320–430 RPS |
| Mixed 8 algorithms | 1.31 | ~76 | ~306 | ~611 | ~400–550 RPS |

If pods are squeezed to roughly their 100m requests under contention, divide the 400m column by four (~19–41 RPS per workload per pod; e.g. mixed ~76 RPS/pod ceiling, ~150 RPS total before headroom).

### Sizing formula

```
required_vCPU = target_RPS * cpu_seconds_per_request / target_utilization
replicas      = ceil(required_vCPU / per_pod_cpu_budget)
```

Use `target_utilization` around `0.6–0.7` so CPU bursts, GC, and retries have headroom. `per_pod_cpu_budget` should respect the CPU limit (or a lower sustained budget you choose to avoid throttling).

Examples with mixed traffic (`cpu_seconds_per_request = 0.00131`):

| Target | CPU at 100% | vCPU at 70% util | Pods at 400m limit | Pods at 1 CPU limit |
|---:|---:|---:|---:|---:|
| 500 RPS | 0.66 CPU | ~0.94 | 3 pods | 1 pod (use ≥2 for HA) |
| 1,000 RPS | 1.31 CPU | ~1.87 | 5 pods | 2 pods |
| 2,000 RPS | 2.62 CPU | ~3.74 | 10 pods | 4 pods |
| 3,000 RPS | 3.93 CPU | ~5.61 | 15 pods | 6 pods |

The reference 2-pod × 400m deployment should be planned for **roughly 400–550 mixed RPS** end-to-end (up to ~600 on a quiet node). To exceed that, raise CPU limits per pod (for example 1 CPU per pod gives theoretical ~763 mixed RPS/pod) and/or add replicas, then validate in-cluster.

Use `server.max_in_flight` and `routes[].max_in_flight` to keep queues bounded when traffic exceeds capacity; requests beyond the cap get fast `503 overloaded` responses instead of long tail latency.

## Tuning checklist

1. **Algorithm mix:** ES256 and EdDSA are cheapest; ML-DSA-87 is ~2.5× ES256 in verification cost and produces much larger tokens. Size for the worst expected mix.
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
13. **Verified-token cache (not implemented, no-go/deferred for v0.1):** do not add a successful-verification cache without new profiling evidence. Verification is ~16-27% of shared-laptop per-request CPU and isolated #44 saturation profiling is still missing; caching would add up to the 30-60s TTL cap of revocation/key-rotation lag, weaken `max_key_age` fail-closed behavior, bound memory by `max_entries × identity size`, and only helps workloads with high token reuse (zero benefit for one-shot or invalid-token traffic). Rationale, hit-rate model, and the requirements to revisit are recorded in [Verified-token cache evaluation](verified-token-cache-evaluation.md).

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

## Reproducibility notes

- All local numbers above are from this workspace's 6-core/12-thread laptop on Windows; Linux containers on server CPUs may be faster or slower depending on frequency and throttling. Re-run `make benchmark` and the CPU spot check on the target platform.
- `make bench` microbenchmarks are deterministic enough to track regressions across commits; the Benchmarks workflow compares them against `benchmarks/baseline.txt` with benchstat (see [Benchmark regression tracking](#benchmark-regression-tracking)).
- CI runs `go test -race ./...`, fuzz smoke (`FuzzVerifierVerify`), and a benchmark smoke (`-benchtime=100ms`) on Linux. Use CI for correctness/regression signals and a dedicated load environment for capacity numbers.
