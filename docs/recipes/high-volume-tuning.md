# Recipe: High-volume tuning

## Scenario

A read-heavy search and catalog platform expects **1,000+ RPS** with p95 latency in the low milliseconds and no long tail during upstream hiccups. Constraints:

- Search/catalog GETs can be safely retried on transport errors; writes (if added later) must not be retried by Gorp.
- Upstreams are horizontally scaled HTTP services behind internal DNS names.
- Gorp runs in Kubernetes with tight CPU limits (for example 2 pods × 400m limit per the reference manifest, scaled out as traffic grows).
- Request logging at full volume is unacceptable; metrics drive alerting with occasional sampled access logs if needed.
- Tokens use ES256/PS256 with ML-DSA-65 supported for clients that request it.

Reference configuration: [`examples/high-volume.yaml`](../examples/high-volume.yaml) and [`examples/high-volume.allowlist.yaml`](../examples/high-volume.allowlist.yaml).

## Design decisions

| Setting | Value | Reason |
|---|---|---|
| `server.max_header_bytes` / `max_request_body_bytes` / `max_url_length` | 1 MiB / 1 MiB / 4096 | Bounds parsing overhead and rejects abusive requests early; GET-heavy APIs do not need large bodies |
| `server.max_in_flight` | 600 | Global backpressure below saturation; keeps p99 bounded and returns fast 503s when overloaded |
| `logging.access_log_sample_rate` | 0 | No per-request log I/O; use metrics and sampled logs only when debugging (set `0.01` temporarily) |
| `token.algorithms` | `[ES256, PS256, ML-DSA-65]` | Fast classical options plus PQC; drop ML-DSA-65 if not needed to reduce worst-case CPU |
| Issuer `refresh_interval` / `refresh_timeout` | 5m / 3s | Steady-state JWKS cache; conditional ETag/Last-Modified avoids body transfer on refresh |
| `/search` upstreams | 3 search services, `retries: 2`, `upstream_timeout: 1s`, `request_timeout: 4s` | GET retries across healthy upstreams; 1s threshold surfaces slow backends quickly; 3 attempts × 1s + overhead fits in 4s |
| `/search` `upstream_cooldown` | 10s | Failed upstream is skipped for 10s but probed again after cooldown |
| `/catalog` upstreams | 2 catalog services, `retries: 1`, `upstream_timeout: 2s`, `request_timeout: 5s` | Less aggressive retry/timeout budget than search |
| Per-route `max_in_flight` | search 400 / catalog 400 / health 100 | Isolate expensive/read paths; global cap 600 still bounds total |
| Pools | `max_idle_conns: 512`, `max_idle_conns_per_host: 256`, `max_conns_per_host: 0` | Keep enough warm connections to avoid TCP churn at concurrency; cap total sockets only if upstream requires |
| Route `header_allowlist` | `[Accept, Accept-Encoding, X-Request-Id]` (+ `If-None-Match` for catalog) | Least data; `If-None-Match` enables catalog caching semantics at upstream |
| `extra_claims` | `tenant_id` → `X-Gorp-Tenant` | Useful tenant propagation; **remove if unused**: configured extra claims add a second JSON unmarshal per request |
| Response headers | strip `Server`, `X-Powered-By`; set `X-Content-Type-Options` | Minimal hygiene with negligible CPU cost |

### Key excerpts

```yaml
server:
  listen: ":8080"
  max_header_bytes: 1048576
  max_request_body_bytes: 1048576
  max_url_length: 4096
  max_in_flight: 600
  request_id_header: "X-Request-Id"
  drain_delay: 2s
  shutdown_timeout: 15s
  read_header_timeout: 5s
  idle_timeout: 60s

logging:
  access_log_sample_rate: 0

token:
  clock_skew: 30s
  max_size_bytes: 12288
  algorithms: [ES256, PS256, ML-DSA-65]

routes:
  - path: "/search"
    upstreams:
      - "http://search-1.internal:9000"
      - "http://search-2.internal:9000"
      - "http://search-3.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.example.com"]
    allowed_audiences: [search-api, catalog-api]
    required_scopes: [search:query]
    header_allowlist: [Accept, Accept-Encoding, X-Request-Id]
    upstream_timeout: 1s
    request_timeout: 4s
    upstream_cooldown: 10s
    retries: 2
    max_in_flight: 400
    max_idle_conns: 512
    max_idle_conns_per_host: 256
    max_conns_per_host: 0

  - path: "/catalog"
    upstreams:
      - "http://catalog-1.internal:9000"
      - "http://catalog-2.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.example.com"]
    allowed_audiences: [catalog-api]
    required_scopes: [catalog:read]
    header_allowlist: [Accept, Accept-Encoding, If-None-Match, X-Request-Id]
    upstream_timeout: 2s
    request_timeout: 5s
    upstream_cooldown: 10s
    retries: 1
    max_in_flight: 400
    max_idle_conns: 512
    max_idle_conns_per_host: 256
    max_conns_per_host: 0
```

## Capacity planning

Use the measured numbers in [Performance and sizing](../performance.md) as the starting point:

- End-to-end local benchmark (`make benchmark`): 1,000 RPS across every single-algorithm and mixed scenario with 0 errors; mixed p95 ~1.6 ms, p99 ~2.1 ms; worst single algorithm at that rate (ES384/ML-DSA-87) p95 ~1.6–2.1 ms, p99 ~2.2–2.7 ms.
- CPU per verified request (2,000 RPS loopback spot check): ES256 ~0.60 ms, PS256 ~0.83 ms, ML-DSA-65 ~0.94 ms, ML-DSA-87 ~1.58 ms, mixed ~1.31 ms. Mix composition therefore dominates capacity.

Sizing formula:

```
required_vCPU = target_RPS * cpu_seconds_per_request / target_utilization
replicas      = ceil(required_vCPU / per_pod_cpu_budget)
```

Examples for mixed traffic (`0.00131 CPU-s/request`) at 70% utilization:

| Target RPS | vCPU needed (70%) | Pods @ 400m limit | Pods @ 1 CPU limit |
|---:|---:|---:|---:|
| 1,000 | ~1.87 | 5 | 2 |
| 2,000 | ~3.74 | 10 | 4 |
| 3,000 | ~5.61 | 15 | 6 |

If your traffic is ES256/PS256-heavy, recompute with `0.0006`/`0.00083`; if ML-DSA-87 dominates, use `0.00158`. The reference 2-pod × 400m deployment is a ~400–550 mixed RPS planning envelope; scale pods or CPU limits before production traffic reaches the envelope.

Other capacity notes:

- **CPU limit vs request:** a 400m limit throttles at 0.4 CPU. Track `container_cpu_cfs_throttled_seconds_total` alongside p99 latency; if throttling is frequent, raise the limit per pod (e.g. 800m–1 CPU) and reduce replica count rather than running many throttled pods.
- **Memory:** Gorp measured ~22 MB working set / ~56 MB private after benchmarks; 1Gi request is ample. Raising memory limits will not increase throughput.
- **Load generator placement:** run the generator on a separate node/namespace; co-locating it with Gorp (as in local benchmarks) steals CPU and depresses measured throughput.
- **Upstreams and IdP:** Gorp capacity is not cluster capacity. Make sure search/catalog services and the IdP/JWKS endpoint scale for the same RPS; Gorp retries can amplify load during upstream slowness (bounded to at most 4 attempts: 1 + up to 3 retries on bodyless safe methods).

## Load testing workflow

```sh
# In workspace with lab running
make lab-up
make benchmark                           # default 1000 RPS, 5s scenarios
RATE=1500 DURATION=30s CONCURRENCY=100 make load-mixed
RATE=2000 DURATION=30s CONCURRENCY=200 make load-rsa
RATE=2000 DURATION=30s CONCURRENCY=200 make load-ecc
make load-mldsa65 RATE=1000 DURATION=30s CONCURRENCY=100
make lab-down
```

For Kubernetes/staging, use an external load generator hitting the real Service/Ingress path with your token mix and realistic payload sizes. Record achieved RPS, p50/p95/p99, status codes, Gorp CPU per request (`container_cpu_usage_seconds_total` delta / requests), and CPU throttling. Re-run after any algorithm-mix, claim-size, header-allowlist, or timeout change.

## Alerts and runbook

Recommended alerts:

```promql
# Overload rejections on the rise
sum by (route) (rate(gorp_requests_rejected_total{reason="overloaded"}[5m])) > 0

# p99 proxy latency burning the SLO
histogram_quantile(0.99, sum by (le, route) (rate(gorp_http_request_duration_seconds_bucket[5m]))) > 0.1

# Upstream errors after retries
sum by (route) (rate(gorp_upstream_errors_total[5m])) > 0

# JWKS unhealthy
gorp_jwks_age_seconds{issuer="https://idp.example.com"} > 900
```

When p99 rises:

1. Check `gorp_inflight_requests{route}` vs route `max_in_flight`; check `gorp_requests_rejected_total{reason="overloaded"}`.
2. Check `gorp_upstream_request_duration_seconds` p95/p99 and `gorp_upstream_errors_total`; a slow upstream consumes concurrency slots and pushes clients toward timeouts/503s.
3. Check CPU throttling/usage for the Gorp containers; compare with measured CPU per request × RPS.
4. If Gorp CPU is saturated: add replicas/CPU limit or shift traffic to cheaper algorithms (ES256) if policy allows.
5. If upstream is saturated: add upstream replicas; do not increase Gorp retries; consider lowering `upstream_timeout` and `request_timeout` so fast failures release slots, and keep `max_in_flight` caps as backpressure.
6. If a single route is noisy: tighten its route `max_in_flight` or pool settings; verify global `max_in_flight` is not much larger than the sum of route budgets you expect to serve concurrently.

## Micro-optimizations and "what not to do"

- Keep expensive optional features off high-volume paths unless needed: full access logging (`1`), extra claim mappings (extra JSON unmarshal), very large allowlists (minimal cost but review), and pprof (disable after profiling).
- **Don't** put a health-check probe into a route that requires auth; use Gorp's own `/health/live` and `/health/ready` which bypass route auth and body handling.
- **Don't** use aggressive retries with very short timeouts during overload; retries multiply upstream and Gorp work. `retries` is bounded 0–3 and only for bodyless safe methods, but every retry still costs CPU. Keep retries at 0–2 for read paths and 0 for writes.
- **Don't** enable TLS termination or body-buffering features in Gorp if you need maximum throughput; terminate TLS at ingress and keep Gorp as a lean local verifier/proxy.
- **Do** re-benchmark after config changes using the same loadgen parameters and compare CPU-per-request so regressions are caught before production.
