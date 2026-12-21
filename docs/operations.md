# Operations

This page covers running Gorp day to day: startup and shutdown, health and readiness, hot reload, the admin listener, metrics, logs, and security operations. Kubernetes-specific wiring lives in [Kubernetes](kubernetes.md); capacity math lives in [Performance and sizing](performance.md).

## Process model and CLI

Gorp is a single stateless process. It holds configuration, JWKS caches, route transports, and counters in memory. Multiple replicas share nothing and can sit behind a normal load balancer.

```text
gorp --config /etc/gorp/gorp.yaml                   # run
gorp --config /etc/gorp/gorp.yaml --check-config       # offline validate and exit 0/1
gorp --config /etc/gorp/gorp.yaml --check-config-deep  # validate + JWKS fetch + runtime build, exit 0/1
gorp --version                                      # print version, commit, build date
```

- `--config` is required for running, `--check-config`, and `--check-config-deep`.
- `--check-config` is offline: YAML parsing, defaults, environment overrides, semantic validation, and allowlist loading only. `--check-config-deep` runs the same validation and then performs the startup build without binding listeners or starting background loops: it fetches every issuer's JWKS (per-issuer `refresh_timeout`, overall 10s cap), requires at least one usable key per issuer for its configured algorithms/RSA floor, constructs the verifier and proxy handler, prints per-issuer `OK`/`FAILED` lines, and exits non-zero on any failure. Use it as a deploy/CI gate where the IdP is reachable; the two flags cannot be combined.
- Exit code is `0` on normal shutdown/validation and `1` on startup/config/serve failure or validation failure.
- Startup logs are structured JSON on stdout; fatal startup errors are printed to stderr before exit.
- Listener bind errors are synchronous: if any configured listener (`server.listen`, `metrics.listen`, `admin.listen`) cannot bind, startup fails before serving.

### Supported platforms and Go versions

Gorp supports Linux, macOS (`darwin`), and Windows on `amd64` and `arm64`. CI cross-compiles (`go build` + `go vet`) all six targets on every pull request, so platform-specific code - including Unix `SIGHUP` handling and the Windows no-op signal stub in `cmd/gorp` - stays compile-checked. The test suite runs on Linux in CI; Windows is also a supported development platform.

Building from source requires **Go 1.27.5 or newer** (the `go.mod` floor). ML-DSA support (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) relies on the standard library `crypto/mldsa` package available in Go 1.27+, and CI pins Go 1.27.5. Older Go toolchains are not supported.

### Startup sequence

1. Parse flags; load and validate configuration (`config.Load`), including environment overrides; construct the JSON logger at the configured level (`logging.level` / `GORP_LOG_LEVEL`).
2. Build the initial `app.State`:
   - create `JWKSManager` and fetch every issuer's JWKS concurrently (overall 10s window, per-issuer own `refresh_timeout`)
   - build verifier policies, proxy handler, and route transports
   - if `headers.allowlist` is not configured, log a warning that non-reserved client headers are forwarded in pass-through mode and recommend an allowlist for production (the same warning is emitted on each successful reload)
   - start the background JWKS refresh loop (15s ticker)
3. Bind proxy, metrics, and optional admin listeners.
4. Start the config file watcher and signal handlers.
5. Log `gorp listening` for each server.

If an issuer JWKS fetch fails at startup, the process still starts, logs a warning, and **readiness stays `503 jwks_unavailable`** while background refreshes retry. `live` is `200` throughout. If configuration validation or allowlist loading fails, startup aborts.

## Health and readiness endpoints

Available on the proxy listener, metrics listener, and admin listener (when enabled). Only `GET`/`HEAD` are accepted; other methods return `405` with `Allow: GET, HEAD`.

| Endpoint | 200 body | Non-200 body | Meaning |
|---|---|---|---|
| `/health/live` | `{"status":"ok"}` | — | Process is running and event loops are responsive. Does not depend on JWKS or config reload. |
| `/health/ready` | `{"status":"ready"}` | `503 {"status":"not_ready","reason":"jwks_unavailable"}` or `{"status":"not_ready","reason":"draining"}` | Ready to receive traffic: not draining and every configured issuer has loaded a JWKS. |

Probe guidance:

- **Kubernetes startupProbe:** `GET /health/ready` on the proxy port; it succeeds once initial JWKS loading completes.
- **Kubernetes readinessProbe:** `GET /health/ready`; it fails during startup problems, JWKS outages, and graceful drain.
- **Kubernetes livenessProbe:** `GET /health/live`; do not use readiness as liveness, or a JWKS outage would restart otherwise healthy pods.
- **Load balancer health check:** `/health/live` if you only want to remove unready pods via readiness probes, or `/health/ready` if the LB has no separate readiness mechanism.

`/health` (without suffix) is **not** a built-in endpoint. If you want clients to check a proxied `/health` on an upstream, configure a public route for it as shown in the examples.

## Hot reload

Gorp watches the single main config file (which contains the inline `headers.allowlist`). Every 2 seconds it hashes the file's path and contents; when the digest differs from the last recorded signature it attempts a reload. On Unix, `SIGHUP` triggers the same reload path. All reload attempts (including `SIGHUP` and failures) update the shared last-seen signature, so an external `SIGHUP` reload is not followed by a redundant watcher reload, and a failed `SIGHUP` reload is not retried by the watcher for unchanged file contents (fix the files or send another `SIGHUP`). The recorded signature is derived from the exact config bytes read by the attempt, not from a post-rebuild re-read: edits that land while a reload is fetching JWKS or building state are detected on a subsequent watcher tick and applied. Windows has no console `SIGHUP`; file watching is the reload mechanism there.

A reload:

1. Re-reads and strictly validates the config (including the inline `headers.allowlist`) and reapplies environment overrides.
2. Rejects the reload if any **immutable** field changed: `server.listen`, `server.http2_enabled`, `metrics.listen`, `admin.listen`, `admin.pprof_enabled`.
3. Builds a new runtime state. This includes a fresh JWKS fetch for every issuer (all issuers fetched concurrently); **all** issuers must fetch successfully or the reload is rejected (old state remains active).
4. Atomically swaps the active state, increments `generation`, cancels the old JWKS refresher, and logs `config reloaded` with source (`file-watch` or `sighup`) and generation. Route `http.Transport`s are cached across reloads keyed by their transport-relevant config (upstream URLs, pool sizes, upstream timeout): unchanged routes keep their transport and pooled idle connections, while transports for removed/changed routes are evicted and their idle connections closed.
5. On any failure: logs `config reload failed`, increments `gorp_config_reloads_total{result="error"}`, keeps the previous state serving, and records `last_reload_error` for `/admin/status`.

What reloads cleanly:

- routes (paths, upstreams, auth, scopes, policies, limits, timeouts, retries, allowlists)
- issuers (add/remove/change issuers, audiences, algorithms, refresh settings)
- global token limits/algorithms
- header identity names, extra claims, response headers
- server limits, request ID header, drain timing, logging sampling
- `logging.access_log_sample_rate`

What requires a restart:

- proxy/metrics/admin listen addresses
- `server.http2_enabled` (changing it is rejected on reload)
- enabling/disabling `admin.pprof_enabled` (changing it is rejected on reload)
- `logging.level` (parsed once at startup; changing it is rejected on reload)

Operational notes:

- **In-flight requests finish on the old snapshot.** New requests after the swap use the new snapshot, even on existing keep-alive connections.
- **Invalid edits stay active.** If an editor writes a partially saved config, the reload fails and old config keeps serving. Fix the file and save again; the watcher retries when the content hash changes. There is no automatic retry of the exact same invalid content, including after a failed `SIGHUP` reload (send another `SIGHUP` to force an explicit retry).
- **Allowlist-only changes** trigger reload because the inline `headers.allowlist` is part of the watched config file.
- **Kubernetes ConfigMaps:** kubelet updates projected volumes asynchronously (often 30–60s+), so Gorp sees the change only after the file is updated on disk. `kubectl rollout restart` remains the fastest deterministic way to roll a config change.
- **Verification:**

```sh
curl -s http://127.0.0.1:9091/admin/status | jq '{generation, loaded_at, last_reload_at, last_reload_error}'
curl -s http://127.0.0.1:9090/metrics | grep -E 'gorp_config_(generation|reloads_total)'
```

## Graceful shutdown and drain

On `SIGINT` or `SIGTERM` (or a fatal serve error):

1. Gorp sets draining immediately. `/health/ready` returns `503 {"status":"not_ready","reason":"draining"}`; `/health/live` stays `200`.
2. If `server.drain_delay` > 0 and shutdown was signal-initiated, Gorp waits that long while continuing to serve. This gives load balancers and Kubernetes endpoints time to stop sending new requests. (If a listener itself failed, drain delay is skipped.)
3. After the drain delay, Gorp calls `http.Server.Shutdown` on the proxy, metrics, and admin listeners **concurrently** under a single deadline of `server.shutdown_timeout` (default 10s). Existing in-flight requests may finish; idle connections close; new connections are refused. Running the drains in parallel means a slow proxy drain does not consume the shutdown budget of the metrics and admin servers, while total shutdown remains bounded by `server.shutdown_timeout`.
4. Background JWKS refresh and config watch loops are cancelled. The process logs `gorp stopped` and exits 0.

Sizing the timings for Kubernetes (see [Kubernetes](kubernetes.md#termination-flow)):

- `terminationGracePeriodSeconds` ≥ `preStop` + `server.drain_delay` + `server.shutdown_timeout` + safety margin.
- If the grace period expires first, Kubernetes sends `SIGKILL` and long-running requests are cut off.
- In-flight requests longer than `shutdown_timeout` cause `Shutdown` to return an error; the process exits non-zero and those connections are closed.

## Admin listener

Enable with `admin.listen` (loopback recommended):

```yaml
admin:
  listen: "127.0.0.1:9091"
  pprof_enabled: false
```

The admin listener is a separate `http.Server` with **no authentication**. Restrict it to loopback, a management network, or `kubectl port-forward`. It also serves `/health/live` and `/health/ready`.

### `GET /admin/status`

Sample response (some fields omitted when empty):

```json
{
  "status": "ok",
  "version": "dev",
  "commit": "unknown",
  "build_date": "unknown",
  "generation": 1,
  "loaded_at": "2026-12-19T08:00:00Z",
  "draining": false,
  "config_path": "gorp-lab/test-config/local.yaml",
  "last_reload_at": "2026-12-19T08:00:00Z",
  "listeners": {"proxy": ":8080", "metrics": ":9090", "admin": "127.0.0.1:9091"},
  "http2_enabled": false,
  "issuers": ["http://localhost:9001"],
  "jwks_ready": true,
  "header_allowlist_configured": true,
  "header_allowlist_count": 6,
  "algorithms": ["PS256", "PS384", "RS256", "ES256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
  "routes": [
    {
      "path": "/health",
      "auth": false,
      "upstreams": ["http://127.0.0.1:9002"],
      "header_allowlist_override": false
    },
    {
      "path": "/echo",
      "auth": true,
      "upstreams": ["http://127.0.0.1:9002"],
      "allowed_issuers": ["http://localhost:9001"],
      "allowed_audiences": ["resource-api"],
      "header_allowlist_override": true,
      "max_in_flight": 200,
      "request_timeout": "10s",
      "retries": 1,
      "upstream_health": [
        {"url": "http://127.0.0.1:9002", "healthy": true}
      ],
      "probe_in_flight": false
    }
  ]
}
```

Each route summary includes `upstream_health`: one entry per upstream target with `url` and `healthy`, plus `down_until` (RFC 3339 UTC deadline) and `down_for` (remaining cooldown duration) while the target is cooling down after a transport error. The route-level `probe_in_flight` boolean reports whether the single half-open probe admitted while all targets are down is currently in flight. Use it to confirm which generation is active, whether JWKS is ready, why the last reload failed, which upstream targets are cooling down, and which policy is attached to each route. It does not print tokens or secrets (the configuration contains none; JWKS/private keys are not part of config). Issuer and upstream URLs containing userinfo or fragments are rejected at load, so these endpoints can never disclose embedded URL credentials; a plaintext `http://` JWKS URL on a non-loopback host logs a startup/reload warning (use https remotely).

### `GET /admin/jwks`

Shows every configured issuer's cache state:

```json
{
  "issuers": [
    {
      "issuer": "https://idp.example.com",
      "jwks_url": "https://idp.example.com/.well-known/jwks.json",
      "ready": true,
      "key_count": 3,
      "kids": ["rsa-2026-01", "ec-2026-01", "mldsa-65-2026-01"],
      "last_success": "2026-12-19T08:00:02Z",
      "last_attempt": "2026-12-19T08:00:02Z",
      "next_refresh": "2026-12-19T08:05:02Z",
      "etag": true,
      "last_result": "success",
      "seconds_until_refresh": 299.8
    }
  ]
}
```

`next_refresh` is the jittered next scheduled refresh (or the jittered retry deadline after a failed refresh), and `seconds_until_refresh` is the countdown to that time; jitter is ±15% of the effective interval and is capped at `max_key_age` when configured.

With `admin.pprof_enabled: true`, `/debug/pprof/*` is also registered. The pprof handlers themselves accept only **loopback peers** (`127.0.0.0/8` and `::1` via `RemoteAddr`); non-loopback requests receive `403 {"error":"forbidden","reason":"loopback_only"}` even if the admin listener is accidentally bound to a non-loopback address. Other admin endpoints are unaffected. pprof exposure still has CPU/memory overhead and reveals internals; enable it only temporarily on a loopback/management listener and turn it off afterward (changing `pprof_enabled` requires a restart).

## Metrics reference

Metrics are exposed at `/metrics` on the metrics listener. Before scraping, Gorp refreshes JWKS age gauges for the active state. Only the Go runtime/process metrics registered by the Prometheus client and `gorp_*` metrics are in the custom registry; use your standard node/container scraping for the rest.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `gorp_http_requests_total` | counter | `route`, `method`, `status` | Proxy requests handled, including auth/limit responses and unmatched routes (`route="unmatched"`). `method` is normalized to `GET`/`POST`/`PUT`/`PATCH`/`DELETE`/`HEAD`/`OPTIONS`/`TRACE` or `OTHER`. |
| `gorp_http_request_duration_seconds` | histogram | `route` | End-to-end proxy handler duration |
| `gorp_http_response_bytes_total` | counter | `route` | Response body bytes written (proxy handler) |
| `gorp_inflight_requests` | gauge | `route` | Current in-flight proxy requests per route |
| `gorp_inflight_requests_global` | gauge | — | Current in-flight proxy requests globally |
| `gorp_auth_failures_total` | counter | `issuer`, `alg`, `reason` | Authentication/authorization failures. `alg` is normalized to a supported algorithm or `unknown`; `issuer` may be empty when not yet known. |
| `gorp_requests_rejected_total` | counter | `route`, `reason` | Pre-proxy rejections: `overloaded`, `rate_limited`, `body_too_large`, `uri_too_long` |
| `gorp_jwks_refreshes_total` | counter | `issuer`, `result` | JWKS refresh attempts: `success`, `not_modified`, `error` |
| `gorp_jwks_cached_keys` | gauge | `issuer` | Public keys currently cached for an issuer |
| `gorp_jwks_age_seconds` | gauge | `issuer` | Seconds since that issuer's last successful JWKS refresh |
| `gorp_jwks_last_success_timestamp_seconds` | gauge | `issuer` | Unix timestamp of the last successful JWKS refresh |
| `gorp_upstream_request_duration_seconds` | histogram | `route` | Per-attempt upstream round-trip duration |
| `gorp_upstream_errors_total` | counter | `route` | Non-413 proxy upstream errors (502/504 etc.) |
| `gorp_config_reloads_total` | counter | `result` | Reload attempts: `success`, `error` |
| `gorp_config_generation` | gauge | — | Active configuration generation (starts at 1) |
| `gorp_config_last_reload_success_timestamp_seconds` | gauge | — | Unix timestamp of last successful reload |
| `gorp_build_info` | gauge | `version` | Always `1`, labelled with build version |

Notes:

- Vector metrics (`*_Vec`) do not emit a series until at least one relevant observation occurs. For example, `gorp_auth_failures_total` appears after the first failure, and `gorp_http_response_bytes_total` appears after the first proxy response. Build dashboards/alerts with absent-series tolerance (for example `sum(rate(...)) or vector(0)`).
- `route` is the configured route path (low cardinality) or `unmatched`, never the raw request path.
- Attacker-controlled labels are bounded inside the metrics package: `method` maps any non-standard HTTP method to `OTHER`, and `alg` maps any unsupported or missing JWS algorithm (including pre-policy header values) to `unknown`. `issuer` is a configured issuer name or empty when unknown.

### Useful PromQL

```promql
# Proxy request rate by route and status
sum by (route, status) (rate(gorp_http_requests_total[5m]))

# 5xx/error ratio seen by clients
sum(rate(gorp_http_requests_total{status=~"5.."}[5m]))
  / sum(rate(gorp_http_requests_total[5m]))

# Auth failures by reason (top reasons)
topk(10, sum by (reason) (rate(gorp_auth_failures_total[5m])))

# Overload rejections per route
sum by (route) (rate(gorp_requests_rejected_total{reason="overloaded"}[5m]))

# p95 proxy latency per route
histogram_quantile(0.95, sum by (le, route) (rate(gorp_http_request_duration_seconds_bucket[5m])))

# p99 upstream attempt latency
histogram_quantile(0.99, sum by (le, route) (rate(gorp_upstream_request_duration_seconds_bucket[5m])))

# Upstream errors vs total requests
sum by (route) (rate(gorp_upstream_errors_total[5m]))

# Current in-flight requests (spikes precede overload rejections)
gorp_inflight_requests

# JWKS staleness (seconds since last success)
gorp_jwks_age_seconds

# JWKS refresh errors
sum by (issuer) (rate(gorp_jwks_refreshes_total{result="error"}[5m]))

# Config reload failures
sum(rate(gorp_config_reloads_total{result="error"}[5m]))
```

Alert ideas: JWKS age exceeding `2 * refresh_interval + 60s`, nonzero `gorp_jwks_refreshes_total{result="error"}` rate, rising overload rejections, p95/p99 latency SLO, 5xx ratio, config reload errors, readiness flaps.

## Logging

Gorp writes JSON logs to stdout via `slog`. Examples:

```json
{"time":"2026-12-19T08:00:00.123Z","level":"INFO","msg":"gorp listening","server":"proxy","addr":"[::]:8080","version":"dev"}
{"time":"2026-12-19T08:00:02.456Z","level":"INFO","msg":"config reloaded","source":"file-watch","generation":2}
{"time":"2026-12-19T08:00:03.000Z","level":"WARN","msg":"upstream proxy error","route":"/payments","error":"dial tcp 10.0.0.8:9000: connect: connection refused"}
{"time":"2026-12-19T08:00:04.000Z","level":"INFO","msg":"access","request_id":"9f3a1c2b-1a","route":"/payments","method":"POST","status":200,"duration_ms":12.482,"bytes":341}
```

- Logger verbosity is controlled by `logging.level` or `GORP_LOG_LEVEL` (`debug`, `info`, `warn`, or `error`; default `info`). It is parsed once at startup and is **not reloadable**: changing it requires a restart, and a reload that changes it is rejected. For example, `GORP_LOG_LEVEL=warn` suppresses info-level startup and access lines.
- No tokens, Authorization headers, request bodies, or response bodies are logged.
- Upstream warnings are logged per final proxy error, not per retry attempt, and are rate-limited per route (at most one `upstream proxy error` warning every 10 seconds). The next emitted line includes a `suppressed` count for errors hidden since the previous line; `gorp_upstream_errors_total` remains the authoritative error count. Client responses and metrics are unchanged by this limiting.
- Sampled access logs are controlled by `logging.access_log_sample_rate`; default `0` emits no per-request access logs. Sampling is deterministic (every Nth request), not statistically random per request.
- Access logs count all proxy handler requests including auth/limit rejections and unmatched routes.

## Security operations

- **Reporting vulnerabilities:** follow [`SECURITY.md`](https://github.com/lochgeo/gorp/blob/main/SECURITY.md) and report privately through GitHub Private Vulnerability Reporting; do not open a public issue for a suspected vulnerability.
- **TLS:** Gorp listeners are plain HTTP. Terminate TLS at an ingress/load balancer/service mesh and keep Gorp on a private network. The `X-Gorp-*` identity trust model depends on clients not reaching upstreams or upstream-facing listeners directly.
- **No token/private-key storage:** Gorp fetches public JWKS only, never private keys. Private signing keys stay with your IdP/lab. By default `Authorization` is stripped before proxying; if a route sets `forward_authorization: true`, the original token is forwarded and upstream/tracing/logging systems in that path must treat it as sensitive.
- **Admin and metrics exposure:** neither has authentication. Bind admin to `127.0.0.1` (or a management port protected by NetworkPolicy); restrict metrics scraping to Prometheus/management networks.
- **Header trust boundaries:** upstreams must accept identity headers only from Gorp. Avoid exposing upstreams via other paths that bypass Gorp.
- **Key rotation runbook:** publish new key with old keys → switch issuer signing → observe `/admin/jwks` for new `kid` and `last_success` → wait token lifetime + skew → remove old key. See [Authentication](authentication.md#jwks-behavior-and-rotation).
- **Reload runbook:** validate the edited config with `gorp --check-config` in CI/init (or `gorp --check-config-deep` in deploy gates that can reach the IdP) → apply file atomically (write temp + rename or ConfigMap rollout) → check `/admin/status` generation increment and `gorp_config_reloads_total{result="error"}` → if failed, inspect `last_reload_error` and logs; old config is still serving.
- **pprof:** keep disabled by default. If enabled for an incident, use loopback port-forward, capture short profiles, then disable via restart (it is immutable on reload).
- **Version and build identity:** inject version via `-ldflags "-X main.version=... -X main.commit=... -X main.buildDate=..."`; verify `/admin/status` and `gorp_build_info`.
- **Config management:** keep `gorp.yaml` and allowlists in version control, review changes like code, and run `--check-config` in CI for every proposed config.

## Release process

Gorp uses pre-1.0 (`0.x`) semantic versioning: minor releases may include breaking changes, and patch releases contain fixes. Releases are cut from `main` as Git tags named `vX.Y.Z` (for example `v0.1.0`).

### Cutting a release

1. Update `CHANGELOG.md`: move entries from `[Unreleased]` into a new `## [vX.Y.Z] - YYYY-MM-DD` section and leave an empty `[Unreleased]` section for future changes.
2. Run the checks locally: `go test ./...`, `go vet ./...`, and `gorp --check-config` on the example configs.
3. Commit the changelog update to `main` and push it.
4. Tag the commit and push the tag:

   ```sh
   git tag -a v0.1.0 -m "v0.1.0"
   git push origin v0.1.0
   ```

5. The `Release` workflow (`.github/workflows/release.yml`, triggered by `v*` tags) runs `go vet` and `go test`, builds static (`CGO_ENABLED=0`) binaries for `linux`, `darwin`, and `windows` on `amd64` and `arm64` with version/commit/date ldflags, writes `SHA256SUMS`, verifies that the `linux/amd64` binary reports the tag from `gorp --version`, and creates a GitHub Release on the tag with generated notes and all binary/checksum assets.

### Release assets

Each release publishes:

- `gorp_vX.Y.Z_linux_amd64`, `gorp_vX.Y.Z_linux_arm64`
- `gorp_vX.Y.Z_darwin_amd64`, `gorp_vX.Y.Z_darwin_arm64`
- `gorp_vX.Y.Z_windows_amd64.exe`, `gorp_vX.Y.Z_windows_arm64.exe`
- `SHA256SUMS` (SHA-256 checksums for the six binaries)

Verify downloaded assets from the directory containing them with `sha256sum -c SHA256SUMS --ignore-missing` on Linux/macOS, or compare the hashes manually on Windows.

### Supported versions and container images

- Security fixes target the latest tagged `0.x` release and `main`; older tags are not maintained. See [SECURITY.md](https://github.com/lochgeo/gorp/blob/main/SECURITY.md).
- The repository ships a `Dockerfile` (multi-stage, distroless `nonroot` runtime), but the release workflow does **not** publish container images. Build and publish your own image from source with `docker build` (see [Kubernetes → Building the image](kubernetes.md#building-the-image)); the `ghcr.io/lochgeo/gorp:0.1.0` references in `deployments/kubernetes/` are placeholders for your image.
- The Go toolchain floor for building from source is Go 1.27.5 (`go.mod`).

## Incident checklist

1. `GET /health/live` and `/health/ready` on one pod and through the Service.
2. `GET /admin/status`: generation, draining, jwks_ready, last_reload_error.
3. `GET /admin/jwks`: issuer readiness, key counts, last success/error/refresh times.
4. Metrics: overload rejects, upstream errors, p95/p99 latency, auth failure reasons, JWKS age, config reload errors.
5. Recent logs: startup/config reload/upstream warnings, sampled access logs.
6. Confirm `drain_delay`/timing and check for recent config or key rotations.
7. For suspected CPU throttling in Kubernetes, compare CPU limit (`400m`) with throttling metrics and consider raising limits/replicas; see [Performance and sizing](performance.md).
