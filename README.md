<p align="center">
  <img src="assets/banner.svg" alt="gorp — verify, route, forward" width="100%">
</p>

<p align="center">
  <a href="https://github.com/lochgeo/gorp/releases/tag/v0.1.0"><img src="https://img.shields.io/github/v/release/lochgeo/gorp?include_prereleases&amp;style=for-the-badge&amp;logo=github" alt="Release"></a>
  <a href="https://github.com/lochgeo/gorp/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lochgeo/gorp/ci.yml?style=for-the-badge&amp;label=CI" alt="CI"></a>
  <a href="https://github.com/lochgeo/gorp/actions/workflows/pages.yml"><img src="https://img.shields.io/github/actions/workflow/status/lochgeo/gorp/pages.yml?style=for-the-badge&amp;label=Docs" alt="Docs"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=for-the-badge&amp;logo=go&amp;logoColor=white" alt="Go 1.27.5"></a>
  <a href="Dockerfile"><img src="https://img.shields.io/badge/Docker-Distroless-2496ED?style=for-the-badge&amp;logo=docker&amp;logoColor=white" alt="Docker: distroless"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/lochgeo/gorp?style=for-the-badge" alt="License: MIT"></a>
</p>

# gorp

**Gorp — Go Reverse Proxy** — is a lightweight, single-binary HTTP reverse proxy written in Go. It sits behind a TLS-terminating ingress or load balancer inside your trusted network, verifies compact JWS access tokens locally against the issuer's cached JWKS keys, enforces issuer/audience/scope policy per route, and only then forwards the request upstream — replacing the client's credentials with trusted identity headers your services can rely on.

Gorp was built for the common case where that gate is all you need: a handful of APIs behind an ingress, tokens issued by one or more known issuers, and a hard requirement that invalid tokens never reach your services. Full API gateways and service-mesh data planes can do this job, but they also bring a control plane, a database or etcd, a plugin ecosystem, and dynamic-configuration machinery — every one of which is operational burden and attack surface that has nothing to do with verifying a token. Gorp deliberately does one job with a very tiny surface: one static binary, one YAML config, no database, no control plane, no clustering, no plugins to load, and no per-request introspection call to an identity provider. The trade-off is explicit — cleartext HTTP/1.1 (plus opt-in HTTP/2 prior knowledge), no TLS termination, no gRPC-specific handling — in exchange for behaviour that is small enough to audit, predictable under tight CPU limits, and fail-closed when keys or config cannot be trusted. See [Comparing Gorp with other reverse proxies](docs/comparison.md) for how that trade-off compares with Envoy, NGINX, Traefik, Kong, APISIX, and oauth2-proxy, including published benchmarks.

**Documentation:** <https://lochgeo.github.io/gorp/>

## Features

- HTTP reverse proxy with longest-prefix routing
- Optional HTTP/2 prior-knowledge (h2c) ingress on the proxy listener (`server.http2_enabled`), alongside HTTP/1.1 on the same cleartext port; TLS still terminates in front of Gorp
- Compact JWS verification: `PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA`
- Per-issuer algorithm and audience policy, plus optional route-level `allowed_issuers` / `allowed_audiences`
- JWKS discovery with conditional refresh (`ETag` / `If-None-Match`, `Last-Modified`, `Cache-Control: max-age` capped at TTL), background refresh, non-blocking unknown-`kid` refresh with cooldown, pre-validated key cache, and admin/metrics visibility
- Claims validation (`iss`, `aud`, `exp`, `nbf`, `iat`, clock skew) and required scopes per route
- Optional verified-token cache (default off): skips signature re-verification for recently verified tokens within bounded TTL/entry/byte caps, for token-reusing workloads; route authorization still runs per request, and hits stop being served once issuer keys are stale
- Configurable inbound header allowlist (global or per-route), inline in the main YAML config
- Configurable identity header names, extra claim-to-header mappings, and response header strip/set hygiene
- Protocol limits: max header bytes, max URL length, max request body size, read/write timeouts, request ID propagation/generation
- Multiple upstreams per route with round-robin balancing, passive health tracking, half-open all-down probe gate, pooled transports shared across reloads, and bounded retries for bodyless idempotent requests
- Global and per-route max-in-flight limits with `503` + `Retry-After`, plus optional per-client-IP rate limiting
- Atomic hot reload via `SIGHUP` (Unix) or config file watcher (~2s), with last-good config retained on errors
- Graceful drain: readiness flips to `503` on shutdown, optional `drain_delay` before shutdown
- Prometheus metrics, optional admin/control listener, opt-in pprof, sampled access logs
- YAML configuration with `GORP_*` environment overrides; static (`CGO_ENABLED=0`) builds for Linux, macOS, and Windows on `amd64`/`arm64`; Go 1.27.5+ toolchain required

> **FIPS note:** ML-DSA support implements the FIPS 204 algorithm; Gorp itself is not a FIPS 140-3 validated cryptographic module.

## Protocol scope

- Listeners are cleartext: HTTP/1.1 everywhere, plus opt-in HTTP/2 prior knowledge (h2c) on the proxy listener (`server.http2_enabled`, default off); the metrics and admin listeners stay HTTP/1.1. Terminate TLS at an ingress, load balancer, or service mesh — Gorp does not terminate TLS, including HTTP/2 over TLS.
- WebSocket `Upgrade` passthrough is supported in pass-through header mode (no header allowlist) and covered by a 101 Switching Protocols echo test; a configured allowlist strips the non-allowlistable hop-by-hop `Connection`/`Upgrade` headers, so WebSocket upgrades require pass-through mode. WebSocket is an HTTP/1.1 upgrade only and is not available over HTTP/2.
- HTTP/2 cleartext (h2c) ingress serves prior-knowledge HTTP/2 alongside HTTP/1.1 on the proxy listener. gRPC-specific handling (end-to-end HTTP/2 streaming/trailer semantics) is not supported or tested yet and remains out of scope.
- `traceparent`/`tracestate` are forwarded in pass-through mode and stripped in allowlist mode unless explicitly allowlisted.

## Documentation

Full multi-page documentation lives in [`docs/`](docs/README.md):

- [Getting started](docs/getting-started.md), [Architecture](docs/architecture.md), [Configuration reference](docs/configuration.md)
- [Authentication](docs/authentication.md), [Headers](docs/headers.md), [Routing and resilience](docs/routing-and-resilience.md)
- [Operations](docs/operations.md), [Kubernetes](docs/kubernetes.md), [Performance and sizing](docs/performance.md), [What's coming in v0.2](docs/roadmap.md), [Comparing Gorp with other reverse proxies](docs/comparison.md), [Troubleshooting](docs/troubleshooting.md)
- [Enterprise recipes](docs/enterprise-recipes.md) with validated example configs in [`docs/examples/`](docs/examples/)

## Build and test

```sh
go test ./...
go vet ./...
go test -run '^$' -bench . -benchmem ./internal/auth ./internal/proxy   # or: make bench
go test -run '^$' -fuzz FuzzVerifierVerify -fuzztime=10s ./internal/auth  # or: make fuzz
go build ./cmd/gorp
docker build -t gorp .   # distroless runtime image; see docs/kubernetes.md
```

CI (`.github/workflows/ci.yml`) runs formatting, vet, `govulncheck`, `-race` tests, fuzz smoke, benchmarks smoke, and a static build on Linux. Actions are pinned to full commit SHAs with version comments; `.github/dependabot.yml` keeps Go modules and GitHub Actions pins up to date.

Releases are tagged `vX.Y.Z` on `main`; `.github/workflows/release.yml` builds static linux/darwin/windows binaries (amd64/arm64), publishes `SHA256SUMS`, and creates a GitHub Release. See [Operations → Release process](docs/operations.md#release-process) and [`CHANGELOG.md`](CHANGELOG.md).

## Usage

```sh
gorp --config /path/to/config.yaml
gorp --config /path/to/config.yaml --check-config
gorp --config /path/to/config.yaml --check-config-deep
gorp --version
```

`--check-config` validates YAML, semantic rules, and the allowlist offline. `--check-config-deep` additionally fetches every issuer's JWKS (bounded by per-issuer `refresh_timeout` and a 10s wall clock), requires at least one usable key per issuer for its configured algorithms and the RSA floor, and constructs the verifier and proxy handler without binding listeners; use it for deploy gating.

See [`configs/gorp.example.yaml`](configs/gorp.example.yaml) for a complete example.

### Environment overrides

- `GORP_SERVER_LISTEN`
- `GORP_SERVER_HTTP2_ENABLED`
- `GORP_METRICS_LISTEN`
- `GORP_ADMIN_LISTEN`
- `GORP_LOG_LEVEL`
- `GORP_TOKEN_CLOCK_SKEW`
- `GORP_TOKEN_MAX_SIZE_BYTES`
- `GORP_TOKEN_MIN_RSA_BITS`
- `GORP_TOKEN_VERIFIED_CACHE_ENABLED`
- `GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES`
- `GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES`
- `GORP_TOKEN_VERIFIED_CACHE_TTL`

### Hot reload and graceful shutdown

- Configuration is reloaded atomically when the main config file changes (polled about every 2s) or on `SIGHUP` on Unix.
- Listener addresses (`server.listen`, `metrics.listen`, `admin.listen`), `server.http2_enabled`, `admin.pprof_enabled`, and `logging.level` are immutable on reload; changes are rejected and the active config remains in place.
- On reload, the new config must pass validation and initial JWKS fetches; on failure the previous state stays active. The result is logged and exposed via `gorp_config_reloads_total{result=...}`, `gorp_config_generation`, and `/admin/status`.
- On shutdown signal, readiness immediately returns `503 {"status":"not_ready","reason":"draining"}`, Gorp waits `server.drain_delay`, then gracefully shuts down within `server.shutdown_timeout`.

## Configuration overview

### Server, metrics, admin, logging

```yaml
server:
  listen: ":8080"
  http2_enabled: false               # also serve HTTP/2 prior knowledge (h2c) on this listener; startup-only (not reloadable)
  max_header_bytes: 1048576
  max_request_body_bytes: 10485760   # 0 = unlimited
  max_url_length: 8192               # 0 = unlimited; returns 414 when exceeded
  max_in_flight: 0                   # 0 = unlimited; 503 + Retry-After: 1 when exceeded
  request_id_header: "X-Request-Id"  # reused when valid, otherwise generated; "" disables
  drain_delay: 2s
  shutdown_timeout: 10s
  read_header_timeout: 10s
  idle_timeout: 120s
metrics:
  listen: ":9090"
admin:
  listen: "127.0.0.1:9091"           # optional; empty disables the admin listener
  pprof_enabled: false                # requires admin.listen; immutable on reload
logging:
  level: info                         # debug, info, warn, error; startup-only (not reloadable)
  access_log_sample_rate: 0           # 0 disables; 1 logs every request; sampled otherwise
```

### Token and issuers

```yaml
token:
  clock_skew: 30s
  max_size_bytes: 12288
  algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87, EdDSA]
  verified_cache:                  # optional; default off
    enabled: false
    max_entries: 10000             # 0 = default
    max_bytes: 16777216            # 0 = default
    ttl: 30s                       # cap, clamped to token expiry
issuers:
  - issuer: "https://issuer.example.com"
    jwks_url: "https://issuer.example.com/.well-known/jwks.json"
    audiences: [resource-api]
    algorithms: [PS256, ES256, ML-DSA-65]
    refresh_interval: 5m    # background refresh TTL; max-age can shorten it (capped at TTL, 30s floor); ±15% jitter
    refresh_timeout: 5s
```

Algorithm policy is enforced per issuer against the intersection with the global `token.algorithms` list. Keys are pre-validated at JWKS load time (type, curve, RSA modulus >= `token.min_rsa_bits` (default 2048), ML-DSA parameter set). Removed keys stop being accepted at the next successful refresh.

### Headers

```yaml
headers:
  allowlist: [Accept, Accept-Encoding, Accept-Language, Content-Type, User-Agent, X-Request-Id] # inline global allowlist
  identity:
    authenticated: "X-Gorp-Authenticated"
    subject: "X-Gorp-Subject"
    issuer: "X-Gorp-Issuer"
    client_id: "X-Gorp-Client-Id"
    audience: "X-Gorp-Audience"
    scope: "X-Gorp-Scope"
    token_expiry: "X-Gorp-Token-Expiry"
    extra_claims:
      X-Gorp-Tenant: tenant_id   # header name -> JWT claim name (string/number/bool/array)
  response_headers:
    strip: [Server, X-Powered-By]
    set:
      X-Content-Type-Options: nosniff
```

**Inbound header handling:** without `headers.allowlist`, Gorp strips `X-Gorp-*`, `Authorization`, `Proxy-Authorization`, configured identity headers, and hop-by-hop headers, then passes through all other client headers (it logs a startup/reload warning recommending an allowlist for production). Routes can set `forward_authorization: true` to forward the incoming `Authorization` header unchanged (after verification on authenticated routes; `Proxy-Authorization` is still stripped). With an allowlist configured, only listed client headers pass; `Authorization` remains non-allowlistable and is only forwarded when `forward_authorization` is enabled. A route-level `header_allowlist` overrides the global list (including `[]` to drop all client headers on that route). Hop-by-hop headers and `X-Gorp-*` are rejected in allowlists. Gorp-injected identity headers always pass regardless of the allowlist. Go's transport may still add `X-Forwarded-For`, request ID, and default `User-Agent`/`Accept-Encoding` when absent. See [`docs/headers.md`](docs/headers.md#forwarding-authorization).

**Allowlist:** set `headers.allowlist: []` to drop all client headers, or omit `headers.allowlist` entirely for pass-through mode.

### Routes

```yaml
routes:
  - path: "/health"
    upstream: "http://127.0.0.1:9002"
    auth: false
  - path: "/api"
    upstreams: ["http://api-1:9002", "http://api-2:9002"] # or single `upstream`
    auth: true
    required_scopes: [read]
    allowed_issuers: ["https://issuer.example.com"]
    allowed_audiences: [resource-api]
    header_allowlist: [Content-Type, X-Request-Id]
    upstream_timeout: 15s       # response-header timeout (default 30s)
    request_timeout: 30s        # total request timeout (0 disables)
    upstream_cooldown: 5s       # passive health cooldown after transport error
    retries: 1                  # 0..3; only bodyless GET/HEAD/OPTIONS/TRACE
    max_in_flight: 500          # per-route concurrency cap
    max_idle_conns: 256         # per-route transport pool
    max_idle_conns_per_host: 128
    max_conns_per_host: 0       # 0 = unlimited
```

Route matching is longest prefix. Multiple upstreams are selected round-robin, skipping targets marked unhealthy after transport errors; retries attempt another target. Route-level `allowed_issuers` / `allowed_audiences` return `403` with reasons `issuer_not_allowed` / `audience_not_allowed`. Overload rejections return `503` with `Retry-After: 1` and reason `overloaded`.

### Endpoints

- **Proxy listener:** configured routes plus `/health/live` and `/health/ready`
- **Metrics listener:** `/metrics`, `/health/live`, `/health/ready`
- **Admin listener (optional):** `/admin/status`, `/admin/jwks`, `/health/live`, `/health/ready`, and `/debug/pprof/*` only when `admin.pprof_enabled` is true. Bind it to loopback or protect it with network policy; it has no built-in authentication.

### Metrics

- `gorp_http_requests_total{route,method,status}`
- `gorp_http_request_duration_seconds{route}`
- `gorp_http_response_bytes_total{route}`
- `gorp_inflight_requests{route}`, `gorp_inflight_requests_global`
- `gorp_auth_failures_total{issuer,alg,reason}`
- `gorp_requests_rejected_total{route,reason}`
- `gorp_jwks_refreshes_total{issuer,result}` (`success`, `not_modified`, `error`)
- `gorp_verified_token_cache_hits_total{issuer}`, `gorp_verified_token_cache_misses_total{issuer}`, `gorp_verified_token_cache_evictions_total{issuer}`, `gorp_verified_token_cache_entries`, `gorp_verified_token_cache_bytes` (only when `token.verified_cache.enabled` is true)
- `gorp_jwks_cached_keys{issuer}`, `gorp_jwks_age_seconds{issuer}`, `gorp_jwks_last_success_timestamp_seconds{issuer}`
- `gorp_upstream_request_duration_seconds{route}`, `gorp_upstream_errors_total{route}`
- `gorp_config_reloads_total{result}`, `gorp_config_last_reload_success_timestamp_seconds`, `gorp_config_generation`
- `gorp_build_info{version}`

Label cardinality is bounded: `method` is one of the eight standard methods or `OTHER`; auth failure `alg` is a supported algorithm or `unknown`; `route` is a configured route path or `unmatched` (never raw client input).

## Kubernetes

See [`deployments/kubernetes/README.md`](deployments/kubernetes/README.md) and [`deployments/kubernetes/gorp.yaml`](deployments/kubernetes/gorp.yaml) for a reference Deployment with startup/readiness probes, drain handling, resource requests/limits, PDB, and spread/anti-affinity.

Local development services (JWKS server, resource server, token generator, load generator, e2e and benchmark scripts) live in the separate companion repository [`lochgeo/gorp-lab`](https://github.com/lochgeo/gorp-lab) and are not part of this repository:

```sh
git clone https://github.com/lochgeo/gorp.git
git clone https://github.com/lochgeo/gorp-lab.git
cd gorp-lab
make lab-up      # builds sibling ../gorp automatically
make e2e
make benchmark
make lab-down
```

## Security

See [SECURITY.md](SECURITY.md) for the vulnerability reporting process, scope, and supported-version policy. Please report suspected vulnerabilities privately through GitHub Private Vulnerability Reporting rather than opening a public issue.

## License

This project is licensed under the [MIT License](LICENSE).
