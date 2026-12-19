# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with pre-1.0 (`0.x`) semantics: minor releases may include breaking changes.

## [Unreleased]

## [v0.1.0] - 2026-12-19

### Added

- Compact JWS verification (`PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA`) with per-issuer algorithm and audience policy, claims validation, and route-level `allowed_issuers` / `allowed_audiences` / `required_scopes`.
- JWKS discovery with conditional refresh (`ETag` / `If-None-Match`, `Last-Modified`, capped `Cache-Control: max-age`), parallel issuer fetch/refresh, background refresh, unknown-`kid` refresh with cooldown and fail-fast contention handling, `max_key_age` fail-closed cap, pre-validated key cache, and admin/metrics visibility.
- Strict YAML configuration with `GORP_*` environment overrides, `--check-config` validation, and allowlist loading (YAML/JSON sequence or `allowed_headers` mapping).
- Inbound header allowlists (global and per-route), configurable identity headers, extra claim-to-header mappings, response header strip/set hygiene, request ID handling, and dash/underscore collision validation/stripping.
- HTTP reverse proxy with longest-prefix routing via a first-segment route index, route `preserve_host` control, max URL/header/body limits, read/write/upstream/request timeouts, and access logging.
- Multiple upstreams per route with round-robin balancing, passive health tracking, half-open all-down probe gate, bounded retries for bodyless idempotent requests, and pooled route transports shared across hot reloads.
- Global and per-route max-in-flight admission control (`503` + `Retry-After`) and optional per-client-IP token-bucket rate limiting (`server.rate_limit_per_second` / `burst`).
- Atomic hot reload (config file watcher and `SIGHUP` on Unix) with last-good config retained on errors, immutable listeners/admin pprof/log level, and transport reuse.
- Graceful drain (`drain_delay`), concurrent shutdown of proxy/metrics/admin servers under one `shutdown_timeout`, readiness flip to `503`, and structured JSON `slog` logging (including `logging.level` / `GORP_LOG_LEVEL` and net/http server errors).
- Prometheus metrics, optional admin listener (`/admin/status`, `/admin/jwks`, opt-in loopback-only pprof), and reference Kubernetes manifests with NetworkPolicy example.
- `Dockerfile` for a distroless, non-root container image (`docker build`), plus a Kubernetes sidecar example running Gorp in the app's pod.

### Changed

- Header validation now rejects dash/underscore-normalized collisions across identity headers, extra claims, and `server.request_id_header`, and rejects allowlist entries such as `X_Gorp_*`.
- Default minimum RSA key size is 2048 bits (`token.min_rsa_bits`; configurable to stricter floors, minimum 2048).
- `logging.level` is an immutable startup setting; reloads that change it are rejected.

### Fixed

- Reject trailing YAML documents in config and allowlist files instead of silently ignoring them.
- Preserve informational (`1xx`) responses without latching the final response status.
- Deduplicate watcher/`SIGHUP` reloads and share the last-attempted config signature.
- Drain all HTTP servers concurrently under one shutdown deadline.

### Security

- Bound attacker-controlled Prometheus label cardinality (`method`, `alg`).
- Cap JWKS `Cache-Control: max-age` at the configured TTL, fail closed beyond `max_key_age`, and use go-jose based JWS verification (hand-rolled verifier removed).
- Strip dash/underscore variants of trusted and reserved inbound headers at runtime.
- Added MIT license, `SECURITY.md`, and GitHub Private Vulnerability Reporting.
