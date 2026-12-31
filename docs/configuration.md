# Configuration reference

Gorp reads one YAML file passed with `--config`. The parser is strict: unknown keys at any level are errors. Validate any change before rollout:

```sh
gorp --config /etc/gorp/gorp.yaml --check-config
```

`--check-config` performs YAML parsing, defaulting, environment overrides, all semantic validation, and normalization of the inline header allowlist. It does not contact issuers, resolve DNS, or bind listeners (fast offline check for local edit loops and syntax gates).

For deploy gating where issuer reachability and JWKS usability must be checked too (requires network access to every issuer):

```sh
gorp --config /etc/gorp/gorp.yaml --check-config-deep
```

`--check-config-deep` includes the same validation and then performs the startup build without binding listeners or starting background refresh loops: it fetches every issuer's JWKS (per-issuer `refresh_timeout`, overall wall clock capped at 10s), requires at least one usable key per issuer for that issuer's configured `algorithms` under `token.min_rsa_bits`, and constructs the verifier and proxy handler. It prints a per-issuer `OK`/`FAILED` line and exits non-zero naming every failing issuer; `--check-config` and `--check-config-deep` cannot be combined. Use plain `--check-config` for fast offline checks and `--check-config-deep` in CI/deploy gates that can reach your identity providers.

All configuration — including `headers.allowlist` — lives in this single file; there are no include files.

## Top-level structure

```yaml
server:   {...}   # proxy listener, request limits, lifecycle timing
metrics:  {...}   # Prometheus metrics + health listener
admin:    {...}   # optional admin/control listener
logging:  {...}   # startup log level and optional sampled access logs
token:    {...}   # global token limits and algorithm allowlist
headers:  {...}   # inline allowlist, identity headers, response headers
issuers:  [...]   # trusted token issuers and JWKS endpoints
routes:   [...]   # path routes, upstreams, policies
```

At least one issuer and one route are required. `issuers[].audiences` and `issuers[].algorithms` must be non-empty. Every route needs exactly one of `upstream` or `upstreams`.

---

## `server`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `listen` | string | `":8080"` | Proxy listener address in Go `host:port` form. Must be non-empty. |
| `http2_enabled` | bool | `false` | When `true`, the proxy listener also serves HTTP/2 prior knowledge (h2c) alongside HTTP/1.1 on the same cleartext port; the metrics and admin listeners stay HTTP/1.1. TLS still terminates in front of Gorp (HTTP/2 over TLS is not handled by Gorp itself). Startup-only: hot reload cannot change this. Environment override: `GORP_SERVER_HTTP2_ENABLED`. Each concurrent stream (up to 100 per connection) can carry up to `max_header_bytes` of headers, so size that limit with per-connection memory in mind. Over HTTP/2, `idle_timeout` — or `read_timeout` when `idle_timeout` is `0` — bounds idle connections, while `read_timeout` and `write_timeout` act as per-stream deadlines; the defaults (`idle_timeout` 120s, read/write disabled) are safe for streaming. |
| `max_header_bytes` | int | `1048576` (1 MiB) | Maximum incoming request header size passed to `http.Server.MaxHeaderBytes` on the proxy listener. `0` leaves Go's default behavior. Must be ≥ 0. |
| `max_request_body_bytes` | int64 | `10485760` (10 MiB) | Maximum request body forwarded. `0` = unlimited. Larger `Content-Length` gets immediate `413`; chunked/unknown-length bodies are limited while reading (`413`). Must be ≥ 0. |
| `max_url_length` | int | `8192` | Maximum request-target length (path + query). Exceeding returns `414`. `0` = unlimited. Must be ≥ 0. |
| `max_in_flight` | int | `0` | Global max concurrent requests inside the proxy handler. Exceeding returns `503` + `Retry-After: 1` (`reason: overloaded`). `0` = unlimited. Must be ≥ 0. |
| `rate_limit_per_second` | float | `0` (disabled) | Per-client-IP token bucket refill rate, enforced **before route rejection (400/404), request limits, and authentication** in the proxy handler. Must be finite and ≥ 0. `0` disables. Exceeding returns `429` + `Retry-After: 1` (`reason: rate_limited`) and `gorp_requests_rejected_total{reason="rate_limited"}`; unmatched/dot-segment floods are counted under route `unmatched`. Keyed by the direct TCP peer IP (`RemoteAddr`), never `X-Forwarded-For`. Sharded bucket map bounded to 65,536 entries (10-minute per-shard idle sweep, sampled oldest-entry eviction at cap); buckets survive hot reloads while enabled. |
| `burst` | int | `0` | Token bucket burst size when `rate_limit_per_second` > 0. Must be > 0 when rate limiting is enabled; ignored otherwise. Must be ≥ 0. |
| `request_id_header` | string | `"X-Request-Id"` | Header used to reuse/generate/forward/echo a request ID. `""` disables request ID handling completely. Non-empty values must be valid header names that do not normalize (case-insensitive with `_` folded to `-`) onto hop-by-hop/authorization headers or `X-Gorp-*`, and must not collide with any configured identity header under the same normalization. |
| `drain_delay` | duration | `0s` | On shutdown signal, readiness flips to `503 draining`, then Gorp waits this long before starting graceful shutdown. Must be ≥ 0. |
| `shutdown_timeout` | duration | `10s` | Maximum graceful shutdown wait for all listeners/connections; proxy, metrics, and admin servers drain concurrently under this single deadline. Must be > 0. |
| `read_header_timeout` | duration | `10s` | `http.Server.ReadHeaderTimeout` for the proxy, admin, and metrics listeners. Must be > 0. |
| `idle_timeout` | duration | `120s` | Keep-alive idle timeout (`http.Server.IdleTimeout`) for the proxy, admin, and metrics listeners. Must be ≥ 0 (`0` disables timeout). |
| `read_timeout` | duration | `0s` (disabled) | `http.Server.ReadTimeout` for the proxy listener: maximum duration for reading the entire request, including the body. Bounds slow-trickle bodies that would otherwise hold in-flight slots indefinitely. Must be ≥ 0. |
| `write_timeout` | duration | `0s` (disabled) | `http.Server.WriteTimeout` for the proxy listener: maximum duration for writing the response. **Caution:** a finite value cuts long-lived/streaming responses (SSE, websockets upgraded streams) at the deadline — leave disabled unless your longest legitimately-streaming response is bounded. Must be ≥ 0. |

Notes:

- `max_url_length` is checked against the raw request target (`RequestURI`, including query string) before auth.
- Request paths containing `.` or `..` segments in the decoded path (after one round of percent-decoding, split on `/` or `\`, ignoring any `;` path-parameter suffix) are rejected before route matching with `400 {"error":"bad_request","reason":"dot_segment"}` and never reach an upstream. This covers encoded forms such as `%2e%2e/`, `%2e%2e%2f`, `..%2f`, `..;/`, and `%5c`; filenames containing dots (for example `/files/report..pdf`) are unaffected.
- `server.rate_limit_per_second` + `server.burst` add an optional per-IP token bucket **before route rejection, request limits, and authentication** (`429`, `Retry-After: 1`, `reason: rate_limited`). It keys on the direct TCP peer IP from `RemoteAddr`, not `X-Forwarded-For`; when Gorp sits behind a load balancer/ingress, all clients may share the ingress IP, so place coarse or per-client limits at the ingress/L4 layer as well and size the Gorp limiter accordingly. The sharded in-memory bucket map is bounded to 65,536 entries with a 10-minute per-shard idle sweep and sampled oldest-entry eviction, and buckets survive hot reloads while rate limiting remains enabled.
- URL/body length rejections happen before concurrency slots are taken. `Content-Length` overflow is rejected before auth; chunked body overflow is detected while proxying and mapped to `413`.
- Global/per-route concurrency limits cover the proxy handler only; `/health/live`, `/health/ready`, metrics, and admin endpoints are separate and stay responsive under load.

Example (internet-facing edge with hard caps):

```yaml
server:
  listen: ":8080"
  max_header_bytes: 1048576
  max_request_body_bytes: 2097152
  max_url_length: 4096
  max_in_flight: 4000
  request_id_header: "X-Request-Id"
  drain_delay: 2s
  shutdown_timeout: 15s
  read_header_timeout: 5s
  idle_timeout: 60s
```

---

## `metrics`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `listen` | string | `":9090"` | Metrics + health listener (`/metrics`, `/health/live`, `/health/ready`). Must be non-empty. |

The metrics listener is plain HTTP and unauthenticated. Bind it to a private interface or restrict access with network policy/firewall when exposing Gorp outside a trusted network. In-cluster Prometheus scraping commonly uses port 9090.

---

## `admin`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `listen` | string | `""` (disabled) | Optional admin/control listener. Must be a valid `host:port` when set (e.g. `127.0.0.1:9091`). |
| `pprof_enabled` | bool | `false` | Registers `/debug/pprof/*` on the admin listener. Requires `listen` to be set. Immutable on reload. Handlers enforce loopback peers only (`127.0.0.0/8`, `::1`) and return `403` to non-loopback clients regardless of bind address. |

Admin endpoints (all GET/HEAD; other methods return `405`):

- `/admin/status` — version, generation, loaded/reload times, draining state, listener summary, issuer names, JWKS readiness, header allowlist summary, algorithms, and per-route policy summaries
- `/admin/jwks` — per-issuer JWKS status (key count, kid list, last result/success/attempt/error, ETag presence, next refresh)
- `/health/live`, `/health/ready`
- `/debug/pprof/`, `/debug/pprof/cmdline`, `/debug/pprof/profile`, `/debug/pprof/symbol`, `/debug/pprof/trace` only when `pprof_enabled: true`; these handlers are restricted to loopback peers (`403 loopback_only` otherwise)

The admin listener has no built-in authentication. Bind it to loopback or a dedicated management network, and use `kubectl port-forward` for ad-hoc access. `admin.listen` and `admin.pprof_enabled` cannot change through hot reload; restart to change them.

---

## `logging`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `level` | string | `"info"` | Startup log level for the structured JSON logger: `debug`, `info`, `warn`, or `error` (case-insensitive). Parsed once at startup and **not reloadable** — a reload that changes it is rejected like a listener change; restart to apply. Overridden by `GORP_LOG_LEVEL`. |
| `access_log_sample_rate` | float | `0` | Sampled access logging for proxy requests. `0` disables. Values `> 0` and `< 1` log every `floor(1/rate)`-th request (deterministic counter, not random); `1` logs every request. Must be `0 <= rate <= 1`. |

Access logs are JSON records (`msg: "access"`) written to stdout with fields: `request_id`, `route`, `method`, `status`, `duration_ms`, `bytes`. Tokens, headers, and query strings are never logged. Startup logs, server errors, and upstream proxy warnings share the same JSON logger. `logging.level` (or `GORP_LOG_LEVEL`) filters all records emitted through that logger, for example `warn` suppresses info startup and access lines and `error` emits only errors. Invalid levels are rejected by `--check-config` and startup.

- `0.01` ≈ every 100th proxy request (~1%)
- `0.1` ≈ every 10th request (~10%)
- `0.25` ≈ every 4th request (~25%)
- `1` = every request (measure throughput impact before enabling in production; at high RPS prefer metrics + error logs)

Unmatched-route requests are logged with `"route":"unmatched"` when sampled. Health, metrics, and admin endpoints are not access-logged.

---

## `token`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `header` | string | unset | Additional request header for a raw compact JWT, such as `X-Access-Token`. Must differ from the request ID header. If an authenticated route enables `forward_authorization`, must also differ from `X-Forwarded-For` and configured identity headers. See [Request token headers](authentication.md#request-token-headers). |
| `clock_skew` | duration | `30s` | Leeway applied to `exp`, `nbf`, and `iat`. Must be ≥ 0. `exp` is valid while `now <= exp + skew`; `nbf` is valid when `now + skew >= nbf`; `iat` must not be more than `skew` in the future. |
| `max_lifetime` | duration | `0s` (disabled) | Maximum allowed token lifetime (`exp - iat`). When > 0, `iat` is required (`invalid_claims` if missing/invalid) and tokens with `exp - iat > max_lifetime + clock_skew` are rejected with `401 token_too_long_lived`. Must be ≥ 0. Recommend a finite value aligned with issuer token TTLs (e.g. up to 2x expected access-token lifetime). |
| `max_size_bytes` | int | `12288` | Maximum accepted compact token length in bytes (the token string, not including the `Bearer ` prefix). Must be > 0. |
| `min_rsa_bits` | int | `2048` | Minimum accepted RSA modulus size for `PS256`, `PS384`, and `RS256`. `2048` or greater, or `0` to use the default `2048`; values `1`–`2047` and negatives are rejected. Keys below the floor fail verification with `401 weak_key`. Set `3072` explicitly for stricter issuer keys. |
| `algorithms` | list of strings | (required) | Global supported-algorithm allowlist. Must be non-empty, contain only supported names, without duplicates. Supported: `PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA`. |
| `verified_cache.enabled` | bool | `false` | Opt-in cache of successful verifications: a byte-identical token re-presented within its entry lifetime skips JWKS lookup and signature/claims verification. Route authorization (`allowed_issuers`, `allowed_audiences`, `required_scopes`) still runs per request. **Trade-off:** a cached token stays accepted for up to `ttl` after its key is removed from the JWKS (revocation/rotation lag, on top of normal JWKS refresh lag). Overridden by `GORP_TOKEN_VERIFIED_CACHE_ENABLED`. |
| `verified_cache.max_entries` | int | `10000` | Hard entry cap (LRU eviction). `0` uses the default; negatives are rejected. Overridden by `GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES`. |
| `verified_cache.max_bytes` | int | `16777216` | Hard cap on total estimated cached-identity bytes (LRU eviction); a single identity estimated larger than the cap is never admitted. `0` uses the default; negatives are rejected. Overridden by `GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES`. |
| `verified_cache.ttl` | duration | `30s` | Entry lifetime cap. Each entry lives at most `min(ttl, exp + clock_skew − admission_time)` — it can never outlive the token's accepted validity window, and hits do not extend it (no sliding renewal). `0` uses the default; negatives are rejected. Overridden by `GORP_TOKEN_VERIFIED_CACHE_TTL`. |

`algorithms` is an outer bound. Each issuer must also declare its own `algorithms`; the effective set for that issuer is the **intersection** of the two lists. Listing an algorithm for an issuer that is not in `token.algorithms` fails validation.

> **Note:** `token.min_rsa_bits` defaults to **2048**. Set it to `3072` (or higher) to require stronger issuer keys; tokens signed with keys below the configured floor fail with `weak_key`. Changes to `min_rsa_bits` take effect on hot reload with the new state.

Token size guidance: typical RSA/ECDSA/EdDSA compact tokens are well under 2 KB; ML-DSA-87 signatures are ~4.6 KB raw (~6.2 KB base64url), so leave headroom above 12288 if you use larger claim sets. Requests exceeding `max_size_bytes` fail with `reason: token_too_large`.

Verified-token cache notes (when `verified_cache.enabled` is true): keys are SHA-256 of the compact token scoped by issuer and a verification-policy fingerprint — raw tokens, token hashes, subjects, and identities never appear in logs, metrics labels, or `/admin/status` (hit/miss/eviction counters and entry/byte gauges only: `gorp_verified_token_cache_*`). Only successful verifications are admitted; invalid, expired, or weak-key tokens always pay full verification and are never cached. A hit is served only while the issuer's keys are usable — within `max_key_age` when configured — so the cache cannot extend trust beyond the existing fail-closed staleness bound, and a hot reload builds a fresh verifier with an empty cache. The cache helps only token-reusing workloads (one-shot and invalid tokens gain nothing); see [Verified-token cache evaluation](verified-token-cache-evaluation.md) and [What's coming in v0.2](roadmap.md#verified-token-cache-opt-in-default-off).

---

## `headers`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `allowlist` | list of strings | absent (allowlist disabled / pass-through) | Inline global inbound header allowlist. If present, only listed client headers pass upstream; `allowlist: []` drops all client headers. When absent, global pass-through mode is active and Gorp logs a startup/reload warning recommending an allowlist for production. |
| `identity` | object | defaults below | Names of injected identity headers and optional extra claim mappings. |
| `response_headers` | object | empty | Response header strip/set hygiene applied by the proxy handler. |

When `headers.allowlist` is absent, non-reserved client headers pass through upstream and Gorp emits one `WARN` log per successful state build (`"headers.allowlist not configured: non-reserved client headers are forwarded upstream; consider an allowlist for production"`). Forwarding does not change; configure an allowlist for production. A future major release is planned to require either `headers.allowlist` or an explicit permissive opt-in (e.g. `headers.mode: passthrough`); see [Headers](headers.md#default-behavior-no-allowlist-configured).

### `headers.identity`

| Field | Default | Meaning |
|---|---|---|
| `authenticated` | `X-Gorp-Authenticated` | Set to `true` on authenticated requests |
| `subject` | `X-Gorp-Subject` | Token `sub` |
| `issuer` | `X-Gorp-Issuer` | Token `iss` |
| `client_id` | `X-Gorp-Client-Id` | Token `client_id` (falls back to `azp`; omitted if both absent) |
| `audience` | `X-Gorp-Audience` | Token `aud` values joined with spaces (omitted if empty) |
| `scope` | `X-Gorp-Scope` | Token scopes joined with spaces (omitted if empty) |
| `token_expiry` | `X-Gorp-Token-Expiry` | Token `exp` as RFC 3339 UTC |
| `extra_claims` | `{}` | Map of `Header-Name: claim_name`. Present claims are converted to strings and injected; missing/empty/null claims are omitted. |

All seven identity header names must be non-empty valid HTTP header names, must not be hop-by-hop/authorization headers (also after dash/underscore normalization), and must be unique. Uniqueness is checked after normalizing names to lowercase with `_` folded to `-`, matching the proxy's CGI-collision defense; for example `X-Custom-Subject` and `X_Custom_Subject` are rejected as duplicates. Header names are canonicalized (e.g. `x-gorp-subject` → `X-Gorp-Subject`). `X-Gorp-*` headers are always stripped from inbound requests as legacy identity headers even if you rename your identity headers.

`extra_claims` headers follow the same name rules and may not collide with identity headers or each other, including under dash/underscore normalization. Claim names must be non-empty without whitespace. Value conversion rules are in [Headers](headers.md#extra-claims).

### `headers.response_headers`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `strip` | list of header names | `[]` | Removed from every response produced by the proxy handler before headers are sent. Names are validated/canonicalized. |
| `set` | map header→value | `{}` | Set/overwritten on every response produced by the proxy handler. Header names must be valid and not hop-by-hop; values must not contain control characters. |

Order: strip → set → request ID header. Applies to proxied upstream responses and to error responses produced by the proxy handler (`401`, `403`, `404`, `413`, `414`, `502`, `503`, `504`). It does **not** apply to the separate health/metrics/admin handlers. Avoid setting framing headers (`Content-Length`, `Transfer-Encoding`, `Connection` is rejected, etc.); setting `Content-Type` or body-length-related headers can conflict with response bodies.

### `headers.allowlist`

Inline list in the main config file:

```yaml
headers:
  allowlist:
    - Accept
    - Content-Type
    - X-Request-Id
```

Rules: entries must be valid HTTP header names; names are canonicalized and deduplicated; `Authorization`, `Proxy-Authorization`, hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`), and any `X-Gorp-*` name are rejected, including underscore/case variants that normalize to them (for example `X_Gorp_Subject`). Omitting `allowlist` enables pass-through mode. An explicit empty list (`allowlist: []`) is valid and drops all client headers (Gorp still injects identity headers). See [Headers](headers.md) for behavior.

---

## `issuers[]`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `issuer` | string | (required) | Exact expected `iss` claim. Non-empty, unique across issuers. Matching is exact string comparison (scheme/host/port/path/trailing slash matter). |
| `jwks_url` | string | (required) | Absolute `http://` or `https://` JWKS URL fetched by Gorp. JWKS fetches follow at most 3 same-origin redirects (scheme+host+port match); cross-origin redirects and `https -> http` downgrades are rejected. URLs must not contain userinfo (embedded credentials) or fragments — this applies to upstream URLs too — so credentials can never leak via the unauthenticated admin endpoints. Plaintext `http://` is accepted for loopback hosts (local labs) but must not be used for remote endpoints: Gorp logs a startup/reload warning for non-loopback `http` JWKS URLs, and https is required there. |
| `audiences` | list of strings | (required) | Non-empty unique non-empty audience values accepted in `aud`. The token must contain at least one of these. |
| `algorithms` | list of strings | (required) | Non-empty unique supported algorithms allowed for this issuer; must be a subset of `token.algorithms`. |
| `refresh_interval` | duration | `0s` → effective `5m` | Background refresh period (TTL). A positive `Cache-Control: max-age` may shorten this interval but never lengthen it: the effective base is `min(max(max-age, 30s), refresh_interval)` (overflowing max-age values are clamped to the maximum duration), so a tiny max-age cannot fetch on every 15s tick and a huge one cannot pin keys. Must be ≥ 0. The actual next refresh is jittered by ±15% (capped at `max_key_age` when set) so replicas do not synchronize. |
| `refresh_timeout` | duration | `0s` → effective `5s` | Per-fetch timeout for JWKS HTTP requests. Must be ≥ 0. |
| `max_key_age` | duration | `0s` (unbounded) | Optional cap on how long cached keys may be trusted after the last successful refresh (`now - lastSuccess`). When exceeded, keys fail closed: token lookup returns `401 unknown_kid` and readiness/admin status report not ready (`503 jwks_unavailable`) until a successful refresh. Must be ≥ 0. Recommended finite value: e.g. 24h-7d depending on refresh interval and token lifetime; bounds revoked-key staleness during JWKS outages. When set, the jittered refresh deadline is capped so it never exceeds `lastSuccess + max_key_age` (jitter never extends trust). |

Example with two issuers:

```yaml
issuers:
  - issuer: "https://login.workforce.example.com/oauth2/default"
    jwks_url: "https://login.workforce.example.com/oauth2/default/v1/keys"
    audiences: [internal-api]
    algorithms: [PS256, RS256]
    refresh_interval: 5m
    refresh_timeout: 3s

  - issuer: "https://partner.idp.example.net"
    jwks_url: "https://partner.idp.example.net/.well-known/jwks.json"
    audiences: [partner-api, internal-api]
    algorithms: [ES256, ML-DSA-65]
    refresh_interval: 2m
```

Behavior details (conditional refresh, rotation, retries, key validation) are covered in [Authentication](authentication.md#jwks-behavior-and-rotation).

---

## `routes[]`

| Field | Type | Default | Meaning / constraints |
|---|---|---|---|
| `path` | string | (required) | Route prefix. Must start with `/`, contain no `?` or `#`, be unique, and not end with `/` unless it is exactly `/`. Longest matching prefix wins. |
| `upstream` | string | — | Single upstream absolute `http://`/`https://` URL. Mutually exclusive with `upstreams`. |
| `upstreams` | list of strings | — | One or more unique upstream URLs (round-robin). Mutually exclusive with `upstream`. |
| `auth` | bool | `true` | Require a valid bearer token and inject identity headers. Set `false` for explicitly public routes. |
| `forward_authorization` | bool | `false` | When true, forwards the incoming `Authorization` header to the upstream unchanged after header filtering. On authenticated routes the token is still verified and identity headers are still injected; on public routes it is forwarded as-is without verification. If the verified token came from `token.header`, Gorp forwards that header under its configured name. `Proxy-Authorization` is always stripped. `Authorization` remains non-allowlistable; use this field to forward it. |
| `preserve_host` | bool | `true` | When true (default), the client's incoming `Host` header is forwarded to upstreams (supports upstream virtual-host routing). Set `false` to rewrite `Host` to the selected upstream URL's host, preventing client-controlled virtual-host confusion on shared/catch-all upstreams. |
| `required_scopes` | list of strings | `[]` | All listed scopes must be present in the token `scope`. Missing → `403 insufficient_scope`. Not allowed when `auth: false`. |
| `allowed_issuers` | list of strings | `[]` | If non-empty, the verified token's issuer must be in this list, else `403 issuer_not_allowed`. Every value must exactly match a configured `issuers[].issuer`. Not allowed when `auth: false`. |
| `allowed_audiences` | list of strings | `[]` | If non-empty, the token must contain at least one of these audiences, else `403 audience_not_allowed`. Not allowed when `auth: false`. |
| `header_allowlist` | list of strings | omitted (inherit global) | Route-specific inbound header allowlist. Omitted/null inherits the global allowlist (or pass-through if none). `[]` drops all client headers on this route. Explicit list **replaces** rather than merges with global. Same validation rules as the global allowlist. |
| `upstream_timeout` | duration | `0s` → effective `30s` | Upstream `ResponseHeaderTimeout` (time to receive response headers after writing the request). Must be ≥ 0. |
| `request_timeout` | duration | `0s` (disabled) | End-to-end request context timeout covering auth + upstream round trip + body copy. Must be ≥ 0. |
| `upstream_cooldown` | duration | `0s` → effective `5s` | Passive health cooldown after a transport error before an upstream is preferred again. `0` uses the 5s default. Must be ≥ 0. |
| `retries` | int | `0` | Extra attempts on transport error for bodyless `GET`/`HEAD`/`OPTIONS`/`TRACE`: 0–3. Other methods or requests with bodies are never retried. HTTP error statuses are not retried. |
| `max_in_flight` | int | `0` | Per-route concurrent request cap. `0` = unlimited. Exceeding returns `503` + `Retry-After: 1`. Must be ≥ 0. |
| `max_idle_conns` | int | `0` → effective `256` | Per-route transport `MaxIdleConns`. Must be ≥ 0. |
| `max_idle_conns_per_host` | int | `0` → effective `128` | Per-route transport `MaxIdleConnsPerHost`. Must be ≥ 0. |
| `max_conns_per_host` | int | `0` = unlimited | Per-route transport `MaxConnsPerHost`. Must be ≥ 0. |

### Route matching and URL rewriting

- `/api` matches `/api`, `/api/`, and `/api/v1/orders`, but not `/apiv2`.
- `/` matches any path not matched by a longer route.
- Upstream URL path prefixes are joined with the incoming path and upstream query strings are merged with the incoming query string. Example: `upstream: "http://svc:9000/v2"` + request `/orders?id=1` → upstream sees `/v2/orders?id=1` (if the upstream also has `?tenant=x`, the query becomes `tenant=x&id=1`).
- The incoming `Host` header is preserved when forwarded upstream. If your upstream uses virtual-host routing based on `Host`, ensure it accepts the client-facing hostname or handle host rewriting at the ingress.
- Unmatched requests return `404 {"error":"not_found"}`.

### Route-level authorization examples

Forward the original bearer token only on routes whose upstream needs it (see [Forwarding authorization](headers.md#forwarding-authorization)):

```yaml
routes:
  - path: "/downstream"
    upstream: "http://orchestrator.internal:9000"
    auth: true
    required_scopes: [downstream:call]
    forward_authorization: true
    header_allowlist: [Content-Type, X-Request-Id]
```

```yaml
routes:
  - path: "/api/payments"
    upstreams:
      - "http://payments-1.payments.svc.cluster.local:9000"
      - "http://payments-2.payments.svc.cluster.local:9000"
    auth: true
    required_scopes: [payments:write]
    allowed_issuers: ["https://idp.bank.example.com"]
    allowed_audiences: [payments-api]
    header_allowlist: [Content-Type, Idempotency-Key, X-Request-Id]
    upstream_timeout: 10s
    request_timeout: 25s
    retries: 0
    max_in_flight: 300
```

- `allowed_issuers` requires the token `iss` to match one of the configured issuers exactly.
- `allowed_audiences` succeeds when the token `aud` array/string intersects the list; the verifier first requires at least one issuer-level audience match (returning `401 wrong_audience` if not), and the route check then narrows it further (`403 audience_not_allowed`).
- `required_scopes` requires **all** listed scopes.

---

## Validation summary

Any violation fails `--check-config` and startup:

- **YAML:** unknown fields anywhere are errors; durations must be strings parseable by Go `time.ParseDuration`; files must contain exactly one YAML document (a second document after `---` is rejected).
- **Server:** non-empty listener; non-negative limits/durations; `shutdown_timeout > 0`, `read_header_timeout > 0`; request ID header rules.
- **Admin:** listener must parse as `host:port`; `pprof_enabled` requires a non-empty listener.
- **Logging:** `level` is `debug`, `info`, `warn`, or `error`; sample rate in `[0,1]`.
- **Token:** `max_size_bytes > 0`, `min_rsa_bits` is `0` or ≥ 2048, `clock_skew >= 0`, algorithm list non-empty/unique/supported, `verified_cache.max_entries` / `max_bytes` / `ttl` non-negative (`0` = default).
- **Issuers:** at least one; unique non-empty `issuer`; absolute http(s) `jwks_url`; non-empty unique audiences; algorithms non-empty, unique, supported, subset of `token.algorithms`; non-negative refresh fields.
- **Headers:** identity header names non-empty/valid/non-reserved/unique; extra claim header names valid/non-reserved/non-colliding and claim names non-empty without whitespace; identity/extra-claim/`server.request_id_header` names must be pairwise non-colliding and non-reserved after case/dash/underscore normalization; response strip names valid; response set names valid non-hop-by-hop with control-free values.
- **Allowlist files and route `header_allowlist`:** valid header names; no `Authorization`, `Proxy-Authorization`, hop-by-hop, or `X-Gorp-*` (including underscore/case variants after normalization); duplicates collapse.
- **Routes:** at least one; path rules; unique paths; `upstream` xor `upstreams`; valid absolute http(s) URLs with no duplicate upstreams per route; `auth: false` forbids `required_scopes`, `allowed_issuers`, and `allowed_audiences`; `allowed_issuers` must reference configured issuers; non-blank scopes/audiences; `retries` 0–3; non-negative durations/limits/pool sizes.

## Environment overrides

Applied after YAML decode and before validation. They are re-read on every reload.

| Variable | Overrides |
|---|---|
| `GORP_SERVER_LISTEN` | `server.listen` |
| `GORP_SERVER_HTTP2_ENABLED` | `server.http2_enabled` (boolean) |
| `GORP_METRICS_LISTEN` | `metrics.listen` |
| `GORP_ADMIN_LISTEN` | `admin.listen` |
| `GORP_LOG_LEVEL` | `logging.level` (`debug`, `info`, `warn`, or `error`) |
| `GORP_TOKEN_CLOCK_SKEW` | `token.clock_skew` (Go duration string) |
| `GORP_TOKEN_MAX_SIZE_BYTES` | `token.max_size_bytes` (positive integer) |
| `GORP_TOKEN_MIN_RSA_BITS` | `token.min_rsa_bits` (integer, `0` or ≥ 2048) |
| `GORP_TOKEN_VERIFIED_CACHE_ENABLED` | `token.verified_cache.enabled` (boolean) |
| `GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES` | `token.verified_cache.max_entries` (positive integer) |
| `GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES` | `token.verified_cache.max_bytes` (positive integer) |
| `GORP_TOKEN_VERIFIED_CACHE_TTL` | `token.verified_cache.ttl` (positive Go duration string) |

Because validation runs after overrides, `GORP_ADMIN_LISTEN=` (empty) disables the admin listener even if the YAML sets one, and `GORP_ADMIN_LISTEN=127.0.0.1:9091` allows enabling it from the environment.

## Hot reload matrix

Reload is triggered by file-watch (about every 2s) or `SIGHUP` on Unix. See [Operations](operations.md#hot-reload).

| Setting | Reloadable? |
|---|---|
| `server.listen`, `server.http2_enabled`, `metrics.listen`, `admin.listen`, `admin.pprof_enabled`, `logging.level` | **No** — reload rejected, old config stays active |
| Everything else in `server` (limits, timeouts, drain delay, request ID header) | Yes |
| `logging.access_log_sample_rate`, `token`, `headers` (including inline `headers.allowlist`), `issuers`, `routes` | Yes |

A reload requires strict config validation **and** a successful initial JWKS fetch for every configured issuer. If either fails, the previous state remains active and the error is exposed in logs, `gorp_config_reloads_total{result="error"}`, and `/admin/status`.

## Complete annotated configuration

This template touches most fields. It is also available in the enterprise recipes with concrete policies:

```yaml
server:
  listen: ":8080"
  http2_enabled: false
  max_header_bytes: 1048576
  max_request_body_bytes: 10485760
  max_url_length: 8192
  max_in_flight: 4000
  request_id_header: "X-Request-Id"
  drain_delay: 2s
  shutdown_timeout: 10s
  read_header_timeout: 10s
  idle_timeout: 120s

metrics:
  listen: ":9090"

admin:
  listen: "127.0.0.1:9091"
  pprof_enabled: false

logging:
  level: info
  access_log_sample_rate: 0.01

token:
  clock_skew: 30s
  max_size_bytes: 16384
  algorithms: [PS256, PS384, RS256, ES256, ES384, ML-DSA-44, ML-DSA-65, ML-DSA-87, EdDSA]

headers:
  allowlist: [Accept, Accept-Encoding, Accept-Language, Content-Type, User-Agent, X-Request-Id]
  identity:
    authenticated: "X-Gorp-Authenticated"
    subject: "X-Gorp-Subject"
    issuer: "X-Gorp-Issuer"
    client_id: "X-Gorp-Client-Id"
    audience: "X-Gorp-Audience"
    scope: "X-Gorp-Scope"
    token_expiry: "X-Gorp-Token-Expiry"
    extra_claims:
      X-Gorp-Tenant: tenant_id
  response_headers:
    strip: [Server, X-Powered-By]
    set:
      X-Content-Type-Options: nosniff
      X-Frame-Options: DENY

issuers:
  - issuer: "https://idp.example.com"
    jwks_url: "https://idp.example.com/.well-known/jwks.json"
    audiences: [api]
    algorithms: [PS256, ES256, ML-DSA-65]
    refresh_interval: 5m
    refresh_timeout: 5s

routes:
  - path: "/health"
    upstream: "http://health.internal:9002"
    auth: false

  - path: "/api"
    upstreams:
      - "http://api-1.internal:9000"
      - "http://api-2.internal:9000"
    auth: true
    required_scopes: [api:read]
    allowed_issuers: ["https://idp.example.com"]
    allowed_audiences: [api]
    header_allowlist: [Accept, Content-Type, X-Request-Id]
    upstream_timeout: 15s
    request_timeout: 30s
    upstream_cooldown: 5s
    retries: 1
    max_in_flight: 1000
    max_idle_conns: 256
    max_idle_conns_per_host: 128
    max_conns_per_host: 0

  - path: "/"
    upstream: "http://fallback.internal:9000"
    auth: true
```

## Example configurations

All files on the [Example configurations](examples.md) page are validated by `gorp --check-config`:

| File | Purpose |
|---|---|
| [`minimal.yaml`](examples/minimal.yaml) | Smallest production-shaped config with public health + protected root |
| [`banking-tiered.yaml`](examples/banking-tiered.yaml) | Tiered bank API routes, scopes, strict headers, payments upstreams |
| [`multi-issuer.yaml`](examples/multi-issuer.yaml) | Workforce + partner issuers with route-level issuer/audience restrictions |
| [`pqc-migration.yaml`](examples/pqc-migration.yaml) | Classical + ML-DSA overlap with per-route algorithm guidance |
| [`strict-pci.yaml`](examples/strict-pci.yaml) | Minimal allowlist, custom identity headers, response hygiene |
| [`high-volume.yaml`](examples/high-volume.yaml) | Balanced pools, timeouts, concurrency caps, low-overhead logging |
| [`saas-multi-tenant.yaml`](examples/saas-multi-tenant.yaml) | Tenant/role claims mapped to headers, prefix-isolated upstreams |

The corresponding design notes and operational runbooks are in the [Enterprise recipes](enterprise-recipes.md).
