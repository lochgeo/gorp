# Architecture

This page explains how Gorp is put together so you can reason about behavior under load, during reloads, and while debugging. It describes the code in `cmd/gorp` and `internal/`.

## Package map

| Package | Responsibility |
|---|---|
| `cmd/gorp` | CLI flags (`--config`, `--check-config`, `--version`), process wiring, listeners, signal handling, drain, graceful shutdown |
| `internal/config` | Strict YAML loading, defaults, environment overrides, validation, inline allowlist normalization |
| `internal/algset` | The supported algorithm names and their `go-jose` counterparts |
| `internal/auth` | JWKS HTTP source, conditional refresh, prepared key cache, token verification, claims validation, auth error reasons |
| `internal/proxy` | Route compilation and first-segment route index, request limits, concurrency admission, per-IP rate limiting, auth policy enforcement, header handling, reverse proxy transport with pooling/balancing/retries/half-open probe, shared transport cache, response header application, access logging |
| `internal/metrics` | Prometheus registry, counters/gauges/histograms, exposition handler |
| `internal/app` | Immutable runtime `State` (config + JWKS manager + verifier + proxy handler), App-owned transport cache shared across reloads, atomic swap, file-watch reload, admin endpoints, readiness/drain state |
| `tests` | Black-box integration test: compiles the binary, starts it with a temporary config, exercises auth, headers, limits, admin, and hot reload |

## Immutable runtime state and hot reload

Gorp never mutates the live configuration in place. Everything derived from a config file is built into one immutable `app.State`:

```text
app.State
├── Config       (*config.Config including loaded header allowlist)
├── JWKS         (*auth.JWKSManager, one cache per issuer)
├── Verifier     (*auth.Verifier, compiled issuer policies)
├── Proxy        (*proxy.Handler, compiled routes and transports)
├── Generation   (monotonic counter)
├── LoadedAt
└── cancel       (stops the old JWKS background refresher)
```

`app.App` stores the active state in an `atomic.Pointer[State]`. Each request loads the current pointer once at the proxy boundary (`runtimeApp.State().Proxy.ServeHTTP`) and works with that snapshot for its whole lifetime.

On reload:

1. The config file is read and validated again (including the inline `headers.allowlist`).
2. Listener settings, `server.http2_enabled`, `admin.pprof_enabled`, and `logging.level` must be unchanged; reload cannot rebind sockets, swap admin mux registration, or change the startup log level.
3. A new `JWKSManager`, `Verifier`, and `proxy.Handler` are built. During reload, **every issuer's initial JWKS fetch must succeed** (10s startup window) or the reload is rejected.
4. On success the pointer is swapped, the generation increments, and the old JWKS refresher is cancelled. In-flight requests finish against the old state they started on. Route base `http.Transport`s live in an App-owned `TransportCache` keyed by transport-relevant route config (effective upstream URLs, `upstream_timeout`, pool sizes): unchanged routes keep their transport and pooled idle connections across reloads, while transports whose key disappears are evicted and their idle connections closed. Transports created by a failed state build are rolled back to the pre-build cache snapshot.
5. On failure the old state stays active, the error is logged, and `gorp_config_reloads_total{result="error"}` increments.

The file watcher computes a SHA-256 over the config file path/content every `2s` (internal constant). It reloads when that digest differs from the last signature recorded in shared app state. Reload attempts record the signature of the exact config bytes they read, so an edit landing during a slow `buildState`/JWKS fetch is still applied on the next tick. On Unix, `SIGHUP` calls the same reload path; every reload attempt (successful or failed, from any source) updates that shared signature, so a SIGHUP reload is not repeated by the next watcher tick and a failed external reload is not retried by the watcher until the watched files change again. Reload rules and operational details are in [Operations](operations.md#hot-reload).

## Request lifecycle in the proxy handler

The compiled `proxy.Handler` holds routes sorted by path length (longest prefix first) plus a first-segment index (`routesBySegment`) mapping each first path segment to the routes that begin with it (root/fallback and `/`-prefixed single-segment routes live in the `""` bucket). Requests are handled in this order:

1. **Request ID capture.** If `server.request_id_header` is set, a valid incoming value is reused (trimmed, non-empty, at most 128 characters, no control characters); otherwise Gorp generates `<random4bytehex>-<counterhex>` per process. The value is attached to the upstream request after header filtering, echoed on the response, and used in sampled access logs. If `request_id_header` is empty, none of this happens.
2. **Route lookup and dot-segment flagging.** Paths containing `.` or `..` segments (including encoded/backslash and `;`-suffixed variants) are flagged without being matched; their `400 {"error":"bad_request","reason":"dot_segment"}` response is emitted after the rate-limit gate below. `Handler.match` computes the first path segment, scans only that segment's bucket in longest-first order (a route matches when the path equals the route path or starts with `route.path + "/"`), and finally scans the `""` root/fallback bucket. A route match is used as the metrics label; no match resolves to `404 {"error":"not_found"}` after the rate-limit gate. The route label in metrics is the configured route path or `unmatched`.
3. **Per-IP rate limiting.** If `server.rate_limit_per_second` / `server.burst` are configured, every request is checked against an in-memory token bucket keyed by the direct TCP peer IP (`RemoteAddr`, never `X-Forwarded-For`) before dot-segment/route rejection, request limits, authentication, or upstream work. Over-limit requests get `429 {"error":"too_many_requests","reason":"rate_limited"}` with `Retry-After: 1`, counted in `gorp_requests_rejected_total{route,reason="rate_limited"}`; unmatched and dot-segment floods are limited too and counted under route `unmatched` (then observed as `gorp_http_requests_total{route="unmatched",status="429"}`). Bucket state is bounded to 65,536 entries and sharded; it is owned by `App` and survives hot reloads while rate limiting stays enabled (see [Per-IP rate limiter](#per-ip-rate-limiter)).
4. **Request limits.** URL length (`server.max_url_length`) is checked against the request target and returns `414`. If `max_request_body_bytes` is set, a larger `Content-Length` is rejected immediately with `413`; unknown-length or chunked bodies are wrapped in `http.MaxBytesReader` and a read overflow becomes `413` through the proxy error handler. Server-level `read_header_timeout`, `idle_timeout`, `read_timeout`, and `write_timeout` are applied on the `http.Server`s in `cmd/gorp`.
5. **Admission control.** Global `server.max_in_flight` then per-route `max_in_flight` are acquired with compare-and-swap loops; rejection returns `503` with `Retry-After: 1` and reason `overloaded`. Gauge metrics and in-flight counters are updated around the request.
6. **Request timeout.** If `routes[].request_timeout` is set, the request context gets a deadline for the rest of the request (auth, upstream round trip, response copy).
7. **Authentication (if `auth` is true, the default).**
   - `Authorization` must be `Bearer <token>` (scheme case-insensitive, exactly two fields).
   - `auth.Verifier.Verify` performs the steps described in [Token verification pipeline](#token-verification-pipeline).
   - Route policies are checked next: `allowed_issuers` exact membership, `allowed_audiences` intersection with the token's `aud` list, `required_scopes` containment. Violations return `403` with `issuer_not_allowed`, `audience_not_allowed`, or `insufficient_scope`.
8. **Header processing.** Reserved headers are stripped (`X-Gorp-*`, `Authorization`, `Proxy-Authorization`, all configured identity and extra-claim header names, plus dash/underscore-folded variants of these and reserved names), then the effective allowlist (global or route override) removes every inbound header not listed. In pass-through mode (no allowlist), all non-reserved client headers are forwarded, including ordinary tracing headers such as `traceparent`/`tracestate`; with an allowlist those headers are dropped unless explicitly listed. If the route sets `forward_authorization: true`, the original `Authorization` header values are captured before stripping and restored after allowlist pruning (`Proxy-Authorization` is still stripped). Request ID is set next, followed by identity headers (including configured extra claims). See [Headers](headers.md).
9. **Proxy.** `httputil.ReverseProxy` handles hop-by-hop removal, `X-Forwarded-For`, response copying, and protocol upgrades (a `101 Switching Protocols` handshake is hijacked via `http.ResponseController` and tunneled to the upstream when `Connection`/`Upgrade` reach the handler, i.e. in pass-through header mode). Its `Transport` is a per-route `routeTransport` (see below); `preserve_host` (default `true`) forwards the client's incoming `Host`, while `false` rewrites `Host` to the selected upstream URL host. The response writer is a `statusRecorder` that applies response strip/set headers and the request ID just before the first `WriteHeader`, counts body bytes, and preserves `Flush` and `Unwrap` so `http.ResponseController` can flush and hijack upgraded connections.
10. **Observation.** Request count, duration histogram, response byte counter, and optional sampled access log are recorded.

Health endpoints (`/health/live`, `/health/ready`) are served by the main mux before the proxy handler; they are not subject to route limits, header hygiene, or access logs. Metrics and admin listeners are separate HTTP servers with their own muxes.

### Per-IP rate limiter

`server.rate_limit_per_second` and `server.burst` configure an in-memory token bucket per direct peer IP (`internal/proxy/ratelimit.go`). Each allowed request consumes one token; buckets refill at `rate_limit_per_second` and start with capacity `burst`. Buckets are stored in up to 64 shards (each with its own mutex and per-shard entry capacity summing to 65,536), keyed by `netip.Addr`; when a shard is full a new IP evicts the oldest entry among a random 8-entry sample rather than scanning the whole map, and idle buckets are swept once per minute per accessed shard (10-minute idle TTL). Unmatched and dot-segment requests pass through the limiter too and are counted under route `unmatched`.

The limiter is owned by `App` and shared across handler generations: buckets survive hot reloads while `rate_limit_per_second` remains enabled, and rate/burst changes reconfigure the live limiter without clearing buckets (tokens are clamped to the new burst). Disabling rate limiting drops the limiter, so re-enabling it starts with fresh buckets; a failed reload never mutates the active limiter.

## Token verification pipeline

`auth.Verifier` is compiled once per configuration snapshot.

### Policy compilation

- The global `token.algorithms` list is the outer allowlist; unsupported names fail config validation.
- Each issuer has explicit `algorithms`; effective algorithms are the **intersection** of the global and issuer lists, ordered by `algset.Supported`. A token algorithm present globally but absent from the issuer's list is rejected.
- Each issuer's `audiences` become a set for claim validation.
- `headers.identity.extra_claims` is copied into the verifier so extra claims are extracted only when configured.

### Per-request steps

1. **Size check:** `len(token) > token.max_size_bytes` → `token_too_large`.
2. **Shape check:** exactly three dot-separated parts. Base64url-decode the protected header and payload; JSON-decode `alg`/`kid` and `iss`. Bad shape/JSON → `invalid_token`.
3. **Issuer lookup (unverified `iss`):** select the policy by exact issuer string. Missing/unknown → `unknown_issuer`.
4. **Algorithm policy:** `alg` must be in that issuer's effective list, else `unsupported_alg`.
5. **Header extensions & canonical encoding:** any `crit`/`b64` member → `invalid_token`. Header/payload segments must be canonical base64url (URL alphabet only, zero trailing bits). `kid` must be non-empty; the signature segment must base64url-decode. Malformed JWS → `invalid_token`.
6. **Key lookup:** `JWKSManager.Lookup(ctx, issuer, kid)`. A miss triggers one conditional refresh if the cooldown (10s default) has elapsed; still missing → `unknown_kid`.
7. **Key policy:** if the JWK has `alg`, it must equal the token `alg` (`key_algorithm_mismatch`). If the JWK has `use`, it must be empty or `sig`, else `invalid_token`.
8. **Prepared key validation:** each JWK was validated during JWKS refresh; the verifier reads the precomputed result for `(kid, alg)` and maps failures to `weak_key` or `invalid_token` (type/curve/params mismatch).
9. **Signature verification:** stdlib crypto (`rsa.VerifyPKCS1v15`/`VerifyPSS`, `ecdsa.Verify` over the raw R‖S signature, `ed25519.Verify`, `mldsa.Verify`) on the prepared public key over the exact received signing input `header.payload`; failure → `bad_signature`. Token verification no longer round-trips through go-jose (`ParseSigned`/`Verify`), which re-parsed and re-encoded every token; go-jose is still used to parse JWKS documents.
10. **Claims validation:** decode the verified payload, check issuer, subject, expiry, not-before, issued-at, audience, scope, client ID, and configured extra claims. Failures map to `expired`, `not_yet_valid`, `wrong_audience`, `wrong_issuer`, or `invalid_claims`.
11. Return `auth.Identity` containing the validated fields, algorithm, key ID, and any configured extra header values.

Every failure increments `gorp_auth_failures_total{issuer,alg,reason}` with the issuer known at that point (`issuer` is empty if not yet known) and a bounded `alg` label: supported algorithm names are preserved and any unsupported or missing value is reported as `alg="unknown"`.

### Key preparation

At JWKS refresh, Gorp parses a `jose.JSONWebKeySet`, rejects the whole document if it contains non-public keys, invalid keys, duplicate `kid`s, or no usable keys with a `kid`. For each usable key it precomputes validation for its declared `alg`, or for all compatible supported algorithms when the JWK omits `alg`:

- RSA: minimum modulus depends on `token.min_rsa_bits` (default 2048-bit modulus; `weak_key` otherwise)
- ECDSA: P-256 only for ES256, P-384 only for ES384
- ML-DSA: public key parameters must match ML-DSA-44 / 65 / 87
- EdDSA: Ed25519 public key

## JWKS cache and refresh lifecycle

Each issuer gets an `IssuerJWKS` cache with:

- `keys` (prepared keys by `kid`), `loaded`, `fetchedAt`, `nextRefresh`, `lastAttempt`, `lastSuccess`, `lastErr`, `lastResult`, `etag`, `lastModified`
- one mutex serializing refreshes and an RW mutex for reads
- per-fetch timeout (`refresh_timeout`, default 5s) and overall HTTP client timeout (15s)
- 1 MiB response body limit; non-200 (other than 304) is an error

Refresh behavior:

- **Conditional GET:** if a cached `ETag`/`Last-Modified` exists, the request sends `If-None-Match` / `If-Modified-Since`; `304 Not Modified` keeps the existing keys and counts as a successful refresh (`result="not_modified"`).
- **Scheduling:** the base interval comes from `refresh_interval` (default 5m); a positive `Cache-Control: max-age=N` may shorten it but never lengthen it (`effective = min(max(max-age, 30s), refresh_interval)`), with overflowing max-age values clamped to the maximum `time.Duration`. Successful schedules and failed-refresh retries (`RetryInterval`, default 5s) are jittered symmetrically by ±15% via an injectable `JWKSOptions.Jitter` source; jitter is multiplicative so deadlines cannot move into the past, and when `max_key_age` is configured the jittered deadline is capped at `lastSuccess + max_key_age`. `nextRefresh` stores the jittered next refresh time on success or the jittered retry deadline after a failure, which is what `/admin/jwks` reports.
- **Background loop:** `JWKSManager.Run` ticks every 15s and calls `MaybeRefresh` concurrently for each issuer (bounded by issuer count), so one slow issuer does not delay the others; per-issuer `refreshMu` still serializes refreshes. It never blocks request goroutines except when serializing with an in-progress refresh.
- **Unknown `kid`:** triggers a synchronous refresh attempt if `now - lastAttempt >= 10s` (cooldown). If another refresh is already in flight, `refreshOnUnknownKid` uses `TryLock` and returns `ErrUnknownKey` immediately rather than queuing behind `refreshMu`, so a slow fetch cannot pile up request goroutines from an invalid-`kid` flood. This avoids fetching per bogus token while allowing fast key rotation pickup.
- **Initial fetch:** startup fetches all issuers concurrently (one goroutine per issuer) within a shared 10s context, with each fetch bounded by its own `refresh_timeout`; failures leave readiness false (`jwks_unavailable`) and log a warning, while the process keeps running and retries in the background.
- **Reload fetch:** stricter — all issuers are fetched concurrently and a reload only swaps state if initial fetches for every issuer succeed.

Removed keys disappear at the next successful `200` refresh; there is no grace period for keys removed from the JWKS. During rotation, publish the old and new keys together until tokens signed with the old key have expired.

## Proxy transport, balancing, and resilience

Each route has its own `routeTransport` wrapping an `http.Transport` cloned from Go's default transport:

- `ResponseHeaderTimeout = upstream_timeout` (default 30s)
- `MaxIdleConns` (default 256), `MaxIdleConnsPerHost` (default 128), `MaxConnsPerHost` (default 0 = unlimited)
- Go defaults for dial/TLS/idle timeouts remain in effect

Base transports are shared through the App-owned `proxy.TransportCache`, keyed by `TransportKey(route)` (effective upstream URLs, `upstream_timeout`, and pool sizes). Routes with identical transport-relevant config reuse one base `http.Transport` (and its connection pool); retry/cooldown and passive-health state stay on the per-route `routeTransport` wrapper. `app.New` creates the cache once and passes it to every generation via `proxy.NewWithTransportCache`, so unchanged routes keep pooled connections across hot reloads (see [Immutable runtime state and hot reload](#immutable-runtime-state-and-hot-reload)). A failed reload rolls the cache back to its pre-build snapshot.

`preserve_host` controls the upstream `Host` header in both the fast path and `rewriteTarget`: the default `true` keeps the incoming client `Host`, while `false` sets `Host` to the selected upstream URL's host (`host:port`).

Single-upstream routes with `retries: 0` and simple upstream URLs take a fast path: the `ReverseProxy` director sets scheme/host directly and the transport calls `base.RoundTrip(req)` without cloning the request or URL.

Routes with multiple upstreams or retries use the balancing path:

1. Pick the next target by atomic round-robin index, skipping targets whose `downUntil` is in the future.
2. If every target is marked down, try the round-robin start target anyway (half-open probe).
3. Rewrite a shallow request copy to the target scheme/host, join any target base path with the incoming path, and merge target query parameters.
4. On a transport error, mark that target down for `upstream_cooldown` (default 5s) and retry if allowed. On any HTTP response (including 4xx/5xx), clear the target's cooldown.
5. Retries are bounded: total attempts = `1 + min(retries, 3)`, only for `GET`, `HEAD`, `OPTIONS`, `TRACE` with no request body (`Body` nil or `http.NoBody`). HTTP error statuses are not retried.

Error mapping in `ErrorHandler`:

- request body limit overflow → `413 {"error":"payload_too_large"}`
- context deadline or timeout errors → `504 {"error":"gateway_timeout"}`
- everything else → `502 {"error":"bad_gateway"}`

Upstream latency is observed per round-trip attempt (`gorp_upstream_request_duration_seconds`), and non-413 proxy errors increment `gorp_upstream_errors_total`.

Passive health is observable through `Handler.RouteHealth()`, which returns a point-in-time snapshot per route: each target's URL and healthy state (with `down_until`/`down_for` while cooling down) plus the route's `probe_in_flight` half-open gate flag. `/admin/status` embeds this snapshot in each route summary as `upstream_health` and `probe_in_flight`; the state is in-memory per handler generation and resets on reload.

## Concurrency and performance characteristics

- Route matching uses the first-segment index (`routesBySegment`): each bucket preserves longest-first order and the `""` root/fallback bucket is checked last, so only the request segment's bucket plus the root bucket are scanned while preserving longest-prefix-wins semantics (`TestMatchIndexedEquivalence`).
- The per-IP rate limiter shards buckets across up to 64 mutex-protected shards by a binary `netip.Addr` hash, avoiding string allocation on the request path and serialization across unrelated IPs. At capacity, new buckets evict the oldest of a random 8-entry sample instead of scanning the full map, keeping insertion O(1)-ish; idle buckets are swept opportunistically per shard.
- Header allowlists are compiled into maps once; filtering is O(number of incoming headers).
- Identity header extraction and extra-claim decoding cost depends on whether `extra_claims` is configured; with none configured the payload is decoded once into the claims struct.
- JWKS refresh happens outside the request path except for first-time unknown `kid` lookups after cooldown.
- The per-request path is allocation-light but not zero-allocation: token verification, claims JSON decoding, and request ID/header handling allocate. Microbenchmarks live in `internal/auth/bench_test.go`.
- Prometheus `CounterVec`/`HistogramVec`/`GaugeVec` observations use label lookup per request; this is included in the measured CPU numbers in [Performance and sizing](performance.md).
- No goroutine is spawned per request beyond what `net/http` uses per connection; the proxy does not buffer request or response bodies in memory.

## Extension notes for contributors

If you add a configuration field:

1. Add it to the struct in `internal/config/config.go` with a `yaml` tag.
2. Set a safe value in `Default()` if the zero value is not meaningful.
3. Validate ranges/references in `Validate()` (remember reload immutability if it affects listeners or admin mux wiring).
4. Decide hot-path behavior in `internal/proxy` or `internal/auth` so per-request work stays constant-time.
5. Update `configs/gorp.example.yaml`, `docs/configuration.md`, and tests (`config_test.go`, package tests, and the binary integration test where wiring matters).
