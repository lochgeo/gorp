# Routing and resilience

This page covers how requests find a route and upstream, how Gorp balances across multiple upstreams, when it retries, how timeouts and connection pools work, and how request limits and overload protection behave.

## Route matching

Routes are configured as path prefixes and matched by **longest prefix**. Matching is purely on the request path (no method, host, or header matching in v0.1).

| Route `path` | Request path | Matches? |
|---|---|---|
| `/api` | `/api` | Yes |
| `/api` | `/api/` | Yes |
| `/api` | `/api/v1/orders` | Yes |
| `/api` | `/apiv2` | No |
| `/api/v1` | `/api/v1/users` | Yes; wins over `/api` and `/` |
| `/` | anything not matched longer | Yes |
| `/health` | `/health` | Yes (only if `/health` is configured as a route) |

Path rules enforced during config validation:

- Must start with `/`.
- Must not contain `?` or `#`.
- Must not end with `/` unless the path is exactly `/`.
- Must be unique.

No matching route returns `404 {"error":"not_found"}` and increments request metrics with `route="unmatched"`. Paths other than those configured are not special: `/health/live` and `/health/ready` are handled by Gorp's own health mux before route matching, while `/health` itself is a normal route if you configure one.

## Upstreams

Each route configures exactly one of:

- `upstream: "http://host:port"` — single upstream
- `upstreams: ["http://host:port", "https://other:port"]` — ordered list; at least one, valid absolute `http://`/`https://` URLs, unique within the route

Setting both `upstream` and `upstreams` is a validation error.

### URL rewriting and Host

- Scheme and host come from the selected upstream URL.
- If the upstream URL has a non-root path (for example `http://svc:9000/v2`), it is joined with the incoming path: incoming `/orders/42` → `/v2/orders/42`.
- If the upstream URL has a query string, it is merged with the incoming query: upstream `?tenant=internal` + incoming `?page=2` → `tenant=internal&page=2`.
- The **incoming `Host` header is forwarded unchanged by default** (`routes[].preserve_host: true`). The upstream connection is opened to the upstream host, but the HTTP `Host` header seen upstream is the client's `Host`. If your upstream routes by virtual host, configure it for the client-facing hostname or rewrite Host at an outer proxy/ingress. Security note: on shared multi-vhost or catch-all upstreams, a client with a token for this route could set `Host` to address another virtual host; set `preserve_host: false` on such routes to send the selected upstream URL's host (`host:port`) as `Host` instead (works for both single-upstream and multi-upstream routes).
- `X-Forwarded-For` is added/appended by Go's reverse proxy.
- Upstream HTTPS uses Go's standard system trust store; custom CA bundles, client certificates, and upstream mTLS are not configurable in v0.1.

## Multiple upstreams, balancing, and passive health

When `upstreams` has two or more entries, Gorp balances per route:

- **Selection:** atomic round-robin over the list, skipping upstreams currently marked down (passive health).
- **Passive health:** a transport error (connection refused/reset, DNS failure, timeout awaiting response headers, etc.) marks that upstream down for `upstream_cooldown` (default 5s). Any HTTP response from the upstream — including `4xx`/`5xx` — marks it healthy again. There are no active health probes.
- **All targets down:** Gorp admits a single half-open probe per route per `upstream_cooldown` window (one in-flight trial attempt); concurrent or immediately-following requests fail fast with `502 bad_gateway` instead of each attempting a dead upstream. A successful probe marks the target healthy and normal rotation resumes immediately.
- **Pools:** each route owns one `http.Transport` and connection pool shared across its upstreams (Go's transport pools per host:port). This keeps connections warm and bounds memory.
- **No weights or least-connections:** selection is equal round-robin in v0.1. To split traffic by weight, use separate routes or upstream capacity controls.

### Retries

Retries are deliberately narrow to avoid duplicate side effects:

- Only for methods `GET`, `HEAD`, `OPTIONS`, and `TRACE`.
- Only when the request has no body (`Body` is nil or `http.NoBody`).
- Only on **transport errors** (no response headers received). HTTP `5xx`/`4xx` responses are returned to the client and never retried.
- Maximum `retries: 3` (validated); total attempts = `1 + retries`.
- Each attempt selects a target again (round-robin, healthy first), so multi-upstream routes retry another upstream when available.
- `POST`, `PUT`, `PATCH`, `DELETE`, and any request with a body are never retried. If you need safe retries for write APIs, implement them in the client with idempotency keys and let Gorp enforce scope/identity.

Example:

```yaml
routes:
  - path: "/catalog"
    upstreams:
      - "http://catalog-1.internal:9000"
      - "http://catalog-2.internal:9000"
    auth: true
    required_scopes: [catalog:read]
    retries: 2                 # up to 3 total attempts for bodyless GET/HEAD/OPTIONS/TRACE
    upstream_timeout: 2s
    upstream_cooldown: 10s
    max_idle_conns_per_host: 128
```

## Timeouts

| Setting | Scope | Default | Behavior |
|---|---|---|---|
| `routes[].upstream_timeout` | Per upstream attempt | `30s` | Passed to `http.Transport.ResponseHeaderTimeout`: maximum wait for response headers after the request is written. |
| `routes[].request_timeout` | Whole request | disabled (`0`) | Wraps the request context with a deadline covering verification, upstream round trip/retries, and body copy; cancellation maps to `504 gateway_timeout` when no response has been written. |
| `server.read_header_timeout` | Incoming request headers | `10s` | `http.Server.ReadHeaderTimeout` on the proxy, admin, and metrics listeners. |
| `server.idle_timeout` | Keep-alive idle connections | `120s` | `http.Server.IdleTimeout` on the proxy, admin, and metrics listeners. |
| `server.read_timeout` | Whole request read (proxy listener) | disabled (`0`) | `http.Server.ReadTimeout`: bounds slow-trickle request bodies. Per-route `request_timeout` remains the end-to-end (read + verify + upstream + write) budget when set. |
| `server.write_timeout` | Whole response write (proxy listener) | disabled (`0`) | `http.Server.WriteTimeout`. Leave disabled for SSE/long-lived streaming routes: a finite value terminates streaming responses at the deadline. |
| `issuers[].refresh_timeout` | JWKS fetch | `5s` | Per-fetch timeout for JWKS HTTP requests. |

Timeout budgeting guidance:

```text
client timeout >= route.request_timeout >= route.upstream_timeout * (1 + retries) + verification overhead
```

For example, with `upstream_timeout: 3s` and `retries: 1`, set `request_timeout` to at least `6s` plus margin (say `8–10s`) and keep the client/ingress timeout above that. If `request_timeout` is unset, only `upstream_timeout` applies per attempt; a retry loop has no overall cap beyond the client disconnect/context cancellation.

### Error mapping

| Upstream/proxy outcome | Status | Body `error` |
|---|---:|---|
| Request body exceeds limit | `413` | `payload_too_large` |
| Context deadline or timeout error from transport | `504` | `gateway_timeout` |
| Any other transport/upstream failure after retries | `502` | `bad_gateway` |

The proxy error handler logs a JSON warning with route and error text, increments `gorp_upstream_errors_total{route}` (413 is counted under rejected instead), and writes a small JSON body. Applications should treat `502`/`504` as retryable only according to their own idempotency rules.

## Connection pools

Each route has its own transport cloned from Go's defaults with these overrides:

| Route field | Default when `0` | Maps to |
|---|---|---|
| `max_idle_conns` | `256` | `http.Transport.MaxIdleConns` |
| `max_idle_conns_per_host` | `128` | `http.Transport.MaxIdleConnsPerHost` |
| `max_conns_per_host` | `0` (unlimited) | `http.Transport.MaxConnsPerHost` |

- Keep `max_idle_conns_per_host` high enough for peak concurrency to the same upstream host to avoid TCP connection churn. Go's stock default of 2 idle connections per host is too low for high-rate proxies; that is why Gorp defaults to 128.
- `max_conns_per_host` limits *all* connections to a host (idle + active). If set below concurrency, excess requests wait for a free connection, increasing latency and making `request_timeout` more likely. Leave it `0` unless you need to protect an upstream or respect connection limits.
- When a route has multiple upstreams on different `host:port` values, the per-host idle limit applies per host.
- Pool settings are per route; routes do not share transports.

## Request limits

Enforced in the proxy handler in this order (after route match):

1. **URL length** — `server.max_url_length` (default 8192). Measured on the raw request target including query string. Exceeding → `414 {"error":"uri_too_long"}` and `gorp_requests_rejected_total{route,reason="uri_too_long"}`.
2. **Request body size** — `server.max_request_body_bytes` (default 10 MiB, `0` = unlimited). If `Content-Length` exceeds the limit, rejected immediately with `413 {"error":"payload_too_large"}` and `reason="body_too_large"`. For chunked/unknown-length bodies, `http.MaxBytesReader` enforces the cap while proxying; overflowing reads map to the same `413`. Generate/sending a `Content-Length` where possible gives clients an early rejection and avoids consuming upstream capacity.
3. **Header size** — `server.max_header_bytes` (default 1 MiB) is configured on `http.Server.MaxHeaderBytes`. Oversized header blocks are rejected by Go's HTTP server before reaching the proxy handler (typically `431 Request Header Fields Too Large`).
4. **Token size** — `token.max_size_bytes` (default 12288) is enforced during authentication and returns `401 token_too_large`.

Request limits apply to all routes, including `auth: false` routes.

## Per-IP rate limiting (pre-auth)

`server.rate_limit_per_second` and `server.burst` optionally protect authentication/verification CPU and connections from floods:

- Token bucket per **direct TCP peer IP** (`RemoteAddr`), refilled at `rate_limit_per_second` tokens/second with a bucket capacity of `burst`; each proxy request consumes one token. `rate_limit_per_second: 0` disables it (default).
- Enforced in the proxy handler **before dot-segment/route rejection (400/404), request limits, concurrency admission, auth verification, JWKS lookup, and upstream work**; health/metrics/admin endpoints are separate and unaffected. Unmatched and dot-segment floods are rate-limited too and counted under the `unmatched` route label (`gorp_requests_rejected_total{route="unmatched",reason="rate_limited"}` and `gorp_http_requests_total{route="unmatched",status="429"}`).
- Over-limit requests get `429 {"error":"too_many_requests","reason":"rate_limited"}` with `Retry-After: 1`, counted in `gorp_requests_rejected_total{route,reason="rate_limited"}` and `gorp_http_requests_total{status="429"}`. The verifier is not called for matched routes.
- The limiter is sharded to scale across CPUs and bounded to 65,536 entries (bucket map with up to 64 shards, 10-minute idle TTL swept opportunistically per shard, oldest of a random sample evicted when a shard is full), so distinct source IPs cannot grow memory without bound and at-capacity insertions avoid full-map scans.
- Buckets are owned by the app and **survive hot reloads** while rate limiting stays enabled (rate/burst changes reconfigure the live limiter without clearing buckets). Disabling rate limiting drops the state; re-enabling starts with fresh buckets. Failed reloads leave the active limiter untouched.
- **Trusted-proxy caveat:** keying deliberately uses the TCP peer IP, never `X-Forwarded-For` or other client-controlled headers (no trusted-proxy configuration in v0.1). Behind an ingress/load balancer, many clients share the proxy peer IP; either size the Gorp limiter as a coarse ingress-level cap or put per-client rate limits at the ingress/L4 layer (for example request-rate/NAT-aware limits there). For direct client connections, the peer IP is the client IP.
- Sizing example: `rate_limit_per_second: 50`, `burst: 100` allows short bursts of 100 requests per IP and sustains ~50 req/s per IP (about 3,000 req/min). Combine with `max_in_flight` for costlier floods that stay under the per-IP rate.

## Concurrency limits and overload protection

Two independent limits protect Gorp and upstreams from saturation:

- `server.max_in_flight` — global cap across the proxy handler
- `routes[].max_in_flight` — per-route cap

Acquisition is fail-fast: when a limit is reached, the request is rejected immediately (no queue) with:

```http
HTTP/1.1 503 Service Unavailable
Retry-After: 1
Content-Type: application/json

{"error":"service_unavailable","reason":"overloaded"}
```

Metrics: `gorp_requests_rejected_total{route,reason="overloaded"}`, plus `gorp_inflight_requests{route}` and `gorp_inflight_requests_global` gauges.

Notes:

- Both limits are checked after URL/Content-Length validation and before authentication. Accepted requests release capacity via `defer` on every return path.
- Health endpoints, metrics, and admin endpoints are separate from the proxy handler and are not blocked by `max_in_flight`.
- A small `max_in_flight` (for example 50–200) makes overload visible early and keeps latency bounded under CPU limits; a value near `max_conns_per_host * upstreams` is not useful if upstream is the bottleneck.
- `Retry-After: 1` is a constant one-second hint; combine with client-side backoff/jitter and, where appropriate, ingress rate limiting.

### Choosing starting values

- Keep concurrency roughly equal to expected simultaneous requests, not requests per second. At 1,000 RPS and 2ms average latency, Little's law gives ~2 in-flight requests; bursts, slow upstreams, and ML-DSA verification increase that.
- With 2 pods × 400m CPU limits, route-level caps around 50–150 and a global cap around 200–300 per pod keep queues short; tune with load tests. See [Performance and sizing](performance.md).
- Set `request_timeout` slightly above your upstream p99 and `upstream_timeout` per attempt so slow upstreams release concurrency slots instead of occupying them indefinitely.
- Use `max_in_flight` per expensive route (for example ML-DSA-heavy or payment routes) while leaving read-only routes on the global cap.

## Route-level authorization policies

These are checked after token verification and before header processing. Details are in [Authentication](authentication.md#failure-matrix).

```yaml
routes:
  - path: "/internal"
    upstream: "http://internal-api.internal:9000"
    auth: true
    allowed_issuers: ["https://login.workforce.example.com"]
    required_scopes: [internal:read]

  - path: "/partner"
    upstream: "http://partner-api.internal:9000"
    auth: true
    allowed_issuers: ["https://partner.idp.example.net"]
    allowed_audiences: [partner-api]
    required_scopes: [partner:submit]

  - path: "/status"
    upstream: "http://status.internal:9000"
    auth: false
```

- `allowed_issuers`: exact match against configured issuer strings; every listed value must exist in `issuers[]`.
- `allowed_audiences`: at least one token audience must match. Remember the issuer-level `audiences` check runs first (`401 wrong_audience`); the route check narrows further (`403 audience_not_allowed`).
- `required_scopes`: all listed scopes must be present (`403 insufficient_scope` otherwise).
- `forward_authorization`: set `true` only when the upstream needs the original `Authorization` header. The token is still verified and identity headers injected on authenticated routes; the header is forwarded unchanged even when an allowlist is configured, while `Proxy-Authorization` remains stripped. See [Forwarding authorization](headers.md#forwarding-authorization).
- These three authorization fields are rejected when `auth: false`.

## Real-world routing patterns

### Tiered public/protected API

```yaml
routes:
  - path: "/health"
    upstream: "http://api.internal:9000"
    auth: false
    header_allowlist: []

  - path: "/v1/catalog"
    upstreams: ["http://catalog-1.internal:9000", "http://catalog-2.internal:9000"]
    auth: true
    allowed_audiences: [catalog-api]
    required_scopes: [catalog:read]
    retries: 1
    max_in_flight: 400

  - path: "/v1/cart"
    upstream: "http://cart.internal:9000"
    auth: true
    allowed_audiences: [cart-api]
    required_scopes: [cart:write]
    max_in_flight: 200

  - path: "/"
    upstream: "http://fallback.internal:9000"
    auth: true
    max_in_flight: 500
```

### Timeout and retry budget for a read-heavy service

```yaml
routes:
  - path: "/search"
    upstreams: ["http://search-1.internal:9200", "http://search-2.internal:9200"]
    auth: true
    required_scopes: [search:query]
    upstream_timeout: 2s      # one attempt max wait for headers
    request_timeout: 7s       # covers up to 3 attempts + overhead
    retries: 2
    upstream_cooldown: 10s
    max_in_flight: 300
```

### Overload protection for a slow payment downstream

```yaml
routes:
  - path: "/payments"
    upstreams: ["http://payments-1.internal:9000", "http://payments-2.internal:9000"]
    auth: true
    required_scopes: [payments:write]
    upstream_timeout: 5s
    request_timeout: 10s
    retries: 0                # writes are never retried anyway; explicit for clarity
    max_in_flight: 100
    max_idle_conns_per_host: 64
```

See [High-volume tuning](recipes/high-volume-tuning.md) and [Performance and sizing](performance.md) for capacity math behind these values.
