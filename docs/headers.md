# Headers

Headers are where authentication results turn into upstream identity and where enterprise security policies are enforced. Gorp's rules are intentionally explicit: untrusted identity headers never pass, an optional allowlist limits client headers, Gorp injects trusted identity headers after filtering, and response headers can be stripped or set.

## Default behavior (no allowlist configured)

> **Production recommendation:** configure `headers.allowlist_file` (and/or per-route `header_allowlist`) so only expected client headers reach upstreams. When no allowlist file is configured, Gorp logs a `WARN` on startup and on each successful reload reminding you that non-reserved client headers are passed through upstream. Forwarding behavior itself is unchanged in this release. A future major release is intended to require either an allowlist file or an explicit pass-through opt-in (for example `headers.mode: passthrough`) instead of silently enabling pass-through; no such mode field exists today.

For every request handled by a proxy route, Gorp:

1. If `forward_authorization: true` on the route, remembers the incoming `Authorization` header value(s) for later restoration. It always removes `Proxy-Authorization`; it removes `Authorization` unless that route opted in.
2. Removes all headers starting with `X-Gorp-` (case-insensitive), regardless of whether you rename your identity headers.
3. Removes any header configured as an identity or extra-claim header under `headers.identity` (so custom names are also protected from spoofing).
4. Lets Go's `httputil.ReverseProxy` remove hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, plus headers named by `Connection`).
5. Passes all other client headers through unchanged.
6. If the route is authenticated, injects the identity headers (`X-Gorp-*` by default).
7. Adds the request ID header (`X-Request-Id` by default) if enabled.

If a global or route-level allowlist is configured, step 5 changes:

> Only inbound headers whose canonical name is in the effective allowlist pass through. Everything else is deleted before proxying.

If the route sets `forward_authorization: true`, the remembered `Authorization` value is restored after allowlist pruning, so it passes even though `Authorization` itself cannot be allowlisted. See [Forwarding Authorization](#forwarding-authorization).

## Order of operations

```text
inbound client headers
  │  if forward_authorization: remember incoming Authorization
  │  strip Authorization (unless remembered), Proxy-Authorization, X-Gorp-*,
  │    configured identity/extra header names
  │  if effective allowlist exists: keep only allowlisted names
  │  if forward_authorization: restore remembered Authorization
  │  set request ID header (reused or generated)  ← always added, independent of allowlist
  │  if authenticated: inject identity headers + configured extra claim headers
  ▼
upstream request headers
```

Consequences worth knowing:

- **Identity headers cannot be blocked by the allowlist.** An allowlist controls *client* headers; Gorp's injected identity headers bypass it.
- **Reserved headers cannot be allowlisted.** Config validation rejects `Authorization`, `Proxy-Authorization`, hop-by-hop headers, and any `X-Gorp-*` entry. Use `forward_authorization: true` on a route to forward `Authorization`.
- **`forward_authorization` bypasses the allowlist for `Authorization` only.** Other non-allowlisted client headers are still dropped, and `Proxy-Authorization` is always stripped.
- **Request ID bypasses the allowlist** because it is set after pruning. A valid incoming `X-Request-Id` is reused even if `X-Request-Id` is not on the allowlist; otherwise one is generated.
- **Header names are matched case-insensitively** and canonicalized (`x-request-id` becomes `X-Request-Id`).
- **Underscore variants of reserved headers are stripped too.** CGI-style upstreams (PHP-FPM/Apache and similar) normalize `-` and `_` to the same environment variable, so `X_Gorp_Subject` could otherwise collide with the injected `X-Gorp-Subject` (`HTTP_X_GORP_SUBJECT`). Trusted-header stripping therefore also removes dash/underscore variants of `X-Gorp-*`, `Authorization`/`Proxy-Authorization`, and every configured identity/extra-claim header name, in either direction (including configured names that themselves contain underscores).
- **Trailers get the same filtering as headers.** Reserved identity headers, `Authorization`/`Proxy-Authorization`, and (when an allowlist is configured) non-allowlisted names are removed from request trailers as well as headers, so credentials or identity values cannot be smuggled past filtering in chunked trailers. Legitimate non-reserved trailers still pass in pass-through mode, and allowlisted trailers still pass when an allowlist is configured.
- **`Host` is not in the header map.** By default (`preserve_host: true`) the client's `Host` is forwarded to upstreams; set route `preserve_host: false` to set `Host` to the selected upstream URL's host and avoid virtual-host confusion on shared upstreams. See [Routing and resilience](routing-and-resilience.md#upstreams).
- Go's reverse proxy/transport still adds `X-Forwarded-For` (and may add default `User-Agent`/`Accept-Encoding` when absent), because those are generated on the outbound request rather than passed through from the client.

## Inbound header allowlist

Enable globally with:

```yaml
headers:
  allowlist_file: "headers.allowlist.yaml"
```

The file is resolved relative to the main config file. It can be YAML or JSON, in list or object form:

```yaml
# List form
- Accept
- Accept-Encoding
- Accept-Language
- Content-Type
- User-Agent
- X-Request-Id
```

```yaml
# Object form
allowed_headers:
  - Accept
  - Accept-Encoding
  - Accept-Language
  - Content-Type
  - User-Agent
  - X-Request-Id
```

```json
{"allowed_headers": ["Accept", "Content-Type", "X-Request-Id"]}
```

Rules:

- Every entry must be a valid HTTP header name.
- Names are canonicalized and duplicates collapse.
- Rejected at config load: `X-Gorp-*`, `Authorization`, `Proxy-Authorization`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`.
- An empty file is invalid. Use `[]` (or `allowed_headers: []`) to configure an allowlist that drops all client headers.
- Changes to the allowlist file trigger hot reload (the watcher hashes its content along with the main config).
- `GORP_HEADERS_ALLOWLIST_FILE` overrides the path (still resolved relative to the config directory if relative).

### Route-level overrides

`routes[].header_allowlist` overrides the global allowlist for that route:

| Route config | Effective behavior |
|---|---|
| `header_allowlist` omitted (or `null`) | Inherit global allowlist (or pass-through if global not configured) |
| `header_allowlist: []` | Drop **all** client headers on this route (identity headers still injected) |
| `header_allowlist: [A, B]` | Only A and B pass on this route; this **replaces** rather than merges with the global list |

Example: global list allows typical web headers, while `/api/payments` uses a strict list and `/api/admin` drops all client headers:

```yaml
headers:
  allowlist_file: "headers.allowlist.yaml"

routes:
  - path: "/api/payments"
    upstream: "http://payments.internal:9000"
    header_allowlist:
      - Content-Type
      - Idempotency-Key
      - X-Request-Id
  - path: "/api/admin"
    upstream: "http://admin.internal:9000"
    max_in_flight: 50
    header_allowlist: []
  - path: "/"
    upstream: "http://api.internal:9000"
```

Missing from a strict route's allowlist means dropped, including `User-Agent`, `Accept`, `Content-Type`, and client correlation headers. Always test with the upstream's real requests; the lab `/echo` endpoint is a convenient place to inspect exactly what arrives.

## Forwarding authorization

By default Gorp strips the incoming `Authorization` header and upstreams rely on the injected identity headers. Some upstreams still need the original bearer token (for example to call another service with the user's token, or to perform their own token validation). Enable forwarding **only on those routes**:

```yaml
routes:
  - path: "/downstream-calls"
    upstream: "http://orchestrator.internal:9000"
    auth: true
    required_scopes: [downstream:call]
    forward_authorization: true
    header_allowlist: [Content-Type, X-Request-Id]
```

Behavior:

| Route setting | Incoming `Authorization` | Upstream receives |
|---|---|---|
| omitted or `false` (default) | `Bearer <token>` | No `Authorization`; verified identity headers are injected when `auth: true` |
| `forward_authorization: true`, `auth: true` | Valid `Bearer <token>` | Original `Authorization: Bearer <token>` **and** verified identity headers |
| `forward_authorization: true`, `auth: false` | Any value (for example `Basic ...`) | Original `Authorization` unchanged; **no** identity headers are injected and Gorp does not verify it |
| `forward_authorization: true` | Header absent | No `Authorization` is added |

Details:

- The forwarded value is the **incoming header value(s) unchanged**; Gorp does not re-serialize or strip the `Bearer ` prefix.
- `Authorization` is restored after allowlist pruning, so it does not need to be (and cannot be) listed in `headers.allowlist_file` or `header_allowlist`. All other allowlist rules still apply: non-allowlisted headers are dropped.
- `Proxy-Authorization` is **always** stripped, even with `forward_authorization: true`.
- Identity spoofing protections are unaffected: inbound `X-Gorp-*`/configured identity headers are stripped and replaced with verified headers on authenticated routes.
- On `auth: true` routes the token is verified first; an invalid token receives `401` and is never forwarded. On `auth: false` routes the header is forwarded as-is and the upstream owns all validation.
- Per-route opt-in limits exposure: keep forwarding off for routes that don't need the raw token. For routes that opt in, make sure upstream access logs/tracing and any proxies in between are configured not to record `Authorization` headers.
- **Duplicate `Authorization` headers:** authenticated routes reject requests with more than one `Authorization` header value (`401 invalid_token`) before verification, so ambiguous credentials never reach verification or the upstream. On `auth: false` routes with `forward_authorization: true`, only the first `Authorization` value is forwarded.
- If you rotate identity header names to a custom namespace, forwarding the original token still works the same way; the upstream can choose to trust the token directly or the identity headers.

## Identity headers

After successful verification, Gorp injects the following headers. Defaults preserve the `X-Gorp-*` namespace; every name is configurable.

| Config field | Default header | Value | Notes |
|---|---|---|---|
| `identity.authenticated` | `X-Gorp-Authenticated` | `true` | Present only on authenticated requests |
| `identity.subject` | `X-Gorp-Subject` | token `sub` | Control characters rejected during claims validation |
| `identity.issuer` | `X-Gorp-Issuer` | token `iss` | Matches configured issuer |
| `identity.client_id` | `X-Gorp-Client-Id` | token `client_id`, else `azp` | Omitted if both absent/empty |
| `identity.audience` | `X-Gorp-Audience` | all token `aud` values joined by single spaces | Omitted if token has no audiences (tokens always need ≥1 allowed audience) |
| `identity.scope` | `X-Gorp-Scope` | unique token scopes joined by single spaces | Omitted if empty |
| `identity.token_expiry` | `X-Gorp-Token-Expiry` | `exp` as RFC 3339 UTC (`2026-12-19T08:00:00Z`) | Always set from the required `exp` claim |
| `identity.extra_claims` | none | map `Header-Name: claim_name` | Injected only when header is configured and claim exists |

### Custom identity header names

Useful when your upstream or service mesh reserves `X-Gorp-*` or you want a company-specific scheme:

```yaml
headers:
  identity:
    authenticated: "X-Bank-Authenticated"
    subject: "X-Bank-Subject"
    issuer: "X-Bank-Token-Issuer"
    client_id: "X-Bank-Client-Id"
    audience: "X-Bank-Audience"
    scope: "X-Bank-Scope"
    token_expiry: "X-Bank-Token-Expiry"
    extra_claims:
      X-Bank-Tenant: tenant_id
      X-Bank-Cost-Center: cost_center
```

Rules enforced at config validation:

- All seven header names must be non-empty, valid HTTP header names, not hop-by-hop/authorization headers, and distinct from each other.
- Header names are canonicalized.
- Inbound copies of all configured names (and all `X-Gorp-*` names) are stripped before filtering, so clients cannot spoof them even when names are customized.
- There is no “disable header” switch; point an unused header at a private name if necessary rather than leaving it empty.

### Extra claims

`extra_claims` maps a header name to a JWT claim name. Supported claim value conversions:

| JSON value | Header value |
|---|---|
| string | unchanged |
| number | decimal string (`123`, `12.5`) |
| boolean | `true` / `false` |
| array of scalars | elements converted and joined with single spaces |
| missing / `null` / empty string | header omitted |
| object | request fails with `401 invalid_claims` |
| string/value with control characters | request fails with `401 invalid_claims` |

Invalid header names, reserved names, collisions with identity headers, and invalid/empty claim names are rejected at config validation. Headers are sanitized of control characters again during injection as defense in depth.

> Extra claim headers are part of the **identity namespace**: configure an allowlist that does not include them (they are injected after pruning). If you map a client-supplied custom header name by mistake, Gorp strips the inbound copy and writes only the verified claim value.

## Request ID propagation

`server.request_id_header` (default `X-Request-Id`) gives every proxied request a correlation ID:

1. If the incoming request has a value for that header that is non-empty after trimming, ≤ 128 characters, and contains no control characters, Gorp reuses it.
2. Otherwise Gorp generates `<4-byte-random-hex>-<process-counter-hex>` (for example `9f3a1c2b-1a`).
3. Gorp sets the header on the upstream request after header filtering (so it does not need to be allowlisted) and writes it on the response just before headers are sent.
4. Sampled access logs include `request_id`.

Set `request_id_header: ""` to disable this behavior entirely (no reuse, generation, forwarding, or response echo).

The header name cannot be `Authorization`, hop-by-hop, or start with `X-Gorp-`. Request IDs are not authenticated input; treat them as correlation hints, not trust material.

## Response header hygiene

```yaml
headers:
  response_headers:
    strip:
      - Server
      - X-Powered-By
      - X-AspNet-Version
    set:
      X-Content-Type-Options: nosniff
      X-Frame-Options: DENY
      Referrer-Policy: no-referrer
```

- Applied by the proxy handler whenever final response headers are written, so it covers upstream responses **and** Gorp-generated proxy errors (`401`, `403`, `404`, `413`, `414`, `502`, `503`, `504`). 1xx informational responses (for example `103 Early Hints`) are forwarded to the client as-is without response header hygiene; strip/set/request-ID headers, metrics, and access logs apply only to the final response.
- Order: `strip` names are deleted, then `set` names are set/overwritten, then the request ID response header is applied (so `request_id_header` wins if it collides with a configured `set` name).
- Not applied to the separate health, metrics, or admin listeners.
- Validation rejects hop-by-hop headers in `set` and control characters in values. `strip` accepts any valid header name.
- Avoid setting message-framing headers (`Content-Length`, `Content-Type` if it conflicts with the response body, `Transfer-Encoding` is hop-by-hop and rejected). Static security headers are the intended use.

Transport-level headers (for example `HSTS`) should usually be applied at your TLS-terminating ingress because Gorp itself serves plain HTTP inside the trust boundary.

## Spoofing and sanitization

| Attack / mistake | Protection |
|---|---|
| Client sends `X-Gorp-Subject: admin` | Stripped by reserved prefix/configured names, then replaced with verified identity |
| Client sends custom identity header (e.g. `X-Bank-Subject`) | Stripped because it is configured under `headers.identity`, then replaced |
| Client sends `X-Gorp-Tenant` extra claim header | Stripped, then injected only from verified claim |
| Client tries to use the allowlist to pass `X-Gorp-*` or `Authorization` | Rejected at config validation; reserved headers still stripped |
| Claim value contains `\r\n` or other control characters | Rejected during claims validation (`invalid_claims`); injection sanitizes again |
| Client injects `X-Gorp-Extra` on a public route | Stripped; no identity headers injected on `auth: false` routes |
| Client sends `X-Forwarded-For` | Passed through (unless allowlist drops it); Go appends the peer IP. Use the rightmost/ trusted-proxy logic upstream |

## Checking headers end-to-end

The lab resource server exposes echo endpoints:

```sh
# See full request headers received by the upstream (via /echo)
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Request-Id: req-123" \
  -H "X-Drop-Me: should-not-pass" \
  http://127.0.0.1:8080/echo | jq

# Only identity headers parsed by the lab resource server
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/headers | jq
```

Expected in the lab's default config (global allowlist allows `X-Request-Id`; `/echo` has its own route allowlist `[X-Only-This, X-Request-Id]`):

- `X-Request-Id: req-123` is forwarded.
- `X-Drop-Me` is absent.
- `X-Gorp-Subject`, `X-Gorp-Issuer`, `X-Gorp-Audience`, `X-Gorp-Scope`, `X-Gorp-Token-Expiry`, `X-Gorp-Authenticated` are present (and `X-Gorp-Tenant` when the token includes `tenant_id`).
- `Authorization` is absent.

## Enterprise header policy checklist

1. Start from an explicit allowlist rather than pass-through for any regulated or internet-facing route.
2. Include only headers the upstream actually reads; add `X-Request-Id`; include `Content-Type` only on routes with request bodies; include `Idempotency-Key` on write APIs that need it.
3. Choose one identity header namespace and document it for upstream teams. Default `X-Gorp-*` is fine internally; custom `X-Bank-*` etc. works equally well.
4. Ensure the network boundary prevents direct client access to upstreams; header trust depends on it.
5. Use `extra_claims` for tenant/role/region data instead of letting upstreams parse tokens.
6. Strip upstream fingerprint headers (`Server`, `X-Powered-By`, framework versions) and set baseline security headers.
7. Verify with `/echo`-style test upstreams and automate the checks in e2e tests before production rollout.
