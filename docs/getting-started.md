# Getting started

This page takes you from a clean checkout to a running Gorp instance with one public route and one protected route, and explains the request flow you are configuring.

## 1. The mental model

Gorp is a reverse proxy with an authentication gate. Every request goes through the same stages:

```text
client
  │  HTTP request (Authorization: Bearer <compact JWS>)
  ▼
Gorp listener (:8080 by default)
  │  match route by longest path prefix
  │  enforce URL length / request body limits
  │  enforce global and route concurrency limits
  │  verify token (signature, issuer, audience, expiry, scopes) if auth: true
  │  enforce route issuer/audience/scope restrictions
  │  strip untrusted headers, apply allowlist, inject identity headers
  │  add/propagate request ID
  ▼
upstream HTTP service (one of the route's upstreams)
  │  response returns through the proxy handler
  │  response header strip/set and request ID applied
  ▼
client
```

Two things are worth internalizing early:

1. **Gorp verifies tokens locally.** It downloads public keys from the issuer's `jwks_url` and verifies signatures in-process. It does not call the issuer per request, and the token is not the upstream's credential — the upstream receives trusted `X-Gorp-*` identity headers instead.
2. **Most configuration is per route and per issuer.** Issuers describe who you trust and which algorithms/audiences are valid for them. Routes describe which paths are protected, which upstreams they reach, and which additional policies apply.

## 2. Build and inspect the binary

From the repository root:

```sh
go build -o bin/gorp ./cmd/gorp
./bin/gorp --version
```

Run the test suite if you want to confirm the checkout before using it:

```sh
go test ./...
go vet ./...
```

The binary is pure Go and builds cleanly with `CGO_ENABLED=0` for static Linux images.

## 3. A first configuration

Create `gorp.yaml`:

```yaml
server:
  listen: ":8080"
  drain_delay: 2s

metrics:
  listen: ":9090"

admin:
  listen: "127.0.0.1:9091"

token:
  clock_skew: 30s
  max_size_bytes: 12288
  algorithms: [PS256, ES256, ML-DSA-65]

issuers:
  - issuer: "https://idp.example.com"
    jwks_url: "https://idp.example.com/.well-known/jwks.json"
    audiences: [orders-api]
    algorithms: [PS256, ES256, ML-DSA-65]
    refresh_interval: 5m

headers:
  allowlist_file: "headers.allowlist.yaml"
  response_headers:
    strip: [Server, X-Powered-By]
    set:
      X-Content-Type-Options: nosniff

routes:
  - path: "/health"
    upstream: "http://orders.internal:9000"
    auth: false
  - path: "/"
    upstream: "http://orders.internal:9000"
    auth: true
    required_scopes: [orders:read]
```

Create `headers.allowlist.yaml` next to `gorp.yaml`:

```yaml
allowed_headers:
  - Accept
  - Accept-Encoding
  - Content-Type
  - User-Agent
  - X-Request-Id
```

And validate the files **before** starting anything:

```sh
./bin/gorp --config gorp.yaml --check-config
# configuration OK: gorp.yaml
```

`--check-config` parses the YAML strictly, applies environment overrides, validates all references and rules, and loads the allowlist file. It does **not** contact the issuer or bind any ports, so it is safe to run in CI and init containers.

> Keep the issuer value exact. If the token's `iss` claim is `https://idp.example.com/` with a trailing slash, the configured `issuer` must include it too.

## 4. Run it

```sh
./bin/gorp --config gorp.yaml
```

Gorp logs startup information as JSON on stdout. Check readiness:

```sh
curl -s http://127.0.0.1:8080/health/live
# {"status":"ok"}

curl -s http://127.0.0.1:8080/health/ready
# {"status":"ready"}
```

If the issuer was unreachable at startup, `/health/ready` returns `503`:

```json
{"status":"not_ready","reason":"jwks_unavailable"}
```

Gorp still starts and retries JWKS refreshes in the background; `live` stays `200` while `ready` reports `503` until every issuer has a loaded JWKS. This is why Kubernetes startup/readiness probes should target `/health/ready` and liveness should target `/health/live`.

## 5. Make a request

### Public route

`/health` matches the `/health` route (`auth: false`), so no token is needed:

```sh
curl -i http://127.0.0.1:8080/health
```

Headers are still filtered: `Authorization`, `Proxy-Authorization`, `X-Gorp-*`, and any client header not on the allowlist are removed before proxying. `/health` is simply a normal route you chose to expose; Gorp does not special-case it.

### Protected route

For a protected route, send a compact JWS as a bearer token:

```sh
TOKEN="$(your-token-source --aud orders-api --scope orders:read)"
curl -i -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/orders/42
```

On success, the upstream receives the request with forwarded headers plus Gorp's trusted identity headers:

```text
X-Gorp-Authenticated: true
X-Gorp-Subject: lochan
X-Gorp-Issuer: https://idp.example.com
X-Gorp-Client-Id: orders-web
X-Gorp-Audience: orders-api
X-Gorp-Scope: orders:read orders:write
X-Gorp-Token-Expiry: 2026-12-19T08:00:00Z
X-Request-Id: <reused or generated>
```

The client's `Authorization` header is **not** forwarded by default. If an upstream needs the original token (for example to make downstream calls), set `forward_authorization: true` on that route — Gorp still verifies the token and injects identity headers when `auth: true`, and the original `Authorization` value passes through unchanged. `Proxy-Authorization` is always stripped.

### Failure response shape

Authentication and authorization failures are JSON with a machine-readable `reason`:

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/json
WWW-Authenticate: Bearer error="invalid_token"

{"error":"unauthorized","reason":"expired"}
```

Common examples:

| Situation | Status | `reason` |
|---|---:|---|
| No `Authorization` header | 401 | `missing_token` |
| Not a valid three-part bearer JWS | 401 | `invalid_token` |
| Signature does not verify | 401 | `bad_signature` |
| Token expired beyond `clock_skew` | 401 | `expired` |
| `nbf`/`iat` in the future beyond `clock_skew` | 401 | `not_yet_valid` |
| No allowed audience in `aud` | 401 | `wrong_audience` |
| Issuer not configured | 401 | `unknown_issuer` |
| Signing key not found in JWKS | 401 | `unknown_kid` |
| Algorithm not allowed for this issuer | 401 | `unsupported_alg` |
| Valid token missing a route scope | 403 | `insufficient_scope` |
| Valid token from an issuer not allowed on this route | 403 | `issuer_not_allowed` |
| Valid token whose audience is not allowed on this route | 403 | `audience_not_allowed` |
| Concurrency limit reached | 503 | `overloaded` |

The full failure matrix, including key-type and policy failures, is in [Authentication](authentication.md#failure-matrix).

## 6. Try it locally with the lab

The companion repository [`gorp-lab`](https://github.com/lochgeo/gorp-lab) (separate from this repository) provides a local issuer, echo server, token generator, load generator, and one-command e2e/benchmark workflow. Clone it next to Gorp and use its Makefile:

```sh
git clone https://github.com/lochgeo/gorp.git
git clone https://github.com/lochgeo/gorp-lab.git
cd gorp-lab

make lab-up      # builds sibling ../gorp automatically (or set GORP_BIN=/path/to/gorp)
make e2e         # 52-check end-to-end matrix
make benchmark   # results/benchmark.csv
make lab-down
```

Manual request through the lab (from the parent directory containing both clones):

```sh
TOKEN=$(cd gorp-lab && go run ./token-gen --alg ML-DSA-65 --tenant-id acme)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/whoami
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Request-Id: req-123" \
  http://127.0.0.1:8080/echo
curl -s http://127.0.0.1:9091/admin/status
```

The lab's `token-gen` can also produce negative test tokens (`--invalid-signature`, `--expired`, `--not-yet-valid`, `--wrong-audience`, `--wrong-issuer`) so you can exercise every branch without editing a real issuer.

## 7. Common first-run mistakes

| Symptom | Likely cause | Fix |
|---|---|---|
| `--check-config` fails with `field ... not found` | Typo or unknown YAML key | Compare with [Configuration reference](configuration.md); unknown fields are rejected on purpose |
| Startup error `listen ...: address already in use` | Port conflict | Change `server.listen` / `metrics.listen` / `admin.listen` |
| `/health/ready` stays `503 jwks_unavailable` | Issuer unreachable, bad URL, TLS/DNS issue, or JWKS rejected | Inspect logs, `curl <jwks_url>`, `/admin/jwks`, `gorp_jwks_refreshes_total` |
| Every token gets `unknown_issuer` | `iss` claim differs from configured `issuer` string | Copy the exact `iss` value (scheme, host, port, trailing slash) |
| Every token gets `wrong_audience` | Route/issuer `audiences` don't include the token `aud` | Add the token audience to the issuer's `audiences` |
| `403 insufficient_scope` | Route `required_scopes` not all present in token `scope` | Request the scope or relax the route policy deliberately |
| Upstream doesn't receive `Content-Type` | An allowlist is configured and omits it | Add it globally or via route `header_allowlist` |
| Upstream expects the raw `Authorization` header | `Authorization` is stripped by default and cannot be allowlisted | Set `forward_authorization: true` on that route (see [Headers](headers.md#forwarding-authorization)) |
| `allowed_issuers[0]` validation error | Route references an issuer string not present in `issuers` | Use the exact configured issuer string |
| Reload did not apply listener change | Listeners and `admin.pprof_enabled` are immutable on reload | Restart the process for listener changes |

## Next steps

- [Configuration reference](configuration.md) — every field with defaults and constraints
- [Authentication](authentication.md) — algorithms, claims, JWKS rotation, failure matrix
- [Headers](headers.md) — allowlists, identity headers, extra claims, response hygiene
- [Routing and resilience](routing-and-resilience.md) — upstreams, retries, timeouts, concurrency
- [Architecture](architecture.md) — how the pieces fit together internally
