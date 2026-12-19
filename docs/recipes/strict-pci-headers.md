# Recipe: Strict PCI-style header and response policy

## Scenario

A cardholder-data environment (PCI-DSS-style controls) needs a gateway layer with a minimal attack surface:

- Only a very small set of client headers may reach card/customer APIs.
- Identity headers must use a bank-owned namespace, not the default `X-Gorp-*`, to avoid clashes with legacy services and to make the trust contract explicit.
- Tokens, private keys, and cardholder data must never be logged or forwarded.
- Responses must not reveal upstream server/framework fingerprinting and must carry baseline security headers.
- Some routes accept no client headers at all except correlation IDs; write routes need `Content-Type` and `Idempotency-Key`.
- Access logging at Gorp must be off; audit comes from upstream services using the propagated request/correlation IDs.

Reference configuration: [`examples/strict-pci.yaml`](../examples/strict-pci.yaml) and [`examples/strict-pci.allowlist.yaml`](../examples/strict-pci.allowlist.yaml).

## Design

| Control | Implementation |
|---|---|
| Default header surface | Global allowlist file allows only `Accept`, `X-Request-Id`, `X-Correlation-Id`. Every route either inherits this or narrows it further. |
| No-header routes | `/health` and `/` fallback use `header_allowlist: []` — all client headers dropped; identity headers still injected where auth applies. |
| Route-specific needs | `/v1/cards` adds only `Content-Type` and `Idempotency-Key`; `/v2/reporting` inherits the global minimal list. |
| Custom identity namespace | `headers.identity` renames all seven identity headers to `X-Bank-*`; inbound copies of those names plus all legacy `X-Gorp-*` headers are stripped before injection. |
| Verified metadata | `extra_claims` maps `tenant_id` → `X-Bank-Tenant` and `roles` → `X-Bank-Roles`. |
| Response hygiene | Strip `Server`, `X-Powered-By`, `X-AspNet-Version`, `Via`; set `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`. Applies to proxied and Gorp error responses. |
| Logging | `logging.access_log_sample_rate: 0`; Gorp emits startup/reload/upstream-error logs only, never tokens or headers. |
| Admin/metrics | Admin on `127.0.0.1:9091` with pprof disabled; metrics on 9090 restricted at the network layer. |
| Token hardening | `PS256`, `ES256`, `ML-DSA-65` only; `max_size_bytes: 16384`; clock skew 30s; JWKS refresh every 2m for faster rotation/removal propagation. |
| Budgets | Body cap 1 MiB, URL cap 4096, global in-flight 1500, route caps 50–300, per-route pools, explicit timeouts, no retries on card write route. |

### Example excerpts

`examples/strict-pci.yaml`:

```yaml
headers:
  allowlist_file: "strict-pci.allowlist.yaml"
  identity:
    authenticated: "X-Bank-Authenticated"
    subject: "X-Bank-Subject"
    issuer: "X-Bank-Issuer"
    client_id: "X-Bank-Client-Id"
    audience: "X-Bank-Audience"
    scope: "X-Bank-Scope"
    token_expiry: "X-Bank-Token-Expiry"
    extra_claims:
      X-Bank-Tenant: tenant_id
      X-Bank-Roles: roles
  response_headers:
    strip: [Server, X-Powered-By, X-AspNet-Version, Via]
    set:
      X-Content-Type-Options: nosniff
      X-Frame-Options: DENY
      Referrer-Policy: no-referrer
      Cache-Control: no-store

routes:
  - path: "/health"
    upstream: "http://health.bank.internal:9000"
    auth: false
    header_allowlist: []

  - path: "/v1/cards"
    upstreams:
      - "http://cards-1.bank.internal:9000"
      - "http://cards-2.bank.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.bank.example.com"]
    allowed_audiences: [card-api]
    required_scopes: [cards:read]
    header_allowlist: [Content-Type, Idempotency-Key, X-Request-Id, X-Correlation-Id]
    upstream_timeout: 3s
    request_timeout: 8s
    retries: 0
    max_in_flight: 300
    max_idle_conns: 256
    max_idle_conns_per_host: 128

  - path: "/v2/reporting"
    upstream: "http://reporting.bank.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.bank.example.com"]
    allowed_audiences: [customer-api]
    required_scopes: [reports:read]
    upstream_timeout: 10s
    request_timeout: 30s
    retries: 1
    max_in_flight: 100

  - path: "/"
    upstream: "http://bank-api.bank.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.bank.example.com"]
    allowed_audiences: [card-api, customer-api]
    header_allowlist: []
    max_in_flight: 200
```

`examples/strict-pci.allowlist.yaml`:

```yaml
allowed_headers:
  - Accept
  - X-Request-Id
  - X-Correlation-Id
```

Note `/v2/reporting` has no `header_allowlist`, so it inherits the global file list. `/v1/cards` replaces it with its own list. `/` explicitly drops all client headers. This demonstrates the three allowlist modes in one config.

## Upstream identity contract

After verification, card APIs receive:

```text
X-Bank-Authenticated: true
X-Bank-Subject: cust-55201
X-Bank-Issuer: https://idp.bank.example.com
X-Bank-Client-Id: mobile-card-app
X-Bank-Audience: card-api
X-Bank-Scope: cards:read
X-Bank-Token-Expiry: 2026-12-19T08:00:00Z
X-Bank-Tenant: retail-eu            (only if tenant_id claim present)
X-Bank-Roles: cardholder support     (only if roles claim present; array joined by spaces)
X-Request-Id: req-123
X-Correlation-Id: corr-99           (only if client sent it and route allows it)
```

Missing from the upstream request: `Authorization`, any client-supplied `X-Gorp-*`, any client-supplied `X-Bank-*`, any non-allowlisted header, and all hop-by-hop headers. The upstream must trust `X-Bank-*` only when the traffic came from Gorp's network path.

## Verification checklist

Point the example at a test echo upstream (or compare with the lab `/echo` endpoint after adjusting `headers.identity` names to `X-Bank-*` in the lab config):

```sh
# Spoofing: both default and custom identity names are protected
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Bank-Subject: attacker" -H "X-Gorp-Subject: attacker" \
  http://127.0.0.1:8080/v1/cards | jq '.headers | with_entries(select(.key|test("Subject|Authenticated")))'
# Expect only X-Bank-Subject: <real subject>, X-Bank-Authenticated: true; no X-Gorp-* headers

# Header allowlist: Idempotency-Key passes on /v1/cards, is dropped on /v2/reporting
curl -s -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: pay-1" \
  http://127.0.0.1:8080/echo | jq '.headers["Idempotency-Key"]'          # allowed on route configured with echo
# A header not in global list is dropped on inheriting routes:
curl -s -H "Authorization: Bearer $TOKEN" -H "X-Drop-Me: nope" \
  http://127.0.0.1:8080/echo | jq '.headers["X-Drop-Me"]'               # null

# Response hygiene on proxied and error responses
curl -sI -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/whoami \
  | grep -iE 'server|x-powered-by|x-content-type-options|x-frame-options|referrer-policy|cache-control'
# No Server/X-Powered-By; nosniff/DENY/no-referrer/no-store present

curl -sI http://127.0.0.1:8080/whoami   # 401 response still gets static headers
```

Additional negative tests: missing token (401), expired token (401), wrong audience (401), insufficient scope (403), client sending `Content-Type` on `/` route (dropped since `header_allowlist: []`), client sending `X-Request-Id` with control characters or >128 chars (Gorp generates a fresh ID).

## Operational and compliance notes

- **TLS boundary:** terminate TLS with a FIPS-validated/approved ingress or service mesh and restrict ingress-to-Gorp traffic to the proxy port. Gorp serves plain HTTP and does not log or store cardholder data; it proxies request bodies without buffering them into logs or disk.
- **No access logs:** keep `access_log_sample_rate: 0`. Correlation uses `X-Request-Id`/`X-Correlation-Id` forwarded to upstream audit systems. Upstream errors log only route + error text; no tokens/headers.
- **No token forwarding:** `Authorization` is stripped before every upstream call, including public `auth: false` routes.
- **Response headers:** static security headers are applied to all proxy-handler responses, including 401/403/413/414/503 and upstream 5xx. Health, metrics, and admin are separate listeners and unaffected; put security headers on those at the ingress if needed.
- **`Cache-Control: no-store`:** applied to every proxy-handler response in this example. If the same Gorp instance also serves cacheable static content, split it onto another route/instance or remove `Cache-Control` from global set and handle caching upstream.
- **Admin/metrics access:** admin on loopback only; restrict 9090 to Prometheus, and never expose pprof (`pprof_enabled: false`).
- **Rotation:** `refresh_interval: 2m` plus conditional GET/ETag reduces JWKS bandwidth while allowing faster removal of retired keys. Pulse IDP changes and monitor `/admin/jwks`.
- **Change control:** config and allowlist stay in Git; CI runs `--check-config`. Reloads are atomic and old config stays active on errors.

## Variations

- **Stricter read/write split:** remove `Content-Type` from `/v1/cards` if only GET/HEAD are exposed; expose POST card operations on a separate longer path with its own allowlist and slower timeout.
- **Dedicated card instance:** run a separate Gorp deployment (own CPU limits, no shared admin/metrics) for cardholder-data routes, with a smaller algorithm set (e.g. only `ES256` + `ML-DSA-65`) and no shared access-log sidecar.
- **Custom identity prefix for each upstream:** all identity headers are global per Gorp process in v0.1; if two upstreams need different namespaces, run separate Gorp instances/configs.
