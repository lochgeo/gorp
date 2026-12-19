# Recipe: Multi-tenant SaaS API

## Scenario

A B2B SaaS platform uses one OIDC/OAuth issuer (`https://auth.saas.example.com`) for all customers. Access tokens contain:

- `tenant_id` — customer account identifier
- `roles` — user roles inside the tenant
- `region` — data-residency region

Requirements:

- Upstream services must receive verified tenant, role, and region headers; they must never trust tenant headers supplied by clients.
- Reports and export endpoints are read-heavy; export jobs are long-running and must be isolated from interactive traffic.
- General tenant API requests (`/v1/tenant`) have higher volume and short timeouts.
- Operations needs metrics/alerts without high-cardinality tenant IDs in Prometheus labels.
- Token invalidation/offboarding should be handled through short token lifetimes and IdP controls; upstreams enforce tenant/resource authorization.

Reference configuration: [`examples/saas-multi-tenant.yaml`](../examples/saas-multi-tenant.yaml).

## Configuration design

```yaml
server:
  listen: ":8080"
  max_in_flight: 2500
  drain_delay: 2s
  shutdown_timeout: 70s      # long enough for /v1/export (request_timeout 60s)
  read_header_timeout: 5s
  idle_timeout: 90s

headers:
  identity:
    extra_claims:
      X-Gorp-Tenant: tenant_id
      X-Gorp-Roles: roles
      X-Gorp-Region: region
  response_headers:
    strip: [Server, X-Powered-By, X-AspNet-Version]
    set:
      X-Content-Type-Options: nosniff
      Referrer-Policy: no-referrer

token:
  clock_skew: 30s
  max_size_bytes: 16384
  algorithms: [PS256, ES256, ML-DSA-65]

issuers:
  - issuer: "https://auth.saas.example.com"
    jwks_url: "https://auth.saas.example.com/.well-known/jwks.json"
    audiences: [saas-api, reports-api]
    algorithms: [PS256, ES256, ML-DSA-65]
    refresh_interval: 5m
```

Routes:

| Route | Upstreams | Auth policy | Performance isolation |
|---|---|---|---|
| `/v1/reports` | reports-1, reports-2 | aud `reports-api`, scope `reports:read` | `upstream_timeout: 5s`, `request_timeout: 15s`, `retries: 1`, `max_in_flight: 300` |
| `/v1/export` | export.saas.internal | aud `reports-api`, scope `reports:export` | `upstream_timeout: 30s`, `request_timeout: 60s`, `max_in_flight: 20`, `max_conns_per_host: 40`, `retries: 0` |
| `/v1/tenant` | app-1, app-2 | aud `saas-api`, scope `tenant:access` | `upstream_timeout: 3s`, `request_timeout: 10s`, `retries: 0`, `max_in_flight: 500` |
| `/health` | health.saas.internal | public (`auth: false`) | no client headers |

The long-running export route has its own concurrency and connection caps so export jobs cannot consume all connections/CPU and starve interactive tenant traffic. Because `request_timeout` is 60s for exports, `server.shutdown_timeout` is set to 70s; if you deploy on Kubernetes, set `terminationGracePeriodSeconds` above `preStop + drain_delay + 70s` (for example 90s). If you cannot tolerate 60s terminations, lower the export timeout or run exports on a separate Gorp deployment.

## Token contract and upstream headers

Example token:

```json
{
  "iss": "https://auth.saas.example.com",
  "sub": "user-8821",
  "aud": ["saas-api", "reports-api"],
  "client_id": "web-console",
  "scope": ["tenant:access", "reports:read", "reports:export"],
  "tenant_id": "acme-corp",
  "roles": ["admin", "billing"],
  "region": "eu-west",
  "exp": 1790000900,
  "nbf": 1790000000,
  "iat": 1790000000
}
```

Upstream receives:

```text
X-Gorp-Authenticated: true
X-Gorp-Subject: user-8821
X-Gorp-Issuer: https://auth.saas.example.com
X-Gorp-Client-Id: web-console
X-Gorp-Audience: saas-api reports-api
X-Gorp-Scope: tenant:access reports:read reports:export
X-Gorp-Token-Expiry: 2026-12-19T08:00:00Z
X-Gorp-Tenant: acme-corp
X-Gorp-Roles: admin billing
X-Gorp-Region: eu-west
X-Request-Id: <reused or generated>
```

If a claim is absent in the token, the corresponding header is **omitted**. Gorp does not know which claims are mandatory for your business; upstreams must reject requests for tenant-scoped routes when `X-Gorp-Tenant` is missing or does not match the resource being accessed.

### Critical rule: Gorp maps claims, upstreams authorize tenant resources

Gorp verifies that the token is authentic and that audience/scope policies pass. It does **not** know that `tenant_id: acme-corp` is allowed to read invoice `invoice-123` that belongs to another tenant. Upstream authorization must:

1. Require the identity headers from a trusted Gorp-only network path.
2. Require `X-Gorp-Tenant` (and any mandatory role/region) for tenant-scoped endpoints.
3. Authorize the requested resource against that tenant (and roles) on every request.
4. Never accept a tenant/role/region header from clients directly — Gorp strips inbound copies of `X-Gorp-Tenant`/`X-Gorp-Roles`/`X-Gorp-Region` (they are configured identity headers) and injects verified values after header filtering.

## Security and spoofing checks

```sh
# Valid token maps claims to headers
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Gorp-Tenant: evil-tenant" \
  http://127.0.0.1:8080/echo | jq '.headers | {"X-Gorp-Tenant","X-Gorp-Roles","X-Gorp-Region"}'
# Expect ["acme-corp"], ["admin billing"], ["eu-west"] — client-supplied values discarded

# Missing tenant claim: header omitted; upstream must reject
BAD=$(cd gorp-lab && go run ./token-gen --alg ES256 --scope "tenant:access")
curl -s -H "Authorization: Bearer $BAD" http://127.0.0.1:8080/echo | jq '.headers["X-Gorp-Tenant"]'   # null

# Wrong scope / audience
curl -s -H "Authorization: Bearer $(cd gorp-lab && go run ./token-gen --alg ES256 --scope 'tenant:access')" \
  -H "Authorization: Bearer $NO_EXPORT_SCOPE" http://127.0.0.1:8080/v1/export
# 403 insufficient_scope; wrong aud -> 401 wrong_audience

# Control characters in claims are rejected
# (use token generator supporting custom claims or a test issuer; Gorp returns 401 invalid_claims)
```

Other checks:

- `extra_claims` with arrays join with spaces; values with objects or control characters cause `401 invalid_claims`.
- Route allowlists: `/v1/export` sends only `Accept`, `Content-Type`, `X-Request-Id`; tenant/role/region headers are injected regardless of the allowlist.
- `/v1/export` is capped at 20 concurrent requests per pod; exceeding returns `503 overloaded` with `Retry-After: 1` — queue export jobs at the application/worker layer rather than raising this limit blindly.

## Operations for multi-tenant traffic

- **Do not put tenant IDs in Prometheus labels**; Gorp deliberately labels by route, issuer, algorithm, status, reason. For per-tenant usage/billing/error dashboards, instrument upstreams and IdP, and rely on `X-Request-Id`/`X-Gorp-Tenant` in upstream traces/logs.
- **Access logs:** `access_log_sample_rate: 0.01` is low-overhead; if compliance requires no request metadata logging, set it to `0` (as in the PCI recipe). Tenant identifiers are in upstream headers, not in Gorp's access log fields (which only log request ID, route, method, status, duration, bytes).
- **JWT claim changes:** adding a new header mapping is a config change; validate with `--check-config` and hot reload. Renaming `X-Gorp-Tenant` would break upstreams; coordinate or use `headers.identity` custom names from day one.
- **Removing a tenant / offboarding:** Gorp is stateless and does not maintain tenant lists; remove access at the IdP, keep token lifetimes short, and rely on the issuer JWKS/key rotation or scope policy changes. Route-level `allowed_issuers` can disable an entire IdP/tenant issuer if you use per-tenant issuers.
- **Per-tenant issuers:** if a large customer requires its own IdP/issuer, using a single route with `allowed_issuers` containing both issuers lets either authenticate; if tenants need different upstreams, create path-prefix routes (for example `/t/acme/...` and `/t/globex/...`) since Gorp route matching is static prefix based. There is no dynamic per-tenant routing in v0.1.
- **Key rotation and PQC:** same as other recipes; extra claim overhead applies to every verified request — keep claim names small and avoid huge arrays in `roles`.

## Variations

- **Separate audiences per product surface:** `/v1/reports` requires `reports-api`; `/v1/tenant` requires `saas-api`. Tokens issued to reporting-only integrations cannot hit tenant APIs (`401 wrong_audience` at issuer level or `403 audience_not_allowed` at route level if both audiences are issuer-allowed).
- **Custom identity namespace:** replace `X-Gorp-*` names with `X-Saas-*` if upstreams or a service mesh reserve `X-Gorp`; inbound copies are stripped automatically.
- **Sensitive admin routes per tenant:** give admin paths their own route with tighter `max_in_flight`, short `request_timeout`, extra scopes, and possibly a separate audience; consider a dedicated Gorp deployment for platform-admin traffic.

## Recommended alerts

- `gorp_requests_rejected_total{route="/v1/export",reason="overloaded"}` — export backlog is saturating its 20-slot cap
- p95/p99 latency and 5xx ratio per route (`/v1/export` vs `/v1/tenant`)
- `gorp_auth_failures_total{reason=~"wrong_audience|insufficient_scope|invalid_claims"}` — client/token misconfiguration or missing tenant claims
- JWKS age/errors for the SaaS issuer; config reload errors
- CPU throttling per pod; scale pods using measured CPU per request (extra claims add a small per-request JSON decode cost; benchmark with your real claim set)
