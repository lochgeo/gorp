# Recipe: Banking tiered access

## Scenario

A retail bank exposes account and payment APIs through one customer identity provider. Mobile and web channels request short-lived tokens. Requirements from the security and payments teams:

- Read-only account endpoints tolerate safe retries; payment submission must never be retried automatically.
- Payment tokens need stronger scopes (`payments:write`, `payments:transfer`) distinct from read scopes.
- Only a minimal set of client headers may reach each upstream; payment requests need `Idempotency-Key` while account reads do not.
- Upstreams need verified tenant and cost-center metadata without parsing tokens.
- Tokens and Authorization headers must never be forwarded; responses must not advertise server/framework details.
- Operations need CPU-bounded concurrency, clear overload behavior, and fast key-rotation pickup.

Reference configuration: [`examples/banking-tiered.yaml`](../examples/banking-tiered.yaml) and [`examples/banking-tiered.allowlist.yaml`](../examples/banking-tiered.allowlist.yaml).

## Design

| Decision | Why |
|---|---|
| One issuer `https://idp.bank.example.com`, audiences `bank-api`, `accounts-api`, `payments-api` | Single trust root for customer channels; route-level `allowed_audiences` narrows which token audience each API accepts |
| Route `/api/accounts` allows `bank-api` + `accounts-api`, requires `accounts:read`, `retries: 2` | Read-only GET endpoints can retry across two healthy upstreams on transport errors |
| Route `/api/payments` allows `bank-api` + `payments-api`, requires `payments:write` and `payments:transfer`, `retries: 0` | Payment writes are high value and idempotency is application-managed via `Idempotency-Key`; Gorp never retries requests with bodies anyway |
| Per-route `header_allowlist` | Accounts only gets `Accept`, `X-Request-Id`, `X-Correlation-Id`; payments also gets `Content-Type` and `Idempotency-Key` |
| `extra_claims`: `tenant_id` → `X-Gorp-Tenant`, `cost_center` → `X-Gorp-Cost-Center` | Upstreams get verified metadata for routing/audit without parsing JWTs |
| Per-route `max_in_flight` and pool sizes | Payments capped at 250 concurrent; accounts at 800; dedicated connection pools avoid noisy-neighbor connection churn |
| `logging.access_log_sample_rate: 0.01` | 1% sampled access logs for troubleshooting; normal telemetry comes from metrics and upstream audit logs |
| Response strip/set security headers | Hide `Server`, `X-Powered-By`, `X-AspNet-Version`; add baseline browser/API security headers |
| Admin listener on `127.0.0.1:9091` | Status/JWKS introspection stays off the Service network |

The global allowlist file is a sensible browser/API baseline; routes override it where stricter behavior is needed. `/health` explicitly uses `header_allowlist: []` so probes do not bring arbitrary headers into the health service.

## Key configuration excerpts

`examples/banking-tiered.yaml`:

```yaml
token:
  clock_skew: 30s
  max_size_bytes: 16384
  algorithms: [PS256, ES256, ML-DSA-65]

headers:
  allowlist_file: "banking-tiered.allowlist.yaml"
  identity:
    extra_claims:
      X-Gorp-Tenant: tenant_id
      X-Gorp-Cost-Center: cost_center
  response_headers:
    strip: [Server, X-Powered-By, X-AspNet-Version]
    set:
      X-Content-Type-Options: nosniff
      X-Frame-Options: DENY
      Referrer-Policy: no-referrer

issuers:
  - issuer: "https://idp.bank.example.com"
    jwks_url: "https://idp.bank.example.com/.well-known/jwks.json"
    audiences: [bank-api, accounts-api, payments-api]
    algorithms: [PS256, ES256, ML-DSA-65]
    refresh_interval: 3m

routes:
  - path: "/api/accounts"
    upstreams:
      - "http://accounts-1.bank.internal:9000"
      - "http://accounts-2.bank.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.bank.example.com"]
    allowed_audiences: [bank-api, accounts-api]
    required_scopes: [accounts:read]
    header_allowlist: [Accept, X-Request-Id, X-Correlation-Id]
    upstream_timeout: 3s
    request_timeout: 8s
    retries: 2
    max_in_flight: 800

  - path: "/api/payments"
    upstreams:
      - "http://payments-1.bank.internal:9000"
      - "http://payments-2.bank.internal:9000"
    auth: true
    allowed_issuers: ["https://idp.bank.example.com"]
    allowed_audiences: [bank-api, payments-api]
    required_scopes: [payments:write, payments:transfer]
    header_allowlist: [Content-Type, Idempotency-Key, X-Request-Id, X-Correlation-Id]
    upstream_timeout: 5s
    request_timeout: 12s
    upstream_cooldown: 10s
    retries: 0
    max_in_flight: 250
```

`examples/banking-tiered.allowlist.yaml`:

```yaml
allowed_headers:
  - Accept
  - Accept-Encoding
  - Accept-Language
  - Content-Type
  - User-Agent
  - X-Request-Id
  - X-Correlation-Id
```

## Token contract

Example payment token payload:

```json
{
  "iss": "https://idp.bank.example.com",
  "sub": "cust-839201",
  "aud": ["payments-api", "bank-api"],
  "client_id": "mobile-banking-ios",
  "scope": ["payments:write", "payments:transfer", "accounts:read"],
  "tenant_id": "retail-eu",
  "cost_center": "cc-4410",
  "exp": 1790000900,
  "nbf": 1790000000,
  "iat": 1790000000
}
```

Protected header: `{"alg":"ES256","kid":"ec-es256-2026-01","typ":"JWT"}` (or PS256/ML-DSA-65 depending on channel policy).

Upstream contract after Gorp:

```text
X-Gorp-Authenticated: true
X-Gorp-Subject: cust-839201
X-Gorp-Issuer: https://idp.bank.example.com
X-Gorp-Client-Id: mobile-banking-ios
X-Gorp-Audience: payments-api bank-api
X-Gorp-Scope: payments:write payments:transfer accounts:read
X-Gorp-Token-Expiry: 2026-12-19T08:00:00Z
X-Gorp-Tenant: retail-eu
X-Gorp-Cost-Center: cc-4410
X-Request-Id: <reused or generated>
X-Correlation-Id: <if client sent and allowlisted on that route>
Idempotency-Key: <payments route only; if client sent>
```

No `Authorization` header is forwarded. `X-Gorp-Tenant` and `X-Gorp-Cost-Center` are omitted automatically if the token lacks the corresponding claim, so upstreams that require them must reject requests where they are missing.

## Verification walkthrough

With the lab stack (`make lab-up`) or an equivalent test issuer, keep claims consistent with this recipe when generating tokens (`--aud`, `--scope`, `--tenant-id`, `--sub`):

```sh
# Accounts read succeeds (200) and forwards only allowed headers
TOKEN=$(cd gorp-lab && go run ./token-gen --alg ES256 --sub cust-839201 \
  --aud accounts-api --scope "accounts:read" --tenant-id retail-eu)
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Correlation-Id: corr-100" -H "X-Drop-Me: nope" \
  http://127.0.0.1:8080/echo | jq '.headers'
# Expect X-Gorp-Tenant, X-Correlation-Id; no Authorization, no X-Drop-Me, no Idempotency-Key

# Missing payment scope -> 403 insufficient_scope
PAY_READ=$(cd gorp-lab && go run ./token-gen --alg ES256 \
  --aud payments-api --scope "payments:write" --tenant-id retail-eu)
curl -s -o /tmp/out -w '%{http_code}\n' -H "Authorization: Bearer $PAY_READ" \
  http://127.0.0.1:8080/api/payments
cat /tmp/out   # {"error":"forbidden","reason":"insufficient_scope"}

# Full payment scopes -> passes auth; Idempotency-Key allowed on this route only
PAY_FULL=$(cd gorp-lab && go run ./token-gen --alg ML-DSA-65 \
  --aud payments-api --scope "payments:write payments:transfer" --tenant-id retail-eu)
curl -s -H "Authorization: Bearer $PAY_FULL" \
  -H "Content-Type: application/json" -H "Idempotency-Key: pay-123" \
  http://127.0.0.1:8080/echo | jq '.headers | {"X-Gorp-Scope", "Idempotency-Key"}'

# Spoofed identity is overwritten
curl -s -H "Authorization: Bearer $PAY_FULL" -H "X-Gorp-Subject: attacker" \
  http://127.0.0.1:8080/echo | jq '.headers["X-Gorp-Subject"]'   # real subject

# Response headers include hygiene values
curl -sI -H "Authorization: Bearer $PAY_FULL" http://127.0.0.1:8080/whoami \
  | grep -iE 'x-content-type-options|x-frame-options|referrer-policy|server|x-powered-by'
```

The lab's local issuer is `http://localhost:9001` and lab routes have different policies; for this recipe's exact routes either run this example as a separate config against an upstream/issuer you control, or use the lab to verify the mechanisms (scopes, allowlists, extra claims, response headers).

## Failure and incident runbook

- **Payments upstream down:** `502 bad_gateway` from Gorp (retries=0); `gorp_upstream_errors_total{route="/api/payments"}` rises. Do not increase retries for non-idempotent writes; fail fast and let the client retry with the same `Idempotency-Key`.
- **Accounts upstream down:** GET retries attempt the other upstream; passive health marks the failing one down for 10s (`upstream_cooldown`). If both fail, clients see 502/504.
- **Overload:** `gorp_requests_rejected_total{route="/api/payments",reason="overloaded"}` rising means 250 in-flight requests are already inside the payment path. Check upstream latency first; raising `max_in_flight` without upstream capacity converts 503s into long 504s.
- **Suspicious tokens:** `gorp_auth_failures_total` by reason shows `bad_signature`, `expired`, `wrong_audience`, `insufficient_scope`. Use `issuer`/`alg` labels to identify which IdP/key is involved.
- **Key rotation:** the IdP publishes the new key alongside the old one; `refresh_interval: 3m` and unknown-kid refresh pick it up; `/admin/jwks` confirms `key_count`/`kids`. Wait token lifetime + 30s skew before removing the old key.
- **Emergency scope change:** scopes are enforced per route; to revoke a permission immediately, change IdP issuance and/or tighten the route's `required_scopes` and hot reload (the config watcher applies it without restarting pods).

## Alerts

- 5xx ratio by route (`/api/payments` should be near zero outside upstream incidents)
- p95/p99 latency for `/api/payments` and `/api/accounts`
- `rate(gorp_requests_rejected_total{route="/api/payments"}[5m]) > 0`
- `rate(gorp_auth_failures_total{reason=~"bad_signature|expired|wrong_audience"}[5m])` anomalies
- JWKS age/error metrics and config reload errors

## Variations

- **Separate payment issuer:** some banks run payments through a dedicated IdP/Hsm-backed issuer. Add a second `issuers[]` entry and set `/api/payments.allowed_issuers` to that issuer; keep `/api/accounts` on the customer IdP.
- **mTLS to core banking:** terminate TLS/mTLS at a service mesh sidecar on the upstream; Gorp talks HTTP to the mesh-injected local endpoint (Gorp v0.1 has no custom client-certificate fields).
- **PQC migration for payments:** follow [Post-quantum migration](pqc-migration.md), keeping ML-DSA-65 in both global and issuer algorithm lists during the transition.
