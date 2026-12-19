# Recipe: Multi-issuer workforce and partners

## Scenario

An enterprise runs a corporate workforce IdP (Okta/Entra-style, RSA `PS256`/`RS256`) for employees and a separate partner IdP (`ES256` and `ML-DSA-65`) for external partners. Requirements:

- Internal employees can call `/internal` and `/admin`; partners can only call `/partner`.
- Workforce and partner tokens use different audiences, algorithms, and JWKS endpoints with different refresh needs.
- A valid token from one issuer must not be usable on the other issuer's routes.
- Key rotation, IdP outage, or algorithm changes on one issuer must not affect the other.
- Operations wants per-issuer visibility into JWKS health and auth failures.

Reference configuration: [`examples/multi-issuer.yaml`](../examples/multi-issuer.yaml).

## Design

```yaml
token:
  algorithms: [PS256, RS256, ES256, ML-DSA-65]   # union of all issuers' algorithms

issuers:
  - issuer: "https://login.workforce.example.com"
    jwks_url: "https://login.workforce.example.com/.well-known/jwks.json"
    audiences: [internal-api, admin-api]
    algorithms: [PS256, RS256]
    refresh_interval: 5m
    refresh_timeout: 3s

  - issuer: "https://idp.partner.example.net"
    jwks_url: "https://idp.partner.example.net/.well-known/jwks.json"
    audiences: [partner-api]
    algorithms: [ES256, ML-DSA-65]
    refresh_interval: 2m
    refresh_timeout: 5s
```

Key design points:

| Decision | Why |
|---|---|
| Global `token.algorithms` is the union; each issuer lists only its own algorithms | The verifier accepts an algorithm only in the intersection. Workforce tokens can never use `ES256` even though it is globally enabled for partners. |
| Route `allowed_issuers` explicitly pins each route | `/internal` and `/admin` accept only `https://login.workforce.example.com`; `/partner` accepts only `https://idp.partner.example.net`. A valid workforce token sent to `/partner` returns `403 issuer_not_allowed`. |
| Route `allowed_audiences` narrows by API | Workforce tokens for `internal-api` are rejected on `/admin` (which requires `admin-api`), even though the issuer accepts both audiences. |
| `admin` route has `max_in_flight: 50` and `retries: 0` | Administrative actions are sensitive and low-volume; protect the upstream from bursts. |
| Partner issuer refreshes every 2m | External partner rotates keys more often; faster cache refresh and unknown-`kid` refresh handle it without restarts. |
| Per-route `header_allowlist` | Internal read routes get minimal browser headers; partner submit routes get `Content-Type`; nothing passes by default. |
| Extra claim `org_id` → `X-Gorp-Workforce-Org` | Workforce tokens can carry an `org_id` used by internal upstreams. Partner tokens lack it, so the header is simply omitted; upstreams must not require it on partner routes. |

### Important distinction: issuer-level vs route-level algorithm policy

Algorithm policy lives on the **issuer**, not the route. If two business units share the same issuer string but need different algorithms, they need separate issuer values/realms (different `iss` strings and JWKS URLs) or separate Gorp deployments/configs; you cannot register the same issuer string twice with different algorithm lists. Within one issuer, use audiences/scopes and route `allowed_issuers`/`allowed_audiences` to separate APIs.

## Token contracts

### Workforce token (internal)

```json
{
  "iss": "https://login.workforce.example.com",
  "sub": "emp-10293",
  "aud": ["admin-api", "internal-api"],
  "client_id": "ops-portal",
  "scope": ["internal:read", "admin:manage"],
  "org_id": "org-core-banking",
  "exp": 1790000900,
  "nbf": 1790000000,
  "iat": 1790000000
}
```

Header: `{"alg":"PS256","kid":"workforce-rsa-2026-01","typ":"JWT"}` (or RS256).

Upstream on `/internal` receives `X-Gorp-Issuer: https://login.workforce.example.com`, `X-Gorp-Workforce-Org: org-core-banking`, scope `internal:read admin:manage` (all token scopes are forwarded; upstream checks what it needs).

### Partner token

```json
{
  "iss": "https://idp.partner.example.net",
  "sub": "partner-acme-ops",
  "aud": "partner-api",
  "client_id": "acme-integration",
  "scope": ["partner:submit"],
  "exp": 1790000600,
  "nbf": 1789999900,
  "iat": 1789999900
}
```

Header: `{"alg":"ML-DSA-65","kid":"partner-mldsa65-2026-01","typ":"JWT"}`.

Partner upstream receives no `X-Gorp-Workforce-Org` header (claim absent). If a partner route requires an org-like tenant identifier, add a claim mapping both IdPs emit (e.g. `tenant_id` → `X-Gorp-Tenant`) and require it in upstream validation.

## Verification matrix

Using real IdP tokens or a local test issuer that mints the `iss` values above:

| Request | Expected |
|---|---|
| Workforce token (`internal:read`, aud `internal-api`) → `GET /internal/...` | 200, upstream sees workforce issuer + org header |
| Workforce token with `admin:manage`, aud `admin-api` → `GET /admin/...` | 200 (subject to upstream auth; max 50 in flight) |
| Workforce token without `admin:manage` → `GET /admin/...` | 403 `insufficient_scope` |
| Workforce token with aud `internal-api` → `GET /admin/...` | 403 `audience_not_allowed` (passes issuer `audiences`, fails route audience) |
| Partner token → `GET /partner/...` with `partner:submit` | 200, partner issuer, no org header |
| Partner token → `GET /internal/...` | 403 `issuer_not_allowed` |
| Workforce token → `GET /partner/...` | 403 `issuer_not_allowed` |
| Partner token with `alg: PS256` signed by partner key | 401 `unsupported_alg` (PS256 not in partner issuer algorithms) |
| Token with unknown `iss` | 401 `unknown_issuer` |

Check per-issuer JWKS state:

```sh
curl -s http://127.0.0.1:9091/admin/jwks | jq '.issuers[] | {issuer, ready, key_count, kids, last_result, seconds_until_refresh}'
```

## Operations

### Per-issuer visibility

- `/admin/jwks` lists both issuers separately: key count, kids, last success/attempt/error, ETag presence, next refresh/seconds until refresh.
- `gorp_jwks_age_seconds{issuer=...}`, `gorp_jwks_refreshes_total{issuer,result}`, `gorp_jwks_cached_keys{issuer}`.
- `gorp_auth_failures_total{issuer,alg,reason}` separates workforce vs partner issues. Empty `issuer` means the token was malformed or had an unknown issuer.

### Key rotation per issuer

- Workforce: publish new RSA key, switch signing, wait token lifetime + skew, remove old key. `refresh_interval: 5m`; unknown-kid refresh handles first use quickly after the 10s cooldown.
- Partner: faster `refresh_interval: 2m`; ML-DSA keys/tokens can be larger (leave `max_size_bytes: 16384` headroom).

### IdP outage or compromise

- **Outage (JWKS fetch fails):** existing cached keys keep validating tokens; `/admin/jwks` shows `last_error` and `ready` remains true if previously loaded. If a pod starts during the outage, it stays unready (`jwks_unavailable`) until fetch succeeds; other pods keep serving.
- **Partner compromised:** remove `"https://idp.partner.example.net"` from `/partner.allowed_issuers` (or from `issuers[]`) and save the config. Hot reload swaps atomically and `/partner` starts returning 401/403 for partner tokens without a restart. (Invalidation is at route/issuer selection; already-issued tokens are otherwise valid until expiry.)
- **Onboarding a new IdP without downtime:** add the new issuer entry, add it to route `allowed_issuers`, reload; then switch clients/IdP to issue tokens; after the old issuer's token lifetime, remove the old issuer entry and references.

### Metrics and alerts

```promql
# Auth failures by issuer and reason
sum by (issuer, reason) (rate(gorp_auth_failures_total[5m]))

# JWKS freshness per issuer (alert if age > 2 * refresh_interval + 60s)
gorp_jwks_age_seconds

# JWKS refresh errors
sum by (issuer) (rate(gorp_jwks_refreshes_total{result="error"}[5m]))
```

Alert on JWKS age/errors per issuer, spikes in `wrong_audience`/`issuer_not_allowed` after client deployments, and config reload errors.

## Variations

- **Corporate IdP with multiple realms:** if issuers share a signing key but use different `iss` values, each `iss` string still needs its own `issuers[]` entry (with its own JWKS URL or the same URL).
- **Partners need stronger separation:** run a dedicated Gorp instance for partner traffic so CPU pressure from partner bursts cannot affect internal APIs; or use route-level `max_in_flight` caps at minimum.
- **Adding customer IdP:** third issuer entry with `ES256` only, route `/customer` with `allowed_issuers`/`allowed_audiences`; keep global algorithm list as the union.
