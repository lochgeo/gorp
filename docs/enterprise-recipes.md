# Enterprise recipes

The recipes in this section are complete, opinionated starting points for common enterprise deployments. Each page explains the requirement, the design decisions, the token/header contracts, a validated example configuration, verification steps, and operational guidance.

All example YAML files in the [Example configurations](examples.md) library pass `gorp --check-config`. Replace placeholder issuer URLs, upstream hostnames, and scopes with your own values before deploying.

## Recipe index

| Recipe | Use when | Key Gorp features exercised |
|---|---|---|
| [Banking: tiered access](recipes/banking-tiered-access.md) | One IdP protects read-only accounts APIs alongside high-value payment writes | Scopes, audiences, route-level header allowlists, extra claims, bounded retries for GET only, per-route concurrency, response hygiene |
| [Multi-issuer workforce + partners](recipes/multi-issuer-workforce-and-partners.md) | Employees authenticate via a corporate IdP while partners/customers use a separate IdP with different algorithms and JWKS | Multiple issuers, per-issuer algorithms/audiences, route `allowed_issuers`/`allowed_audiences`, independent refresh cadence |
| [Post-quantum migration](recipes/pqc-migration.md) | Moving from RSA/ECDSA tokens to ML-DSA without a flag day | ML-DSA-44/65/87, overlapping keys and algorithms, token size limits, rotation cadence, capacity planning, rollback |
| [Strict PCI-style headers](recipes/strict-pci-headers.md) | Regulated environment requires minimal header surface, custom identity namespace, no token leakage, no access logs | Global + route allowlists (including empty), custom `X-Bank-*` identity headers, extra claim mapping, response strip/set, disable request logging |
| [High-volume tuning](recipes/high-volume-tuning.md) | Read-heavy API needs predictable latency above ~1,000 RPS inside tight CPU budgets | Multiple upstreams, round-robin, passive health, retries for GET, pools, timeouts, max-in-flight, capacity math, Prometheus alerts |
| [Multi-tenant SaaS](recipes/multi-tenant-saas.md) | B2B SaaS uses one issuer and embeds tenant/role/region claims into tokens | Extra claim → header mapping, audience/scope policies, slow-route isolation (`max_in_flight`, timeouts), upstream tenant enforcement contract |

## Cross-cutting conventions

These assumptions appear in every recipe and are worth agreeing on with your platform/security teams before rollout:

1. **TLS terminates before Gorp.** Put Gorp behind an ingress, load balancer, or service mesh; Gorp serves plain HTTP inside the trusted network. Upstreams must not be directly reachable from clients.
2. **Upstreams trust identity headers only from Gorp.** The network boundary (NetworkPolicy/security groups/private subnets) is part of the auth model. Upstreams must not accept client-supplied `X-Gorp-*` (or custom identity headers) from any other path.
3. **Issuer strings are exact and owned by the IdP.** `issuer` in Gorp must byte-match the token `iss`. Audience (`aud`) identifies the API; scope (`scope`) carries permissions.
4. **Gorp is stateless and replicable.** Two or more replicas behind a Service/LB need no sticky sessions. JWKS and config are held in memory per pod; all pods fetch the same issuer endpoints.
5. **Observability is low-cardinality.** Prometheus labels are route patterns, issuers, algorithms, status codes, and reasons — never user IDs, tenant IDs, or raw paths. Do tenant/user analytics at the upstream or IdP.
6. **The example files are templates, not production manifests.** Validate them, review allowlists/scopes with application owners, and test with your real token shapes before rollout.

## How to adapt a recipe

1. Copy the example YAML (and its allowlist file if referenced) from the [Example configurations](examples.md) library to your config repository.
2. Replace:
   - `issuers[].issuer` / `jwks_url` with your IdP issuer and JWKS URL
   - `audiences` and `algorithms` with what your IdP actually issues
   - upstream hostnames/ports with your services
   - scopes with your scope taxonomy
3. Run `gorp --config <file> --check-config`.
4. Start one non-production replica, check `/health/ready` and `/admin/jwks`.
5. Exercise at least: valid token, missing token, expired token, wrong audience, missing scope, spoofed identity header, disallowed client header, allowed client header, and an upstream outage.
6. Load test with the [`gorp-lab`](https://github.com/lochgeo/gorp-lab) loadgen or an in-cluster generator, then tune limits/timeouts using [Performance and sizing](performance.md).

## Shared verification matrix

Every recipe should pass these checks (adjust scopes/audiences per recipe). The commands assume the lab-style echo upstream is reachable and a `TOKEN` variable from your issuer or `gorp-lab/token-gen`.

```sh
# Readiness and active policy
curl -s http://127.0.0.1:8080/health/ready
curl -s http://127.0.0.1:9091/admin/status | jq '.generation, .routes'
curl -s http://127.0.0.1:9091/admin/jwks | jq

# Valid request
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8080/whoami                                       # 200

# Auth failures
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/whoami # 401 missing_token
curl -s -H "Authorization: Bearer $EXPIRED" http://127.0.0.1:8080/whoami | jq .reason   # expired

# Spoof attempt must not reach upstream as-is
curl -s -H "Authorization: Bearer $TOKEN" -H 'X-Gorp-Subject: attacker' \
  http://127.0.0.1:8080/echo | jq '.headers["X-Gorp-Subject"]'         # ["<real subject>"]

# Authorization header must not be forwarded
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/echo \
  | jq '.headers.Authorization'                                       # null
```

The [Troubleshooting](troubleshooting.md) page maps every `401`/`403` reason to causes and fixes.
