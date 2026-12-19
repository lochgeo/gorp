# Troubleshooting

Use this page as a diagnostic map. Most issues show up in one of four places: `--check-config` / `--check-config-deep` output, `/health/ready`, the JSON error `reason`, or `gorp_*` metrics/`/admin/status`.

## First five checks

```sh
# 1. Validate config before restarting anything
gorp --config /etc/gorp/gorp.yaml --check-config

# 2. Liveness / readiness
curl -s http://127.0.0.1:8080/health/live
curl -s http://127.0.0.1:8080/health/ready

# 3. Active generation and reload state
curl -s http://127.0.0.1:9091/admin/status | jq

# 4. Issuer JWKS state
curl -s http://127.0.0.1:9091/admin/jwks | jq

# 5. Metrics snapshot
curl -s http://127.0.0.1:9090/metrics | grep '^gorp_'
```

On Kubernetes, port-forward the admin port (`kubectl port-forward deploy/gorp 9091:9091`) and check pod logs (`kubectl logs deploy/gorp --tail=100`).

## Startup and `--check-config` errors

| Error message contains | Cause | Fix |
|---|---|---|
| `field ... not found` | Unknown YAML key or typo | Compare with [Configuration reference](configuration.md); unknown fields are rejected |
| `multiple YAML documents are not supported` | Config or allowlist file contains a second document after `---` | Merge the content into a single YAML document; trailing documents are rejected rather than ignored |
| `invalid duration` | Duration not in Go syntax (`30`, `3000ms` is valid, `30` is not) | Use `30s`, `500ms`, `5m` |
| `invalid log level ...` | `logging.level` or `GORP_LOG_LEVEL` not one of the supported names | Use `debug`, `info`, `warn`, or `error` |
| `... is not supported` | Algorithm not in supported set (or `none`/`HS*`/`RS1`/`PS512`) | Use one of the nine supported algorithms |
| `... which is not in token.algorithms` | Issuer allows an algorithm missing from global list | Add it to `token.algorithms` or remove from issuer |
| `... is not a configured issuer` | Route `allowed_issuers` value doesn't exactly match any `issuers[].issuer` | Copy the exact issuer string (scheme, port, path, trailing slash) |
| `required_scopes cannot be set when auth is false` | Public route has scopes | Remove scopes or set `auth: true` |
| `allowed_issuers/allowed_audiences cannot be set when auth is false` | Public route has issuer/audience restrictions | Same |
| `use either upstream or upstreams, not both` | Route has both fields | Keep one form |
| `routes[i].path: must not end with / unless it is the root path` | Route `/api/` configured | Use `/api` (matches `/api/...`) |
| `retries must be between 0 and 3` | Out-of-range retries | Use 0–3 |
| `... reserved for Gorp identity headers` | Allowlist contains `X-Gorp-*` | Only allowlist client headers, not Gorp identity headers |
| `... authorization or hop-by-hop header and cannot be allowlisted` | Allowlist contains `Authorization`, `Proxy-Authorization`, `Connection`, `TE`, etc. | Remove it; allowlists never pass those. To forward `Authorization`, use `forward_authorization: true` on the route |
| `headers.identity... must not be empty` / `is duplicated` / `is reserved` | Invalid custom identity header configuration | Give each identity header a unique, non-reserved valid name |
| `headers.identity.extra_claims ... invalid claim name` | Claim name empty or contains whitespace | Use a single JWT claim name (e.g. `tenant_id`) |
| `headers.response_headers.set ... hop-by-hop` | Trying to set `Connection`, `Transfer-Encoding`, etc. | Only set end-to-end response headers |
| `headers.response_headers.set[...] has an invalid header value` | Value contains control characters/newlines | Use a single-line value |
| `admin.listen must be host:port` | Admin listen missing port, e.g. `localhost` | Use `127.0.0.1:9091` |
| `admin.pprof_enabled requires admin.listen` | pprof enabled without a listener | Set `admin.listen` or disable pprof |
| `read allowlist ...` / `allowlist ... is empty` | Allowlist file missing, empty (0 bytes), or wrong path | Use config-relative path; write `[]` for an intentional empty allowlist |
| `deep config check failed: issuer ...` (from `--check-config-deep`) | Issuer JWKS unreachable/timed out, returned no keys, or has no usable key for its configured `algorithms` under `token.min_rsa_bits` (for example `weak_key`) | Check `jwks_url` reachability/DNS/TLS, issuer JWKS contents/kid, RSA key size vs `token.min_rsa_bits`, and `issuers[].algorithms`; plain `--check-config` does not contact issuers |
| `allowlist must be a YAML/JSON list or an object with allowed_headers` | Allowlist file has wrong top-level shape | Use list or `allowed_headers:` object |
| `listen ... address already in use` | Port conflict at startup | Change listener port or stop conflicting process |
| `admin.pprof_enabled` reload error | Tried to change pprof setting via reload | Restart the process (immutable) |

## Authentication failures (`401` / `403`)

Each response includes `reason`. Match it here, then check `gorp_auth_failures_total{reason=...}` for which issuer/alg is failing.

| `reason` | Typical causes | What to check |
|---|---|---|
| `missing_token` | No `Authorization` header, or a proxy stripped it before Gorp | `curl -v`; ensure LB/ingress forwards `Authorization` |
| `invalid_token` | Header not `Bearer <token>`, malformed JWT, wrong number of segments, missing `kid`, bad JSON/base64, unsupported `crit`, key type/curve mismatch, key `use` not `sig` | Inspect token header/payload (e.g. jwt.io locally, never paste production tokens into public sites); check JWKS key type/use |
| `token_too_large` | Token longer than `token.max_size_bytes` (ML-DSA tokens are several KB) | Raise `max_size_bytes` with headroom, e.g. 16384–32768 |
| `unknown_issuer` | Configured `issuer` differs from token `iss` (scheme, host, port, trailing slash), or token from unexpected IdP | Compare exact strings; inspect token `iss`; add issuer and include in route `allowed_issuers` if needed |
| `unsupported_alg` | Token `alg` not in the issuer list or global list (includes `none`, HMAC, `PS512`, etc.) | Add algorithm to both `token.algorithms` and `issuers[].algorithms`; confirm header `alg` |
| `unknown_kid` | Key rotation not picked up, wrong `kid`, JWKS URL stale, cooldown blocked refresh, another refresh already in flight, key rotated in/out too fast | Check `/admin/jwks` `kids` and `last_success`, curl `jwks_url`, wait for refresh or unknown-kid cooldown (10s), verify issuer publishes new key |
| `key_algorithm_mismatch` | JWKS key has `alg` different from token header `alg` (e.g. key says PS256, token says PS384) | Sign with the matching key/alg or fix the JWK `alg` |
| `weak_key` | RSA key smaller than `token.min_rsa_bits` (default 2048; minimum configurable 2048) | Rotate issuer key to at least the configured floor (default ≥ 2048), or explicitly lower `token.min_rsa_bits` to 2048 if a stricter floor was configured and the issuer cannot be upgraded |
| `bad_signature` | Tampered token, wrong key for `kid`, corrupted header/payload, issuer signing mismatch | Verify issuer uses the private key matching the published JWK for `kid`; check gateway/proxy didn't modify Authorization header |
| `expired` | `now > exp + clock_skew`; clock skew between issuer/Gorp/client | Check clocks (NTP); inspect `exp`; raise `token.clock_skew` modestly (e.g. 60s) if needed |
| `not_yet_valid` | `nbf` or `iat` more than `clock_skew` in the future | Check clock sync and token issuer time; adjust clock skew only if justified |
| `wrong_audience` | Token `aud` doesn't intersect issuer `audiences` | Add audience to issuer config (watch route `allowed_audiences`) or request token for correct audience |
| `invalid_claims` | Missing/blank `sub`, missing/invalid `exp`/`aud`, wrong JSON types (e.g. `exp` as string), control characters, object-valued extra claim, missing `iat` when `max_lifetime` is set | Inspect payload types; ensure `exp` is numeric, `aud` is string or string array, extra claims are scalars/arrays, and `iat` is present when required |
| `token_too_long_lived` | `exp - iat` exceeds `token.max_lifetime + token.clock_skew` | Align issuer token TTL with `token.max_lifetime` (e.g. cap <= 2x expected lifetime) or raise the cap; confirm the issuer sets accurate `iat` |
| `insufficient_scope` | Token authenticated but missing one of route `required_scopes` | Check `X-Gorp-Scope`/token `scope`; request scopes from IdP or adjust route list |
| `issuer_not_allowed` | Token from a configured issuer not permitted on this route's `allowed_issuers` | Check `routes[].allowed_issuers` and which IdP issued the token |
| `audience_not_allowed` | Token has an issuer-allowed audience but not one of route `allowed_audiences` | Align route/issuer/requested audience |

Notes:

- `401` responses include `WWW-Authenticate: Bearer error="invalid_token"`; `403` responses do not.
- All authenticated failures are visible in `gorp_auth_failures_total{issuer,alg,reason}`; an empty `issuer` label means failure happened before the issuer was known (e.g. missing/malformed token), and unsupported/missing algorithms are reported as `alg="unknown"`.

## JWKS and readiness problems

**`/health/ready` returns `503 {"status":"not_ready","reason":"jwks_unavailable"}`**

- One or more issuers failed their initial fetch. Check logs (`initial JWKS fetch failed`), then `curl -v <jwks_url>` from inside the pod/container.
- Verify DNS, egress firewall/NetworkPolicy, TLS trust (internal CA?), HTTP proxy env vars, and that the URL returns a JSON object with `keys` array of public JWKs.
- Common rejection reasons in logs: non-public/private key in JWKS, invalid JWK, duplicate `kid`, no keys with `kid`, response > 1 MiB, non-200 status, fetch timeout (`refresh_timeout`, default 5s).
- `/admin/jwks` shows `ready`, `last_error`, `last_attempt`, `last_success`.
- If an issuer has `max_key_age` configured and the last successful refresh is older than that cap, cached keys fail closed: requests return `401 unknown_kid` and readiness/admin status show not ready until a successful JWKS refresh restores service.
- Gorp retries in the background every ~15s; no restart is needed once the issuer is fixed. On Kubernetes, startupProbe must allow enough time or the pod restarts.

**Tokens get `unknown_kid` right after key rotation**

- Gorp caches JWKS by `kid`; new keys are discovered on the next scheduled refresh or on first use if the 10s unknown-kid cooldown has elapsed.
- Check `/admin/jwks` for the missing `kid` and `seconds_until_refresh`. Ensure the issuer's JWKS includes both old and new keys during overlap. Save a config change (or wait for refresh) to trigger a reload/refresh.
- If you had repeated unknown-kid traffic within the last 10s, wait for the cooldown; Gorp intentionally does not fetch per request. Unknown-kid lookups that arrive while another JWKS refresh is already in flight fail fast with `unknown_kid` instead of waiting; retry after that refresh completes.

**Keys not removed after rotation**

- Gorp only removes keys on a successful `200` JWKS refresh. `Cache-Control: max-age` can shorten `refresh_interval` but is capped at it (30s floor), so a long `refresh_interval` still delays removal; lower `refresh_interval` to bound revocation propagation even if the issuer advertises a huge max-age.
- Check `/admin/jwks` `next_refresh`/`seconds_until_refresh` (the actual jittered deadline, or retry deadline after a failure) and the issuer's `Cache-Control`. For faster propagation, reduce `refresh_interval`/max-age or reload with a tightened `algorithms` list as an emergency measure.

**`localhost` issues on Windows or containers**

- `localhost` can resolve to `::1` while a service listens only on `127.0.0.1`. The lab config uses explicit `127.0.0.1` for network URLs while keeping issuer string `http://localhost:9001`. Do the same if you see intermittent connection refusals.

## Header problems

| Symptom | Likely cause | Fix |
|---|---|---|
| Upstream missing `Content-Type`, `Accept`, `User-Agent`, custom header | Header allowlist is active and omits it | Add to `headers.allowlist_file` or route `header_allowlist`; remember route list replaces global |
| Upstream receives no client headers at all | Route `header_allowlist: []` or global allowlist empty | Add needed headers to list |
| Identity headers missing | Route has `auth: false` (no identity injected), or custom name configured and upstream looks for `X-Gorp-*` | Check route `auth` and `headers.identity` names; update upstream/tests |
| Custom identity header missing | Identity header name configured custom, or token client_id empty (`X-Gorp-Client-Id` omitted), audience/scope empty | Check configured names and token claims; client_id falls back to `azp` |
| Extra claim header missing | Claim missing/null/empty in token, or extra claim header not configured | Ensure token contains claim (lab: `--tenant-id acme`) and `headers.identity.extra_claims` maps it |
| Client-spoofed `X-Gorp-*` appears upstream | Should not happen: all `X-Gorp-*` and configured identity headers are stripped before injection | Check actual upstream request with an echo endpoint; ensure request isn't bypassing Gorp |
| Upstream expects the raw `Authorization` header | Default behavior strips `Authorization`; allowlists cannot include it | Set `forward_authorization: true` on that route; `Proxy-Authorization` is still stripped and the header is forwarded unchanged |
| Request ID missing on upstream/response | `server.request_id_header: ""` or request went to health/metrics/admin handler | Set header name; note request IDs are only applied to proxy handler responses |
| Response header strip/set not visible on `/health/ready` | Response hygiene applies only to proxy handler responses | Expected; configure security headers at ingress for health/admin or accept their bare responses |
| `WWW-Authenticate`/`X-Content-Type-Options` missing on a 401 from a test | It is present for 401 auth failures (`WWW-Authenticate` only on 401; static headers on proxy handler responses) | Verify you're hitting a proxy route, not a load balancer error |

Debug upstream headers with the lab:

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Request-Id: req-1" \
  -H "X-Drop-Me: nope" \
  http://127.0.0.1:8080/echo | jq .headers
```

## Reload problems

| Symptom | Cause | Fix |
|---|---|---|
| `/admin/status` generation didn't change | File hash unchanged, watcher hasn't polled yet (~2s), or reload rejected | Wait ~2s; inspect `last_reload_error` and logs (`config reload failed`, immutable listeners error) |
| `last_reload_error`: listener/pprof message | Tried to change `server.listen`, `metrics.listen`, `admin.listen`, or `admin.pprof_enabled` | Restore original values and restart the process to change listeners |
| `last_reload_error`: initial JWKS fetch failed | New config adds/changes an issuer whose JWKS is unreachable at reload time | Fix issuer reachability/URL; old config stays active until reload succeeds |
| ConfigMap changed but pods didn't pick it up | Kubelet projected volume update delay (tens of seconds), or Gorp rejected config | Check `/admin/status`; use `kubectl rollout restart` for immediate rollout; inspect error |
| Allowlist change not applied | Watcher only reloads when config or active allowlist file content hash changes; if reload failed, old allowlist stays active | Check `last_reload_error` and config path resolution (relative to config directory) |
| Old routes still active after bad edit | Reload validation failed; previous state intentionally stays active | Fix config, save again (or SIGHUP on Unix) |

On Unix, trigger manually with `kill -HUP <pid>` and watch logs. On Windows, save the file and wait for the watcher interval. A reload failure does not require a restart unless you changed immutable fields. A failed `SIGHUP` reload is not retried by the watcher for unchanged file contents; fix and save the file or send another `SIGHUP`.

## Overload, timeouts, and 5xx

| Symptom | Status / metric | Causes | Actions |
|---|---|---|---|
| Fast `503 {"reason":"overloaded"}` with `Retry-After: 1` | `gorp_requests_rejected_total{reason="overloaded"}` rising | `server.max_in_flight` or route `max_in_flight` reached (CPU saturation, slow upstreams, traffic spike) | Reduce concurrency caps to protect latency, add replicas/CPU, or fix slow upstreams; check `gorp_inflight_*` and CPU throttling |
| `413 payload_too_large` | `gorp_requests_rejected_total{reason="body_too_large"}` | Request body exceeds `server.max_request_body_bytes` or chunked overflow | Raise limit for the route use case or reduce upload size; check early Content-Length vs chunked behavior |
| `414 uri_too_long` | `gorp_requests_rejected_total{reason="uri_too_long"}` | URL+query exceeds `server.max_url_length` | Raise limit or reduce query length |
| `504 gateway_timeout` | `gorp_upstream_errors_total` rising, p95/p99 upstream latency high | Upstream slow, `upstream_timeout` or `request_timeout` too short, retry budget/timing mismatch, CPU throttling | Inspect upstream latency; raise timeouts within client budget; reduce retries for slow backends; check CPU throttling and node load |
| `502 bad_gateway` | `gorp_upstream_errors_total` rising | Upstream connection refused/reset/DNS failure, all upstreams down, wrong port/URL | Check logs `upstream proxy error`; verify upstream DNS/Service/port from pod; check `/admin/status` route upstreams |
| High latency only under concurrency, low errors | p95/p99 rising with `gorp_inflight_requests` near limit | CPU quota throttling (Kubernetes), upstream saturation, or too many retries | Compare container CPU usage/throttling; raise CPU limit or replicas; lower retries/concurrency; load test from separate node |
| Many 401 spikes | `gorp_auth_failures_total` reason label | Client misconfiguration, IdP/audience/issuer issue, key rotation, clock skew | Use reason table above; inspect top reasons in PromQL |
| Fast `429 {"reason":"rate_limited"}` with `Retry-After: 1` | `gorp_requests_rejected_total{reason="rate_limited"}` rising | Per-IP limiter (`server.rate_limit_per_second`/`burst`) reached; behind an ingress all clients may share one peer IP | Raise limiter/burst, put per-client limits at ingress, or disable with `rate_limit_per_second: 0`; verify traffic pattern by client IP |

Remember: a `503 overloaded` means Gorp refused the request before auth and upstream; a `502`/`504` means it tried upstream and failed; `401`/`403` mean authentication/authorization policy enforced. Each maps to distinct metrics.

## Kubernetes-specific checks

- Pod `Ready=0` after rollout: check startupProbe budget vs JWKS fetch time; logs for `initial JWKS fetch failed`; egress/NetworkPolicy to `jwks_url`.
- Pod restarts during JWKS outage: liveness is probably pointed at `/health/ready`; change liveness to `/health/live`.
- Termination causes client errors: verify `preStop` works in your image (`/bin/sh` must exist), `terminationGracePeriodSeconds` covers `preStop + drain_delay + shutdown_timeout`, and readiness probe period is short enough.
- CPU throttling at 400m: check `container_cpu_cfs_throttled_seconds_total` and p99 latency; raise limits or replicas (see [Performance and sizing](performance.md)).
- Admin port unreachable: `admin.listen` is loopback inside the pod; use `kubectl port-forward deploy/gorp 9091:9091`; it is not exposed via the Service.

## Debugging with the local lab

```sh
make lab-up
make e2e                              # 50-case end-to-end matrix
echo $?                               # 0 = all passed

# Inspect state
curl -s http://127.0.0.1:9091/admin/status | jq
curl -s http://127.0.0.1:9091/admin/jwks | jq
curl -s http://127.0.0.1:9090/metrics | grep '^gorp_'

# Generate a fresh valid token with custom claims
TOKEN=$(cd gorp-lab && go run ./token-gen --alg ES256 --sub alice --tenant-id acme)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/whoami | jq

# Test each negative path
for flag in --invalid-signature --expired --not-yet-valid --wrong-audience --wrong-issuer; do
  BAD=$(cd gorp-lab && go run ./token-gen --alg PS256 $flag)
  printf '%-20s ' "$flag"
  curl -s -o /tmp/resp -w '%{http_code} ' -H "Authorization: Bearer $BAD" http://127.0.0.1:8080/whoami
  cat /tmp/resp
done

make lab-down
```

Logs for lab services are in `.run/<service>.log` in the workspace root.
