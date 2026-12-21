# Gorp Documentation

Gorp is a single-binary HTTP reverse proxy that verifies compact JWS access tokens before forwarding a request upstream. It is designed to sit inside a trusted network boundary behind a TLS-terminating ingress or service mesh, keep token verification local (no per-request introspection calls), and stay predictable under tight CPU limits.

This documentation describes the configuration and behavior of the Gorp code in this repository (`v0.1`). Every YAML field shown here is validated by `gorp --config <file> --check-config`; unknown fields are rejected.

## Start here

- **New to Gorp?** Read [Getting started](getting-started.md), then [Architecture](architecture.md).
- **Configuring a deployment?** Keep [Configuration reference](configuration.md) open next to [Authentication](authentication.md), [Headers](headers.md), and [Routing and resilience](routing-and-resilience.md).
- **Running it in production?** Read [Operations](operations.md), [Kubernetes](kubernetes.md), and [Performance and sizing](performance.md).
- **Looking for a concrete design?** Browse the [Enterprise recipes](enterprise-recipes.md), the [example configurations](examples.md), and the ready-to-validate files in [`examples/`](examples/minimal.yaml).
- **Something is failing?** Start with [Troubleshooting](troubleshooting.md).

## Documentation map

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Mental model, first configuration, running the binary, first authenticated request, common first-run mistakes |
| [Architecture](architecture.md) | Components, request lifecycle, immutable state, auth pipeline, JWKS cache, transport, concurrency model |
| [Configuration reference](configuration.md) | Every YAML field, defaults, validation rules, environment overrides, reload rules, complete annotated configs |
| [Authentication](authentication.md) | Compact JWS verification, supported algorithms, claims rules, JWKS refresh and key rotation, failure matrix, issuer testing |
| [Headers](headers.md) | Inbound header handling, global and per-route allowlists, identity headers, extra claim mapping, request IDs, response header hygiene |
| [Routing and resilience](routing-and-resilience.md) | Prefix routing, multiple upstreams, round-robin, passive health, retries, timeouts, connection pools, request limits, overload protection |
| [Operations](operations.md) | Process lifecycle, hot reload, graceful drain, health/admin endpoints, metrics reference, logging, security operations |
| [Kubernetes](kubernetes.md) | Reference manifests, probes, termination flow, ConfigMap reloads, scaling, network policy, zero-downtime checklist |
| [Performance and sizing](performance.md) | Measured CPU/latency data, capacity planning, Kubernetes sizing math, tuning guidance, benchmark methodology and regression tracking |
| [What's coming in v0.2](roadmap.md) | Planned v0.2.x direction: allocation/memory-first performance work, HTTP/2/h2c ingress, opt-in verified-token cache, and explicit header-forwarding intent (breaking) |
| [Comparing with other proxies](comparison.md) | Gorp vs Envoy, NGINX, Traefik, Kong, APISIX, oauth2-proxy, and Pomerium: auth models, operational surface, published benchmarks and how (not) to compare them, and a choosing guide |
| [Verified-token cache evaluation](verified-token-cache-evaluation.md) | Profile evidence, hit-rate/memory model, security trade-offs, and the v0.1 no-go decision for caching verification results |
| [Troubleshooting](troubleshooting.md) | Failure reasons, status codes, startup errors, JWKS issues, reload problems, performance diagnosis |
| [Enterprise recipes](enterprise-recipes.md) | Index and selection guide for the recipe library |
| [Banking: tiered access](recipes/banking-tiered-access.md) | Separation of read/write payment routes, scopes, strict headers, idempotency keys, auditability |
| [Multi-issuer workforce + partners](recipes/multi-issuer-workforce-and-partners.md) | Workforce IdP and partner IdP side by side, route-level issuer/audience restrictions, rotation |
| [Post-quantum migration](recipes/pqc-migration.md) | Phased move from RSA/ECDSA to ML-DSA, overlap windows, capacity tradeoffs, rollback |
| [Strict PCI-style headers](recipes/strict-pci-headers.md) | Minimal allowlists, custom identity headers, response hygiene, spoof-proofing, verification commands |
| [High-volume tuning](recipes/high-volume-tuning.md) | Upstream balancing, pooling, timeouts, concurrency caps, sizing above 1,000 RPS |
| [Multi-tenant SaaS](recipes/multi-tenant-saas.md) | Tenant claims to headers, per-prefix policies, upstream isolation, pitfalls to avoid |

## Reading paths

**"I need to get a gateway in front of our API this sprint."**
1. [Getting started](getting-started.md)
2. [Configuration reference](configuration.md) sections *Server* and *Routes*
3. [Authentication](authentication.md) sections *Issuers* and *Claims*
4. [Operations](operations.md) sections *Health* and *Metrics*
5. [Kubernetes](kubernetes.md) if you deploy in-cluster

**"Our security team wants least-privilege headers and no token leakage."**
1. [Headers](headers.md) — start with *Default behavior* and *Spoofing and sanitization*
2. [Strict PCI-style headers recipe](recipes/strict-pci-headers.md)
3. [Troubleshooting](troubleshooting.md) if upstream stops receiving a header it needs

**"We are migrating to post-quantum signatures."**
1. [Authentication](authentication.md) — algorithms and JWKS rotation
2. [Post-quantum migration recipe](recipes/pqc-migration.md)
3. [Performance and sizing](performance.md) for the CPU cost per algorithm

**"We are getting 503s or high p99 latency."**
1. [Routing and resilience](routing-and-resilience.md)
2. [Performance and sizing](performance.md)
3. [Troubleshooting](troubleshooting.md) — sections *Overload* and *Upstream errors*

## Scope and non-goals

Gorp deliberately stays small and keeps the request path predictable:

- **Included:** compact JWS verification, JWKS caching/refresh, an opt-in verified-token cache (default off), opt-in HTTP/2 prior-knowledge (h2c) ingress on the proxy listener, claims/scope/issuer/audience policies, header allowlists and identity injection, response header hygiene, route `preserve_host`, multi-upstream round-robin with passive health and an all-down half-open probe gate, bounded retries for bodyless idempotent requests, request limits (header size, URL length, body size), read/write/upstream/request timeouts, overload protection (global and per-route max in-flight), per-client-IP token-bucket rate limiting (`server.rate_limit_per_second` / `burst`), pooled route transports shared across hot reloads for unchanged routes, hot reload, graceful drain, Prometheus metrics, admin endpoints, sampled access logs.
- **Not included:** TLS termination (terminate at ingress/mesh), token introspection, JWE/encrypted tokens, response caching, WAF/DLP body inspection, weighted or least-connections load balancing, active upstream health checks, clustered/distributed rate limiting (the per-IP limiter is local to each process), clustering/distributed state, or custom CA/mTLS settings for upstreams.
- Gorp never handles private signing keys and does not forward the client's `Authorization` header upstream by default; a route can opt in with `forward_authorization: true` when its upstream requires the original token (see [Headers](headers.md#forwarding-authorization)).

### Protocol scope

- **Listeners:** cleartext HTTP/1.1 everywhere, plus opt-in HTTP/2 prior knowledge (h2c) on the proxy listener (`server.http2_enabled`, default off); the metrics and admin listeners stay HTTP/1.1. Gorp does not terminate TLS (including HTTP/2 over TLS); terminate TLS/ALPN at the ingress, load balancer, or service mesh.
- **WebSocket upgrades:** HTTP/1.1 `Upgrade` handshakes are tunneled to upstreams through `httputil.ReverseProxy` (covered by a 101 Switching Protocols echo test through the real proxy handler). Passthrough relies on pass-through header mode (the default when no header allowlist is configured); a configured header allowlist strips the hop-by-hop `Connection`/`Upgrade` headers (they cannot be allowlisted), so WebSocket upgrades are not supported with a header allowlist. WebSocket is an HTTP/1.1 upgrade only and is not available over HTTP/2.
- **HTTP/2 and gRPC:** HTTP/2 prior knowledge (h2c) ingress is opt-in on the proxy listener. gRPC-specific handling (end-to-end HTTP/2 streaming/trailer semantics) is not supported or tested yet.
- **W3C Trace Context:** `traceparent` and `tracestate` are forwarded like ordinary client headers in pass-through header mode. In allowlist mode they are stripped unless explicitly listed in `headers.allowlist` or a route `header_allowlist`; add both headers to the allowlist if upstreams need them.

## Conventions used in these docs

- YAML snippets show field names exactly as accepted by the strict configuration parser.
- Placeholder hosts use `.example.com`, `.internal`, or `localhost`. Replace them with values valid in your environment; `--check-config` only validates syntax and consistency, not DNS or reachability. Use `--check-config-deep` to also fetch issuer JWKS documents, validate usable keys against the configured policy, and build the runtime state (without binding listeners).
- All configuration, including `headers.allowlist`, lives in the single main YAML file; there are no include files.
- Durations use Go duration syntax: `250ms`, `30s`, `5m`, `1h30m`.
- Example tokens and curl commands assume bash-style shell variables such as `$TOKEN`.
- The companion repository [`lochgeo/gorp-lab`](https://github.com/lochgeo/gorp-lab) (not part of this repository) provides a local JWKS server, resource echo server, token generator, load generator, and one-command e2e/benchmark workflow for trying the examples hands-on:

  ```sh
  git clone https://github.com/lochgeo/gorp.git
  git clone https://github.com/lochgeo/gorp-lab.git
  cd gorp-lab
  make lab-up
  make e2e
  make benchmark
  make lab-down
  ```
