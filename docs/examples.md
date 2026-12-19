# Example configurations

Every configuration on this page has been validated with `gorp --check-config`. Copy a config into your repository, replace placeholder issuers/upstreams/scopes with your environment values, and re-run:

```sh
gorp --config your-config.yaml --check-config
```

These files accompany the [Enterprise recipes](enterprise-recipes.md) and [Configuration reference](configuration.md).

| Example | Files | What it demonstrates |
|---|---|---|
| Minimal | [`examples/minimal.yaml`](examples/minimal.yaml) | Public `/health`, protected `/`, one issuer, response header hygiene, admin listener |
| Banking tiered access | [`examples/banking-tiered.yaml`](examples/banking-tiered.yaml), [`examples/banking-tiered.allowlist.yaml`](examples/banking-tiered.allowlist.yaml) | Accounts vs payments routes, scopes and audiences, route-level allowlists, extra claims, GET retries vs no write retries, pools, concurrency caps |
| Multi-issuer workforce + partners | [`examples/multi-issuer.yaml`](examples/multi-issuer.yaml) | Two issuers with distinct algorithms/JWKS/refresh cadence, route `allowed_issuers` and `allowed_audiences`, admin isolation |
| Post-quantum migration | [`examples/pqc-migration.yaml`](examples/pqc-migration.yaml) | Classical + ML-DSA overlap, `max_size_bytes: 24576`, pilot/classic routes, per-issuer refresh settings |
| Strict PCI-style headers | [`examples/strict-pci.yaml`](examples/strict-pci.yaml), [`examples/strict-pci.allowlist.yaml`](examples/strict-pci.allowlist.yaml) | Global vs route allowlists, empty-header routes, custom `X-Bank-*` identity headers, response strip/set, access logging disabled |
| High-volume tuning | [`examples/high-volume.yaml`](examples/high-volume.yaml), [`examples/high-volume.allowlist.yaml`](examples/high-volume.allowlist.yaml) | Three-upstream search routes, GET retries, timeout budgets, connection pool tuning, global/route concurrency caps, logging off |
| Multi-tenant SaaS | [`examples/saas-multi-tenant.yaml`](examples/saas-multi-tenant.yaml) | Tenant/role/region claim-to-header mapping, slow export route isolation, long request/shutdown timeout, per-route allowlists |

## Download links

- Minimal: [`minimal.yaml`](examples/minimal.yaml)
- Banking: [`banking-tiered.yaml`](examples/banking-tiered.yaml), [`banking-tiered.allowlist.yaml`](examples/banking-tiered.allowlist.yaml)
- Multi-issuer: [`multi-issuer.yaml`](examples/multi-issuer.yaml)
- PQC migration: [`pqc-migration.yaml`](examples/pqc-migration.yaml)
- Strict PCI-style: [`strict-pci.yaml`](examples/strict-pci.yaml), [`strict-pci.allowlist.yaml`](examples/strict-pci.allowlist.yaml)
- High-volume: [`high-volume.yaml`](examples/high-volume.yaml), [`high-volume.allowlist.yaml`](examples/high-volume.allowlist.yaml)
- Multi-tenant SaaS: [`saas-multi-tenant.yaml`](examples/saas-multi-tenant.yaml)

## How the files fit together

- The main YAML file is passed with `--config`.
- When a config sets `headers.allowlist_file`, the allowlist file is resolved relative to the main config's directory. Keep the pair together.
- Placeholder hosts (`*.example.com`, `*.internal`) must be replaced with real issuer/JWKS URLs and upstream addresses before deployment.
- Every route with `auth: true` needs tokens whose `iss` exactly matches a configured issuer, whose `aud` matches an issuer audience, and whose scopes cover the route's `required_scopes`.
- The example files are templates for the recipes; see each recipe page for the design rationale, token contract, verification commands, and operational runbook.
