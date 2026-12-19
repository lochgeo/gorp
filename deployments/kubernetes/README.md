# Kubernetes deployment example

`gorp.yaml` contains a reference Deployment (2 replicas), Service, ConfigMap, and PodDisruptionBudget tuned for a small CPU budget (100m request / 400m limit per pod).

## Before applying

1. Replace the placeholder image `ghcr.io/lochgeo/gorp:0.1.0` with your built/published Gorp image (build from the repo-root `Dockerfile`: `docker build -t ghcr.io/<owner>/gorp:0.1.0 .`). The pod runs as non-root UID/GID `65532` with a read-only root filesystem; keep `/tmp` empty or add an `emptyDir` if needed. The `preStop` hook uses `/bin/sh` for a 5s delay; the shipped distroless image has no shell, so either remove the hook and rely on `server.drain_delay` plus readiness, add a shell-capable base for the hook, or use a tiny helper binary.
2. Replace the example issuer, JWKS URL, upstreams, and header allowlist in the ConfigMap with real values.
3. Apply:

```sh
kubectl apply -f gorp.yaml
```

## Sidecar example

[`sidecar.yaml.example`](sidecar.yaml.example) runs Gorp as a sidecar container in the app's pod: clients reach the Service, which targets Gorp's port (`8080`); Gorp verifies the token and forwards to the app container on `http://127.0.0.1:9000` (shared pod network namespace). The app port is deliberately not exposed by any Service — exposing it would bypass verification. See [Kubernetes → Sidecar pattern](../../docs/kubernetes.md#sidecar-pattern) for probes, lifecycle, resource, and NetworkPolicy caveats. Apply with `kubectl apply -f sidecar.yaml.example` after replacing the placeholder issuer/app image.

## Hardening checklist

- [x] Non-root UID/GID `65532` with `runAsNonRoot: true`
- [x] Read-only root filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped
- [x] `seccompProfile.type: RuntimeDefault` on the pod security context
- [x] `automountServiceAccountToken: false` (Gorp needs no Kubernetes API access)
- [x] Admin listener on `127.0.0.1:9091` only; pprof disabled by default
- [x] Startup/readiness/liveness probes wired to the correct health endpoints
- [x] `preStop` + `drain_delay` + `terminationGracePeriodSeconds` aligned for zero-downtime termination
- [x] Pod anti-affinity, topology spread, and PodDisruptionBudget (`minAvailable: 1`)
- [ ] Restrict ingress/egress with the NetworkPolicy example: see [`networkpolicy.yaml.example`](networkpolicy.yaml.example) (proxy port 8080 from the ingress namespace, metrics port 9090 from the monitoring namespace, DNS egress, upstream egress, and HTTPS egress for issuer JWKS; tighten HTTPS CIDRs or use an FQDN-aware egress gateway in production)

The NetworkPolicy example is a separate `.example` file so `kubectl apply -f gorp.yaml` does not create it implicitly; review and rename/copy it to `networkpolicy.yaml` before applying.

## Lifecycle behavior

- **Startup probe:** `GET /health/ready` returns 200 only after every configured issuer's JWKS has been fetched. While JWKS is unavailable it returns 503 with `{"status":"not_ready","reason":"jwks_unavailable"}`.
- **Readiness / drain:** on `SIGTERM` (or Ctrl+C) Gorp flips readiness to 503 (`reason: draining`), waits `server.drain_delay` (2s in the example), then gracefully shuts down within `server.shutdown_timeout`. The example adds a 5s `preStop` sleep so Kubernetes removes the pod from Service endpoints before the process exits, and sets `terminationGracePeriodSeconds: 30`.
- **Hot reload:** changes to the ConfigMap-projected `gorp.yaml` or `headers.allowlist.yaml` are detected by Gorp's file watcher (about 2s polling) and swapped atomically without restarting pods. Listener addresses and `admin.pprof_enabled` cannot change on reload. If a reload fails, the previous configuration stays active and the error is exposed via `gorp_config_reloads_total{result="error"}` and `/admin/status`. Note that kubelet's ConfigMap volume update delay applies before Gorp sees the file change; restart pods if you need an immediate rollout.
- **Admin endpoints:** `127.0.0.1:9091` is loopback-only inside the pod. Use `kubectl port-forward deploy/gorp 9091:9091` to reach `/admin/status`, `/admin/jwks`, and (if `admin.pprof_enabled: true`) `/debug/pprof/`.
- **Metrics:** Prometheus annotations scrape port 9090 `/metrics`; the Service also exposes a `metrics` port for in-cluster scraping.

## CPU sizing note

From local measurements Gorp uses roughly 0.57–1.25 ms of CPU per verified request depending on the algorithm mix (~1.06 ms equal-weight mixed). At 2 pods × 400m limit, plan for roughly 450–530 mixed RPS with headroom; benchmark in your cluster before raising traffic. See the main `gorp` README and `docs/performance.md` for configuration details.
