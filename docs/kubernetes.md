# Kubernetes

Gorp is stateless and fits a standard Deployment + Service + ConfigMap + PDB pattern. A reference manifest lives in [`deployments/kubernetes/gorp.yaml`](https://github.com/lochgeo/gorp/blob/main/deployments/kubernetes/gorp.yaml) with notes in [`deployments/kubernetes/README.md`](https://github.com/lochgeo/gorp/blob/main/deployments/kubernetes/README.md). This page explains how to adapt it and why each piece exists.

## Reference manifest at a glance

The reference manifest defines:

- **ConfigMap** `gorp-config` with `gorp.yaml` and `headers.allowlist.yaml` mounted at `/etc/gorp`
- **Deployment** `gorp` with `replicas: 2`, rolling update `maxUnavailable: 0`, `maxSurge: 1`
- **Resources**: requests `cpu: 100m`, `memory: 1Gi`; limits `cpu: 400m`, `memory: 4Gi`
- **Probes**: startup and readiness on `/health/ready` (port `http`), liveness on `/health/live`
- **Lifecycle**: `preStop` 5-second sleep, `terminationGracePeriodSeconds: 30`, app `drain_delay: 2s`, `shutdown_timeout: 10s`
- **Admin listener** on `127.0.0.1:9091` inside the pod (not exposed via Service)
- **Hardening**: non-root UID/GID 65532, read-only root filesystem, no privilege escalation, dropped capabilities
- **Spread**: topology spread constraint and preferred pod anti-affinity on hostname
- **Service** `gorp` (ports 80→8080 and 9090→9090) and **PodDisruptionBudget** `minAvailable: 1`
- **Prometheus annotations** for scraping `:9090/metrics`

## Building the image

The repository ships a [`Dockerfile`](https://github.com/lochgeo/gorp/blob/main/Dockerfile): a multi-stage build that compiles a static binary (`CGO_ENABLED=0`, `-trimpath`, stripped) and runs it on `gcr.io/distroless/static-debian12:nonroot` — CA certificates for HTTPS JWKS/upstream verification, UID/GID `65532`, no shell. The release workflow does not publish images; build and push your own:

```sh
docker build -t ghcr.io/<owner>/gorp:0.1.0 \
  --build-arg VERSION=0.1.0 \
  --build-arg COMMIT=$(git rev-parse --short HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) .
docker push ghcr.io/<owner>/gorp:0.1.0
docker run --rm ghcr.io/<owner>/gorp:0.1.0 --version
```

For a multi-arch image (the build stage honours `TARGETOS`/`TARGETARCH`):

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/<owner>/gorp:0.1.0 --push .
```

The image entrypoint is `/gorp` with a default `--config=/etc/gorp/gorp.yaml`, so mount your config directory at `/etc/gorp` (as the manifests below do), or override with `args: ["--config=/path/to/config.yaml"]`. Replace `ghcr.io/lochgeo/gorp:0.1.0` in the manifests with your image reference.

Alternatively, build the binary yourself (`make build` outputs `bin/gorp`) and copy it into a base image of your choice — keep the CA bundle if you talk HTTPS to JWKS/upstreams, and run as UID/GID `65532` to match the manifests' pod security context.

## Sidecar pattern

Run Gorp as a sidecar container in your app's pod instead of as a standalone gateway Deployment. Both containers share the pod network namespace, so Gorp reaches the app over loopback and is the only way traffic can reach it:

```text
clients -> Service (:80) -> gorp container (:8080) -> http://127.0.0.1:9000 -> app container
                                      \-> JWKS fetch (HTTPS egress, as usual)
```

A worked example lives in [`deployments/kubernetes/sidecar.yaml.example`](https://github.com/lochgeo/gorp/blob/main/deployments/kubernetes/sidecar.yaml.example). To adapt it:

1. **Add the `gorp` container** to your app's Deployment (through Helm/Kustomize/your templating) with the config ConfigMap mounted read-only at `/etc/gorp` and probes/resources/securityContext as in the example.
2. **Point the route at loopback:** set the upstream to `http://127.0.0.1:<app-port>`. Gorp and the app share a network namespace, so no Service DNS is involved.
3. **Expose only Gorp's port:** your Service (and Ingress, if any) must target Gorp's `8080`, never the app port. Direct access to the app port bypasses token verification entirely — this is the security boundary of the pattern. The app should trust `X-Gorp-*` identity headers only because they can arrive solely via Gorp on loopback (Gorp strips client-supplied `X-Gorp-*` headers).
4. **Probes:** the pod is Ready only when *every* container is Ready, so the Service naturally waits for both Gorp's JWKS-backed readiness and the app's own probes. Keep Gorp's startup/readiness probes on `/health/ready` (port `http`) and the app's probes on its own port.
5. **Lifecycle:** the shipped distroless image has no shell, so the standalone example's `preStop` sleep does not work in the sidecar — remove the hook and cover endpoint propagation with `server.drain_delay` (the sidecar example uses 5s). `terminationGracePeriodSeconds` is pod-wide and must cover both containers' shutdown budgets.
6. **Resources:** Gorp's CPU counts against the pod, not a separate Deployment. Reserve Gorp's budget inside the pod (example: `100m` request / `400m` limit) sized from [Performance and sizing](performance.md); a tight Gorp CPU limit throttles the gateway path for the whole pod.
7. **Metrics/admin:** Prometheus scrapes the pod's `:9090/metrics` (Gorp sidecar port) as usual; the admin listener stays on pod loopback `127.0.0.1:9091` and is reachable with `kubectl port-forward`.

Limits of the pattern: NetworkPolicies are pod-scoped, so you cannot allow other pods to reach Gorp's port while denying them the app port at the policy level — the protection is that no Service/Ingress routes to the app port (deny pod ingress to the app port from other pods with NetworkPolicy if you need defence in depth). Any container in the pod can reach the app directly on loopback; treat the pod as the trust boundary. For a shared gateway protecting many services, or independent scaling of Gorp vs. the app, prefer the standalone Deployment above.

## Before you apply

1. **Image:** build and publish the image as in [Building the image](#building-the-image) and replace `ghcr.io/lochgeo/gorp:0.1.0` with your image. The binary needs only the config files at `/etc/gorp`; the root filesystem can stay read-only.
2. **preStop and shell:** the standalone example uses `["/bin/sh", "-c", "sleep 5"]`, which requires a shell-capable image. The shipped distroless image has no shell: either remove the hook and increase `server.drain_delay` to cover endpoint propagation (for example 5–10s), keep a shell-capable base for the hook, or use a small sleep helper binary.
3. **Configuration:** replace the example issuer/JWKS URL, upstreams, and allowlist. Validate in CI:

```sh
gorp --config config/gorp.yaml --check-config
```

4. **Readiness before rollout:** the first `GET /health/ready` returns `503 jwks_unavailable` until every issuer's JWKS has loaded. Make sure cluster DNS/egress policy allows connections from Gorp pods to `jwks_url` and upstreams.

## Probes

| Probe | Path | Suggested settings (example manifest) | Why |
|---|---|---|---|
| `startupProbe` | `/health/ready` | `periodSeconds: 2`, `failureThreshold: 30` (60s budget) | Gives slow IdPs/DNS/TLS up to a minute before liveness starts failing pods |
| `readinessProbe` | `/health/ready` | `periodSeconds: 5`, `failureThreshold: 3` | Removes unready pods from Service endpoints; goes 503 during drain and JWKS startup failures |
| `livenessProbe` | `/health/live` | `periodSeconds: 10`, `failureThreshold: 3` | Restarts only a wedged process; stays 200 even when JWKS is unavailable or draining |

Do not point liveness at `/health/ready`: a temporary IdP outage would restart pods and cause a restart loop.

## Termination flow

This is the sequence when Kubernetes deletes a pod (rollout, scale-down, node drain). Timing assumes the reference manifest plus `drain_delay: 2s` and `shutdown_timeout: 10s`.

```text
T+0s    Pod termination starts. Kubernetes stops adding the pod to new Service endpoints
        (async) and runs the preStop hook.
T+0s    preStop: /bin/sh -c 'sleep 5'
        (kube-proxy / load balancers propagate endpoint removal during this window)
T+5s    SIGTERM delivered to gorp.
T+5s    Gorp BeginDrain: /health/ready -> 503 {"status":"not_ready","reason":"draining"}
T+5s    Gorp waits server.drain_delay (2s); still serves in-flight/new requests that arrive early.
T+7s    Graceful Shutdown begins: listeners stop accepting new connections; in-flight requests
        may finish up to shutdown_timeout (10s).
T+~10s  Process exits 0; container stops.
T+30s   terminationGracePeriodSeconds safety limit (SIGKILL if still running).
```

Requirements for zero downtime:

```text
terminationGracePeriodSeconds >= preStop + drain_delay + shutdown_timeout + margin
30s >= 5s + 2s + 10s + 13s margin
```

If you have long-lived streaming requests, either keep them shorter than `shutdown_timeout` or increase `shutdown_timeout` and `terminationGracePeriodSeconds` together.

## Hot reload and ConfigMaps

- Gorp polls the config and allowlist files every ~2s by content hash.
- Kubelet updates ConfigMap-backed volumes asynchronously; propagation to pods can take tens of seconds (or more depending on kubelet sync and cache). Gorp picks up the change after the file changes on disk and then validates/reloads atomically.
- **Immutable fields:** `server.listen`, `metrics.listen`, `admin.listen`, and `admin.pprof_enabled`. Changing them in the ConfigMap causes the reload to be rejected; the old config stays active. Use a rollout for those changes.
- **Reload requires JWKS success:** a new config with an unreachable issuer is rejected; pods continue on the old config until it is fixed and saved.
- **Rollout is deterministic:** for critical changes or if you need immediate effect, update the ConfigMap and run:

```sh
kubectl rollout restart deployment/gorp
kubectl rollout status deployment/gorp
```

- The Deployment does not currently have a config checksum annotation, so ConfigMap-only changes do not automatically trigger a rollout. Add a checksum annotation in your templating tool (Helm/Kustomize) if you want automatic rollouts on config change.
- Check the active generation after a reload:

```sh
kubectl port-forward deploy/gorp 9091:9091
curl -s http://127.0.0.1:9091/admin/status | jq '{generation, loaded_at, last_reload_at, last_reload_error}'
```

## Admin access

`admin.listen` is set to `127.0.0.1:9091`, so it is not reachable through the Service. Use port-forwarding for `/admin/status`, `/admin/jwks`, and pprof (if temporarily enabled and rolled out):

```sh
kubectl port-forward deploy/gorp 9091:9091
curl -s http://127.0.0.1:9091/admin/status | jq
curl -s http://127.0.0.1:9091/admin/jwks | jq
```

The admin listener has no authentication; never expose it through an Ingress or public Service.

## Metrics and monitoring

The manifest adds Prometheus scrape annotations:

```yaml
annotations:
  prometheus.io/scrape: "true"
  prometheus.io/port: "9090"
  prometheus.io/path: "/metrics"
```

If your cluster uses the Prometheus Operator, replace annotations with a `ServiceMonitor`/`PodMonitor` selecting the Service/pods and port name `metrics`. See [Operations](operations.md#metrics-reference) for metric names and PromQL examples.

Recommended alerts for a Gorp deployment:

- readiness unavailable / pods restarting
- 5xx ratio and p95/p99 latency SLO
- `rate(gorp_requests_rejected_total{reason="overloaded"}[5m]) > 0`
- `rate(gorp_upstream_errors_total[5m])` relative to request rate
- JWKS age/staleness, JWKS refresh errors, auth failure spikes by reason
- config reload errors (`gorp_config_reloads_total{result="error"}`)
- CPU throttling ratio (container_cpu_cfs_throttled_seconds_total) when CPU limits are tight

## Scaling and resource sizing

Reference resources (`100m` request / `400m` limit CPU, `1Gi`/`4Gi` memory) are intentionally modest. Key facts:

- `requests.cpu` is the scheduler reservation; `limits.cpu` is a hard CFS quota (0.4 CPU per pod). Pods can burst up to 0.4 CPU when the node has capacity.
- Two pods at 400m limit provide at most **0.8 CPU** of Gorp capacity. Memory is not a constraint: measured Gorp memory is roughly 22 MB working set / 56 MB private after benchmarks; 1Gi request is generous headroom.
- Local CPU measurements per verified request: roughly 0.57 ms for ES256, 1.1 ms for PS256 (lab RSA-3072 key), 1.05 ms for ML-DSA-65, 1.25 ms for ML-DSA-87, and ~1.06 ms for equal-weight mixed traffic in the latest spot check. See [Performance and sizing](performance.md) for the full table and methodology.
- **With 2 pods × 400m limit, plan around 450–530 mixed RPS with headroom** (theoretical ceiling ~750). ES256-heavy traffic can reach roughly 850–1,000 RPS across two pods; ML-DSA-87-heavy traffic is closer to 390–450 RPS. Validate with a load test in your cluster and node class.
- HPA guidance: use CPU utilization with a target below 70% against **requests** (if request is 100m, 70% is 70m, which may trigger scaling early; many teams set requests closer to their sustained usage, e.g. 200–300m, and keep limits higher). Scaling pods only helps if upstreams and IdPs scale too.
- For ~3,000+ mixed RPS, budget roughly 4+ vCPU of Gorp capacity across replicas (for example 4 pods × 1 CPU, or more pods with lower CPU each) and ensure node capacity for ingress/network overhead. Re-run the load test with your algorithm mix.

See [Performance and sizing](performance.md) and the [High-volume tuning recipe](recipes/high-volume-tuning.md) for the math and benchmark steps.

### HPA caveat with tight CPU limits

CFS throttling starts when a pod hits its 400m limit within a 100ms period, even if average CPU looks acceptable. This shows up as p99 latency spikes and can cause upstream timeouts. If p99 matters more than bin-packing density, raise CPU limits (for example 800m–1 CPU) before raising replica counts blindly, and monitor CPU throttling alongside Gorp's latency histograms.

## Rolling updates and disruption

The reference Deployment uses:

```yaml
strategy:
  rollingUpdate:
    maxUnavailable: 0
    maxSurge: 1
```

With readiness probes and drain handling, new pods become Ready only after JWKS loads, and old pods stop receiving new traffic before exiting. The PDB `minAvailable: 1` prevents voluntary disruptions (node drains) from taking both replicas down at once. For two replicas, schedule them on different nodes using the provided anti-affinity/topology spread; for three or more, spread across zones if your cluster supports it.

Checklist before production rollout:

- [ ] Image runs as non-root with read-only root filesystem; preStop works with your image
- [ ] Config and allowlists validated with `--check-config` in CI
- [ ] Real issuer/JWKS URL and upstreams configured; egress/DNS allowed from pods
- [ ] Startup/readiness/liveness probes configured as above
- [ ] `terminationGracePeriodSeconds` and `drain_delay`/`shutdown_timeout` aligned
- [ ] Admin listener loopback-only; NetworkPolicy restricts metrics scraping
- [ ] Resource requests/limits set from measured numbers and CPU throttling monitored
- [ ] PDB and spread/anti-affinity configured
- [ ] Load test executed in-cluster for worst-case algorithm mix
- [ ] Alert rules deployed for readiness, 5xx, latency, overload, JWKS age/errors, config reload errors

## NetworkPolicy sketch

Restrict ingress to the proxy port from your ingress controller and to metrics from Prometheus; deny direct access to the upstream and to admin. Example (adapt namespaces/ports to your cluster):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: gorp
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: gorp
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
      ports:
        - protocol: TCP
          port: 8080
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: monitoring
      ports:
        - protocol: TCP
          port: 9090
  egress:
    - to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: resource-api
      ports:
        - protocol: TCP
          port: 9000
    # Add egress rules for each issuer JWKS host (HTTPS 443) and any upstreams.
```

Admin on `127.0.0.1` is unreachable from other pods by design; port-forward still works through the kubelet.

## Upstream TLS and service mesh notes

- Gorp verifies upstream `https://` certificates against the container's system trust store. If your cluster uses an internal CA, build the image with that CA bundle installed (or mount it and set `SSL_CERT_FILE`), since Gorp has no custom CA config field in v0.1.
- If you use a service mesh sidecar for mTLS, Gorp talks plain HTTP to localhost/the Service and the sidecar handles mTLS; alternatively put TLS termination at the ingress and keep Gorp as a plain HTTP proxy inside the cluster.
- Gorp itself does not terminate TLS on its listeners in v0.1.

## Health check commands

```sh
kubectl get pods -l app.kubernetes.io/name=gorp
kubectl logs deploy/gorp --tail=100
kubectl exec deploy/gorp -- wget -qO- http://127.0.0.1:8080/health/ready   # if wget exists in image
kubectl port-forward deploy/gorp 8080:8080 9090:9090 9091:9091
```
