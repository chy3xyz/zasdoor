# zasdoor Helm chart

Production Helm chart for [zasdoor](https://github.com/chy3xyz/zasdoor), a
single-binary IAM / identity platform. The chart deploys the API service on
port 8000 with liveness/readiness probes, secrets and config in Kubernetes
resources, optional Ingress (with TLS), HPA, ServiceAccount, and NetworkPolicy.

## Prerequisites

- Kubernetes 1.23+
- Helm 3
- A reachable PostgreSQL instance for multi-replica setups (SQLite is per-pod
  local storage and is not shared between replicas)
- An Ingress controller and, for TLS, a Secret in the same namespace (for
  example one created by cert-manager)

## Install

```bash
# Generate a strong JWT secret (32 random bytes, hex encoded).
export JWT_SECRET="$(openssl rand -hex 32)"

helm install zasdoor ./deploy/helm/zasdoor \
  --namespace zasdoor --create-namespace \
  --set-string secret.jwtSecret="$JWT_SECRET" \
  --set-string secret.pgConninfo="host=postgres port=5432 user=zasdoor dbname=zasdoor password=CHANGE_ME sslmode=require" \
  --set config.appHost="https://id.example.com" \
  --set config.webauthnOrigin="https://id.example.com" \
  --set config.webauthnRpId="id.example.com"
```

Do not put real secrets in a values file committed to git. For production,
prefer an externally-managed Secret:

```yaml
# values-prod.yaml
secret:
  existingSecret: zasdoor-secrets   # must contain jwt-secret and pg-conninfo keys
  keys:
    jwtSecret: jwt-secret
    pgConninfo: pg-conninfo

config:
  dbDriver: postgres
  appHost: https://id.example.com
  webauthnOrigin: https://id.example.com
  webauthnRpId: id.example.com

ingress:
  enabled: true
  className: nginx
  hosts:
    - host: id.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: zasdoor-tls
      hosts:
        - id.example.com

autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 10
  targetCPUUtilizationPercentage: 80

networkPolicy:
  enabled: true
  # Tighten ingress/egress lists for your cluster; defaults allow TCP/8000
  # inbound and all egress (needed for PostgreSQL and DNS).
```

```bash
helm upgrade --install zasdoor ./deploy/helm/zasdoor \
  -n zasdoor -f values-prod.yaml
```

## Uninstall

```bash
helm uninstall zasdoor -n zasdoor
```

## Values reference

| Key | Default | Description |
| --- | --- | --- |
| `replicaCount` | `2` | Replicas (ignored when autoscaling is enabled) |
| `image.repository` | `chy3xyz/zasdoor` | Image repository |
| `image.tag` | `""` | Image tag (defaults to chart `appVersion`) |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Image pull secrets |
| `serviceAccount.create` | `true` | Create a ServiceAccount |
| `serviceAccount.name` | `""` | Name of an existing ServiceAccount when create is false |
| `podSecurityContext` | see values.yaml | Pod security context (non-root, RuntimeDefault seccomp) |
| `securityContext` | see values.yaml | Container security context (no privilege escalation, read-only root fs, all capabilities dropped) |
| `service.type` / `service.port` | `ClusterIP` / `80` | Service exposure and port (targets `http` = 8000) |
| `ingress.enabled` | `false` | Create an Ingress |
| `ingress.className` | `""` | Ingress class (e.g. `nginx`) |
| `ingress.hosts` | `zasdoor.local` | Hosts and paths |
| `ingress.tls` | `[]` | TLS host/secret mappings |
| `resources` | see values.yaml | CPU/memory requests and limits |
| `autoscaling.enabled` | `false` | Create an HPA (autoscaling/v2, CPU and memory) |
| `livenessProbe` | `/health/live` | Liveness probe |
| `readinessProbe` | `/api/v1/health/ready` | Readiness probe |
| `startupProbe` | `{}` | Optional startup probe |
| `secret.existingSecret` | `""` | Use an existing Secret instead of creating one |
| `secret.jwtSecret` | `""` | JWT signing secret (**required** unless existingSecret is set) |
| `secret.pgConninfo` | `""` | PostgreSQL connection string |
| `secret.keys` | see values.yaml | Keys in the Secret for JWT/PG/SMTP password |
| `config.*` | see values.yaml | Non-secret env vars rendered into a ConfigMap |
| `config.smtp.enabled` | `false` | Add SMTP env vars (password comes from Secret) |
| `extraEnv` / `extraEnvFrom` | `[]` | Additional env / envFrom entries |
| `extraVolumes` / `extraVolumeMounts` | `[]` | Additional volumes and mounts |
| `networkPolicy.enabled` | `false` | Create a NetworkPolicy |
| `nodeSelector` / `tolerations` / `affinity` | `{}` | Pod scheduling controls |
| `topologySpreadConstraints` | `[]` | Spread pods across nodes/zones |
| `terminationGracePeriodSeconds` | `30` | Graceful shutdown window |

The ConfigMap provides `ZASDOOR_ENV`, `ZASDOOR_DB_DRIVER`,
`ZASDOOR_HTTP_PORT`, `ZASDOOR_PASSWORD_ARGON2ID`, and optional
`ZASDOOR_APP_HOST`, `ZASDOOR_CORS_ORIGINS`, `ZASDOOR_TOKEN_EXPIRY`,
WebAuthn and SMTP settings. The Secret provides `ZASDOOR_JWT_SECRET` and
`ZASDOOR_PG_CONNINFO` (and `ZASDOOR_SMTP_PASSWORD` when SMTP is enabled).
Both are injected via `envFrom`, and the two required secret keys are also
bound explicitly with `secretKeyRef` so a misconfiguration fails fast.

## Verification

```bash
helm lint deploy/helm/zasdoor
helm template zasdoor deploy/helm/zasdoor \
  --set-string secret.jwtSecret=dummy --debug
```
