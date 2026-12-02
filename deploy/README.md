# Deployment

Zasdoor is a single binary; the SolidJS console is served as static files.

## Docker Compose

```bash
export ZASDOOR_JWT_SECRET="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.yml up -d
```

## Kubernetes

`deploy/k8s.yaml` includes Namespace, Secret, Deployment (2 replicas) and Service.
Before applying, set `jwt-secret` and add a `pg-conninfo` key to the Secret.
Readiness uses `/api/v1/health/ready`; liveness uses `/health/live`.

## Multi-replica notes

- Use `ZASDOOR_DB_DRIVER=postgres` and a shared database (SQLite file per pod is NOT shared).
- Rate limiting is shared via the database-backed limiter (`rate_limit_db`);
  gateway-level limits are still recommended as a first line of defense.
- Set `ZASDOOR_WEBAUTHN_RP_ID`, `ZASDOOR_WEBAUTHN_ORIGIN`, and
  `ZASDOOR_APP_HOST` to your public HTTPS origin.
- OIDC signing keys are derived from `ZASDOOR_JWT_SECRET`; rotate with
  `ZASDOOR_OIDC_KEY_SECRETS` overlap.

## Reverse proxy (nginx snippet)

```nginx
location / {
  limit_req zone=zasdoor burst=20 nodelay;  # gateway-level first line
  proxy_pass http://zasdoor:8000;
  proxy_set_header Host $host;
  proxy_set_header X-Real-IP $remote_addr;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```
