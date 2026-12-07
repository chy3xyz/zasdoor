# Terraform: managing Zasdoor IAM resources

This directory is a **consumable example**, not a dedicated Zasdoor Terraform
provider. It manages the IAM hierarchy (organization → project → applications /
roles) through the documented HTTP API using:

- [`hashicorp/http`](https://registry.terraform.io/providers/hashicorp/http/latest/docs) — read-only `data "http"` GETs;
- Terraform's built-in [`terraform_data`](https://developer.hashicorp.com/terraform/language/resources/terraform-data) resource with `local-exec` + `curl` — create/delete calls (the provider has no generic write resource).

> **Source of truth:** every path, field and envelope shape below is generated
> from [`../../docs/openapi.yaml`](../../docs/openapi.yaml) (OpenAPI 3.1, API
> version 0.5.0). Regenerate clients from the spec rather than hand-editing
> generated code; see [`../../docs/sdk.md`](../../docs/sdk.md). Deeper IAM
> semantics are in [`../../docs/iam.md`](../../docs/iam.md) and curl walkthroughs
> in [`../../docs/api-examples.md`](../../docs/api-examples.md).

## 1. Bootstrap token minting (out of scope for Terraform)

IAM routes need an admin JWT. There is no Terraform-managed bootstrap: create
the first admin with the CLI, then log in. Admin CLI details are in the
[project README](../../README.md).

```bash
# 1. Start the server (default http://127.0.0.1:8000) and create an admin.
zig build
zig-out/bin/zasdoor-admin create-admin \
  --email admin@example.com --password 'YourPass123' --name Boss

# 2. Log in and capture the JWT. MFA-enabled tenants return 403 with
#    data.mfa_required=true; finish at /api/v1/mfa/login/finish first.
export ZASDOOR_BOOTSTRAP_TOKEN="$(
  curl -fsS -X POST http://127.0.0.1:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"email":"admin@example.com","password":"YourPass123"}' \
    | jq -r '.data.token'
)"

# 3. Hand the token to Terraform as a sensitive variable.
export TF_VAR_bootstrap_token="$ZASDOOR_BOOTSTRAP_TOKEN"
```

Caveats:

- The JWT carries `sub`, `roles`, `aud` (tenant id) and `ver` (token version).
  A password change or session revocation invalidates it immediately — mint a
  fresh token and re-run. Treat the token as a short-lived secret.
- `create-admin` is **not** managed here, nor are tenant/user provisioning.
  Do not pass the admin password into Terraform variables.
- Rate limits apply to `/auth/*` (per client IP). A shared token in CI is fine
  for low-frequency applies; avoid parallel logins.

## 2. Provider configuration

There is no `provider "zasdoor"`. `versions.tf` pins `hashicorp/http` and
`main.tf` sends the bearer token on every request through `request_headers`:

```hcl
locals {
  base    = trimsuffix(var.base_url, "/")      # e.g. https://zasdoor.example.com
  api     = "${local.base}/api/v1"
  headers = {
    Authorization  = "Bearer ${var.bootstrap_token}"
    Accept         = "application/json"
    "Content-Type" = "application/json"
  }
}
```

Use HTTPS in production. The `http` provider verifies TLS by default; for a
private CA, configure its `cacert_pem` argument (see provider docs) rather than
`insecure = true`. `var.bootstrap_token` is marked `sensitive = true` and has
no default — supply it only via `TF_VAR_bootstrap_token` or a secrets backend.

## 3. Resource mapping

| Terraform object | API call | Notes |
| --- | --- | --- |
| `terraform_data.organization` | `POST /api/v1/iam/organizations` | Body `{name, description?, domain?}`; response `data.id`. |
| `data.http.organizations` | `GET /api/v1/iam/organizations?page=1&page_size=100` | Resolves numeric id by name; paginated `{list,total,page,pageSize}`; page_size max 100. |
| `terraform_data.project` | `POST /api/v1/iam/projects` | Body `{name, description?, org_id}`; response `data.id`. |
| `data.http.projects` | `GET /api/v1/iam/projects?page=1&page_size=100` | Resolves numeric id by name. |
| `terraform_data.application[name]` | `POST /api/v1/iam/projects/{id}/applications` | Response `data.client_id` + `data.client_secret` **once**. |
| `data.http.applications` | `GET /api/v1/iam/projects/{id}/applications` | Lists apps; secrets are never returned here. |
| `terraform_data.role[key]` | `POST /api/v1/iam/projects/{id}/roles` | Body `{key, name, permissions}`; response `data.id`. |
| `data.http.roles` | `GET /api/v1/iam/projects/{id}/roles` | Lists roles; `role_id_by_key` output maps key → id. |
| `terraform_data.role_assignment[key:userId]` | `POST /api/v1/iam/roles/{id}/assign` | Body `{user_id, project_id}`; create-only. |

All endpoints are admin-only and return the ruoyi envelope
`{"code":0,"msg":"ok","data":...}`. The `local-exec` commands fail the apply
when the envelope `code` is non-zero even if HTTP status is 2xx. Errors use
`code` equal to the HTTP status (400/401/403/404/409/429/500); inspect `msg`
in the plan log. IAM list endpoints for applications/roles are
`/projects/{id}/...`; `organizations` and `projects` are paginated; and
`permissions` / `redirect_uris` / `grant_types` etc. are **strings**
(JSON-encoded arrays), not native lists.

## 4. Usage

```bash
cd deploy/terraform
terraform init
terraform fmt -check
terraform validate                 # validates syntax; no server needed
terraform plan                     # supply TF_VAR_bootstrap_token
terraform apply                    # creates resources (POSTs)
terraform output role_ids
terraform destroy                  # DELETEs organization / project / apps / roles
```

Override defaults with a `terraform.tfvars` (never commit it) or `-var-file`.
Example `terraform.tfvars`:

```hcl
base_url = "https://zasdoor.example.com"
organization = {
  name        = "acme"
  description = "Acme Inc"
  domain      = "acme.example.com"
}
project = { name = "portal", description = "Customer portal" }
roles = {
  admin = { name = "Administrator", permissions = "[\"proposal.read\",\"proposal.write\"]" }
}
applications = {
  "portal-web" = {
    type          = "web"
    redirect_uris = "[\"https://portal.example.com/callback\"]"
  }
}
role_assignments = { "admin:2" = 2 }
```

## 5. Import / state caveats

- **No update path.** The API exposes POST/GET/DELETE for organizations,
  projects, applications and roles, but **no PUT/PATCH**. Changing `input`
  only rewrites state; it does not change the server object. Use
  `terraform apply -replace='terraform_data.role["auditor"]'` to force a
  destroy + create. Renaming a `for_each` key replaces the resource.
- **Import is not drift-reconciling.** These `terraform_data` resources only
  store their `input` in state; importing one seeds the state entry but
  performs no API read. You must make `input` match the existing object
  manually. Numeric ids live in the `data.http` reads, not in resource state.
- **Duplicate names.** The API permits duplicate names; the `one([...])`
  lookups in `main.tf` deliberately fail if more than one organization or
  project matches. Keep names unique or narrow the filter.
- **Pagination ceiling.** Organization/project lookups read only the first 100
  entries. For larger estates, paginate or add a name filter.
- **Secrets in state.** `client_secret` is returned exactly once at creation
  and only captured into state via the read-back (GET never returns it). State
  therefore contains a secret: use a remote backend with encryption at rest,
  restrict access, and rotate the application in Zasdoor if state leaks. The
  token itself is `sensitive` but is not written to state by these examples.
- **Bootstrap token expiry.** A rotated/revoked token breaks applies; the
  `data.http` postconditions give a clear 401/403 signal. Refresh
  `TF_VAR_bootstrap_token` and re-run.
- `terraform_data` destroy runs the local stub (no
  `destroy-time-provisioner` is needed); deletion of children is left to
  Zasdoor's cascade/restriction rules — delete in dependency order if the API
  rejects a parent delete.

## 6. Limitations / not covered

- No dedicated provider, no update operations, no true import/read of
  `terraform_data` state.
- Bootstrap admin creation, tenants, users, sessions and authz policies are
  out of scope.
- `create-admin` must be run against the same database as the server
  (`ZASDOOR_DB_DRIVER` / `ZASDOOR_SQLITE_PATH` / `ZASDOOR_PG_CONNINFO`).
- To manage a new endpoint, add it from `docs/openapi.yaml` and regenerate
  clients rather than hand-writing schema assumptions.
