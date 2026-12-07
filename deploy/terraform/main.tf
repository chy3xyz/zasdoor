# deploy/terraform/main.tf
#
# Example only: manage Zasdoor IAM organizations / projects / applications /
# roles through the documented HTTP API using hashicorp/http (for reads) and
# the built-in terraform_data resource + local-exec curl (for writes).
# There is no dedicated Zasdoor Terraform provider. All request/response
# shapes are generated from ../../docs/openapi.yaml (OpenAPI 3.1) — see
# README.md before adapting this example.

locals {
  base = trimsuffix(var.base_url, "/")
  api  = "${local.base}/api/v1"
  headers = {
    "Authorization" = "Bearer ${var.bootstrap_token}"
    "Accept"        = "application/json"
    "Content-Type"  = "application/json"
  }
}

# ---------------------------------------------------------------------------
# Organization: POST /api/v1/iam/organizations -> data.id
# There is no GET-by-name endpoint, so we read the paginated list to resolve
# the numeric id. Data sources that depend on newly-created resources are
# deferred by Terraform to apply time, so this read happens after the POST.
# ---------------------------------------------------------------------------
resource "terraform_data" "organization" {
  input = {
    name        = var.organization.name
    description = var.organization.description
    domain      = var.organization.domain
  }

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command = <<-EOT
      set -eu
      curl -fsS -X POST "${local.api}/iam/organizations" \
        -H "Authorization: Bearer ${var.bootstrap_token}" \
        -H "Content-Type: application/json" \
        --data-binary @- <<'JSON'
${jsonencode({
    name        = var.organization.name
    description = var.organization.description
    domain      = var.organization.domain
})}
JSON
      | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("code")==0 else 1)'
    EOT
}

# No PUT endpoint exists: changing an attribute requires destroy + create.
# Use: terraform apply -replace='terraform_data.organization'
}

data "http" "organizations" {
  depends_on      = [terraform_data.organization]
  url             = "${local.api}/iam/organizations?page=1&page_size=100"
  request_headers = local.headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "GET /iam/organizations returned ${self.status_code}"
    }
  }
}

locals {
  organizations = jsondecode(data.http.organizations.response_body).data.list
  organization_id = one([
    for org in local.organizations : org.id if org.name == var.organization.name
  ])
}

# ---------------------------------------------------------------------------
# Project: POST /api/v1/iam/projects with org_id -> data.id
# ---------------------------------------------------------------------------
resource "terraform_data" "project" {
  depends_on = [data.http.organizations]

  input = {
    name        = var.project.name
    description = var.project.description
    org_id      = local.organization_id
  }

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command = <<-EOT
      set -eu
      [ -n "${local.organization_id}" ] || { echo "organization not found" >&2; exit 1; }
      curl -fsS -X POST "${local.api}/iam/projects" \
        -H "Authorization: Bearer ${var.bootstrap_token}" \
        -H "Content-Type: application/json" \
        --data-binary @- <<'JSON'
${jsonencode({
    name        = var.project.name
    description = var.project.description
    org_id      = local.organization_id
})}
JSON
      | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("code")==0 else 1)'
    EOT
}
}

data "http" "projects" {
  depends_on      = [terraform_data.project]
  url             = "${local.api}/iam/projects?page=1&page_size=100"
  request_headers = local.headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "GET /iam/projects returned ${self.status_code}"
    }
  }
}

locals {
  projects   = jsondecode(data.http.projects.response_body).data.list
  project_id = one([for p in local.projects : p.id if p.name == var.project.name])
}

# ---------------------------------------------------------------------------
# Applications: POST /api/v1/iam/projects/{id}/applications
# Response contains client_id + client_secret — the ONLY time the secret is
# returned. It is captured in state via the read-back data source (secrets are
# never returned on GET), so protect state as a secret. See README.md.
# ---------------------------------------------------------------------------
resource "terraform_data" "application" {
  for_each   = var.applications
  depends_on = [data.http.projects]

  input = merge({ name = each.key }, each.value)

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = <<-EOT
      set -eu
      [ -n "${local.project_id}" ] || { echo "project not found" >&2; exit 1; }
      curl -fsS -X POST "${local.api}/iam/projects/${local.project_id}/applications" \
        -H "Authorization: Bearer ${var.bootstrap_token}" \
        -H "Content-Type: application/json" \
        --data-binary @- <<'JSON'
${jsonencode(merge({ name = each.key }, each.value))}
JSON
      | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("code")==0 else 1)'
    EOT
  }
}

data "http" "applications" {
  depends_on      = [terraform_data.application]
  url             = "${local.api}/iam/projects/${local.project_id}/applications"
  request_headers = local.headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "GET /iam/projects/${local.project_id}/applications returned ${self.status_code}"
    }
  }
}

locals {
  applications = jsondecode(data.http.applications.response_body).data
}

# ---------------------------------------------------------------------------
# Roles: POST /api/v1/iam/projects/{id}/roles -> data.id
# ---------------------------------------------------------------------------
resource "terraform_data" "role" {
  for_each   = var.roles
  depends_on = [data.http.projects]

  input = merge({ key = each.key }, each.value)

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = <<-EOT
      set -eu
      [ -n "${local.project_id}" ] || { echo "project not found" >&2; exit 1; }
      curl -fsS -X POST "${local.api}/iam/projects/${local.project_id}/roles" \
        -H "Authorization: Bearer ${var.bootstrap_token}" \
        -H "Content-Type: application/json" \
        --data-binary @- <<'JSON'
${jsonencode(merge({ key = each.key }, each.value))}
JSON
      | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("code")==0 else 1)'
    EOT
  }
}

data "http" "roles" {
  depends_on      = [terraform_data.role]
  url             = "${local.api}/iam/projects/${local.project_id}/roles"
  request_headers = local.headers

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "GET /iam/projects/${local.project_id}/roles returned ${self.status_code}"
    }
  }
}

locals {
  roles          = jsondecode(data.http.roles.response_body).data
  role_id_by_key = { for role in local.roles : role.key => role.id }
}

# ---------------------------------------------------------------------------
# Optional role assignments: POST /api/v1/iam/roles/{id}/assign
# Map keys are "<role-key>:<user-id>".
# ---------------------------------------------------------------------------
resource "terraform_data" "role_assignment" {
  for_each   = var.role_assignments
  depends_on = [data.http.roles]

  input = {
    role_key   = split(":", each.key)[0]
    user_id    = each.value
    project_id = local.project_id
  }

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = <<-EOT
      set -eu
      role_id="${local.role_id_by_key[split(":", each.key)[0]]}"
      [ -n "$role_id" ] || { echo "role not found" >&2; exit 1; }
      curl -fsS -X POST "${local.api}/iam/roles/$role_id/assign" \
        -H "Authorization: Bearer ${var.bootstrap_token}" \
        -H "Content-Type: application/json" \
        -d "{\"user_id\":${each.value},\"project_id\":${local.project_id}}" \
        | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("code")==0 else 1)'
    EOT
  }
}
