# deploy/terraform/outputs.tf
output "organization_id" {
  description = "Numeric ID of the managed organization."
  value       = local.organization_id
}

output "project_id" {
  description = "Numeric ID of the managed project."
  value       = local.project_id
}

output "applications" {
  description = "Applications returned by GET /iam/projects/{id}/applications (no client_secret)."
  value       = local.applications
}

output "roles" {
  description = "Roles returned by GET /iam/projects/{id}/roles."
  value       = local.roles
}

output "role_ids" {
  description = "Map of role key to numeric role id."
  value       = local.role_id_by_key
}

output "client_ids" {
  description = "Map of application name to generated client_id."
  value = {
    for app in local.applications : app.name => app.client_id
  }
}

# Do NOT output client_secret: it is only returned once at creation and is
# already stored in state. Prefer a secrets manager for the secret; see README.
