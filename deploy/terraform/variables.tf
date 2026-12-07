# deploy/terraform/variables.tf
variable "base_url" {
  description = "Zasdoor server root. The admin API lives under /api/v1."
  type        = string
  default     = "http://127.0.0.1:8000"
}

variable "bootstrap_token" {
  description = <<-EOT
    Admin bearer JWT used for every /api/v1/iam/* call (ZASDOOR_BOOTSTRAP_TOKEN).
    Mint it once out-of-band:
      1) zasdoor-admin create-admin --email admin@example.com --password '...' --name Boss
      2) curl -sS -X POST "$BASE/api/v1/auth/login" \
           -H 'Content-Type: application/json' \
           -d '{"email":"admin@example.com","password":"..."}' | jq -r '.data.token'
    Never commit the token; inject it via the environment:
      export TF_VAR_bootstrap_token="$(cat /run/secrets/zasdoor_token)"
    IAM JWTs are bound to token version: a password change or session
    revocation invalidates this token immediately.
  EOT
  type        = string
  sensitive   = true
  # No default: the token must always be supplied explicitly.
}

variable "organization" {
  description = "Organization to manage (top of the IAM hierarchy)."
  type = object({
    name        = string
    description = optional(string, "")
    domain      = optional(string, "")
  })
  default = {
    name        = "acme"
    description = "Acme Inc"
    domain      = "acme.example.com"
  }
}

variable "project" {
  description = "Project inside the organization."
  type = object({
    name        = string
    description = optional(string, "")
  })
  default = {
    name        = "portal"
    description = "Customer portal"
  }
}

variable "roles" {
  description = "Roles to create inside the project, keyed by role key."
  type = map(object({
    name        = string
    permissions = optional(string)
  }))
  default = {
    admin = {
      name        = "Administrator"
      permissions = "[\"proposal.read\",\"proposal.write\",\"proposal.delete\"]"
    }
    auditor = {
      name        = "Auditor"
      permissions = "[\"proposal.read\"]"
    }
  }
}

variable "applications" {
  description = <<-EOT
    OAuth2 clients to create inside the project, keyed by application name.
    redirect_uris / grant_types / scopes / post_logout_redirect_uris /
    allowed_origins are STRINGS in the API (typically JSON-encoded arrays),
    not native lists. client_secret is returned once at creation and lands in
    state; treat state as a secret (see README).
  EOT
  type = map(object({
    type                      = optional(string, "web")
    redirect_uris             = optional(string, "[]")
    post_logout_redirect_uris = optional(string, "[]")
    allowed_origins           = optional(string, "[]")
    grant_types               = optional(string)
    response_types            = optional(string)
    scopes                    = optional(string)
    access_token_ttl          = optional(number, 3600)
    refresh_token_ttl         = optional(number, 2592000)
    pkce_required             = optional(bool, true)
  }))
  default = {
    "portal-web" = {
      type           = "web"
      redirect_uris  = "[\"http://localhost:3000/callback\"]"
      grant_types    = "[\"authorization_code\",\"refresh_token\"]"
      response_types = "[\"code\"]"
      scopes         = "[\"openid\",\"profile\"]"
    }
  }
}

variable "role_assignments" {
  description = <<-EOT
    Optional role assignments, keyed by "<role-key>:<user-id>". Value is the
    target user id. Assignments are create-only; see README for caveats.
    Empty by default: no user ids are guessed.
  EOT
  type        = map(number)
  default     = {}
}
