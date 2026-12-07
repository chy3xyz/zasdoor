# deploy/terraform/versions.tf
terraform {
  required_version = ">= 1.2.0"

  required_providers {
    http = {
      source  = "hashicorp/http"
      version = "~> 3.5"
    }
  }
}

provider "http" {
  # No server-side TLS verification bypass: keep verify = true (the default).
  # For a private CA, pass the bundle via TF_CLI_ARGS or the provider block:
  #   cacert_pem = file("/path/to/ca.pem")
}
