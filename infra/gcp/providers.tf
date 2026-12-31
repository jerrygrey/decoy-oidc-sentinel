provider "google" {
  project = var.project_id
  region  = var.region

  # The billing budget API rejects personal credentials without a project to count its quota against
  billing_project       = var.project_id
  user_project_override = true

  default_labels = {
    application = "decoy-oidc-sentinel"
    environment = var.environment
  }
}
