provider "google" {
  project = var.project_id
  region  = var.region

  default_labels = {
    application = "decoy-oidc-sentinel"
    environment = var.environment
  }
}
