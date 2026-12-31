resource "google_service_account" "runtime" {
  account_id   = "decoy-oidc-sentinel"
  display_name = "Decoy OIDC sentinel runtime"
}

# Granted on each secret, so the container cannot read any other secret in the project
resource "google_secret_manager_secret_iam_member" "runtime_database_url" {
  secret_id = google_secret_manager_secret.database_url.id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime.member
}

resource "google_secret_manager_secret_iam_member" "runtime_alert_webhook_url" {
  secret_id = google_secret_manager_secret.alert_webhook_url.id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime.member
}

resource "google_project_iam_member" "runtime_log_writer" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = google_service_account.runtime.member
}
