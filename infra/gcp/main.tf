locals {
  deletion_protection = var.environment == "prod"
  max_instances       = 2
}

resource "google_cloud_run_v2_service" "decoy" {
  name                = "oidc-provider" # part of the public URL, so it must not reveal the decoy
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = local.deletion_protection

  # The decoy exists to be probed by anyone, without Google credentials
  invoker_iam_disabled = true

  # Limits all revisions together, while the limit in the template applies to each one
  scaling {
    max_instance_count = local.max_instances
  }

  template {
    service_account       = google_service_account.runtime.email
    execution_environment = "EXECUTION_ENVIRONMENT_GEN2"
    timeout               = "60s" # longer than the 10 s body timeout plus the 30 s tarpit cap

    # Above the tarpit's 500 held responses, so that they cannot use up every request slot
    max_instance_request_concurrency = 1000

    scaling {
      min_instance_count = 0
      max_instance_count = local.max_instances
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = false # events and alerts can still be sending after the response
      }

      # Makes uvicorn take the client's address from Cloud Run's proxy, which connects from a
      # link-local address. Never use "*", which trusts the address that the client claims.
      env {
        name  = "FORWARDED_ALLOW_IPS"
        value = "169.254.0.0/16"
      }

      env {
        name = "DATABASE_URL"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.database_url.secret_id
            version = "latest"
          }
        }
      }

      env {
        name = "ALERT_WEBHOOK_URL"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.alert_webhook_url.secret_id
            version = "latest"
          }
        }
      }

      startup_probe {
        period_seconds    = 5
        timeout_seconds   = 3
        failure_threshold = 12

        http_get {
          path = "/healthz"
        }
      }

      liveness_probe {
        period_seconds    = 30
        timeout_seconds   = 5
        failure_threshold = 3

        http_get {
          path = "/healthz"
        }
      }
    }
  }

  # Cloud Run checks that the service account can read the secrets when it creates a revision
  depends_on = [
    google_secret_manager_secret_iam_member.runtime_database_url,
    google_secret_manager_secret_iam_member.runtime_alert_webhook_url,
  ]
}
