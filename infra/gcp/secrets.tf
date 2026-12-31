# The values are added outside Terraform, which would otherwise store them in its state
resource "google_secret_manager_secret" "database_url" {
  secret_id           = "database-url"
  deletion_protection = local.deletion_protection

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }
}

resource "google_secret_manager_secret" "alert_webhook_url" {
  secret_id           = "alert-webhook-url"
  deletion_protection = local.deletion_protection

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }
}
