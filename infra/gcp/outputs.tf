output "project_id" {
  description = "Project the service is deployed to."
  value       = var.project_id
}

output "region" {
  description = "Region the service runs in."
  value       = var.region
}

output "container_image" {
  description = "Container image the service runs."
  value       = var.container_image
}

output "environment" {
  description = "Deployment environment."
  value       = var.environment
}

output "service_url" {
  description = "Public URL of the decoy."
  value       = google_cloud_run_v2_service.decoy.uri
}
