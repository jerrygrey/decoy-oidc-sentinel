variable "project_id" {
  description = "ID of the Google Cloud project to deploy to. Use a separate project for each environment."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "The project ID must be 6 to 30 lowercase letters, digits or hyphens, starting with a letter and not ending with a hyphen."
  }
}

variable "region" {
  description = "Region to run the service and store the secrets in."
  type        = string
  default     = "australia-southeast1"
  nullable    = false
}

variable "container_image" {
  description = "Container image to run, preferably pinned by digest. It must listen on port 8080."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^\\S+$", var.container_image))
    error_message = "The container image must not be empty or contain whitespace."
  }
}

variable "environment" {
  description = "Deployment environment: dev, staging or prod."
  type        = string
  nullable    = false

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "The environment must be dev, staging or prod."
  }
}
