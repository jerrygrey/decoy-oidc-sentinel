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

variable "alert_email" {
  description = "Email address that receives budget and downtime alerts."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+$", var.alert_email))
    error_message = "The alert email must be an email address."
  }
}

variable "billing_account" {
  description = "ID of the billing account that pays for the project, such as 012345-6789AB-CDEF01."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.billing_account))
    error_message = "The billing account ID must be three groups of six uppercase hexadecimal digits, separated by hyphens."
  }
}

variable "monthly_budget" {
  description = "Monthly spend that triggers alerts, as a whole number in the billing account's currency. It does not limit spending."
  type        = number
  nullable    = false

  validation {
    condition     = var.monthly_budget >= 1 && floor(var.monthly_budget) == var.monthly_budget
    error_message = "The monthly budget must be a whole number of at least 1."
  }
}
