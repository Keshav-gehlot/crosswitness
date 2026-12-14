variable "subscription_id" {
  description = "The isolated test subscription."
  type        = string
}

variable "allowed_subscription_ids" {
  description = "The isolated test subscription(s) this may run in. Any other subscription fails the precondition."
  type        = list(string)
  validation {
    condition     = length(var.allowed_subscription_ids) > 0
    error_message = "allowed_subscription_ids: at least one subscription id."
  }
}

variable "location" {
  type    = string
  default = "centralindia"
}

variable "prefix" {
  type    = string
  default = "cw"
  validation {
    condition     = can(regex("^[a-z][a-z0-9]{1,7}$", var.prefix))
    error_message = "prefix: 2-8 lowercase letters or digits, starting with a letter (storage account names are short)."
  }
}

variable "workspace_retention_days" {
  description = "Baseline Log Analytics retention (S5 shortens it in its runs)."
  type        = number
  default     = 90
  validation {
    condition     = var.workspace_retention_days >= 30 && var.workspace_retention_days <= 730
    error_message = "workspace_retention_days must be 30-730."
  }
}

variable "storage_retention_days" {
  description = "Baseline blob lifecycle retention (S5 shortens it in its runs)."
  type        = number
  default     = 90
}

variable "defender_principal_object_id" {
  description = "Object id of the defender's identity (from the separate vault tenant or subscription)."
  type        = string
}

variable "create_vm" {
  description = "Create the B1s workload VM for S8 (costs money while running)."
  type        = bool
  default     = false
}

variable "admin_ssh_public_key" {
  description = "SSH public key for the workload VM; only used when create_vm is true."
  type        = string
  default     = ""
}

variable "landing_zone_enabled" {
  description = "Add the landing-zone configuration κ_LZ (Activity Log exported into a separate archive subscription; task 69a)."
  type        = bool
  default     = false
}

variable "archive_subscription_id" {
  description = "Separate, allow-listed archive subscription for κ_LZ (used only when landing_zone_enabled)."
  type        = string
  default     = null
}
