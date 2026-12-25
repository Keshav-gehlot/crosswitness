variable "region" {
  description = "Region of the isolated test account."
  type        = string
  default     = "ap-south-1"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "cw"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,15}$", var.prefix))
    error_message = "prefix: 2-16 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "allowed_account_ids" {
  description = "The isolated test account(s) this may run in. Any other account fails the precondition."
  type        = list(string)
  validation {
    condition     = length(var.allowed_account_ids) > 0 && alltrue([for a in var.allowed_account_ids : can(regex("^[0-9]{12}$", a))])
    error_message = "allowed_account_ids: at least one 12-digit AWS account id."
  }
}

variable "defender_principal_arn" {
  description = "Principal (in the separate vault account) allowed to assume the read-only reader role."
  type        = string
}

variable "multi_region_trail" {
  description = "Trail covers every Region. Set false in an account made with \"Sign up for AWS (new)\", which supports no multi-Region features (AWS Account Management guide, read 22 Dec 2026). Record the value as part of configuration kappa."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "Baseline retention for the trail bucket and the log group (S4 shortens it in its runs)."
  type        = number
  default     = 90
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a value CloudWatch Logs accepts."
  }
}

variable "create_instance" {
  description = "Create the workload instance for S8 (costs money while running)."
  type        = bool
  default     = false
}

variable "landing_zone_enabled" {
  description = "Add the landing-zone configuration κ_LZ (organisation trail into a separate log-archive account; task 69a)."
  type        = bool
  default     = false
}

variable "log_archive_profile" {
  description = "Named AWS profile for the separate log-archive test account (used only when landing_zone_enabled)."
  type        = string
  default     = null
}

variable "management_profile" {
  description = "Named AWS profile for the Organization's management account, which owns the κ_LZ organisation trail (used only when landing_zone_enabled; task 81)."
  type        = string
  default     = null
}

variable "instance_type" {
  description = "S8 workload instance type. It must have an instance store: c5d.large has one 50 GB NVMe SSD (AWS instance-type specifications, read 14 Dec 2026); t3.micro has none (internal review #1)."
  type        = string
  default     = "c5d.large"
}
