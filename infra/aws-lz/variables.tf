variable "region" {
  description = "Home Region of the organisation trail (the AWS long-horizon arms run in ap-south-1 and ap-south-2)."
  type        = string
  default     = "ap-south-1"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "cw"
  validation {
    condition     = can(regex("^[a-z0-9-]{2,20}$", var.prefix))
    error_message = "prefix must be 2-20 lowercase letters, digits or hyphens."
  }
}

variable "allowed_account_ids" {
  description = "The isolated test organisation's management and log-archive account IDs. Planning refuses any other account."
  type        = list(string)
  validation {
    condition     = length(var.allowed_account_ids) >= 2 && alltrue([for a in var.allowed_account_ids : can(regex("^[0-9]{12}$", a))])
    error_message = "List at least the management and the log-archive account, as 12-digit IDs."
  }
}

variable "archive_role_arn" {
  description = "Role in the log-archive account that Terraform assumes to create the archive bucket."
  type        = string
}
