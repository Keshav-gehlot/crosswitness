variable "test_subscription_id" {
  description = "The isolated test subscription whose Activity Log the policy routes."
  type        = string
}

variable "archive_subscription_id" {
  description = "The separate archive subscription that holds the landing-zone workspace."
  type        = string
}

variable "allowed_subscription_ids" {
  description = "Isolated test and archive subscription IDs. Planning refuses any other subscription."
  type        = list(string)
  validation {
    condition     = length(var.allowed_subscription_ids) >= 2
    error_message = "List at least the test and the archive subscription."
  }
}

variable "location" {
  description = "Region of the archive workspace and the policy assignment's identity."
  type        = string
  default     = "centralindia"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "cw"
}
