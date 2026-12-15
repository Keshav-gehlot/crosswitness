# CROSSWITNESS – Azure landing-zone configuration κ_LZ for RQ0 (queue task 69).
#
# VALIDATE ONLY. Nothing here has been applied. `terraform validate` runs in CI; `plan`/`apply` need
# Keshav's credentials, the isolated test subscription and a separate archive subscription, and his
# decision (queue task 9). Preconditions refuse to plan unless both subscriptions are listed in
# var.allowed_subscription_ids and differ. Resources are tagged MSOBB.
#
# What it builds, after the Azure landing-zone pattern of diagnostic settings enforced by policy into a
# workspace in another subscription:
# - in the archive subscription: a Log Analytics workspace (90-day retention)
# - on the test subscription: an assignment of the built-in policy "Configure Azure Activity logs to
#   stream to specified Log Analytics workspace" (2465583e-4e78-4c15-b6be-a36cbc7c8b0f, DeployIfNotExists),
#   read in the Azure/azure-policy repository on 15 Dec 2026, with the two roles its definition lists
#   (Monitoring Contributor on the test subscription, Log Analytics Contributor on the archive workspace)
# RQ0 runs every Azure scenario once against the single-subscription baseline (infra/azure) and once
# against this configuration, and reports survivor sets per configuration.

terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.10"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.test_subscription_id
}

provider "azurerm" {
  alias = "archive"
  features {}
  subscription_id = var.archive_subscription_id
}

data "azurerm_subscription" "test" {}
data "azurerm_subscription" "archive" {
  provider = azurerm.archive
}

resource "terraform_data" "isolation_guard" {
  input = [data.azurerm_subscription.test.subscription_id, data.azurerm_subscription.archive.subscription_id]
  lifecycle {
    precondition {
      condition     = contains(var.allowed_subscription_ids, data.azurerm_subscription.test.subscription_id) && contains(var.allowed_subscription_ids, data.azurerm_subscription.archive.subscription_id)
      error_message = "The test or archive subscription is not in allowed_subscription_ids. CROSSWITNESS runs only in isolated test subscriptions."
    }
    precondition {
      condition     = data.azurerm_subscription.test.subscription_id != data.azurerm_subscription.archive.subscription_id
      error_message = "The archive subscription must differ from the test subscription."
    }
  }
}

locals {
  tags = {
    project = "crosswitness"
    purpose = "rq0-landing-zone"
    test    = "MSOBB"
  }
  activity_policy = "/providers/Microsoft.Authorization/policyDefinitions/2465583e-4e78-4c15-b6be-a36cbc7c8b0f"
}

resource "azurerm_resource_group" "archive" {
  provider   = azurerm.archive
  name       = "${var.prefix}-msobb-lz-archive-rg"
  location   = var.location
  tags       = local.tags
  depends_on = [terraform_data.isolation_guard]
}

resource "azurerm_log_analytics_workspace" "archive" {
  provider            = azurerm.archive
  name                = "${var.prefix}-msobb-lz-archive-law"
  location            = azurerm_resource_group.archive.location
  resource_group_name = azurerm_resource_group.archive.name
  sku                 = "PerGB2018"
  retention_in_days   = 90
  tags                = local.tags
}

resource "azurerm_subscription_policy_assignment" "activity_to_archive" {
  name                 = "${var.prefix}-activity-to-archive"
  subscription_id      = data.azurerm_subscription.test.id
  policy_definition_id = local.activity_policy
  location             = var.location
  identity {
    type = "SystemAssigned"
  }
  parameters = jsonencode({
    logAnalytics = { value = azurerm_log_analytics_workspace.archive.id }
    logsEnabled  = { value = "True" }
    effect       = { value = "DeployIfNotExists" }
  })
}

resource "azurerm_role_assignment" "policy_monitoring_contributor" {
  scope                = data.azurerm_subscription.test.id
  role_definition_name = "Monitoring Contributor"
  principal_id         = azurerm_subscription_policy_assignment.activity_to_archive.identity[0].principal_id
}

resource "azurerm_role_assignment" "policy_law_contributor" {
  provider             = azurerm.archive
  scope                = azurerm_log_analytics_workspace.archive.id
  role_definition_name = "Log Analytics Contributor"
  principal_id         = azurerm_subscription_policy_assignment.activity_to_archive.identity[0].principal_id
}

resource "azurerm_subscription_policy_remediation" "activity_to_archive" {
  name                 = "${var.prefix}-activity-to-archive-remediation"
  subscription_id      = data.azurerm_subscription.test.id
  policy_assignment_id = azurerm_subscription_policy_assignment.activity_to_archive.id
  depends_on           = [azurerm_role_assignment.policy_monitoring_contributor, azurerm_role_assignment.policy_law_contributor]
}
