# CROSSWITNESS – landing-zone configuration κ_LZ for Azure (queue task 69a). VALIDATE ONLY.
#
# Off by default (var.landing_zone_enabled = false). When on, the subscription's Activity Log is also
# exported through a second diagnostic setting into a workspace in a SEPARATE archive subscription, which
# the test subscription's identities cannot write to. RQ0 measures every scenario under this
# configuration beside the single-subscription baseline and reports survivor sets per configuration.
#
# Enforcement (task 76): the built-in policy "Configure Azure Activity logs to stream to specified Log
# Analytics workspace" (definition 2465583e-4e78-4c15-b6be-a36cbc7c8b0f, version 1.0.0, DeployIfNotExists,
# read from the Azure/azure-policy repository on 14 Dec 2026) is assigned at the subscription with the
# archive workspace as its parameter. Its existence condition is a subscription diagnostic setting with
# logs enabled and that workspace id, so the direct setting below already satisfies it. Microsoft Learn
# ("Azure Policy deployIfNotExists effect", read 14 Dec 2026): the effect runs after a create or update of the
# subscription or resource, and "Existing non-compliant resources can be remediated with a remediation
# task". Deleting the setting (S3) is neither, so our reading is that the setting is NOT re-created
# automatically; S3 runbook arm C measures the gap until an owner's remediation task restores it.

provider "azurerm" {
  alias = "archive"
  features {}
  subscription_id = coalesce(var.archive_subscription_id, var.subscription_id)
}

locals {
  lz = var.landing_zone_enabled ? 1 : 0
}

resource "terraform_data" "landing_zone_guard" {
  count = local.lz
  input = var.archive_subscription_id
  lifecycle {
    precondition {
      condition     = var.archive_subscription_id != null && contains(var.allowed_subscription_ids, coalesce(var.archive_subscription_id, "-")) && var.archive_subscription_id != var.subscription_id
      error_message = "The archive subscription must be a different, allow-listed isolated test subscription."
    }
  }
}

resource "azurerm_resource_group" "archive" {
  count      = local.lz
  provider   = azurerm.archive
  name       = "${var.prefix}-msobb-archive-rg"
  location   = var.location
  tags       = local.tags
  depends_on = [terraform_data.landing_zone_guard]
}

resource "azurerm_log_analytics_workspace" "archive" {
  count               = local.lz
  provider            = azurerm.archive
  name                = "${var.prefix}-msobb-archive-law"
  location            = azurerm_resource_group.archive[0].location
  resource_group_name = azurerm_resource_group.archive[0].name
  sku                 = "PerGB2018"
  retention_in_days   = 365
  tags                = local.tags
}

resource "azurerm_monitor_diagnostic_setting" "activity_archive" {
  count                      = local.lz
  name                       = "${var.prefix}-activity-to-archive"
  target_resource_id         = data.azurerm_subscription.current.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.archive[0].id

  dynamic "enabled_log" {
    for_each = ["Administrative", "Security", "Policy", "Alert", "ServiceHealth", "Recommendation", "Autoscale", "ResourceHealth"]
    content {
      category = enabled_log.value
    }
  }
}

# --- task 76: policy enforcement of the archive export -----------------------------------------------
# The role ids are the policy definition's own roleDefinitionIds (its remediation identity needs them).
locals {
  activity_policy_definition_id = "/providers/Microsoft.Authorization/policyDefinitions/2465583e-4e78-4c15-b6be-a36cbc7c8b0f"
  activity_policy_role_ids      = ["749f88d5-cbae-40b8-bcfc-e573ddc772fa", "92aaf0da-9dab-42b6-94a3-d43ce8d16293"]
}

resource "azurerm_subscription_policy_assignment" "activity_to_archive" {
  count                = local.lz
  name                 = "${var.prefix}-activity-to-archive"
  display_name         = "CROSSWITNESS: stream the Activity Log to the archive workspace"
  subscription_id      = data.azurerm_subscription.current.id
  policy_definition_id = local.activity_policy_definition_id
  location             = var.location
  parameters           = jsonencode({ logAnalytics = { value = azurerm_log_analytics_workspace.archive[0].id } })

  identity {
    type = "SystemAssigned"
  }
}

# The policy's roles at the test subscription (to write the diagnostic setting) ...
resource "azurerm_role_assignment" "activity_policy_subscription" {
  for_each           = var.landing_zone_enabled ? toset(local.activity_policy_role_ids) : toset([])
  scope              = data.azurerm_subscription.current.id
  role_definition_id = "${data.azurerm_subscription.current.id}/providers/Microsoft.Authorization/roleDefinitions/${each.value}"
  principal_id       = azurerm_subscription_policy_assignment.activity_to_archive[0].identity[0].principal_id
}

# ... and at the archive workspace, which is outside the assignment's scope (the policy's parameter
# description asks for this grant).
resource "azurerm_role_assignment" "activity_policy_archive_workspace" {
  count              = local.lz
  provider           = azurerm.archive
  scope              = azurerm_log_analytics_workspace.archive[0].id
  role_definition_id = "/subscriptions/${coalesce(var.archive_subscription_id, var.subscription_id)}/providers/Microsoft.Authorization/roleDefinitions/92aaf0da-9dab-42b6-94a3-d43ce8d16293"
  principal_id       = azurerm_subscription_policy_assignment.activity_to_archive[0].identity[0].principal_id
}

# The defender reads the archive workspace (internal review #1, 14 Dec 2026).
resource "azurerm_role_assignment" "archive_law_reader" {
  count                = local.lz
  provider             = azurerm.archive
  scope                = azurerm_log_analytics_workspace.archive[0].id
  role_definition_name = "Log Analytics Reader"
  principal_id         = var.defender_principal_object_id
}
