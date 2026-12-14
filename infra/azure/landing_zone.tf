# CROSSWITNESS – landing-zone configuration κ_LZ for Azure (queue task 69a). VALIDATE ONLY.
#
# Off by default (var.landing_zone_enabled = false). When on, the subscription's Activity Log is also
# exported through a second diagnostic setting into a workspace in a SEPARATE archive subscription, which
# the test subscription's identities cannot write to. RQ0 measures every scenario under this
# configuration beside the single-subscription baseline and reports survivor sets per configuration.
#
# Not yet here (Keshav's decision, task 69): enforcing the setting with Azure Policy (a
# DeployIfNotExists assignment at the subscription or management-group scope). The built-in policy's
# definition id was not verified in the 14 Dec 2026 session and is not guessed; until it is, the setting
# is created directly, so an attacker who deletes it (S3) meets no automatic re-creation.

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
