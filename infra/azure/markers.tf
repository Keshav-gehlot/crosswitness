# CROSSWITNESS – marker stream into a workspace table that inherits the workspace default (task 73).
# VALIDATE ONLY.
#
# S5 arm A lowers the workspace's default retention. The baseline's Activity-Log markers land in
# AzureActivity, which keeps at least 90 days whatever the default (Microsoft Learn, "Manage data
# retention in a Log Analytics workspace", read 13 Dec 2026), so they cannot show loss. This adds a
# second marker stream: writes of marker blobs to a dedicated storage account, whose StorageWrite
# resource logs go through a diagnostic setting into the resource-specific table StorageBlobLogs
# (Analytics plan). The baseline sets no table-level retention on StorageBlobLogs, so it inherits the
# workspace default; arm A's prediction for these markers is removal after the documented 30-day wait.
# The AzureActivity markers stay as the arm's documented-survivor check.

locals {
  marker_storage_name = substr(replace("${var.prefix}mk${substr(md5(var.subscription_id), 0, 8)}", "-", ""), 0, 24)
}

resource "azurerm_storage_account" "markers" {
  name                     = local.marker_storage_name
  resource_group_name      = azurerm_resource_group.rg.name
  location                 = azurerm_resource_group.rg.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"
  tags                     = local.tags
}

resource "azurerm_storage_container" "markers" {
  name                  = "cwmarkers"
  storage_account_id    = azurerm_storage_account.markers.id
  container_access_type = "private"
}

resource "azurerm_monitor_diagnostic_setting" "marker_blob_logs" {
  name                           = "${var.prefix}-marker-bloblogs-to-law"
  target_resource_id             = "${azurerm_storage_account.markers.id}/blobServices/default"
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.logs.id
  log_analytics_destination_type = "Dedicated"

  enabled_log {
    category = "StorageWrite"
  }

  # Azure Monitor stores Storage blob logs in StorageBlobLogs natively and returns null on GET, causing
  # perpetual in-place plan drift if Dedicated is not ignored.
  lifecycle {
    ignore_changes = [log_analytics_destination_type]
  }
}
