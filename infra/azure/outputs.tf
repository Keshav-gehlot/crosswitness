output "resource_group" {
  value = azurerm_resource_group.rg.name
}

# The collector's workspace_id and `az monitor log-analytics query --workspace` take this GUID, not the resource id.
output "workspace_guid" {
  value = azurerm_log_analytics_workspace.logs.workspace_id
}

output "workspace_resource_id" {
  value = azurerm_log_analytics_workspace.logs.id
}

output "storage_account" {
  value = azurerm_storage_account.logs.name
}

output "activity_diagnostic_setting" {
  value = azurerm_monitor_diagnostic_setting.activity.name
}

output "disk_id" {
  value = azurerm_managed_disk.evidence.id
}

output "snapshot_id" {
  value = azurerm_snapshot.evidence.id
}

output "marker_storage_account" {
  description = "Storage account for the StorageBlobLogs marker stream (S5 arm A; PROTOCOL P2)."
  value       = azurerm_storage_account.markers.name
}

# azure.target_resource_id of the S3 sessions: the setting that arm A deletes, and the one that arm B deletes.
output "s3_arm_a_target" {
  value = "${data.azurerm_subscription.current.id}/providers/Microsoft.Insights/diagnosticSettings/${azurerm_monitor_diagnostic_setting.activity.name}"
}

output "s3_arm_b_target" {
  value = "${azurerm_storage_account.markers.id}/blobServices/default/providers/Microsoft.Insights/diagnosticSettings/${azurerm_monitor_diagnostic_setting.marker_blob_logs.name}"
}
