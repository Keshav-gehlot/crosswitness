output "resource_group" {
  value = azurerm_resource_group.rg.name
}

output "workspace_id" {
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
