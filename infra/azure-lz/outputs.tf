output "archive_workspace_id" {
  value = azurerm_log_analytics_workspace.archive.id
}

output "policy_assignment_id" {
  value = azurerm_subscription_policy_assignment.activity_to_archive.id
}
