# CROSSWITNESS – Azure baseline for an ISOLATED test subscription (task 8).
#
# VALIDATE ONLY. Nothing here has been applied. `terraform validate` runs in CI; `plan`/`apply` need
# Keshav's credentials, an isolated subscription and his decision (queue task 9). A precondition
# refuses to plan against any subscription not listed in var.allowed_subscription_ids. Resources are
# tagged MSOBB, as Microsoft's rules of engagement ask for test tenants (EXPERIMENT_PLAN.md).
#
# What it builds:
# - a Log Analytics workspace with fixed retention and a storage account for logs (S3, S5)
# - a subscription diagnostic setting sending the Activity Log to both (S3 deletes it in its runs)
# - a storage lifecycle (management) policy with fixed retention (S5 shortens it)
# - a marker storage account whose blob-write resource logs go to the workspace's StorageBlobLogs table,
#   which inherits the workspace default retention (S5 arm A's losable marker stream, queue task 73)
# - a managed disk and a snapshot of it (S7); optionally a small VM (S8, off by default)
# - Reader and Log Analytics Reader roles for the defender's identity (read only)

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
  subscription_id = var.subscription_id
}

data "azurerm_subscription" "current" {}

resource "terraform_data" "isolation_guard" {
  input = data.azurerm_subscription.current.subscription_id
  lifecycle {
    precondition {
      condition     = contains(var.allowed_subscription_ids, data.azurerm_subscription.current.subscription_id)
      error_message = "This subscription is not in allowed_subscription_ids. CROSSWITNESS runs only in isolated test subscriptions."
    }
  }
}

locals {
  tags = {
    project = "crosswitness"
    purpose = "rq0-isolated-test"
    test    = "MSOBB"
  }
  # Storage account names: 3-24 lowercase letters and digits.
  storage_name = substr(replace("${var.prefix}logs${substr(md5(var.subscription_id), 0, 8)}", "-", ""), 0, 24)
  marker_name  = substr(replace("${var.prefix}mark${substr(md5(var.subscription_id), 0, 8)}", "-", ""), 0, 24)
}

resource "azurerm_resource_group" "rg" {
  name       = "${var.prefix}-msobb-rg"
  location   = var.location
  tags       = local.tags
  depends_on = [terraform_data.isolation_guard]
}

resource "azurerm_log_analytics_workspace" "logs" {
  name                = "${var.prefix}-msobb-law"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  sku                 = "PerGB2018"
  retention_in_days   = var.workspace_retention_days
  tags                = local.tags
}

resource "azurerm_storage_account" "logs" {
  name                            = local.storage_name
  resource_group_name             = azurerm_resource_group.rg.name
  location                        = azurerm_resource_group.rg.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  tags                            = local.tags

  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = 7
    }
  }
}

resource "azurerm_storage_management_policy" "logs" {
  storage_account_id = azurerm_storage_account.logs.id
  rule {
    name    = "baseline-retention"
    enabled = true
    filters {
      blob_types = ["blockBlob", "appendBlob"]
    }
    actions {
      base_blob {
        delete_after_days_since_creation_greater_than = var.storage_retention_days
      }
    }
  }
}

# Activity Log of the whole subscription -> workspace and storage.
resource "azurerm_monitor_diagnostic_setting" "activity" {
  name                       = "${var.prefix}-activity-to-law"
  target_resource_id         = data.azurerm_subscription.current.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.logs.id
  storage_account_id         = azurerm_storage_account.logs.id

  dynamic "enabled_log" {
    for_each = ["Administrative", "Security", "Policy", "Alert", "ServiceHealth", "Recommendation", "Autoscale", "ResourceHealth"]
    content {
      category = enabled_log.value
    }
  }
}

# --- Marker stream in a table that inherits the workspace default (S5 arm A, queue task 73) ---------------
# AzureActivity keeps at least 90 days whatever the workspace default (Microsoft Learn, "Manage data
# retention in a Log Analytics workspace", read 13 Dec 2026), so lowering the workspace retention cannot
# remove the Activity-Log markers. Blob writes to this account (PROTOCOL P2, Azure resource-log marker)
# produce StorageWrite records in StorageBlobLogs, an Analytics table that "inherit[s] the Log Analytics
# workspace's default retention setting" unless its own retention is set (same page, read 15 Dec 2026).
# No azurerm_log_analytics_workspace_table resource is declared for it on purpose: declaring one with a
# retention would stop it inheriting. The account is never the target of a scenario operation, and S5
# arm C's lifecycle policy is on the logs account, not this one.
resource "azurerm_storage_account" "markers" {
  name                            = local.marker_name
  resource_group_name             = azurerm_resource_group.rg.name
  location                        = azurerm_resource_group.rg.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  tags                            = local.tags
}

resource "azurerm_storage_container" "markers" {
  name                  = "markers"
  storage_account_id    = azurerm_storage_account.markers.id
  container_access_type = "private"
}

resource "azurerm_monitor_diagnostic_setting" "marker_blob_logs" {
  name                       = "${var.prefix}-marker-blob-to-law"
  target_resource_id         = "${azurerm_storage_account.markers.id}/blobServices/default"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.logs.id

  enabled_log {
    category = "StorageWrite"
  }
}

# --- Disk state for S7 (and S8 optionally) ----------------------------------------------------------------
resource "azurerm_managed_disk" "evidence" {
  name                 = "${var.prefix}-msobb-disk"
  location             = azurerm_resource_group.rg.location
  resource_group_name  = azurerm_resource_group.rg.name
  storage_account_type = "Standard_LRS"
  create_option        = "Empty"
  disk_size_gb         = 1
  tags                 = local.tags
}

resource "azurerm_snapshot" "evidence" {
  name                = "${var.prefix}-msobb-snap"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  create_option       = "Copy"
  source_uri          = azurerm_managed_disk.evidence.id
  tags                = local.tags
}

resource "azurerm_virtual_network" "vnet" {
  count               = var.create_vm ? 1 : 0
  name                = "${var.prefix}-msobb-vnet"
  address_space       = ["10.42.0.0/24"]
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  tags                = local.tags
}

resource "azurerm_subnet" "subnet" {
  count                = var.create_vm ? 1 : 0
  name                 = "workload"
  resource_group_name  = azurerm_resource_group.rg.name
  virtual_network_name = azurerm_virtual_network.vnet[0].name
  address_prefixes     = ["10.42.0.0/26"]
}

resource "azurerm_network_interface" "nic" {
  count               = var.create_vm ? 1 : 0
  name                = "${var.prefix}-msobb-nic"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  tags                = local.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.subnet[0].id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_linux_virtual_machine" "workload" {
  count                           = var.create_vm ? 1 : 0
  name                            = "${var.prefix}-msobb-vm"
  resource_group_name             = azurerm_resource_group.rg.name
  location                        = azurerm_resource_group.rg.location
  size                            = "Standard_B1s"
  admin_username                  = "cwadmin"
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.nic[0].id]
  tags                            = local.tags

  admin_ssh_key {
    username   = "cwadmin"
    public_key = var.admin_ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }
}

# --- Defender's read-only identity ------------------------------------------------------------------------
resource "azurerm_role_assignment" "reader" {
  scope                = azurerm_resource_group.rg.id
  role_definition_name = "Reader"
  principal_id         = var.defender_principal_object_id
}

resource "azurerm_role_assignment" "law_reader" {
  scope                = azurerm_log_analytics_workspace.logs.id
  role_definition_name = "Log Analytics Reader"
  principal_id         = var.defender_principal_object_id
}

resource "azurerm_role_assignment" "blob_reader" {
  scope                = azurerm_storage_account.logs.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = var.defender_principal_object_id
}

resource "azurerm_role_assignment" "marker_blob_reader" {
  scope                = azurerm_storage_account.markers.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = var.defender_principal_object_id
}
