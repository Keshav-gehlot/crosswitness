"""Azure operation names in the catalogue, verified against Microsoft's published lists (task 3).

Checked on 11 Dec 2026 against the Azure RBAC "Azure permissions for ..." pages, which list every
resource-provider operation (read through Firecrawl; the build environment cannot reach
learn.microsoft.com directly):
  https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/compute
  https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/monitor
  https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage
Azure operation names are case-insensitive; the monitor page writes the diagnostic-setting delete as
"Microsoft.Insights/DiagnosticSettings/Delete". Every other name matched letter for letter.
"""
from crosswitness.catalogue import load, provider_of
from crosswitness.vepa import READ_ONLY_EXACT

# name as the catalogue writes it -> name as Microsoft's page writes it
VERIFIED = {
    "Microsoft.Compute/disks/delete": "Microsoft.Compute/disks/delete",
    "Microsoft.Compute/snapshots/delete": "Microsoft.Compute/snapshots/delete",
    "Microsoft.Compute/virtualMachines/deallocate/action": "Microsoft.Compute/virtualMachines/deallocate/action",
    "Microsoft.Compute/virtualMachines/delete": "Microsoft.Compute/virtualMachines/delete",
    "Microsoft.Insights/diagnosticSettings/delete": "Microsoft.Insights/DiagnosticSettings/Delete",
    "Microsoft.OperationalInsights/workspaces/tables/write": "Microsoft.OperationalInsights/workspaces/tables/write",
    "Microsoft.OperationalInsights/workspaces/write": "Microsoft.OperationalInsights/workspaces/write",
    "Microsoft.OperationalInsights/workspaces/purge/action": "Microsoft.OperationalInsights/workspaces/purge/action",
    "Microsoft.Storage/storageAccounts/managementPolicies/write": "Microsoft.Storage/storageAccounts/managementPolicies/write",
}

# Read operations VEPA may use on Azure, verified on the same pages.
VERIFIED_READS = {
    "Microsoft.Compute/snapshots/beginGetAccess/action", "Microsoft.Compute/disks/beginGetAccess/action",
    "Microsoft.Insights/eventtypes/values/read", "Microsoft.OperationalInsights/workspaces/query/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
}


def test_catalogue_azure_operations_are_exactly_the_verified_list():
    ops = {o for s in load().values() for o in s.operations if provider_of(o) == "azure"}
    assert ops == set(VERIFIED)
    for ours, theirs in VERIFIED.items():
        assert ours.lower() == theirs.lower()


def test_vepa_azure_reads_are_verified():
    assert {a for a in READ_ONLY_EXACT if a.startswith("Microsoft.")} == VERIFIED_READS
