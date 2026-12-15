"""Static checks on the Terraform baselines (tasks 7 and 8). CI also runs `terraform validate`."""
import re
from pathlib import Path

import pytest

INFRA = Path(__file__).resolve().parents[1] / "infra"
DIRS = ["aws", "azure"]


def _text(d):
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted((INFRA / d).glob("*.tf")))


@pytest.mark.parametrize("d", DIRS)
def test_validate_only_and_isolation_guard(d):
    t = _text(d)
    assert "VALIDATE ONLY" in t
    assert re.search(r'resource "terraform_data" "isolation_guard"', t) and "precondition" in t
    assert 'backend "' not in t, "no remote state backend"
    assert not re.search(r"(AKIA|ASIA)[0-9A-Z]{16}", t), "no access keys"
    assert not re.search(r"(?i)(secret|password)\s*=\s*\"[^\"]+\"", t), "no inline secrets"


@pytest.mark.parametrize("d", DIRS)
def test_costly_compute_off_by_default(d):
    t = _text(d)
    flag = "create_instance" if d == "aws" else "create_vm"
    assert re.search(rf'variable "{flag}"[^}}]*default\s*=\s*false', t, re.S)


def test_reader_identity_is_read_only():
    aws, az = _text("aws"), _text("azure")
    assert "policy/ReadOnlyAccess" in aws and '"kms:Decrypt"' in aws
    roles = set(re.findall(r'role_definition_name\s*=\s*"([^"]+)"', az))
    assert roles == {"Reader", "Log Analytics Reader", "Storage Blob Data Reader"}  # blob reader on logs and markers


def test_ci_validates_both():
    ci = (INFRA.parent / ".github/workflows/ci.yml").read_text()
    assert "terraform validate" in ci and "infra/aws" in ci and "infra/azure" in ci
    assert "terraform apply" not in ci and "terraform plan" not in ci


def marker_stream_problems(az: str) -> list[str]:
    """S5 arm A needs a marker stream whose table inherits the workspace default (queue task 73)."""
    problems = []
    m = re.search(r'resource "azurerm_monitor_diagnostic_setting" "marker_blob_logs" \{(.*?)\n\}', az, re.S)
    if not m:
        return ["no diagnostic setting for the marker account's blob logs"]
    body = m.group(1)
    if "azurerm_storage_account.markers.id}/blobServices/default" not in body:
        problems.append("the marker setting must target the marker account's blob service")
    if "azurerm_log_analytics_workspace.logs.id" not in body:
        problems.append("the marker setting must send to the baseline workspace")
    if 'category = "StorageWrite"' not in body:
        problems.append("the marker setting must enable StorageWrite")
    if re.search(r'resource "azurerm_log_analytics_workspace_table"[^{]*\{[^}]*StorageBlobLogs', az, re.S):
        problems.append("StorageBlobLogs must not get its own retention, or it stops inheriting the workspace default")
    if re.search(r'resource "azurerm_storage_management_policy"[^{]*\{[^}]*azurerm_storage_account\.markers', az, re.S):
        problems.append("no lifecycle policy may act on the marker account")
    return problems


def test_s5_arm_a_marker_stream():
    assert marker_stream_problems(_text("azure")) == []


@pytest.mark.parametrize("mutate", [
    lambda t: t.replace('resource "azurerm_monitor_diagnostic_setting" "marker_blob_logs"', 'resource "azurerm_monitor_diagnostic_setting" "marker_logs_x"'),
    lambda t: t.replace('category = "StorageWrite"', 'category = "StorageRead"'),
    lambda t: t.replace('target_resource_id         = "${azurerm_storage_account.markers.id}/blobServices/default"', 'target_resource_id         = azurerm_storage_account.markers.id'),
    lambda t: t + '\nresource "azurerm_log_analytics_workspace_table" "sbl" {\n  name = "StorageBlobLogs"\n  retention_in_days = 90\n}\n',
    lambda t: t + '\nresource "azurerm_storage_management_policy" "m" {\n  storage_account_id = azurerm_storage_account.markers.id\n}\n',
])
def test_marker_stream_planted_faults(mutate):
    az = _text("azure")
    bad = mutate(az)
    assert bad != az and marker_stream_problems(bad) != []


LZ = ["aws-lz", "azure-lz"]


@pytest.mark.parametrize("d", LZ)
def test_landing_zone_is_validate_only_and_guarded(d):
    """Task 69: κ_LZ configurations follow the same rules as the baselines and are validated in CI."""
    t = _text(d)
    assert "VALIDATE ONLY" in t and 'resource "terraform_data" "isolation_guard"' in t
    assert t.count("precondition") >= 2, "both accounts or subscriptions must be allow-listed and must differ"
    assert 'backend "' not in t and not re.search(r"(?i)(secret|password)\s*=\s*\"[^\"]+\"", t)
    ci = (INFRA.parent / ".github/workflows/ci.yml").read_text()
    assert f"infra/{d}" in ci


def test_aws_landing_zone_is_an_org_trail_into_another_account():
    t = _text("aws-lz")
    assert re.search(r"is_organization_trail\s*=\s*true", t) and re.search(r"enable_log_file_validation\s*=\s*true", t)
    assert 'alias  = "archive"' in t and "provider      = aws.archive" in t, "the archive bucket lives in the log-archive account"
    assert '"aws:PrincipalAccount"' in t and '"s3:DeleteObjectVersion"' in t, "workload principals cannot delete archived files"


def test_azure_landing_zone_enforces_activity_log_routing_by_policy():
    t = _text("azure-lz")
    assert "2465583e-4e78-4c15-b6be-a36cbc7c8b0f" in t, "built-in 'Configure Azure Activity logs to stream to specified Log Analytics workspace'"
    assert 'alias = "archive"' in t and "azurerm_subscription_policy_remediation" in t
    roles = set(re.findall(r'role_definition_name\s*=\s*"([^"]+)"', t))
    assert roles == {"Monitoring Contributor", "Log Analytics Contributor"}, "the two roles the policy definition lists"
