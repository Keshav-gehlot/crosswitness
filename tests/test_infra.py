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
    assert roles == {"Reader", "Log Analytics Reader", "Storage Blob Data Reader"}
    # the custom snapshot role grants only reads and SAS begin/end, never write or delete
    m = re.search(r'resource "azurerm_role_definition" "snapshot_reader" \{(.*?)\n\}', az, re.S)
    acts = re.findall(r'"(Microsoft\.[^"]+)"', m.group(1))
    assert acts and all(a.endswith(("/read", "GetAccess/action")) for a in acts), acts
    # the AWS reader's extra actions are reads only
    block = re.search(r'data "aws_iam_policy_document" "reader_decrypt" \{(.*?)\n\}', aws, re.S).group(1)
    extra = {a for grp in re.findall(r'actions\s*=\s*\[([^]]*)\]', block) for a in re.findall(r'"([^"]+)"', grp)}
    assert set(extra) <= {"kms:Decrypt", "cloudtrail:StartQuery", "cloudtrail:GetQueryResults", "cloudtrail:DescribeQuery",
                          "ebs:ListSnapshotBlocks", "ebs:ListChangedBlocks", "ebs:GetSnapshotBlock",
                          "rbin:GetRule", "rbin:ListRules"}, extra


def test_ci_validates_both():
    ci = (INFRA.parent / ".github/workflows/ci.yml").read_text()
    assert "terraform validate" in ci and "infra/aws" in ci and "infra/azure" in ci
    assert "terraform apply" not in ci and "terraform plan" not in ci


# --- task 73: marker stream into a table that inherits the workspace default -------------------------

def marker_stream_problems(az: str) -> list[str]:
    out = []
    m = re.search(r'resource "azurerm_monitor_diagnostic_setting" "marker_blob_logs" \{(.*?)\n\}', az, re.S)
    if not m:
        return ["no diagnostic setting for the marker storage account"]
    body = m.group(1)
    if "/blobServices/default" not in body:
        out.append("diagnostic setting must target the blob service")
    if '"StorageWrite"' not in body:
        out.append("StorageWrite category missing")
    if 'log_analytics_destination_type = "Dedicated"' not in body:
        out.append("must use resource-specific tables (StorageBlobLogs), not AzureDiagnostics")
    if re.search(r'resource "azurerm_log_analytics_workspace_table"[^{]*\{[^}]*StorageBlobLogs', az, re.S):
        out.append("StorageBlobLogs has its own retention: it must inherit the workspace default")
    if not re.search(r'resource "azurerm_storage_account" "markers"', az):
        out.append("no dedicated marker storage account")
    return out


def test_marker_stream_inherits_workspace_default():
    assert marker_stream_problems(_text("azure")) == []


@pytest.mark.parametrize("fault", [
    lambda t: t.replace('log_analytics_destination_type = "Dedicated"', 'log_analytics_destination_type = "AzureDiagnostics"'),
    lambda t: t.replace('category = "StorageWrite"', 'category = "StorageRead"'),
    lambda t: t + '\nresource "azurerm_log_analytics_workspace_table" "pin" {\n  name = "StorageBlobLogs"\n  retention_in_days = 365\n}\n',
    lambda t: t.replace('/blobServices/default"', '"'),
])
def test_marker_stream_planted_faults(fault):
    assert marker_stream_problems(fault(_text("azure")))


# --- task 69a: landing-zone configuration κ_LZ ---------------------------------------------------------

@pytest.mark.parametrize("d", DIRS)
def test_landing_zone_off_by_default_and_guarded(d):
    t = _text(d)
    assert re.search(r'variable "landing_zone_enabled"[^}]*default\s*=\s*false', t, re.S)
    lz = (INFRA / d / "landing_zone.tf").read_text(encoding="utf-8")
    assert "VALIDATE ONLY" in lz and 'resource "terraform_data" "landing_zone_guard"' in lz
    # every landing-zone resource is gated by the flag
    for res in re.findall(r'^resource "[^"]+" "[^"]+" \{\n(.*?)^\}', lz, re.S | re.M):
        gated = "count " in res or re.search(r"for_each\s*=\s*var\.landing_zone_enabled \?", res)
        assert gated, "ungated landing-zone resource"
    if d == "aws":
        assert "is_organization_trail         = true" in lz and "provider = aws.archive" in lz.replace("  ", " ")


def test_activity_log_policy_assignment_uses_the_read_definition():
    lz = (INFRA / "azure" / "landing_zone.tf").read_text(encoding="utf-8")
    assert "policyDefinitions/2465583e-4e78-4c15-b6be-a36cbc7c8b0f" in lz       # read 14 Dec 2026 (task 76)
    assert 'resource "azurerm_subscription_policy_assignment" "activity_to_archive"' in lz
    assert "logAnalytics" in lz and 'type = "SystemAssigned"' in lz
    for rid in ("749f88d5-cbae-40b8-bcfc-e573ddc772fa", "92aaf0da-9dab-42b6-94a3-d43ce8d16293"):
        assert rid in lz


def test_org_trail_is_owned_by_the_management_account():
    lz = (INFRA / "aws" / "landing_zone.tf").read_text(encoding="utf-8")
    org = re.search(r'resource "aws_cloudtrail" "org" \{(.*?)\n\}', lz, re.S).group(1)
    assert "provider                      = aws.management" in org     # task 81: not the monitored account
    assert "length(distinct([local.account, local.management_account" in lz
    assert "${local.account}" not in lz.split('locals {', 1)[1].split('}', 1)[0], "org trail ARN must not use the member account"


def test_review1_infra_additions():
    """Task 83: marker bucket (PROTOCOL P2), S3 server access logs for the log bucket, and an S8
    instance type that has an instance store."""
    main = (INFRA / "aws/main.tf").read_text(encoding="utf-8")
    assert 'resource "aws_s3_bucket" "markers"' in main
    assert 'resource "aws_s3_bucket_logging" "logs"' in main and "logging.s3.amazonaws.com" in main
    assert 'instance_type     = var.instance_type' in main
    variables = (INFRA / "aws/variables.tf").read_text(encoding="utf-8")
    assert re.search(r'variable "instance_type"[^}]*default\s*=\s*"c5d\.large"', variables, re.S)
    s4 = (INFRA.parent / "docs/runbooks/S4.md").read_text(encoding="utf-8")
    assert "NoncurrentVersionExpiration" in s4
