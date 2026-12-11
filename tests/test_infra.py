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


def test_ci_validates_both():
    ci = (INFRA.parent / ".github/workflows/ci.yml").read_text()
    assert "terraform validate" in ci and "infra/aws" in ci and "infra/azure" in ci
    assert "terraform apply" not in ci and "terraform plan" not in ci
