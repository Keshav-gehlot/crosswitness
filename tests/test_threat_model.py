"""docs/THREAT_MODEL.md against the catalogue and the paper (task 26)."""
import re
from pathlib import Path

import pytest

from crosswitness.catalogue import load, provider_of

ROOT = Path(__file__).resolve().parents[1]
TM = (ROOT / "docs/THREAT_MODEL.md").read_text(encoding="utf-8")
PAPER = (ROOT / "docs/paper/crosswitness.tex").read_text(encoding="utf-8")
ROW = re.compile(r"^\| (\S+) \| (\S+)(?: \([^)]*\))? \| ([A-Z0-9, ]+) \|$")

# IAM actions whose name differs from the API operation (documented in the threat model's notes).
IAM_EXCEPTIONS = {
    "s3.amazonaws.com:PutBucketLifecycle": "s3:PutLifecycleConfiguration",
    "s3.amazonaws.com:PutBucketLifecycleConfiguration": "s3:PutLifecycleConfiguration",
    "s3.amazonaws.com:DeleteObjects": "s3:DeleteObject",
}


def capabilities(text=TM):
    out = {}
    for line in text.splitlines():
        m = ROW.match(line)
        if m:
            out[m.group(1)] = (m.group(2), {s.strip() for s in m.group(3).split(",")})
    return out


def expected_permission(op):
    if op in IAM_EXCEPTIONS:
        return IAM_EXCEPTIONS[op]
    if provider_of(op) == "azure":
        return op
    src, name = op.split(":", 1)
    return f"{src.split('.')[0]}:{name}"


def test_every_catalogue_operation_is_an_adversary_capability(text=TM):
    cat = load()
    caps = capabilities(text)
    attack_ops = {o for s in cat.values() if s.kind == "attack" for o in s.operations}
    assert set(caps) == attack_ops, "the table lists exactly the attack scenarios' operations"
    for op, (perm, scenarios) in caps.items():
        assert perm == expected_permission(op), op
        using = {sid for sid, s in cat.items() if s.kind == "attack" and op in s.operations}
        assert scenarios == using, (op, scenarios, using)
    benign_ops = {o for s in cat.values() if s.kind == "benign" for o in s.operations}
    assert benign_ops <= attack_ops, "a look-alike operation is also an attack operation, so it is covered"


def test_assumption_labels_used_in_paper_are_defined():
    used = set(re.findall(r"\bA(\d+)\b", PAPER))
    defined = set(re.findall(r"\*\*A(\d+) —", TM))
    assert used and used <= defined, used - defined


def test_required_sections_present():
    for h in ("## 2. Adversary capabilities", "## 3. Defender", "### Dependence on organisation roles",
              "## 4. Assumptions", "## 5. Out of scope", "## 6. The adaptive adversary"):
        assert h in TM
    assert "PutInsightSelectors" in TM and "DeregisterOrganizationDelegatedAdmin" in TM


@pytest.mark.parametrize("old, new", [
    ("| cloudtrail.amazonaws.com:StopLogging | cloudtrail:StopLogging | S2 |\n", ""),
    ("| kms.amazonaws.com:DisableKey | kms:DisableKey | V4 |", "| kms.amazonaws.com:DisableKey | kms:EnableKey | V4 |"),
    ("| ec2.amazonaws.com:DeleteSnapshot | ec2:DeleteSnapshot | S6 |", "| ec2.amazonaws.com:DeleteSnapshot | ec2:DeleteSnapshot | S7 |"),
])
def test_planted_faults_fail(old, new):
    bad = TM.replace(old, new, 1)
    assert bad != TM
    with pytest.raises(AssertionError):
        test_every_catalogue_operation_is_an_adversary_capability(bad)
