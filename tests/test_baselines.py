"""Tests for the pinned baseline rule set (task 18): data/baselines.json and docs/BASELINES.md."""

import copy
import re
from pathlib import Path

import pytest

from crosswitness.baselines import (BaselineError, _read, coverage, load_baselines, parse, rules_for_operation,
                                    unmatched_operations)
from crosswitness.catalogue import load, provider_of
from crosswitness.schema import operation_key

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "BASELINES.md"
DASH = "–"


@pytest.fixture(scope="module")
def cat():
    return load()


@pytest.fixture(scope="module")
def rules(cat):
    return load_baselines(cat)


@pytest.fixture(scope="module")
def doc_text():
    return DOC.read_text(encoding="utf-8")


def _short(op):
    return op.split(":", 1)[1] if ".amazonaws.com:" in op else op


# ---------- the pin itself ----------

def test_pin_loads(rules):
    assert len(rules) == 16
    assert {r.vendor for r in rules.values()} == {"elastic", "sigma", "sentinel", "guardduty"}


def test_every_matched_operation_is_in_the_catalogue(cat, rules):
    # Independent of parse(): recompute the catalogue's operation keys here.
    known = {operation_key(provider_of(o), o) for s in cat.values() for o in s.operations}
    for r in rules.values():
        for op in r.matched_operations:
            assert operation_key(provider_of(op), op) in known, f"{r.key}: {op} not in catalogue"


def test_other_operations_are_not_catalogue_operations(cat, rules):
    bare = {o.split(":", 1)[1] for s in cat.values() for o in s.operations if ":" in o}
    for r in rules.values():
        for op in r.other_operations:
            assert op.split(":", 1)[-1] not in bare, f"{r.key}: {op} is a catalogue operation"


def test_task_18_facts(cat, rules):
    kms = rules["ELA-06"]
    assert kms.name == "AWS KMS Customer Managed Key Disabled or Scheduled for Deletion"
    assert kms.version == "115" and kms.excludes_iac_user_agents
    assert set(kms.matched_operations) == {"kms.amazonaws.com:DisableKey", "kms.amazonaws.com:ScheduleKeyDeletion"}
    # V6: no pinned rule matches the Lake channel resource-policy operations.
    for op in ("cloudtrail.amazonaws.com:DeleteResourcePolicy", "cloudtrail.amazonaws.com:PutResourcePolicy"):
        assert rules_for_operation(op, rules) == []
    assert coverage(rules, cat)["V6"] == []
    # Every V4 operation is in the catalogue and at least the KMS steps are matched.
    assert set(rules_for_operation("kms.amazonaws.com:DisableKey", rules)) == {"ELA-06"}


# ---------- failure controls: planted faults must make parse() fail for the stated reason ----------

def _plant(mutate):
    doc = copy.deepcopy(_read())
    mutate(doc)
    return doc


def _rule(doc, key):
    return next(r for r in doc["rules"] if r["key"] == key)


FAULTS = {
    "matched op typo": (lambda d: _rule(d, "ELA-01").__setitem__("matched_operations", ["cloudtrail.amazonaws.com:StopLoggin"]),
                        "not in the scenario catalogue"),
    "matched op from another service": (lambda d: _rule(d, "ELA-02").__setitem__("matched_operations", ["ec2.amazonaws.com:DeleteTrail"]),
                                        "not in the scenario catalogue"),
    "catalogue op hidden in other_operations": (lambda d: _rule(d, "SEN-01")["other_operations"].append("logs.amazonaws.com:PutRetentionPolicy"),
                                                "belongs in matched_operations"),
    "bare catalogue name in other_operations": (lambda d: _rule(d, "SEN-01")["other_operations"].append("StopLogging"),
                                                "belongs in matched_operations"),
    "no matched operation": (lambda d: _rule(d, "SIG-02").__setitem__("matched_operations", []),
                             "matches no catalogue operation"),
    "duplicate key": (lambda d: d["rules"].append(copy.deepcopy(_rule(d, "ELA-01"))), "duplicate rule key"),
    "duplicate rule_id": (lambda d: _rule(d, "ELA-02").__setitem__("rule_id", _rule(d, "ELA-01")["rule_id"]),
                          "rule_id missing or repeated"),
    "unknown vendor": (lambda d: _rule(d, "ELA-01").__setitem__("vendor", "splunk"), "vendor must be one of"),
    "unpinned version": (lambda d: _rule(d, "ELA-03").update(version=None, last_modified=None), "needs a version"),
    "IaC flag disagrees": (lambda d: _rule(d, "ELA-06").__setitem__("excludes_iac_user_agents", False),
                           "excludes_iac_user_agents disagrees"),
    "missing field": (lambda d: _rule(d, "GD-01").pop("sources"), "missing field"),
    "no pin date": (lambda d: d.pop("pinned_on"), "pinned_on"),
}


@pytest.mark.parametrize("name", sorted(FAULTS))
def test_parse_rejects_planted_fault(cat, name):
    mutate, reason = FAULTS[name]
    with pytest.raises(BaselineError, match=re.escape(reason)):
        parse(_plant(mutate), cat)


def test_clean_pin_passes_the_same_parse(cat):
    assert len(parse(_plant(lambda d: None), cat)) == 16


# ---------- docs/BASELINES.md agrees with the JSON and with the computed coverage ----------

def _table_rows(text, header_start):
    """Rows of the markdown table whose header line starts with header_start."""
    lines = text.splitlines()
    i = next(n for n, l in enumerate(lines) if l.startswith(header_start))
    rows = []
    for line in lines[i + 2:]:
        if not line.startswith("|"):
            break
        rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


def doc_problems(text, rules, cat):
    """Every disagreement between the doc and the pin; empty when they agree."""
    problems = []
    rows = {r[0]: r for r in _table_rows(text, "| Key | Vendor | Rule |")}
    if set(rows) != set(rules):
        problems.append(f"rule rows {sorted(set(rows) ^ set(rules))} differ")
    for key, r in rules.items():
        row = rows.get(key)
        if not row:
            continue
        want = [r.name, r.rule_id, r.version or DASH, r.last_modified or DASH,
                ", ".join(_short(o) for o in r.matched_operations)]
        got = [row[2], row[3], row[4], row[5], row[6]]
        if want != got:
            problems.append(f"{key}: doc says {got}, pin says {want}")
    cov = coverage(rules, cat)
    cov_rows = {r[0]: r for r in _table_rows(text, "| Scenario | Kind |")}
    if set(cov_rows) != set(cat):
        problems.append(f"coverage rows {sorted(set(cov_rows) ^ set(cat))} differ")
    for sid, keys in cov.items():
        row = cov_rows.get(sid)
        if row and (row[1] != cat[sid].kind or row[2] != (", ".join(keys) or "none")):
            problems.append(f"coverage {sid}: doc says {row[1:]}, computed {cat[sid].kind}, {keys}")
    section = text.split("## Catalogue operations no pinned rule matches", 1)[1].split("\n## ", 1)[0]
    listed = sorted(m for m in re.findall(r"^- (\S+)$", section, re.M))
    if listed != unmatched_operations(rules, cat):
        problems.append(f"unmatched list {listed} != {unmatched_operations(rules, cat)}")
    return problems


def test_doc_agrees_with_pin(doc_text, rules, cat):
    assert doc_problems(doc_text, rules, cat) == []


DOC_FAULTS = {
    "wrong KMS version": lambda t: t.replace("| 6951f15e-533c-4a60-8014-a3c3ab851a1b | 115 |", "| 6951f15e-533c-4a60-8014-a3c3ab851a1b | 114 |"),
    "rule row dropped": lambda t: "\n".join(l for l in t.splitlines() if not l.startswith("| SIG-02 |")),
    "coverage row wrong": lambda t: t.replace("| V6 | attack | none |", "| V6 | attack | ELA-02 |"),
    "coverage row missing": lambda t: t.replace("| B11 | benign | none |\n", ""),
    "unmatched op missing": lambda t: t.replace("- cloudtrail.amazonaws.com:DeleteResourcePolicy\n", ""),
    "matched ops cell wrong": lambda t: t.replace("| 2026-09-18 | DisableKey, ScheduleKeyDeletion |", "| 2026-09-18 | DisableKey |"),
}


@pytest.mark.parametrize("name", sorted(DOC_FAULTS))
def test_doc_check_catches_planted_fault(doc_text, rules, cat, name):
    planted = DOC_FAULTS[name](doc_text)
    assert planted != doc_text, "the planted fault did not change the doc"
    assert doc_problems(planted, rules, cat), f"doc check missed: {name}"


def test_doc_states_v6_and_iac_findings(doc_text):
    assert "no shipped rule we read matches DeleteResourcePolicy or PutResourcePolicy on a CloudTrail Lake channel" in doc_text
    assert "ELA-03, ELA-05, ELA-06, ELA-07 and ELA-08 drop events whose user agent contains Terraform or Pulumi" in doc_text


def test_iac_finding_names_exactly_the_excluding_rules(doc_text, rules):
    excluding = sorted(k for k, r in rules.items() if r.excludes_iac_user_agents)
    assert excluding == ["ELA-03", "ELA-05", "ELA-06", "ELA-07", "ELA-08"]


def test_lookalike_and_v4_statements_hold(cat, rules):
    cov = coverage(rules, cat)
    for benign, attack in (("B1", "S1"), ("B4", "S7"), ("B9", "V4"), ("B10", "V5")):
        assert cov[benign] == cov[attack], (benign, attack)
    assert set(cov["B2"]) == (set(cov["S2"]) - {"ELA-01"}) | set(cov["S3"])
    # V4 without UpdateTrail: only the two KMS rules match its key operations.
    key_ops = [o for o in cat["V4"].operations if o.startswith("kms.")]
    assert sorted({k for o in key_ops for k in rules_for_operation(o, rules)}) == ["ELA-06", "ELA-07"]
