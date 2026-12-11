"""Runbooks for every catalogue scenario (tasks 6 and 27)."""
import re
from pathlib import Path

import pytest

from crosswitness.catalogue import load, load_event_types, provider_of
from crosswitness.schema import operation_key

RB = Path(__file__).resolve().parents[1] / "docs/runbooks"
CAT = load()
ET = load_event_types()
REQUIRED = ("## Operations under test", "## Baseline", "## Steps", "## Observations", "## Timing points",
            "## Stop conditions", "## Clean-up")
LAKE = {"V1", "V2", "V3", "V6", "B6", "B7", "B8", "B11"}
OP_RE = re.compile(r"\b[a-z0-9-]+\.amazonaws\.com:[A-Za-z]+\b|\bMicrosoft\.[A-Za-z]+(?:/[A-Za-z]+)+\b")
CAT_OPS = {operation_key(provider_of(o), o) for s in CAT.values() for o in s.operations}


def runbook(sid):
    return (RB / f"{sid}.md").read_text(encoding="utf-8")


def section(text, heading):
    m = re.search(rf"^{re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    return m.group(1) if m else ""


def check(sid, text):
    sc = CAT[sid]
    assert text.startswith(f"# {sid} – "), "title line"
    for h in REQUIRED:
        assert text.count(f"\n{h}\n") == 1, f"{sid}: heading {h}"
    for h in ("## Steps", "## Observations", "## Stop conditions", "## Clean-up"):
        assert section(text, h).strip(), f"{sid}: empty {h}"
    listed = set(re.findall(r"^- `([^`]+)`", section(text, "## Operations under test"), re.M))
    assert listed == set(sc.operations), f"{sid}: operations under test"
    for op in OP_RE.findall(text):
        assert operation_key(provider_of(op), op) in CAT_OPS, f"{sid}: names non-catalogue operation {op}"
    for op in sc.operations:
        if provider_of(op) == "aws":
            line = next(l for l in section(text, "## Operations under test").splitlines() if f"`{op}`" in l)
            want = "not logged by default" if ET[operation_key("aws", op)] == "data" else "a default trail records it"
            assert want in line, f"{sid}: default-logging statement for {op}"
    steps = section(text, "## Steps")
    if sid in LAKE:
        assert re.match(r"\s*1\. \*\*Lake availability check", steps), f"{sid}: Lake check first"
    if any(provider_of(o) == "azure" for o in sc.operations):
        assert "BeginRequest" in text and "operationId" in text, f"{sid}: Azure record note"
    assert "PROTOCOL.md" in text


def test_exactly_one_runbook_per_scenario():
    files = {p.stem for p in RB.glob("*.md")} - {"PROTOCOL"}
    assert files == set(CAT)


@pytest.mark.parametrize("sid", sorted(CAT))
def test_runbook(sid):
    check(sid, runbook(sid))


def test_specific_requirements():
    v2 = runbook("V2")
    i = [v2.index(x) for x in ("disable-federation --", "update-event-data-store --", "delete-event-data-store --")]
    assert i == sorted(i), "V2 keeps the documented order"
    assert "restore-event-data-store" in section(v2, "## Clean-up")
    v4 = runbook("V4")
    assert "attacker-account" in v4 and "victim-account" in v4
    v5 = runbook("V5")
    assert "Arm C – overwrite" in v5 and "data events on for the log bucket only" in v5
    v6 = runbook("V6")
    assert "second isolated test account" in v6 and "B11 control" in v6 and "event data store's" in v6


def test_protocol_sections():
    p = (RB / "PROTOCOL.md").read_text(encoding="utf-8")
    for n in range(1, 11):
        assert f"## P{n}." in p
    for state in ("not generated", "not collected", "delayed", "deleted", "inaccessible", "not recovered", "surviving"):
        assert f"| {state} |" in p
    assert "Dhooghe" in p and "wilson_trials_needed" in p


@pytest.mark.parametrize("mutate", [
    lambda t: t.replace("## Clean-up", "## Cleanup"),
    lambda t: t.replace("- `cloudtrail.amazonaws.com:PutEventSelectors`", "- `cloudtrail.amazonaws.com:PutEventSelectorz`"),
    lambda t: t + "\nAlso call `cloudtrail.amazonaws.com:CreateTrail`.\n",
    lambda t: t.replace("a default trail records it", "logged sometimes"),
    lambda t: t.replace("# S1 – ", "# S9 – "),
])
def test_planted_faults_fail(mutate):
    text = runbook("S1")
    bad = mutate(text)
    assert bad != text
    with pytest.raises(AssertionError):
        check("S1", bad)
