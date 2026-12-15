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
    s5 = runbook("S5")
    assert "StorageBlobLogs" in section(s5, "## Observations") and "resource-log markers" in section(s5, "## Arms")
    v7 = runbook("V7")
    assert "at least 31 days before t0" in v7 and "--dry-run" in v7 and "+24 h" in v7


def test_protocol_sections():
    p = (RB / "PROTOCOL.md").read_text(encoding="utf-8")
    for n in range(1, 11):
        assert f"## P{n}." in p
    for state in ("not generated", "not collected", "delayed", "deleted", "inaccessible", "not recovered", "surviving"):
        assert f"| {state} |" in p
    assert "Dhooghe" in p and "wilson_trials_needed" in p


HORIZON_RE = re.compile(r"^- Horizon, arm ([A-Z]): \+(\d+) (min|h|d)\b(.*)$", re.M)
UNIT_H = {"min": 1 / 60, "h": 1, "d": 24}
WAITING = sorted(s.id for s in CAT.values() if s.documented_wait)


def horizons(text):
    """Arm -> (horizon in hours, rest of the line) from the runbook's '## Timing points' section."""
    out = {}
    for arm, n, unit, rest in HORIZON_RE.findall(section(text, "## Timing points")):
        assert arm not in out, f"arm {arm}: more than one horizon line"
        out[arm] = (int(n) * UNIT_H[unit], rest)
    return out


def check_waits(sid, text):
    """Every documented wait of the scenario is covered by its arm's horizon (PROTOCOL P3, task 67)."""
    arms = set(re.findall(r"^- \*\*Arm ([A-Z])\b", section(text, "## Arms"), re.M))
    hz = horizons(text)
    assert set(hz) <= arms, f"{sid}: horizon for an arm the runbook does not define: {sorted(set(hz) - arms)}"
    for w in CAT[sid].documented_wait:
        assert w.arm in arms, f"{sid}: documented_wait names arm {w.arm}, which the runbook does not define"
        assert w.arm in hz, f"{sid}: arm {w.arm} has a documented wait but no '- Horizon, arm {w.arm}:' line"
        hours, rest = hz[w.arm]
        assert hours >= w.required_horizon_hours(), (
            f"{sid} arm {w.arm}: horizon {hours} h is shorter than the documented {w.kind} wait needs "
            f"({w.required_horizon_hours()} h)")
        if w.censored_by_design:
            assert "right-censored" in rest, f"{sid} arm {w.arm}: {w.kind} wait, so the line must say right-censored"


def test_documented_waits_are_recorded_where_expected():
    # Scenarios whose provider documents a removal wait (reading notes 13 Dec 2026). A scenario dropping
    # out of this set silently would let its horizon shrink unchecked.
    assert set(WAITING) >= {"S4", "S5", "S6", "V2", "V3", "V4", "V7"}
    for s in CAT.values():
        for w in s.documented_wait:
            assert w.source.startswith(("https://", "botocore ")), f"{s.id} arm {w.arm}: source"


@pytest.mark.parametrize("sid", WAITING)
def test_runbook_horizon_covers_documented_wait(sid):
    check_waits(sid, runbook(sid))


def test_required_horizon_rule():
    s5b = next(w for w in CAT["S5"].documented_wait if w.arm == "B")
    assert (s5b.kind, s5b.hours, s5b.required_horizon_hours()) == ("fixed", 720, 792)
    s6b = next(w for w in CAT["S6"].documented_wait if w.arm == "B")
    assert s6b.required_horizon_hours() == 48  # the 24 h floor of the margin
    s4a = next(w for w in CAT["S4"].documented_wait if w.arm == "A")
    assert (s4a.kind, s4a.required_horizon_hours(), s4a.censored_by_design) == ("typical", 144, True)
    s5c = next(w for w in CAT["S5"].documented_wait if w.arm == "C")
    assert (s5c.kind, s5c.required_horizon_hours(), s5c.censored_by_design) == ("unbounded", 48, True)
    v3b = next(w for w in CAT["V3"].documented_wait if w.arm == "B")
    assert (v3b.hours, v3b.required_horizon_hours()) == (None, 0.0)


@pytest.mark.parametrize("sid, mutate", [
    ("S5", lambda t: t.replace("- Horizon, arm B: +34 d", "- Horizon, arm B: +72 h")),    # the original fault
    ("S5", lambda t: t.replace("- Horizon, arm A: +34 d", "- Horizon, arm A: +32 d")),    # wait met, margin not
    ("S4", lambda t: t.replace("- Horizon, arm A: +7 d", "- Horizon, arm A: +72 h")),     # on the typical bound
    ("S4", lambda t: t.replace("right-censored by design at +14 d", "complete at +14 d")),
    ("V4", lambda t: t.replace("- Horizon, arm B: +9 d", "- Horizon, arm B: +7 d")),      # KMS's extra 24 h
    ("V2", lambda t: t.replace("- Horizon, arm A: +8 d", "- Horizon arm A: +8 d")),       # unparseable line
    ("S6", lambda t: t.replace("- Horizon, arm B:", "- Horizon, arm E:")),                # arm not defined
    ("S5", lambda t: t.replace("- Horizon, arm C: +7 d", "- Horizon, arm C: +24 h")),     # unbounded, 24 h partial bound
    ("V7", lambda t: t.replace("- Horizon, arm A: +8 d", "- Horizon, arm A: +96 h")),     # on the 24 h + 72 h bound
    ("V7", lambda t: t.replace("right-censored by design at +8 d", "complete at +8 d")),  # arm C undocumented
])
def test_planted_horizon_faults_fail(sid, mutate):
    text = runbook(sid)
    bad = mutate(text)
    assert bad != text
    with pytest.raises(AssertionError):
        check_waits(sid, bad)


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


ISO_RE = re.compile(r"^- Isolation unit, arm ([A-Z]): (.+)$", re.M)
LONG_H = 7 * 24


def isolation_problems(sid, text):
    """Task 74: every arm whose horizon exceeds 7 days names its per-trial isolation unit, so its n trials
    can run in parallel (PROTOCOL P6)."""
    timing = section(text, "## Timing points")
    units = dict(ISO_RE.findall(timing))
    return [f"{sid} arm {arm}: horizon {h:g} h but no '- Isolation unit, arm {arm}:' line"
            for arm, (h, _) in horizons(text).items() if h > LONG_H and not units.get(arm, "").strip()]


@pytest.mark.parametrize("sid", sorted(s for s in CAT if CAT[s].kind == "attack"))
def test_long_horizon_arms_name_their_isolation_unit(sid):
    assert isolation_problems(sid, runbook(sid)) == []


def test_long_horizon_arms_are_the_expected_ones():
    long_arms = {(s, a) for s in CAT if CAT[s].kind == "attack" for a, (h, _) in horizons(runbook(s)).items() if h > LONG_H}
    assert long_arms == {("S5", "A"), ("S5", "B"), ("S4", "C"), ("V7", "A"), ("V7", "B"), ("V7", "C"), ("V4", "B"), ("V2", "A")}


@pytest.mark.parametrize("sid, mutate", [
    ("S5", lambda t: t.replace("- Isolation unit, arm A:", "- Isolation, arm A:")),
    ("V4", lambda t: t.replace("- Isolation unit, arm B:", "- Isolation unit, arm C:")),
    ("V7", lambda t: t.replace("- Isolation unit, arm C:", "- Isolation unit, arm C: \n-")),
])
def test_isolation_unit_planted_faults(sid, mutate):
    text = runbook(sid)
    bad = mutate(text)
    assert bad != text and isolation_problems(sid, bad) != []
