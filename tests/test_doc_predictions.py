"""Documentation-prediction table (queue task 68): one row per attack arm, valid classes, dated sources,
agreement with the catalogue's documented waits and with docs/DOC_PREDICTIONS.md. Planted faults below."""
import copy
import json
import re
from importlib import resources
from pathlib import Path

import pytest

from crosswitness.catalogue import load

ROOT = Path(__file__).resolve().parents[1]
CAT = load()
CLASSES = {"a", "b", "c"}
WINDOW_KINDS = {"zero", "fixed", "typical", "unbounded", "undocumented"}
ACCESS = {"read-directly", "abstract-only", "search-summary", "reasoning"}
DATE = re.compile(r"^2026-\d{2}-\d{2}$")


def doc():
    return json.loads(resources.files("crosswitness").joinpath("data/doc_predictions.json").read_text(encoding="utf-8"))


def runbook_arms(sid):
    text = (ROOT / "docs/runbooks" / f"{sid}.md").read_text(encoding="utf-8")
    arms = set(re.findall(r"^- \*\*(?:[A-Za-z]+ )?[Aa]rm ([A-Z])\b", text, re.M))
    return arms or {"A"}


def problems(d) -> list[str]:
    out = []
    rows = d.get("rows", [])
    keys = [(r["scenario"], r["arm"]) for r in rows]
    if len(keys) != len(set(keys)):
        out.append("duplicate (scenario, arm) rows")
    want = {(sid, a) for sid, s in CAT.items() if s.kind == "attack" for a in runbook_arms(sid)}
    if set(keys) != want:
        out.append(f"rows differ from the runbooks' attack arms: missing {sorted(want - set(keys))}, extra {sorted(set(keys) - want)}")
    for r in rows:
        tag = f"{r['scenario']} {r['arm']}"
        if r.get("class") not in CLASSES:
            out.append(f"{tag}: class {r.get('class')!r}")
        for wk in ("window_read_only", "window_owner"):
            w = r.get(wk, {})
            if w.get("kind") not in WINDOW_KINDS:
                out.append(f"{tag}: {wk} kind {w.get('kind')!r}")
            if w.get("kind") == "zero" and w.get("hours") != 0:
                out.append(f"{tag}: {wk} zero window must have hours 0")
            if w.get("kind") in ("fixed", "typical") and not w.get("hours"):
                out.append(f"{tag}: {wk} {w.get('kind')} window needs hours")
        if r.get("class") == "c" and not any(r[k]["kind"] == "undocumented" for k in ("window_read_only", "window_owner")):
            out.append(f"{tag}: class (c) but no undocumented window")
        if not r.get("sources"):
            out.append(f"{tag}: no source")
        for s in r.get("sources", []):
            if not DATE.match(str(s.get("read_on", ""))):
                out.append(f"{tag}: undated source {s.get('ref')}")
            if s.get("access") not in ACCESS:
                out.append(f"{tag}: access label {s.get('access')!r}")
            if not s.get("ref") or not s.get("basis"):
                out.append(f"{tag}: source needs ref and basis")
        if not r.get("lost") or not isinstance(r.get("survivors"), list):
            out.append(f"{tag}: lost and survivors are required")
    # every documented wait in the catalogue appears as the reader's or the owner's window
    by = {(r["scenario"], r["arm"]): r for r in rows}
    for sid, s in CAT.items():
        for w in s.documented_wait:
            r = by.get((sid, w.arm))
            if r is None:
                continue
            ok = any(r[k]["kind"] == w.kind and r[k].get("hours") == w.hours for k in ("window_read_only", "window_owner"))
            if not ok:
                out.append(f"{sid} {w.arm}: documented_wait {w.kind} {w.hours} h is in neither window")
    return out


def test_table_is_complete_and_valid():
    assert problems(doc()) == []


def test_frozen_and_counts():
    d = doc()
    assert d["frozen_on"] == "2026-12-14"
    assert sum(r["class"] == "c" for r in d["rows"]) >= 1
    s7 = [r for r in d["rows"] if r["scenario"] == "S7"]
    assert s7 and all(r["class"] == "c" for r in s7), "Azure documents no soft delete for disks or snapshots (14 Dec 2026)"


def test_markdown_agrees_with_json():
    md = (ROOT / "docs/DOC_PREDICTIONS.md").read_text(encoding="utf-8")
    rows = [l for l in md.splitlines() if re.match(r"^\| [SV]\d ", l)]
    d = doc()
    assert len(rows) == len(d["rows"])
    for line, r in zip(rows, d["rows"]):
        cells = [c.strip() for c in line.strip("|").split("|")]
        assert cells[0].startswith(f"{r['scenario']} {r['arm']} ") and cells[1] == r["class"], line


def _first(d, sid, arm):
    return next(r for r in d["rows"] if r["scenario"] == sid and r["arm"] == arm)


@pytest.mark.parametrize("fault", [
    lambda d: d["rows"].pop(),
    lambda d: _first(d, "S1", "A").update({"class": "d"}),
    lambda d: _first(d, "S4", "A")["sources"][0].update({"read_on": "13 Dec"}),
    lambda d: _first(d, "V4", "B")["window_owner"].update({"hours": 168}),
    lambda d: _first(d, "S7", "A")["window_read_only"].update({"kind": "zero", "hours": 0}) or
              _first(d, "S7", "A")["window_owner"].update({"kind": "zero", "hours": 0}),
    lambda d: d["rows"].append(copy.deepcopy(d["rows"][0])),
])
def test_planted_faults(fault):
    d = copy.deepcopy(doc())
    fault(d)
    assert problems(d)


# --- task 87: scenarios whose documented read-only window is positive --------------------------------------
LAKE = {"V1", "V2", "V3", "V6"}  # outside the measured set (task 62)


def read_only_savable(d) -> set[str]:
    """Measured-set scenarios with at least one arm whose read-only window is documented as positive
    (fixed or typical with hours > 0, or unbounded): the scenarios RQ2 can count on to differ."""
    out = set()
    for r in d["rows"]:
        w = r["window_read_only"]
        if r["scenario"] in LAKE:
            continue
        if w["kind"] == "unbounded" or (w["kind"] in ("fixed", "typical") and (w.get("hours") or 0) > 0):
            out.add(r["scenario"])
    return out


def test_documented_read_only_windows_match_the_plan():
    # EXPERIMENT_PLAN.md (Power, 15 Dec 2026) states k = 4 by documentation: S4, S5, V7 and V8.
    assert read_only_savable(doc()) == {"S4", "S5", "V7", "V8"}
    plan = (ROOT / "docs/paper/EXPERIMENT_PLAN.md").read_text(encoding="utf-8")
    assert "k = 4 by documentation" in plan


def test_v8_read_only_window_planted_fault():
    d = copy.deepcopy(doc())
    for r in d["rows"]:
        if r["scenario"] == "V8":
            r["window_read_only"] = {"kind": "zero", "hours": 0, "how": "planted"}
    assert "V8" not in read_only_savable(d)
    assert read_only_savable(d) != read_only_savable(doc())
