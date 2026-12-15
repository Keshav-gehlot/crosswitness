"""Documentation-prediction table (queue task 68)."""
import copy
from pathlib import Path

import pytest

from crosswitness import doc_predictions as dp
from crosswitness.catalogue import load

ROOT = Path(__file__).resolve().parents[1]
CAT = load()
ARMS = {s: dp.runbook_arms((ROOT / f"docs/runbooks/{s}.md").read_text(encoding="utf-8")) for s in CAT}
DOC = dp.read()


def test_shipped_table_is_valid_and_complete():
    preds = dp.parse(DOC, CAT, ARMS)
    attacks = {s for s, sc in CAT.items() if sc.kind == "attack"}
    assert {p.scenario for p in preds} == attacks
    assert all(ARMS[s] for s in attacks), "every attack runbook defines its arms"


def test_markdown_matches_json():
    text = (ROOT / "docs/DOC_PREDICTIONS.md").read_text(encoding="utf-8")
    assert dp.markdown_table(dp.parse(DOC, CAT, ARMS)) in text
    assert "**Status: draft.**" in text if DOC["status"] == "draft" else "**Status: frozen" in text


def test_s7_answers_the_soft_delete_question():
    row = next(r for r in DOC["rows"] if r["scenario"] == "S7" and r["arm"] == "B")
    assert "permanent" in row["lost"][0] and row["class"] == "a"


def _mut(fn):
    d = copy.deepcopy(DOC)
    fn(d)
    return d


def _row(d, sid, arm):
    return next(r for r in d["rows"] if r["scenario"] == sid and r["arm"] == arm)


@pytest.mark.parametrize("mutate, msg", [
    (lambda d: d["rows"].pop(), "no prediction"),
    (lambda d: d["rows"].append(copy.deepcopy(d["rows"][0])), "more than one row"),
    (lambda d: _row(d, "S1", "A").update({"class": "d"}), "class"),
    (lambda d: _row(d, "S1", "A").update({"arm": "Z"}), "no such arm"),
    (lambda d: _row(d, "S1", "A").update({"sources": ["nope"]}), "source"),
    (lambda d: d["sources"]["eh"].update({"read_on": "Dec 2026"}), "read_on"),
    (lambda d: d["sources"]["eh"].update({"access": "memory"}), "access"),
    (lambda d: _row(d, "V4", "B")["window_owner"].update({"hours": 168}), "documented wait"),
    (lambda d: _row(d, "S5", "B")["window_read_only"].update({"kind": "typical"}) or _row(d, "S5", "B")["window_owner"].update({"kind": "typical"}), "documented wait"),
    (lambda d: _row(d, "S2", "A")["window_read_only"].update({"hours": 3}), "zero window"),
    (lambda d: _row(d, "S2", "A").update({"lost": []}), "lost set"),
    (lambda d: _row(d, "S2", "A").update({"scenario": "B2"}), "not an attack"),
    (lambda d: d.update({"status": "final"}), "status"),
])
def test_planted_faults_are_rejected(mutate, msg):
    with pytest.raises(dp.PredictionError, match=msg):
        dp.parse(_mut(mutate), CAT, ARMS)


def test_runbook_arm_parser():
    assert dp.runbook_arms("## Arms\n\n- **Arm A – x:** y\n- **AWS arm B:** z\n\n## Steps\n- **Arm C:** no\n") == {"A", "B"}
