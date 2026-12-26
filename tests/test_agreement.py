"""Measured states against the frozen documentation predictions, with planted disagreements."""
import json
from importlib import resources

import pytest

from crosswitness import agreement as ag

H = 3600.0


def load(name):
    return json.loads(resources.files("crosswitness").joinpath(f"data/{name}").read_text(encoding="utf-8"))


def state(arm, source, trial="T1", state="not collected", lost=True, low=None, high=None, written=1200.0, kind="azure", censored=False):
    sc, a = arm.split()
    return {"scenario": sc, "arm": a, "source": source, "trial_id": trial, "marker": f"{trial}-{written}", "state": state, "lost": lost,
            "censored": censored, "window_low_s": low, "window_high_s": high, "written_s": written, "kind": kind}


def one(states, arm, source):
    return next(r for r in ag.compare(states) if (r["arm"], r["source"]) == (arm, source))


def test_every_predicted_arm_has_cells_and_known_scopes():
    preds = {f"{r['scenario']} {r['arm']}" for r in load("doc_predictions.json")["rows"]}
    cells = load("prediction_cells.json")["cells"]
    assert preds - set(cells) == {"S8 A", "S8 B", "S8 C", "S8 D"} and set(cells) <= preds
    no_loss = set(load("arm_operations.json")["no_loss"]) - {"S5 D"}      # S5 D moves data out of the reader's reach
    for arm, c in cells.items():
        assert bool(c["lost"]) == (arm not in no_loss), arm
        for _, scope in c["lost"] + c["kept"]:
            when, _, kind = scope.partition("/")
            assert when in ("all", "after", "before") or float(when.removeprefix("older:")) > 0, arm
            assert kind in ("", "azure", "azure_blob", "aws_data", "aws_management"), arm


@pytest.mark.parametrize("window, low, high, lost, want", [
    ({"kind": "zero", "hours": 0}, None, None, True, True), ({"kind": "zero", "hours": 0}, 0.0, 300.0, True, True),
    ({"kind": "zero", "hours": 0}, -300.0, 0.0, True, True), ({"kind": "zero", "hours": 0}, 300.0, 900.0, True, False),
    ({"kind": "zero", "hours": 0}, 24 * H, None, False, False),
    ({"kind": "fixed", "hours": 720}, 29 * 24 * H, 31 * 24 * H, True, True), ({"kind": "fixed", "hours": 720}, 2 * H, 6 * H, True, False),
    ({"kind": "fixed", "hours": 720}, 34 * 24 * H, None, False, False),
    ({"kind": "typical", "hours": 72}, 48 * H, 72 * H, True, True), ({"kind": "typical", "hours": 72}, 72 * H, 96 * H, True, False),
    ({"kind": "undocumented"}, 0.0, 300.0, True, None), (None, 24 * H, None, False, True), (None, 0.0, 300.0, True, False)])
def test_a_marker_agrees_only_inside_the_documented_window(window, low, high, lost, want):
    row = state("S3 A", "azure.workspace", state="deleted" if lost else "surviving", lost=lost, low=low, high=high, censored=not lost)
    assert ag.marker_agrees(row, window) is want


def test_recoverable_evidence_is_not_lost_and_unreadable_evidence_is():
    assert ag.marker_agrees(state("V5 A", "aws.trail_s3", state="deleted", censored=True, low=0.0), None) is True
    assert ag.marker_agrees(state("V4 B", "aws.trail_s3", state="inaccessible", lost=False), {"kind": "zero", "hours": 0}) is True


def test_a_cell_needs_more_than_half_of_its_trials():
    rows = lambda bad: [state("S3 A", "azure.workspace", f"T{i}", **({"state": "surviving", "lost": False, "low": 24 * H} if i < bad else {}))
                        for i in range(5)]
    assert one(rows(2), "S3 A", "azure.workspace")["agrees"] is True and one(rows(3), "S3 A", "azure.workspace")["agrees"] is False


def test_what_cannot_be_judged_is_not_judged():
    near = [state("S3 A", "azure.workspace", written=w, state="surviving", lost=False) for w in (-600.0, 120.0)]
    assert one(near, "S3 A", "azure.workspace")["agrees"] is None                     # could still have been on its way
    assert ag.compare([state("S3 A", "azure.workspace", state="uncontrolled", lost=False)]) == []
    silent = one([state("S7 A", "azure.snapshots", state="deleted", low=0.0, high=300.0, kind="resource", written=-H)], "S7 A", "azure.snapshots")
    assert silent["agrees"] is None and silent["judged"] == 0 and "undocumented" in silent["predicted"]
    assert one([state("S3 A", "azure.resource_graph", state="surviving", lost=False)], "S3 A", "azure.resource_graph")["predicted"] == "not predicted"


def test_the_stop_rule_uses_the_registered_thresholds():
    rows = lambda yes, no: [{"class": "a", "agrees": True}] * yes + [{"class": "a", "agrees": False}] * no + [{"class": "c", "agrees": None}]
    assert ag.stop_rule(rows(9, 1), 0.09)["stop_rule_met"] is True
    assert ag.stop_rule(rows(8, 2), 0.09)["stop_rule_met"] is False and ag.stop_rule(rows(9, 1), 0.10)["stop_rule_met"] is False
    assert ag.stop_rule(rows(0, 0), 0.0)["stop_rule_met"] is None and ag.stop_rule(rows(9, 1), None)["stop_rule_met"] is None
