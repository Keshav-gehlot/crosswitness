"""Does a measurement agree with what the provider's documentation predicted? (H0doc and the stop rule)

Input: the marker states of an export (states.jsonl) and the prediction table frozen before the pilot
(data/doc_predictions.json). data/prediction_cells.json says which source and which markers each prediction is about.

A marker agrees when
* it was predicted to stay and is still retrievable at the classifying pass, or
* it was predicted lost, is lost, and its measured interval (last pass that had it, first pass that lacked it] fits
  the documented window: zero = not seen after the first pass at t0; fixed = the documented time lies in the
  interval; typical = gone before the documented time was over.
Where the documentation gives no time (unbounded, undocumented) nothing can agree or disagree: the cell is listed with
``agrees`` empty. Markers written within the delivery delay before t0 or the first grid step after it are not judged,
and uncontrolled, unobserved and in-flight states never are.

A trial agrees when every judged marker does; a cell (arm x source) when more than half of its trials do. A cell that
wrongly counts as a disagreement would support the paper's novelty claim, so ties and single outliers do not.
"""
from __future__ import annotations

import json
from importlib import resources

from .collect.classify import NOT_P4, SETTLE_S

GRID_S = 300.0
STOP_AGREE, STOP_BINDS = 0.90, 0.10       # EXPERIMENT_PLAN.md, 26 Dec 2026


def _data(name: str) -> dict:
    return json.loads(resources.files("crosswitness").joinpath(f"data/{name}").read_text(encoding="utf-8"))


def _in_scope(row: dict, scope: str) -> bool:
    when, _, kind = scope.partition("/")
    if kind and row.get("kind") != kind:
        return False
    w = float(row["written_s"])
    if row.get("kind") != "resource" and -SETTLE_S < w <= GRID_S:
        return False
    if when.startswith("older:"):
        return -w >= float(when[6:]) * 86400
    return {"all": True, "after": w > 0, "before": w <= 0}[when]


def marker_agrees(row: dict, window: dict | None) -> bool | None:
    """``window`` is the documented window of a predicted loss, or None for evidence predicted to stay."""
    # censored: a listed method still retrieved it. Inaccessible: there, but a read-only defender cannot read it.
    lost = (bool(row["lost"]) and not row.get("censored")) or row["state"] == "inaccessible"
    if window is None:
        return not lost and row["state"] in ("surviving", "deleted")
    kind = window["kind"]
    if kind in ("unbounded", "undocumented"):
        return None
    if not lost:
        return False
    low, high = max(0.0, row["window_low_s"] or 0.0), row["window_high_s"]
    due = float(window["hours"]) * 3600
    if kind == "zero":
        return low <= 0
    if kind == "typical":
        return low < due
    return low <= due and (high is None or due <= high)


def compare(states: list[dict]) -> list[dict]:
    """One row per arm and source that was measured, in arm order."""
    preds = {f"{r['scenario']} {r['arm']}": r for r in _data("doc_predictions.json")["rows"]}
    cells = _data("prediction_cells.json")["cells"]
    by: dict[tuple, dict[str, list[dict]]] = {}
    for s in states:
        arm = f"{s['scenario']} {s['arm']}"
        if arm in preds and s["state"] not in (*NOT_P4, "not generated"):
            by.setdefault((arm, s["source"]), {}).setdefault(s["trial_id"], []).append(s)
    out = []
    for (arm, source), trials in sorted(by.items(), key=lambda kv: (kv[0][0][0], int(kv[0][0][1:].split()[0]), kv[0])):
        p, c = preds[arm], cells.get(arm, {"lost": [], "kept": []})
        window = p["window_owner" if c.get("window") == "owner" else "window_read_only"]
        parts = [(sc, window) for src, sc in c["lost"] if src == source] + [(sc, None) for src, sc in c["kept"] if src == source]
        verdicts = []
        for rows in trials.values():
            judged = [marker_agrees(r, w) for r in rows for sc, w in parts if _in_scope(r, sc)]
            judged = [v for v in judged if v is not None]
            if judged:
                verdicts.append(all(judged))
        silent = any(w is not None and w["kind"] in ("unbounded", "undocumented") for _, w in parts)
        out.append({"arm": arm, "source": source, "class": p["class"],
                    "predicted": "not predicted" if not parts else "stays" if all(w is None for _, w in parts)
                    else f"lost, {window['kind']}" + (f" {window['hours']} h" if window.get("hours") else ""),
                    "trials": len(trials), "judged": 0 if silent else len(verdicts), "agreeing": 0 if silent else sum(verdicts),
                    "agrees": None if silent or not verdicts else 2 * sum(verdicts) > len(verdicts)})
    return out


def stop_rule(rows: list[dict], deadline_binds: float | None) -> dict:
    """The pre-registered stop condition: documentation confirmed, and deadlines rarely matter."""
    a = [r for r in rows if r["class"] == "a" and r["agrees"] is not None]
    share = sum(r["agrees"] for r in a) / len(a) if a else None
    met = None if share is None or deadline_binds is None else share >= STOP_AGREE and deadline_binds < STOP_BINDS
    return {"class_a_cells": len(a), "class_a_agreeing": share, "deadline_binds_fraction": deadline_binds, "stop_rule_met": met}
