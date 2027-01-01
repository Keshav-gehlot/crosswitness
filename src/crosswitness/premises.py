"""What a campaign says about the technique: do its premises hold, and what do measured floors buy?

VEPA's bound rests on three premises per source (:mod:`crosswitness.ahead`): the floor, the delay D and the copy time ℓ.
The delay is the one the classifier already allows for (SETTLE_S), and the copy time comes from the collector's own reads: both are
in the export (``premises.jsonl``), :func:`premise_table` sums them up (H2).
This module takes the floor from the marker states of an export (``states.jsonl``), plans again with the measured floors, and
checks ECAL's certificate against blackouts whose start is known. It is not needed to use the technique.
"""
from __future__ import annotations

import math
import random
from collections.abc import Iterable, Mapping, Sequence
from statistics import median

from . import ahead, probes
from .agreement import _data
from .collect.classify import NOT_P4

HOUR = 3600.0
PROBE_SPACING_S, GRID_S = 600.0, 60.0
PROBE_SEED = 20261228
FULL_TRIALS, SHORT_TRIALS = 39, 12     # per arm in the main campaign; the second where a trial takes longer than 7 days


def _judged(states: Iterable[Mapping], arm: str, source: str) -> dict[str, list[Mapping]]:
    """Trial id -> the arm's judged markers in ``source`` that were written before the operation."""
    out: dict[str, list[Mapping]] = {}
    for s in states:
        if f"{s['scenario']} {s['arm']}" == arm and s["source"] == source and s["written_s"] <= 0 and s["state"] not in (*NOT_P4, "not generated"):
            out.setdefault(s["trial_id"], []).append(s)
    return out


def floor_rows(states: Sequence[Mapping], copy_s: float = 30.0, effects: Mapping | None = None) -> list[dict]:
    """Per arm that removes or hides stored evidence: the youngest age at which a record was lost, against the documented
    floor. ``acts_sooner_95``: with 95% confidence at most this share of such operations acts sooner than the youngest age
    seen (a distribution-free tolerance limit). ``reacting_saves``: the share of trials in which a copy that started at the
    operation itself, with no delay at all, would have ended before the first record was gone. ``depth_h``: ECAL's depth without
    any defence, the age at the operation of the oldest record lost (never more than the trial's oldest marker)."""
    e = effects or ahead.load_effects()
    out = []
    for arm, x in e["arms"].items():
        trials = _judged(states, arm, x["source"]) if x["effect"] == "removes" else {}
        if not trials:
            continue
        ages, windows, depth, broken, floor = [], [], 0.0, 0, x["floor_hours"] * HOUR
        for rows in trials.values():
            lost = [r for r in rows if r["lost"] and r["window_low_s"] is not None]
            if lost:
                ages.append(min(r["window_low_s"] - r["written_s"] for r in lost))
                windows.append(max(0.0, min(r["window_low_s"] for r in lost)))
                depth = max(depth, max(-r["written_s"] for r in lost))
            broken += any(r["window_high_s"] is not None and r["window_high_s"] - r["written_s"] < floor for r in lost)
        out.append({"arm": arm, "source": x["source"], "trials": len(trials), "lost": len(ages), "documented_floor_h": x["floor_hours"],
                    "youngest_age_h": min(ages) / HOUR if ages else None, "acts_sooner_95": ahead.measured_floor_risk(len(trials)),
                    "documented_floor_broken": broken, "depth_h": depth / HOUR if ages else None,
                    "reacting_saves": sum(w >= copy_s for w in windows) / len(windows) if windows else None})
    return out


def measured_floors(rows: Iterable[Mapping], effects: Mapping | None = None) -> dict[str, float]:
    """Source -> floor in hours: for each operation that can remove from it, the youngest age measured in its arms, or the
    documented floor where no arm of the operation was measured. Sources without any measured arm are left out."""
    e, arms_of = effects or ahead.load_effects(), _data("arm_operations.json")["arms"]
    seen = {(r["arm"], r["source"]): r["youngest_age_h"] for r in rows if r["youngest_age_h"] is not None}
    out: dict[str, float] = {}
    for source in {s for _, s in seen}:
        hours = []
        for op, d in e["operations"].items():
            for x in d["effects"]:
                if x["source"] == source and x["effect"] in ("removes", "hides"):
                    mine = [h for (arm, s), h in seen.items() if s == source and op in arms_of[arm]]
                    hours.append(min(mine) if mine else x["floor_hours"])
        out[source] = min(hours)
    return out


def plan_rows(measured: Mapping[str, float], budgets: Sequence[float] = (2, 4, 8, 24, 96)) -> list[dict]:
    """Both reference deployments, for a reader that cannot be locked out: the worst case per budget, planned with documented
    and with measured floors, and the worst case of one common interval at the same cost, in hours of evidence summed over
    the kinds of activity."""
    out = []
    for name in ("aws", "azure"):
        d = {**ahead.load_deployment(name=name), "reader_repair_days": 0}
        have = {s["name"] for s in d["sources"]}
        for b in budgets:
            doc, meas = (ahead.read_deployment({**d, "measured_floor_hours": m}) for m in ({}, {k: v for k, v in measured.items() if k in have}))
            out.append({"deployment": name, "budget_per_day": b, "documented_floors_h": ahead.plan(*doc[:3], b).worst / HOUR,
                        "measured_floors_h": ahead.plan(*meas[:3], b).worst / HOUR, "equal_intervals_h": ahead.equal_intervals(*meas[:3], b).worst / HOUR})
    return out


def premise_table(rows: Iterable[Mapping], floors: Iterable[Mapping] = ()) -> list[dict]:
    """H2, per source: runs in which a record became readable later than planned, runs in which a reading took longer than the
    plan's copy time, and trials in which a record younger than the documented floor was lost. ``breaks_95``: if no run broke any
    of them, at most this share of runs does, with 95% confidence."""
    planned = {s["name"]: s for n in ("aws", "azure") for s in ahead.load_deployment(name=n)["sources"]}
    by: dict[str, list[Mapping]] = {}
    for r in rows:
        by.setdefault(r["source"], []).append(r)
    sooner: dict[str, tuple[int, int]] = {}
    for f in floors:
        n, k = sooner.get(f["source"], (0, 0))
        sooner[f["source"]] = n + f["trials"], k + f["documented_floor_broken"]
    out = []
    for source, rs in sorted(by.items()):
        if source not in planned:
            continue
        timed, came = [r["longest_s"] for r in rs if r["longest_s"] is not None], [r for r in rs if r["records"]]
        slow, late, (n, broken) = sum(t > planned[source]["copy_s"] for t in timed), sum(r["late"] > 0 for r in came), sooner.get(source, (0, 0))
        held = not (slow or late or broken) and (timed or came or n)
        out.append({"source": source, "runs_delay": len(came), "late": late, "records_late": sum(r["late"] for r in came), "runs_timed": len(timed), "slow": slow,
                    "longest_s": max(timed, default=None), "planned_s": planned[source]["copy_s"], "trials_floor": n, "floor_broken": broken,
                    "breaks_95": ahead.measured_floor_risk(min(x for x in (len(timed), len(came), n) if x)) if held else None})
    return out


def confirmatory(premises: Sequence[Mapping], floors: Sequence[Mapping], effects: Mapping | None = None) -> dict:
    """RQ2's one confirmatory statement, H2 (EXPERIMENT_PLAN.md, 29 Dec 2026): no trial breaks a premise that the plan relies on. One
    broken premise refutes it. A premise that no run tested, or an arm with a floor that lacks its trials (Lake arms are not part of
    the campaign), leaves it undecided. If none broke, at most ``breaks_95`` of operations break a floor (95% confidence), given
    apart for the arms with the full number of trials and for the shorter ones."""
    arms = [a for a, x in (effects or ahead.load_effects())["arms"].items() if x["effect"] == "removes" and x["source"] != "aws.lake"]
    ready = {f["arm"] for f in floors if f["trials"] >= SHORT_TRIALS}
    lacking = [a for a in arms if a not in ready]
    parts = (("delay", "late", "runs_delay"), ("copy time", "slow", "runs_timed"), ("floor", "floor_broken", "trials_floor"))
    broken = [f"{p['source']}: {what} in {p[k]} of {p[n]}" for p in premises for what, k, n in parts if p[k]]
    untested = [what for what, _, n in parts if not sum(p[n] for p in premises)]
    out = {"hypothesis": "H2: no trial breaks a premise that the plan relies on (delay, copy time, floor)", "broken": "; ".join(broken) or "none"}
    for label, ns in (("full", [f["trials"] for f in floors if f["trials"] >= FULL_TRIALS]), ("short", [f["trials"] for f in floors if f["trials"] < FULL_TRIALS])):
        out |= {f"arms_{label}": len(ns), f"trials_{label}": min(ns, default=None), f"breaks_95_{label}": ahead.measured_floor_risk(min(ns)) if ns and not broken else None}
    undecided = "no run tested " + " or ".join(untested) if untested else f"{len(lacking)} of {len(arms)} arms with a floor lack trials" if lacking else ""
    out["verdict"] = "not supported" if broken else f"cannot be decided: {undecided}" if undecided else "supported"
    return out


def loss_rows(rows: Iterable[Mapping]) -> list[dict]:
    """TEDD's computed loss against the measured one, per arm, source and kind of marker (H1). A cell agrees when more than half of
    its judged trials do; the export says for every trial whether it does (:mod:`crosswitness.collect.logconfig`)."""
    cells: dict[tuple, list[Mapping]] = {}
    for r in rows:
        cells.setdefault((f"{r['scenario']} {r['arm']}", r["source"], r["kind"]), []).append(r)
    out = []
    for (arm, source, kind), rs in sorted(cells.items()):
        judged = [r["agrees"] for r in rs if r["agrees"] is not None]
        out.append({"arm": arm, "source": source, "kind": kind, "computed": "; ".join(sorted({r["computed"] for r in rs})), "trials": len(rs),
                    "judged": len(judged), "agreeing": sum(judged), "agrees": 2 * sum(judged) > len(judged) if judged else None})
    return out


def probe_rows(states: Sequence[Mapping], every_s: float = PROBE_SPACING_S, seed: int = PROBE_SEED) -> list[dict]:
    """ECAL's certificate on blackouts that began at t0: a random subset of the markers written every minute serves as
    probes. Per arm and source: trials in which a probe was missing, the median time from t0 to the first missing probe, and
    trials in which the certified bound covers the blackout's true length."""
    groups: dict[tuple, dict[str, list[Mapping]]] = {}
    for s in states:
        if s["state"] in ("surviving", "not collected") and s.get("kind") != "resource" and -HOUR <= s["written_s"] <= HOUR:
            groups.setdefault((f"{s['scenario']} {s['arm']}", s["source"], s.get("kind", "")), {}).setdefault(s["trial_id"], []).append(s)
    out = []
    for (arm, source, kind), trials in sorted(groups.items()):
        noticed, covered, dark = [], 0, 0
        for tid, rows in sorted(trials.items()):
            missing = [r["written_s"] for r in rows if r["state"] == "not collected"]
            if not missing:
                continue
            dark += 1
            times, end = sorted(r["written_s"] for r in rows), max(r["written_s"] for r in rows)
            sent = probes.pick_from_grid(times, GRID_S, every_s, random.Random(f"{seed} {tid} {source} {kind}"))
            c = probes.certify(sent, set(sent) - set(missing), every_s, 0.0, times[0], end)
            covered += c.bound_s >= end - min(missing)
            noticed += [b.first_missing for b in c.blind[:1]]
        if dark:
            out.append({"arm": arm, "source": source, "kind": kind, "trials": dark, "noticed": len(noticed),
                        "median_first_missing_min": median(noticed) / 60 if noticed else None, "bound_covers": covered,
                        "expected_covers": math.ceil(0.95 * dark)})
    return out
