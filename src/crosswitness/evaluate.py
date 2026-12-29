"""Evaluation harness (tasks 14 and 36): one command regenerates every table and figure.

    python -m crosswitness.evaluate run RESULTS_DIR OUT_DIR     # tables + figures from a results directory
    python -m crosswitness.evaluate synth RESULTS_DIR            # write a SYNTHETIC results directory

A results directory holds:

* ``meta.json`` – {"provenance": "measured" | "synthetic", "note": str, "budget_per_alert": float,
  "budgets": [float, ...], "tedd_threshold": float, "copy_cost": float, "copy_duration_s": float,
  "shared_budget": float and "shared_window_s": float (pre-registered 15 Dec 2026: 8 per 86400 s), optional
  "confirmatory_baseline": rule key (chosen on the pilot)}
* ``graph.json`` – the evidence dependency graph (see :mod:`crosswitness.graph`)
* ``runs.jsonl`` – one scenario run per line: scenario, label ("attack" | "benign"), config, signals,
  event (CloudEvent fields, ISO time) and markers. Each marker: id, source, lost (bool: the original
  ended deleted / not collected / not recovered), deadline_s (seconds after the event by which a
  read-only copy still obtained it, null if no copy could), witness (source name or null),
  witness_survives (bool), integrity_verified (bool or null), complete (bool), independence_group.

For every attack run and every defence, the harness works out which markers survive (original, a
witness, or a vault copy VEPA finished before the marker's deadline), scores the run with ECAL, and
compares defences in evidence-survived terms. Continuous replication with no detector (task 69b) is a
further defence, at the intervals in ``meta["replication_intervals_s"]`` and at the interval whose
campaign cost matches TEDD+VEPA's spend; every ECAL row carries ``total_cost`` and
``coverage_per_cost`` so the defences can be compared under a shared budget. The budget is per alert, so a defence that alerts on
everything preserves at least as much as one that ranks; what ranking saves is the copy cost spent on
benign changes, reported as ``copy_cost_benign`` next to coverage. Read the two together. Defences: no response; each pinned baseline rule with
its shipped response (alert only) and with VEPA started at the rule's alert time; TEDD + VEPA. Alert
counts are reported separately as detection rates.

If the provenance is "synthetic", every output carries "SYNTHETIC – not a measured result". The
figure/table → function map is ``OUTPUTS`` and is written to ``OUT_DIR/MANIFEST.md``.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import platform
import sys
import time
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import fmean, median

from . import agreement, premises, stats, vepa
from .baseline_engine import APPROXIMATIONS, BaselineEngine
from .catalogue import load as load_catalogue
from .ecal import Recovery, profile
from .graph import EvidenceGraph, Trial, dump, from_trials, load as load_graph
from .schema import CloudEvent
from .synthetic import SYNTHETIC_STAMP, synthetic_graph, synthetic_runs
from .tedd import TEDD, load_rules

OUTPUTS = {
    "table_detection.csv / .tex": "detection_table – alert rates on attack and benign runs, Wilson 95% CIs",
    "table_ecal.csv / .tex": "ecal_table – mean ECAL profile per defence over attack runs, bootstrap 95% CIs",
    "table_tedd_sensitivity.csv / .tex": "discount sensitivity – TEDD's alert rates and attack-over-benign AUC with discounts as fixed, all 1, and each halved or doubled",
    "table_confirmatory.csv / .tex": "premises.confirmatory – RQ2's one confirmatory statement, H2: no trial breaks a premise that VEPA v2's plan relies on",
    "table_signflip.csv / .tex": "signflip – the first version against the best shipped rule with VEPA (chosen on the pilot), one-sided sign-flip over scenarios; RQ2's confirmatory test until 28 Dec 2026, now descriptive",
    "table_effects.csv / .tex": "effects_table – TEDD+VEPA vs each baseline+VEPA: paired coverage difference averaged per scenario, cluster-bootstrap interval, sign-flip p over scenarios, Holm-adjusted p",
    "table_detection_by_scenario.csv": "RQ1 with the scenario as the unit: fraction of runs each detector alerted on, per scenario",
    "table_vepa_gap.csv / .tex": "vepa_gap_table – greedy and EDF value relative to the exact optimum, and the fraction of instances in which a deadline binds",
    "table_budget.csv": "budget_table – TEDD+VEPA coverage per budget (RQ2)",
    "table_shared_budget.csv / .tex": "shared budget – each defence+VEPA under one budget per window drawn by all its alerts, benign ones included (RQ2)",
    "table_rq0_arcs.csv / .tex": "rq0 – per operation, configuration and source: loss fraction with Wilson CI and Turnbull recovery windows",
    "table_rq0_cells.csv / .tex": "rq0_cells – per scenario arm, configuration and source: loss rate, recovery-window distribution (Turnbull), censored trials and surviving sources; arms that share an operation are not pooled",
    "table_doc_agreement.csv / .tex": "doc_agreement – measured states against the frozen documentation predictions, per arm and source; the stop rule is in the caption",
    "table_computed_loss.csv / .tex": "premises.loss_rows – TEDD v2's computed loss, from the logging configuration read before and after each operation, against the measured marker states (RQ1, H1)",
    "table_premises.csv / .tex": "premises.premise_table – H2: runs that broke the delay, the copy time or the floor that VEPA v2 plans with, per source (RQ2)",
    "table_floors.csv / .tex": "premises.floor_rows – per arm that removes stored evidence: the youngest age at which a record was lost, against the documented floor VEPA v2 plans with (RQ2)",
    "table_copy_plan.csv / .tex": "premises.plan_rows – worst-case loss of VEPA v2's plan with documented and with measured floors, and of one common copy interval at the same cost (RQ2)",
    "table_probes.csv / .tex": "premises.probe_rows – ECAL v2's certificate on blackouts that began at t0, with a random subset of the markers as probes (RQ1)",
    "table_rq3_cost.csv / .tex": "rq3 – compute cost per event of TEDD's score and VEPA's planners",
    "table_rq3_components.csv / .tex": "rq3_components – per-component API calls, bytes transferred, storage and cost",
    "paper_macros.tex": "paper_macros – LaTeX macros the paper reads to fill its results (headline table, RQ0 summary, verdict on H2)",
    "fig_coverage.png": "fig_coverage – coverage per defence (needs matplotlib)",
    "fig_budget.png": "fig_budget – coverage against budget (needs matplotlib)",
}


class EvalError(ValueError):
    pass


# Shared budget for RQ2 (Keshav, 15 Dec 2026, before any data; EXPERIMENT_PLAN.md): 8 copy units per
# 24-hour window, drawn by every alert of a defence. Measured results must use exactly these values.
PREREGISTERED_SHARED_BUDGET = 8.0
PREREGISTERED_SHARED_WINDOW_S = 86400.0


# --- loading ---------------------------------------------------------------------------------------

def _event(d: dict) -> CloudEvent:
    return CloudEvent(**{**d, "timestamp": datetime.fromisoformat(d["timestamp"])})


def load_results(path) -> tuple[dict, EvidenceGraph, list[dict]]:
    p = Path(path)
    meta = json.loads((p / "meta.json").read_text(encoding="utf-8"))
    if meta.get("provenance") not in ("measured", "synthetic"):
        raise EvalError("meta.json provenance must be 'measured' or 'synthetic'")
    g = load_graph(p / "graph.json")
    if (meta["provenance"] == "synthetic") != g.synthetic:
        raise EvalError("meta.json and graph.json disagree on provenance")
    runs = []
    for line in (p / "runs.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            r["event"] = _event(r["event"])
            if r["label"] not in ("attack", "benign"):
                raise EvalError(f"bad label {r['label']!r}")
            runs.append(r)
    if not runs:
        raise EvalError("no runs")
    tp = p / "trials.jsonl"
    if tp.exists():
        trials, cells = [], []
        for line in tp.read_text(encoding="utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                tid, cell = d.pop("trial_id"), (d.pop("scenario", None), d.pop("arm", None))
                trials.append((tid, Trial(**d)))
                cells.append((cell, trials[-1][1]))
        meta["_trials"], meta["_cells"] = trials, cells
    sp = p / "states.jsonl"
    if sp.exists():
        meta["_states"] = [json.loads(x) for x in sp.read_text(encoding="utf-8").splitlines() if x.strip()]
    lp = p / "computed_loss.jsonl"
    if lp.exists():
        meta["_computed_loss"] = [json.loads(x) for x in lp.read_text(encoding="utf-8").splitlines() if x.strip()]
    pp = p / "premises.jsonl"
    if pp.exists():
        meta["_premises"] = [json.loads(x) for x in pp.read_text(encoding="utf-8").splitlines() if x.strip()]
    return meta, g, runs


def write_synthetic(path, seed: int = 3, runs_per_scenario: int = 12) -> None:
    """A complete SYNTHETIC results directory: invented graph, runs and marker outcomes."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc)
    g = synthetic_graph(seed=seed, generated_at=generated_at)
    rng = random.Random(seed)
    lines = []
    for run in synthetic_runs(runs_per_scenario=runs_per_scenario, seed=seed + 1, generated_at=generated_at):
        risk = {r.source: r for r in g.at_risk(run.event.operation, run.config, run.event.timestamp)}
        markers = []
        for src, ids in run.markers.items():
            r = risk.get(src)
            for mid in ids:
                lost = run.label == "attack" and r is not None and rng.random() < r.p_loss
                dl = (r.deadline - run.event.timestamp).total_seconds() if r else None
                wit = r.witnesses[0] if (r and r.witnesses) else None
                markers.append({"id": mid, "source": src, "lost": lost,
                                "deadline_s": (dl + rng.uniform(0, 600)) if (lost and dl) else (None if lost else dl),
                                "witness": wit, "witness_survives": bool(wit) and rng.random() < 0.4,
                                "integrity_verified": True if src.startswith("aws:cloudtrail") else None,
                                "complete": rng.random() < 0.95, "independence_group": src})
        ev = asdict(run.event)
        ev["timestamp"] = run.event.timestamp.isoformat()
        if run.event.operation.endswith(":DeleteBucket"):
            ev["attributes"]["isTrailLogBucket"] = True
        lines.append(json.dumps({"scenario": run.scenario, "label": run.label, "config": run.config,
                                 "signals": list(run.signals), "event": ev, "markers": markers}))
    (p / "runs.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (p / "graph.json").write_text(json.dumps(dump(g), indent=1), encoding="utf-8")
    meta = {"provenance": "synthetic", "generated_at": generated_at.isoformat(), "note": f"{SYNTHETIC_STAMP}. Generated by crosswitness.evaluate synth (seed {seed}).",
            "budget_per_alert": 3.0, "budgets": [0, 1, 2, 3, 5, 8], "tedd_threshold": 0.5,
            "copy_cost": 1.0, "copy_duration_s": 30.0, "replication_intervals_s": [300, 3600],
            "shared_budget": PREREGISTERED_SHARED_BUDGET, "shared_window_s": PREREGISTERED_SHARED_WINDOW_S}
    (p / "meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")


# --- one run under one defence ---------------------------------------------------------------------

def _copies(g: EvidenceGraph, run: dict, start: datetime, meta: dict) -> list:
    ev = run["event"]
    risk = g.at_risk(ev.operation, run["config"], ev.timestamp)
    by_src: dict[str, list[str]] = {}
    for m in run["markers"]:
        by_src.setdefault(m["source"], []).append(m["id"])
    return vepa.copies_from_risk(risk, by_src, start, cost_of=lambda s: meta["copy_cost"],
                                 duration_of=lambda s: meta["copy_duration_s"])


def react(g: EvidenceGraph, run: dict, start: datetime, budget: float, meta: dict) -> vepa.Plan:
    """The best copies that can still be made from ``start`` on. Every reacting defence gets the exact plan (paper, "Defences
    compared"), so that none of them looks bad because of a planner."""
    return vepa.dp(_copies(g, run, start, meta), start, budget)


def preserved(g: EvidenceGraph, run: dict, start: datetime | None, budget: float, meta: dict) -> dict:
    """Marker id -> time its vault copy finished, for VEPA started at ``start`` (None = no response)."""
    if start is None or budget <= 0:
        return {}
    plan = react(g, run, start, budget, meta)
    t, out = start, {}
    ev_t = run["event"].timestamp
    deadline = {m["id"]: m["deadline_s"] for m in run["markers"]}
    for c in plan.copies:
        t = t + timedelta(seconds=c.duration_s)
        for mid in c.markers:
            d = deadline[mid]
            if d is not None and t <= ev_t + timedelta(seconds=d):
                out[mid] = t
    return out


def run_profile(run: dict, vault: dict):
    ev_t = run["event"].timestamp
    recs = []
    for m in run["markers"]:
        if not m["lost"]:
            recs.append(Recovery(m["id"], m["source"], "original", m["independence_group"],
                                 m.get("integrity_verified"), m.get("complete", True)))
        if m.get("witness") and m.get("witness_survives"):
            recs.append(Recovery(m["id"], m["witness"], "witness", m.get("witness_group") or m["witness"], None, True))
        if m["id"] in vault:
            recs.append(Recovery(m["id"], "vault:" + m["source"], "vault", m["independence_group"],
                                 True, m.get("complete", True), vault[m["id"]]))
    return profile([m["id"] for m in run["markers"]], recs, ev_t)


# --- continuous replication, no detector (task 69b) ------------------------------------------------
#
# The defence an adversarial reviewer proposed as the real baseline: copy every at-risk stream into the
# vault on a fixed schedule, whatever happens. Copies of all streams start together at every tick
# min(event time) + k·interval and run in parallel (one worker per stream), each taking
# ``copy_duration_s``; a marker of run r is preserved if the first tick at or after r's event time
# finishes before the marker's deadline. Markers copied by earlier ticks are NOT credited, because the
# results format carries no marker write times: this favours the detectors and is stated with the rows.
# Cost = streams × copy_cost × number of ticks over the campaign span (the span of the runs' event
# times plus one interval).

def replication_ticks(runs: list[dict], interval_s: float) -> tuple[datetime, int]:
    ts = [r["event"].timestamp for r in runs]
    t0, span = min(ts), (max(ts) - min(ts)).total_seconds() + interval_s
    return t0, max(1, int(-(-span // interval_s)))


def replication_streams(runs: list[dict]) -> set[str]:
    return {m["source"] for r in runs for m in r["markers"]}


def replication_cost(runs: list[dict], interval_s: float, meta: dict) -> float:
    return len(replication_streams(runs)) * meta["copy_cost"] * replication_ticks(runs, interval_s)[1]


def replicated(run: dict, t_first: datetime, interval_s: float, meta: dict) -> dict:
    """Marker id -> finish time of the first replication copy after the event that beats its deadline."""
    ev_t = run["event"].timestamp
    k = -(-(ev_t - t_first).total_seconds() // interval_s)
    finish = t_first + timedelta(seconds=k * interval_s + meta["copy_duration_s"])
    return {m["id"]: finish for m in run["markers"]
            if m["deadline_s"] is not None and finish <= ev_t + timedelta(seconds=m["deadline_s"])}


def matched_interval(runs: list[dict], spend: float, meta: dict) -> float | None:
    """Interval at which continuous replication costs ``spend`` over the campaign (shared budget)."""
    n = len(replication_streams(runs)) * meta["copy_cost"]
    if spend <= 0 or n <= 0:
        return None
    ts = [r["event"].timestamp for r in runs]
    span = (max(ts) - min(ts)).total_seconds()
    # cost(I) = n * ceil((span + I) / I). Only whole rounds can be bought: take as many as the spend pays for, then
    # the shortest interval that needs no more (rounding must not add a round the defence did not pay for).
    rounds = int(spend / n + 1e-9)
    if rounds < 2 or span <= 0:
        return None
    iv = span / (rounds - 1)
    while replication_cost(runs, iv, meta) > rounds * n + 1e-9:
        iv *= 1 + 1e-12
    return iv


# --- the evaluation --------------------------------------------------------------------------------

def graph_resolver(meta: dict, g: EvidenceGraph, runs: list[dict]):
    """The graph used to score each run (task 78, internal review #1).

    A measured graph is built from the same RQ0 trials whose runs are evaluated, so scoring a run with it
    would let the run's own outcome set its p̂ and deadline. With ``trials`` (raw RQ0 trial records,
    each with a ``trial_id``) and runs that carry ``trial_id``, every run is scored with a graph rebuilt
    from all OTHER trials (leave-one-trial-out). Without them, a measured evaluation is refused unless
    meta.json states ``graph_independent_of_runs: true`` (a graph built from a separate, pre-specified
    set of trials). Synthetic graphs are generated independently of the synthetic runs."""
    trials = meta.get("_trials")
    if trials and all("trial_id" in r for r in runs):
        cache: dict[str, EvidenceGraph] = {}

        def G(r):
            tid = r["trial_id"]
            if tid not in cache:
                rest = [t for i, t in trials if i != tid]
                cache[tid] = from_trials(rest, provenance=g.provenance, witness_arcs=g.witness_arcs,
                                         note=(g.note + "; " if g.note else "") + f"leave-one-trial-out: {tid} excluded")
            return cache[tid]
        return G
    if meta.get("provenance") == "measured" and not meta.get("graph_independent_of_runs"):
        raise EvalError("measured results need trials.jsonl with trial ids (leave-one-trial-out) or "
                        "meta.graph_independent_of_runs: true – a graph built from the evaluated runs is circular")
    return lambda r: g


def _auc(pos: list[float], neg: list[float]) -> float | None:
    """Probability that a random attack run outscores a random benign run (ties count one half)."""
    if not pos or not neg:
        return None
    wins = sum((p > q) + 0.5 * (p == q) for p in pos for q in neg)
    return wins / (len(pos) * len(neg))


def _discount_sensitivity(runs: list[dict], G, tau: float) -> list[dict]:
    from dataclasses import replace
    base = load_rules()
    variants = [("as fixed (TEDD-v1.0.0)", base),
                ("all discounts set to 1", replace(base, signals={k: replace(s, discount=1.0) for k, s in base.signals.items()}))]
    for k, s in sorted(base.signals.items()):
        variants.append((f"{k} halved ({s.discount:g} → {s.discount / 2:g})",
                         replace(base, signals={**base.signals, k: replace(s, discount=s.discount / 2)})))
        variants.append((f"{k} doubled ({s.discount:g} → {min(1.0, s.discount * 2):g})",
                         replace(base, signals={**base.signals, k: replace(s, discount=min(1.0, s.discount * 2))})))
    rows = []
    for name, rules in variants:
        cache: dict[int, TEDD] = {}
        score = {}
        for r in runs:
            gr = G(r)
            t = cache.setdefault(id(gr), TEDD(gr, rules=rules))
            score[id(r["event"])] = t.score(r["event"], r["config"], r["signals"]).score
        att = [score[id(r["event"])] for r in runs if r["label"] == "attack"]
        ben = [score[id(r["event"])] for r in runs if r["label"] == "benign"]
        rows.append({"variant": name,
                     "attack_rate": sum(s >= tau for s in att) / len(att) if att else None,
                     "benign_rate": sum(s >= tau for s in ben) / len(ben) if ben else None,
                     "auc_attack_over_benign": _auc(att, ben)})
    return rows


def _shared_budget(defences: dict, runs: list[dict], attacks: list[dict], G, meta: dict) -> tuple[list[dict], str]:
    """RQ2 under a budget shared by all alerts in a window (paper, Defences compared).

    Alerts of one defence are taken in time order over every run, attack and benign; each window of
    ``meta["shared_window_s"]`` seconds, counted from the first event, holds ``meta["shared_budget"]`` copy
    units. An alert's VEPA plan may spend what the window has left, so copies spent on benign alerts are
    no longer available to later attacks in the same window. Both values are fixed from the pilot; without
    them no rows are produced and the note says so.
    """
    S, W = meta.get("shared_budget"), meta.get("shared_window_s")
    if meta.get("provenance") == "measured" and (S, W) != (PREREGISTERED_SHARED_BUDGET, PREREGISTERED_SHARED_WINDOW_S):
        raise EvalError(f"measured results must use the pre-registered shared budget "
                        f"{PREREGISTERED_SHARED_BUDGET:g} per {PREREGISTERED_SHARED_WINDOW_S:g} s (got {S} per {W})")
    if S is None or W is None:
        return [], "shared budget not set in meta.json: no shared-budget rows"
    t0 = min(r["event"].timestamp for r in runs)
    rows = []
    for name, when in defences.items():
        if name == "no response":
            continue
        alerted = sorted(((when(r), i, r) for i, r in enumerate(runs) if when(r) is not None),
                         key=lambda x: (x[0], x[1]))
        left: dict[int, float] = {}
        vault: dict[int, dict] = {}
        cost = {"attack": 0.0, "benign": 0.0}
        starved = 0
        for start, i, r in alerted:
            w = int((start - t0).total_seconds() // W)
            rem = left.setdefault(w, float(S))
            if rem <= 1e-12:
                starved += 1
                continue
            plan = react(G(r), r, start, rem, meta)
            left[w] = rem - plan.cost
            cost[r["label"]] += plan.cost
            if r["label"] == "attack":
                vault[i] = preserved(G(r), r, start, rem, meta)
        idx = {id(r): i for i, r in enumerate(runs)}
        c = [run_profile(r, vault.get(idx[id(r)], {})).coverage for r in attacks]
        iv = stats.bootstrap_ci(c, resamples=2000)
        rows.append({"defence": name, "shared_budget": S, "window_s": W, "coverage": iv.estimate,
                     "coverage_ci_low": iv.low, "coverage_ci_high": iv.high, "alerts": len(alerted),
                     "alerts_starved": starved, "copy_cost_attack": cost["attack"],
                     "copy_cost_benign": cost["benign"]})
    return rows, f"shared budget {S:g} per {W:g} s window, drawn by every alert in time order"


def evaluate(meta: dict, g: EvidenceGraph, runs: list[dict]) -> dict:
    eng = BaselineEngine()
    G = graph_resolver(meta, g, runs)             # task 78: never score a run with a graph built from it
    _tedd: dict[int, TEDD] = {}

    def tedd_for(r):
        gr = G(r)
        return _tedd.setdefault(id(gr), TEDD(gr))
    tedd = tedd_for(runs[0])
    tau, B = meta["tedd_threshold"], meta["budget_per_alert"]
    alerts = eng.run_each([r["event"] for r in runs])     # trials are independent: no rule state between them
    first: dict[tuple, datetime] = {}
    for a in alerts:
        k = (a.rule, id(a.event))
        first[k] = min(first.get(k, a.time), a.time)
    dets = {id(r["event"]): tedd_for(r).score(r["event"], r["config"], r["signals"]) for r in runs}

    def alert_time(det: str, r: dict):
        if det == "TEDD":
            d = dets[id(r["event"])]
            return r["event"].timestamp if d.score >= tau else None
        return first.get((det, id(r["event"])))

    detectors = ["TEDD"] + eng.keys
    detection = []
    held = {sid for sid, s in load_catalogue().items() if s.held_out}
    groups = {"attack": lambda r: r["label"] == "attack", "benign": lambda r: r["label"] == "benign",
              # task 72: RQ1 apart on look-alikes designed from TEDD's signals and on held-out benign runs
              "benign_derived": lambda r: r["label"] == "benign" and r["scenario"] not in held,
              "benign_held_out": lambda r: r["label"] == "benign" and r["scenario"] in held}
    for det in detectors:
        row = {"detector": det}
        for lab, sel in groups.items():
            rs = [r for r in runs if sel(r)]
            k = sum(alert_time(det, r) is not None for r in rs)
            lo, hi = stats.wilson(k, len(rs))
            row.update({f"{lab}_alerted": k, f"{lab}_runs": len(rs), f"{lab}_rate": k / len(rs) if rs else None,
                        f"{lab}_ci_low": lo, f"{lab}_ci_high": hi})
        detection.append(row)

    attacks = [r for r in runs if r["label"] == "attack"]
    if not attacks:
        raise EvalError("no attack run in these results: coverage and its tests need at least one")
    defences = {"no response": lambda r: None, "TEDD+VEPA": lambda r: alert_time("TEDD", r)}
    for k in eng.keys:
        defences[f"{k}+VEPA"] = (lambda kk: lambda r: alert_time(kk, r))(k)
    cov: dict[str, list[float]] = {}
    ecal_rows = []
    benign = [r for r in runs if r["label"] == "benign"]

    def spent(r, start):
        if start is None or B <= 0:
            return 0.0
        return react(G(r), r, start, B, meta).cost

    for name, when in defences.items():
        profs = [run_profile(r, preserved(G(r), r, when(r), B, meta)) for r in attacks]
        cost_attack = sum(spent(r, when(r)) for r in attacks)
        cost_benign = sum(spent(r, when(r)) for r in benign)
        cov[name] = [p.coverage for p in profs]
        iv = stats.bootstrap_ci(cov[name], resamples=2000)
        mean_or_none = lambda xs: fmean(xs) if xs else None
        ecal_rows.append({
            "defence": name, "runs": len(profs), "coverage": iv.estimate, "coverage_ci_low": iv.low,
            "coverage_ci_high": iv.high,
            "integrity": mean_or_none([p.integrity for p in profs if p.integrity is not None]),
            "completeness": mean_or_none([p.completeness for p in profs if p.completeness is not None]),
            "corroboration": mean_or_none([p.corroboration for p in profs if p.corroboration is not None]),
            "preserved_markers": sum(len(p.time_to_preservation_s) for p in profs),
            "median_time_to_preservation_s": median(ttp) if (ttp := [t for p in profs for t in p.time_to_preservation_s.values()]) else None,
            "copy_cost_attack": cost_attack, "copy_cost_benign": cost_benign,
        })
    # alert-only responses preserve nothing: identical to "no response" by construction of ECAL
    for k in eng.keys:
        ecal_rows.append(dict(ecal_rows[0], defence=f"{k} (alert only)", copy_cost_attack=0.0, copy_cost_benign=0.0))

    # continuous replication at fixed intervals and at the interval whose cost matches TEDD+VEPA's spend
    tv = next(r for r in ecal_rows if r["defence"] == "TEDD+VEPA")
    intervals = [(f"continuous replication, every {int(i)} s", float(i)) for i in meta.get("replication_intervals_s", [])]
    spend = tv["copy_cost_attack"] + tv["copy_cost_benign"]
    mi = matched_interval(runs, spend, meta)
    one_round = len(replication_streams(runs)) * meta["copy_cost"]
    if mi:
        intervals.append((f"continuous replication, cost matched to TEDD+VEPA (every {int(mi)} s)", mi))
        replication_note = f"cost-matched interval {mi:.0f} s for TEDD+VEPA's spend {spend:g}"
    else:
        replication_note = (f"no cost-matched replication: TEDD+VEPA spent {spend:g}, less than two rounds of "
                            f"copying all {len(replication_streams(runs))} at-risk streams ({2 * one_round:g})")
    for name, iv_s in intervals:
        t_first, _ = replication_ticks(runs, iv_s)
        profs = [run_profile(r, replicated(r, t_first, iv_s, meta)) for r in attacks]
        cov[name] = [p.coverage for p in profs]
        iv = stats.bootstrap_ci(cov[name], resamples=2000)
        total = replication_cost(runs, iv_s, meta)
        ecal_rows.append(dict(ecal_rows[0], defence=name, coverage=iv.estimate, coverage_ci_low=iv.low,
                              coverage_ci_high=iv.high,
                              integrity=None, completeness=None, corroboration=None,
                              preserved_markers=sum(len(p.time_to_preservation_s) for p in profs),
                              median_time_to_preservation_s=None,
                              copy_cost_attack=None, copy_cost_benign=None, total_cost=total))
    for r in ecal_rows:
        if "total_cost" not in r:
            ca, cb = r.get("copy_cost_attack") or 0.0, r.get("copy_cost_benign") or 0.0
            r["total_cost"] = ca + cb
        r["coverage_per_cost"] = (r["coverage"] / r["total_cost"]) if r["total_cost"] else None

    # task 79: paired by run, clustered by scenario, equal weight per scenario.
    # Reach (14 Dec 2026): a detector can only change coverage through runs it alerts on that lose evidence a copy
    # could still save (a lost marker whose deadline leaves time for one copy). Reporting it says *why* two defences tie. Informative
    # scenarios are the clusters whose mean difference is not zero; with k of them the exact two-sided sign-flip
    # test cannot give p below 2^(1-k), so k and that floor are reported beside every p.
    savable = lambda r: sum(1 for m in r["markers"] if m.get("lost") and (m.get("deadline_s") or 0) >= meta["copy_duration_s"] > 0)

    def reach(det):
        hit = [r for r in attacks if alert_time(det, r) is not None]
        return len(hit), sum(savable(r) for r in hit)

    tedd_reach = reach("TEDD")
    shared_rows, shared_note = _shared_budget(defences, runs, attacks, G, meta)

    # RQ1 discount sensitivity (paper, Section 5; verification pass 15 Dec 2026): how TEDD's alert rates and its
    # ranking of attack over benign runs change when every discount is set to one and when each signal's
    # discount is halved or doubled (capped at 1, which means the signal no longer lowers risk). The discounts
    # were fixed before any measurement; this table shows how much the conclusions lean on them.
    sensitivity = _discount_sensitivity(runs, G, tau)
    effects, pvals = [], {}
    clusters = [r["scenario"] for r in attacks]
    for k in eng.keys:
        a, b = cov["TEDD+VEPA"], cov[f"{k}+VEPA"]
        cm = stats.cluster_means([x - y for x, y in zip(a, b)], clusters)
        d = stats.cluster_bootstrap_ci(cm.values(), resamples=2000)
        pvals[k] = stats.signflip_pvalue(list(cm.values()), resamples=2000)
        informative = sum(1 for v in cm.values() if abs(v) > 1e-12)
        alerted, reached = reach(k)
        effects.append({"baseline": f"{k}+VEPA", "coverage_diff": d.estimate, "diff_ci_low": d.low,
                        "diff_ci_high": d.high, "scenarios": len(cm), "informative_scenarios": informative,
                        "min_attainable_p": stats.signflip_floor(informative),
                        "attack_runs_alerted": alerted, "savable_markers_reached": reached,
                        "same_as_no_response": cov[f"{k}+VEPA"] == cov["no response"],
                        "cliffs_delta": stats.cliffs_delta(a, b),
                        "magnitude": stats.cliffs_magnitude(stats.cliffs_delta(a, b)), "p": pvals[k]})
    # The first version against the best shipped rule, both with VEPA: RQ2's confirmatory test until 28 Dec 2026, descriptive
    # since H2 (premises.confirmatory) took its place (EXPERIMENT_PLAN, 29 Dec 2026). "Best" is chosen on the pilot and recorded in
    # meta["confirmatory_baseline"] before the main campaign; without it (synthetic data) the rule with the
    # highest coverage on the evaluated data is used and the row says the selection is exploratory.
    # One-sided exact sign-flip over scenarios, alpha = 0.05, no multiplicity correction (a single contrast).
    shipped = [k for k in eng.keys if k not in ("ANY", "ANY-SUCCESS")]
    chosen = meta.get("confirmatory_baseline")
    if chosen is not None and chosen not in shipped:
        raise EvalError(f"meta.confirmatory_baseline {chosen!r} is not a pinned shipped rule")
    selection = "pre-specified on the pilot" if chosen else "exploratory: highest coverage on the evaluated data"
    if not chosen:
        chosen = max(shipped, key=lambda k: (fmean(cov[f"{k}+VEPA"]), k))
    cm = stats.cluster_means([x - y for x, y in zip(cov["TEDD+VEPA"], cov[f"{chosen}+VEPA"])], clusters)
    d = stats.cluster_bootstrap_ci(cm.values(), resamples=2000)
    k_inf = sum(1 for v in cm.values() if abs(v) > 1e-12)
    p_one = stats.signflip_pvalue(list(cm.values()), resamples=2000, alternative="greater")
    signflip = [{"contrast": f"TEDD+VEPA vs {chosen}+VEPA", "baseline_selection": selection,
                     "hypothesis": "TEDD+VEPA coverage greater (one-sided)", "coverage_diff": d.estimate,
                     "diff_ci_low": d.low, "diff_ci_high": d.high, "scenarios": len(cm),
                     "informative_scenarios": k_inf, "min_attainable_p": stats.signflip_floor(k_inf, "greater"),
                     "p_one_sided": p_one, "alpha": 0.05,
                     "verdict": ("supported" if p_one <= 0.05 else
                                 "not supported" if stats.signflip_floor(k_inf, "greater") <= 0.05 else
                                 "cannot be decided: too few scenarios differ")}]

    reach_note = (f"TEDD alerts on {tedd_reach[0]} attack runs holding {tedd_reach[1]} savable markers; "
                  f"{sum(1 for e in effects if e['savable_markers_reached'] == 0)} of {len(effects)} baselines reach none.")
    adj = stats.holm(pvals)
    for e in effects:
        e["p_holm"] = adj[e["baseline"].removesuffix("+VEPA")]

    gaps, binds = [], []
    for r in attacks:
        start = r["event"].timestamp
        cs = _copies(G(r), r, start, meta)
        if not cs:
            continue
        opt = vepa.dp(cs, start, B)      # exact at any size (task 71); vepa.exact stays as a cross-check
        binds.append(vepa.dp(cs, start, B, ignore_deadlines=True).value > opt.value + 1e-9)
        if opt.value > 0:
            gaps.append({"greedy": vepa.optimality_gap(vepa.greedy(cs, start, B), opt),
                         "edf": vepa.optimality_gap(vepa.edf(cs, start, B), opt)})
    gap_rows = [{"planner": p, "instances": len(gaps),
                 "mean_gap": fmean(x[p] for x in gaps) if gaps else None,
                 "max_gap": max((x[p] for x in gaps), default=None),
                 "deadline_binds_fraction": (sum(binds) / len(binds)) if binds else None,
                 "deadline_instances": len(binds)} for p in ("greedy", "edf")]

    budget_rows = []
    for b in meta.get("budgets", [B]):
        c = [run_profile(r, preserved(G(r), r, alert_time("TEDD", r), b, meta)).coverage for r in attacks]
        iv = stats.bootstrap_ci(c, resamples=2000)
        budget_rows.append({"budget": b, "coverage": iv.estimate, "ci_low": iv.low, "ci_high": iv.high})

    # RQ0 summary from the full graph (the measured loss arcs), for the paper's results paragraph
    lost = [a for a in g.loss_arcs if a.p_loss > 0]
    wm = [a.window_median_s for a in lost if a.window_median_s is not None]
    rq0 = {"loss_arcs": len(g.loss_arcs), "lost_arcs": len(lost),
           "operations": len({a.operation for a in g.loss_arcs}),
           "zero_window_operations": sorted({a.operation for a in lost if a.window_s == 0}),
           "median_window_s": median(wm) if wm else None,
           "measured_on": max((a.measured_on for a in g.loss_arcs), default=None),
           "arcs": [{"operation": a.operation, "config": a.config, "source": a.source, "trials": a.trials,
                     "p_loss": a.p_loss, "ci_low": a.ci[0], "ci_high": a.ci[1], "shortest_window_h": a.window_s / 3600,
                     "median_window_h": None if a.window_median_s is None else a.window_median_s / 3600,
                     "censored_trials": a.censored_trials,
                     "turnbull_intervals": "; ".join(
                         f"({q / 3600:g}, {'inf' if p is None else f'{p / 3600:g}'}]:{m:.3f}"
                         for q, p, m in a.turnbull_intervals),
                     "surviving_sources": "; ".join(w for w in g.witnesses(a.source)
                         if w not in {x.source for x in g.arcs_for(a.operation, a.config) if x.p_loss > 0}),
                     "measured_on": a.measured_on}
                    for a in sorted(g.loss_arcs, key=lambda a: (a.operation, a.config, a.source))]}

    cells = cell_rows([(tid, t, *cell) for (tid, t), (cell, _) in zip(meta.get("_trials") or [], meta.get("_cells") or [])],
                      meta.get("_states") or [], g.provenance, g.note)

    # H0doc: measured states against the documentation predictions frozen before the pilot, and the stop rule
    agree = agreement.compare(meta.get("_states") or [])
    floors = premises.floor_rows(meta.get("_states") or [], meta["copy_duration_s"])
    planned = premises.plan_rows(premises.measured_floors(floors)) if floors else []
    stop = agreement.stop_rule(agree)
    kept = premises.premise_table(meta.get("_premises") or [], floors)

    # RQ3 compute cost and resource aggregation (API calls, bytes transferred, storage, cost)
    def _per_call_us(fn, items):
        if not items:
            return None
        t0 = time.perf_counter()
        for x in items:
            fn(x)
        return (time.perf_counter() - t0) / len(items) * 1e6
    plans = [(_copies(G(r), r, r["event"].timestamp, meta), r["event"].timestamp) for r in attacks]
    plans = [p for p in plans if p[0]]
    rq3 = [{"component": "TEDD score", "per_event_us": _per_call_us(
                lambda r: tedd_for(r).score(r["event"], r["config"], r["signals"]), runs), "events": len(runs)},
           {"component": "VEPA greedy plan", "per_event_us": _per_call_us(
                lambda p: vepa.greedy(p[0], p[1], B), plans), "events": len(plans)},
           {"component": "VEPA exact plan (dp)", "per_event_us": _per_call_us(
                lambda p: vepa.dp(p[0], p[1], B), plans), "events": len(plans)}]
    for row in rq3:
        row["machine"] = f"{platform.machine()} {platform.system()} Python {platform.python_version()}"

    coll = meta.get("rq3_collection")
    if coll is None and any("rq3" in r for r in runs):
        coll = {
            "sessions": len(runs),
            "api_calls": sum(int((r.get("rq3") or {}).get("api_calls", 0)) for r in runs),
            "bytes_transferred": sum(int((r.get("rq3") or {}).get("bytes_transferred", 0)) for r in runs),
            "storage_bytes": sum(int((r.get("rq3") or {}).get("storage_bytes", 0)) for r in runs),
        }
    weights = meta.get("cost_weights")

    def _est_cost(calls: int | None, b_tx: int | None, b_store: int | None) -> float | None:
        if not isinstance(weights, dict) or calls is None:
            return None
        return (calls * float(weights.get("api_call_cost", 0.0))
                + (b_tx or 0) / 1e9 * float(weights.get("gb_read_cost", 0.0))
                + (b_store or 0) / 1e9 * float(weights.get("gb_storage_cost", 0.0)))

    tedd_row, greedy_row, dp_row = rq3[0], rq3[1], rq3[2]
    planned_units = tv["copy_cost_attack"] + tv["copy_cost_benign"]
    rq3_components = [
        {"component": "RQ0 collector",
         "events_or_sessions": coll["sessions"] if coll else 0,
         "per_event_us": None,
         "api_calls": coll["api_calls"] if coll else None,
         "bytes_transferred": coll["bytes_transferred"] if coll else None,
         "storage_bytes": coll["storage_bytes"] if coll else None,
         "planned_copy_units": None,
         "estimated_cost": _est_cost(coll["api_calls"], coll["bytes_transferred"], coll["storage_bytes"]) if coll else None},
        {"component": "TEDD score",
         "events_or_sessions": tedd_row["events"],
         "per_event_us": tedd_row["per_event_us"],
         "api_calls": 0, "bytes_transferred": 0, "storage_bytes": 0,
         "planned_copy_units": None, "estimated_cost": 0.0 if isinstance(weights, dict) else None},
        {"component": "VEPA greedy plan",
         "events_or_sessions": greedy_row["events"],
         "per_event_us": greedy_row["per_event_us"],
         "api_calls": 0, "bytes_transferred": 0, "storage_bytes": 0,
         "planned_copy_units": planned_units, "estimated_cost": 0.0 if isinstance(weights, dict) else None},
        {"component": "VEPA exact plan (dp)",
         "events_or_sessions": dp_row["events"],
         "per_event_us": dp_row["per_event_us"],
         "api_calls": 0, "bytes_transferred": 0, "storage_bytes": 0,
         "planned_copy_units": planned_units, "estimated_cost": 0.0 if isinstance(weights, dict) else None},
    ]

    by_scen = []
    for sid in sorted({r["scenario"] for r in runs}):
        rs = [r for r in runs if r["scenario"] == sid]
        row = {"scenario": sid, "label": rs[0]["label"], "held_out": sid in held, "runs": len(rs)}
        for det in detectors:
            k = sum(alert_time(det, r) is not None for r in rs)
            row[f"{det}_alert_fraction"] = k / len(rs)
        by_scen.append(row)
    return {"detection": detection, "detection_by_scenario": by_scen, "ecal": ecal_rows, "effects": effects, "signflip": signflip, "confirmatory": [premises.confirmatory(kept, floors)], "tedd_sensitivity": sensitivity, "reach_note": reach_note, "tedd_reach": {"attack_runs_alerted": tedd_reach[0], "savable_markers_reached": tedd_reach[1]}, "vepa_gap": gap_rows,
            "budget": budget_rows, "shared_budget": shared_rows, "shared_note": shared_note, "rq0": rq0, "rq0_cells": cells, "doc_agreement": agree, "stop_rule": stop,
            "computed_loss": premises.loss_rows(meta.get("_computed_loss") or []), "premises": kept, "floors": floors, "copy_plan": planned, "probes": premises.probe_rows(meta.get("_states") or []), "rq3": rq3, "rq3_components": rq3_components,
            "meta_used": {k: meta.get(k) for k in ("budget_per_alert", "tedd_threshold", "shared_budget", "shared_window_s")},
            "tedd_rule_version": tedd.rules.version, "replication_note": replication_note}


# --- writing ---------------------------------------------------------------------------------------

def _fmt(v):
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:.3f}"
    return str(v)


_TEX = {"\\": r"\textbackslash{}", "_": r"\_", "%": r"\%", "&": r"\&", "#": r"\#", "$": r"\$",
        "{": r"\{", "}": r"\}", "^": r"\^{}", "~": r"\textasciitilde{}", "→": r"$\to$", "≥": r"$\geq$",
        "≤": r"$\leq$", "×": r"$\times$", "·": r"$\cdot$", "α": r"$\alpha$", "κ": r"$\kappa$", "τ": r"$\tau$",
        "ρ": r"$\rho$", "<": r"$<$", ">": r"$>$"}


def _duration(s: float) -> str:
    """0, 34 s, 5 min, 12.5 min, 24 h, 30 d."""
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if s >= size * (2 if unit == "d" else 1) and s % size == 0:
            return f"{s / size:g} {unit}"
    return "0" if s == 0 else f"{s:.0f} s" if s < 600 else f"{s / 60:.1f} min" if s < 7200 else f"{s / 3600:.1f} h"


def window_text(intervals) -> str | None:
    """Turnbull's estimate of the recovery window, in words: the share of trials per interval between the last reading
    that had the evidence and the first that did not. More than four intervals are given as median and range."""
    one = lambda q, p: f"over {_duration(q)}" if p is None else "0" if p == 0 else f"{_duration(q)} to {_duration(p)}"
    if len(intervals) <= 4:
        return "; ".join(f"{one(q, p)}: {m:.2f}" for q, p, m in intervals) or None
    share, i = 0.0, 0
    while (share := share + intervals[i][2]) < 0.5 - 1e-9:
        i += 1
    first, last = intervals[0], intervals[-1]
    return (f"median {one(*intervals[i][:2])}; range {_duration(first[0])} to "
            f"{'over ' + _duration(last[0]) if last[1] is None else _duration(last[1])}")


def cell_rows(trials, states, provenance: str = "measured", note: str = "") -> list[dict]:
    """RQ0 per scenario arm: loss rate, recovery-window distribution, censored trials and surviving sources.

    The graph pools every trial of an operation, because a detector sees only the operation; but arms that share one
    (S3 A and B, S7 A and D) lose different things. ``trials`` are (trial id, Trial, scenario, arm); ``states`` are the
    rows of states.jsonl. A source survives a trial if it still held, at the last reading, every marker the trial lost."""
    held: dict[str, dict[str, dict[str, dict]]] = {}
    for x in states:
        held.setdefault(x["trial_id"], {}).setdefault(x["source"], {})[x["marker"]] = x
    groups: dict[tuple, list] = {}
    for tid, t, scenario, arm in trials:
        if scenario and arm:
            groups.setdefault((scenario, arm, t.operation, t.config, t.source), []).append((tid, t))
    out = []
    for (scenario, arm, op, cfg, src), ts in sorted(groups.items()):
        a = from_trials([t for _, t in ts], provenance=provenance, note=note).loss_arcs[0]
        lost = [(tid, t) for tid, t in ts if t.lost]
        alive: dict[str, int] = {}
        for tid, _ in lost:
            gone = [m for m, x in held.get(tid, {}).get(src, {}).items() if x["lost"]]
            for other, ms in held.get(tid, {}).items():
                if other != src and gone and all(ms.get(m, {}).get("state") == "surviving" for m in gone):
                    alive[other] = alive.get(other, 0) + 1
        never = sum(t.window_low_s is None for _, t in lost)
        window = "; ".join(x for x in (f"not collected in {never} of {len(ts)}" if never else "", window_text(a.turnbull_intervals)) if x)
        out.append({"scenario": scenario, "arm": arm, "operation": op, "config": cfg, "source": src, "trials": a.trials,
                    "lost": len(lost), "p_loss": a.p_loss, "ci_low": a.ci[0], "ci_high": a.ci[1],
                    "shortest_window_h": a.window_s / 3600 if lost else None,
                    "median_window_h": None if a.window_median_s is None else a.window_median_s / 3600,
                    "recovery_window": window or None, "censored_trials": a.censored_trials,
                    "surviving_sources": None if not lost or not any(tid in held for tid, _ in lost) else
                    "; ".join(k if n == len(lost) else f"{k} ({n} of {len(lost)})" for k, n in sorted(alive.items())) or "none",
                    "measured_on": a.measured_on})
    return out


def _tex_escape(s) -> str:
    return "".join(_TEX.get(c, c) for c in str(s))


def _write_table(out: Path, name: str, rows: list[dict], caption: str, stamp: str | None, tex: bool = True,
                 tex_cols: list[str] | None = None, tex_rows: list[dict] | None = None, per_page: int = 45):
    """CSV with every column; the .tex version (for the paper's supplement) with ``tex_cols`` only, if given, or with
    ``tex_rows`` in place of ``rows``. A table longer than a page is split, because a float cannot break."""
    cols = list(rows[0]) if rows else []
    with open(out / f"{name}.csv", "w", newline="", encoding="utf-8") as f:
        if stamp:
            f.write(f"# {stamp}\n")
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    if tex:
        if tex_cols and rows:
            cols = [c for c in tex_cols if c in rows[0]]
        rows = tex_rows or rows
        cols = list(rows[0]) if tex_rows else cols
        esc, lines = _tex_escape, []
        for i in range(0, max(len(rows), 1), per_page):
            cap = esc(caption if i == 0 else caption.split(":")[0] + ", continued.") + (f" \\textbf{{{esc(stamp)}.}}" if stamp else "")
            lines += [r"\begin{table}[t]", rf"\caption{{{cap}}}" + (rf"\label{{tab:{name}}}" if i == 0 else ""), r"\centering\footnotesize",
                      r"\resizebox{\ifdim\width>\linewidth\linewidth\else\width\fi}{!}{%", rf"\begin{{tabular}}{{@{{}}{'l' * len(cols)}@{{}}}}", r"\toprule",
                      " & ".join(esc(c) for c in cols) + r"\\", r"\midrule"]
            lines += [" & ".join(esc(_fmt(r[c])) for c in cols) + r"\\" for r in rows[i:i + per_page]]
            lines += [r"\bottomrule", r"\end{tabular}}", r"\end{table}"]
        (out / f"{name}.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _figures(out: Path, res: dict, stamp: str | None) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    made = []
    rows = [r for r in res["ecal"] if "alert only" not in r["defence"]]
    rows.sort(key=lambda r: r["coverage"])
    fig, ax = plt.subplots(figsize=(6, 0.28 * len(rows) + 1.2))
    y = range(len(rows))
    ax.barh(list(y), [r["coverage"] for r in rows], color="#4C72B0",
            xerr=[[r["coverage"] - r["coverage_ci_low"] for r in rows],
                  [r["coverage_ci_high"] - r["coverage"] for r in rows]])
    ax.set_yticks(list(y), [r["defence"] for r in rows], fontsize=7)
    ax.set_xlabel("ECAL coverage (attack runs, 95% CI)")
    ax.set_xlim(0, 1)
    if stamp:
        ax.set_title(stamp, color="#C44E52", fontsize=9)
    fig.tight_layout()
    fig.savefig(out / "fig_coverage.png", dpi=300)
    plt.close(fig)
    made.append("fig_coverage.png")
    b = res["budget"]
    fig, ax = plt.subplots(figsize=(4.5, 3))
    ax.errorbar([r["budget"] for r in b], [r["coverage"] for r in b],
                yerr=[[r["coverage"] - r["ci_low"] for r in b], [r["ci_high"] - r["coverage"] for r in b]],
                marker="o", color="#4C72B0", capsize=3)
    ax.set_xlabel("Budget per alert (copy units)")
    ax.set_ylabel("ECAL coverage, TEDD+VEPA")
    ax.set_ylim(0, 1)
    if stamp:
        ax.set_title(stamp, color="#C44E52", fontsize=9)
    fig.tight_layout()
    fig.savefig(out / "fig_budget.png", dpi=300)
    plt.close(fig)
    made.append("fig_budget.png")
    return made


def _pct(x):
    return "--" if x is None else f"{100 * x:.1f}\\%"


def _tt(s: str) -> str:
    """Monospace and breakable at / . : - (url's \\path); names with TeX specials fall back to escaped texttt."""
    if any(c in s for c in "%#{}\\^~ "):
        return r"\texttt{" + _tex_escape(s) + "}"
    return r"\path{" + s + "}"


def paper_macros(res: dict, provenance: str) -> str:
    """LaTeX macros the paper reads (docs/paper/results/paper_macros.tex) to fill its results.

    The paper prints its red [TBM] placeholders when the file is absent. A file made from synthetic data
    sets \\CWsynthetictrue, and the paper then stamps every filled result "SYNTHETIC – not a result".
    """
    det = {r["detector"]: r for r in res["detection"]}
    ecal = {r["defence"]: r for r in res["ecal"]}
    conf, h2 = res["signflip"][0], res["confirmatory"][0]
    best = conf["contrast"].split(" vs ")[1].removesuffix("+VEPA")
    sens = {r["variant"]: r for r in res["tedd_sensitivity"]} if res["tedd_sensitivity"] and "variant" in res["tedd_sensitivity"][0] else {}
    rq0, m = res["rq0"], res["meta_used"]
    shared = {r["defence"]: r for r in res["shared_budget"]}
    out = [f"% Written by crosswitness.evaluate ({provenance}). Do not edit: rerun the harness."
           + (f" {SYNTHETIC_STAMP}." if provenance == "synthetic" else ""),
           r"\CWresultstrue"]
    if provenance == "synthetic":
        out.append(r"\CWsynthetictrue")
    def mac(name, val):
        out.append(rf"\renewcommand{{\{name}}}{{{val}}}")
    rows = {"None": (None, "no response"), "Any": ("ANY", "ANY+VEPA"), "Best": (best, f"{best}+VEPA"),
            "Tedd": ("TEDD", "TEDD+VEPA")}
    for tag, (dk, ek) in rows.items():
        d, e = det.get(dk) if dk else None, ecal[ek]
        mac(f"CW{tag}Att", _pct(d["attack_rate"]) if d else "--")
        mac(f"CW{tag}Ben", _pct(d["benign_rate"]) if d else "--")
        mac(f"CW{tag}Cov", _pct(e["coverage"]))
        mac(f"CW{tag}Cost", f"{e['copy_cost_benign']:g}" if e["copy_cost_benign"] is not None else "--")
    mac("CWBestRule", r"\texttt{" + _tex_escape(best) + "}")
    mac("CWConfVerdict", _tex_escape(h2["verdict"]))
    mac("CWConfBroken", _tex_escape(h2["broken"]))
    mac("CWConfFull", _pct(h2["breaks_95_full"]))
    mac("CWConfShort", _pct(h2["breaks_95_short"]))
    mac("CWSignDiff", _pct(conf["coverage_diff"]))
    mac("CWSignCI", f"{_pct(conf['diff_ci_low'])}--{_pct(conf['diff_ci_high'])}")
    mac("CWSignP", f"{conf['p_one_sided']:.3g}")
    mac("CWSignK", f"{conf['informative_scenarios']} of {conf['scenarios']}")
    mac("CWTauUsed", f"{m['tedd_threshold']:g}")
    mac("CWBudgetUsed", f"{m['budget_per_alert']:g}")
    if m.get("shared_budget") is not None:
        mac("CWSharedBudget", f"{m['shared_budget']:g} copy units per {m['shared_window_s'] / 3600:g}\\,h window")
        if "TEDD+VEPA" in shared:
            s = shared["TEDD+VEPA"]
            mac("CWSharedTeddCov", _pct(s["coverage"]))
            mac("CWSharedTeddStarved", f"{s['alerts_starved']} of {s['alerts']}")
    fixed = next((v for k, v in sens.items() if k.startswith("as fixed")), None)
    flat = sens.get("all discounts set to 1")
    if fixed and flat and fixed["auc_attack_over_benign"] is not None and flat["auc_attack_over_benign"] is not None:
        mac("CWAucFixed", f"{fixed['auc_attack_over_benign']:.2f}")
        mac("CWAucFlat", f"{flat['auc_attack_over_benign']:.2f}")
    mac("CWLossArcs", f"{rq0['lost_arcs']} of {rq0['loss_arcs']}")
    mac("CWOperations", str(rq0["operations"]))
    mac("CWMedianWindow", "--" if rq0["median_window_s"] is None else f"{rq0['median_window_s'] / 3600:.1f}\\,h")
    z = rq0["zero_window_operations"]
    mac("CWZeroOps", "none" if not z else ", ".join(_tt(o.split(":")[-1]) for o in z))
    mac("CWZeroCount", str(len(z)))
    mac("CWMeasuredOn", rq0["measured_on"] or "--")
    q = {r["component"]: r for r in res["rq3"]}
    f = lambda c: "--" if q[c]["per_event_us"] is None else f"{q[c]['per_event_us']:.0f}\\,\\textmu s"
    mac("CWTeddUs", f("TEDD score")); mac("CWGreedyUs", f("VEPA greedy plan")); mac("CWDpUs", f("VEPA exact plan (dp)"))
    rc = {r["component"]: r for r in res.get("rq3_components", [])}.get("RQ0 collector", {})
    mac("CWCollectApiCalls", "--" if rc.get("api_calls") is None else f"{rc['api_calls']:,}".replace(",", "{,}"))
    mac("CWCollectBytes", "--" if rc.get("bytes_transferred") is None else f"{rc['bytes_transferred']:,}".replace(",", "{,}") + r"\,B")
    mac("CWCollectStorage", "--" if rc.get("storage_bytes") is None else f"{rc['storage_bytes']:,}".replace(",", "{,}") + r"\,B")
    mac("CWCollectCost", "--" if rc.get("estimated_cost") is None else f"\\${rc['estimated_cost']:.4f}")
    return "\n".join(out) + "\n"


def write_outputs(res: dict, out, provenance: str, note: str = "") -> list[str]:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = SYNTHETIC_STAMP if provenance == "synthetic" else None
    _write_table(out, "table_detection", res["detection"], "Alert rates on attack and benign runs (Wilson 95% CIs). Runs of one scripted scenario are not independent: the per-scenario table is the unit for RQ1.", stamp, tex_cols=["detector", "attack_rate", "attack_ci_low", "attack_ci_high", "benign_derived_rate", "benign_held_out_rate"])
    _write_table(out, "table_detection_by_scenario", res["detection_by_scenario"], "RQ1 per scenario: fraction of runs on which each detector alerted.", stamp)
    _write_table(out, "table_ecal", res["ecal"], "ECAL profile per defence over attack runs (bootstrap 95% CIs). " + res.get("replication_note", "") + ". Continuous replication is credited only for the first copy after each event (no marker write times in the results format).", stamp, tex_cols=["defence", "coverage", "coverage_ci_low", "coverage_ci_high", "copy_cost_benign", "total_cost", "coverage_per_cost"])
    _write_table(out, "table_effects", res["effects"],
                 "TEDD+VEPA against each baseline with VEPA: coverage difference (cluster bootstrap), Cliff's delta, Holm-adjusted sign-flip p. "
                 "Reach: attack runs a baseline alerts on and the lost-but-savable markers in them; a baseline that reaches none ties with no response. "
                 "With k informative scenarios the exact sign-flip p cannot fall below min_attainable_p = 2^(1-k). "
                 + res.get("reach_note", ""), stamp, tex_cols=["baseline", "coverage_diff", "diff_ci_low", "diff_ci_high", "informative_scenarios", "min_attainable_p", "p", "p_holm"])
    _write_table(out, "table_tedd_sensitivity", res["tedd_sensitivity"],
                 "RQ1: TEDD's alert rates at the threshold and the probability that an attack run outscores a benign run (AUC, ties one half), with the discounts as fixed, all set to 1, and each halved or doubled (capped at 1).", stamp)
    _write_table(out, "table_confirmatory", res["confirmatory"],
                 "RQ2's one confirmatory statement, fixed in advance (H2): no trial breaks a premise that the plan relies on. If none did, at most the given share of "
                 "operations destroys a record before the documented floor (95% confidence), for the arms with the full number of trials and for the shorter ones.", stamp,
                 tex_cols=["broken", "arms_full", "trials_full", "breaks_95_full", "arms_short", "trials_short", "breaks_95_short", "verdict"])
    _write_table(out, "table_signflip", res["signflip"],
                 "The first version against the best shipped rule, both with VEPA, one-sided exact sign-flip test over scenarios. Descriptive: it was RQ2's confirmatory test until 28 Dec 2026.", stamp, tex_cols=["contrast", "coverage_diff", "diff_ci_low", "diff_ci_high", "informative_scenarios", "p_one_sided", "verdict"])
    _write_table(out, "table_vepa_gap", res["vepa_gap"], "VEPA planners' optimality gap against the exact optimum.", stamp)
    _write_table(out, "table_budget", res["budget"], "TEDD+VEPA coverage per budget.", stamp, tex=False)
    _write_table(out, "table_shared_budget", res["shared_budget"],
                 "Coverage per defence with VEPA under a budget shared by all of its alerts in a window, benign alerts included ("
                 + res["shared_note"] + ").", stamp, tex_cols=["defence", "coverage", "coverage_ci_low", "coverage_ci_high", "alerts", "alerts_starved", "copy_cost_benign"])
    _write_table(out, "table_rq0_arcs", res["rq0"]["arcs"],
                 "RQ0 per cell: fraction of trials in which each source lost the evidence (Wilson 95% CI) and its recovery window (shortest and median over lost trials, hours).", stamp,
                 tex_cols=["operation", "config", "source", "trials", "p_loss", "ci_low", "ci_high", "shortest_window_h", "median_window_h", "censored_trials", "surviving_sources", "measured_on"])
    _write_table(out, "table_rq0_cells", res["rq0_cells"],
                 "RQ0 per scenario arm, configuration and source: trials that lost the evidence (Wilson 95% CI); the recovery window, as the "
                 "share of trials per interval between the last reading that had the evidence and the first that did not (Turnbull estimate); "
                 "trials in which it was still there at the last reading (censored); and the sources that still held all that was lost.", stamp,
                 tex=bool(res["rq0_cells"]),     # empty without trials.jsonl (synthetic data)
                 tex_rows=[{"arm": f"{c['scenario']} {c['arm']}", "configuration": c["config"], "source": c["source"],
                            "lost": f"{c['lost']} of {c['trials']}", "rate [95% CI]": f"{c['p_loss']:.2f} [{c['ci_low']:.2f}, {c['ci_high']:.2f}]",
                            "recovery window": c["recovery_window"], "censored": c["censored_trials"],
                            "surviving sources": c["surviving_sources"]} for c in res["rq0_cells"]])
    sr = res["stop_rule"]
    share = "No class-(a) cell was judged" if sr["class_a_agreeing"] is None else f"{sr['class_a_agreeing']:.0%} of {sr['class_a_cells']} class-(a) cells agree"
    _write_table(out, "table_doc_agreement", res["doc_agreement"],
                 f"H0doc: agreement with the documentation predictions frozen before the pilot. {share}; stop rule "
                 f"{'not decidable' if sr['stop_rule_met'] is None else 'met' if sr['stop_rule_met'] else 'not met'} "
                 "(at least 90% of class-(a) cells agree).", stamp,
                 tex=bool(res["doc_agreement"]),
                 tex_cols=["arm", "source", "class", "predicted", "trials", "judged", "agreeing", "agrees"])
    cl = [r for r in res["computed_loss"] if r["agrees"] is not None]
    _write_table(out, "table_computed_loss", res["computed_loss"],
                 "TEDD's computed loss, from the logging configuration read before and after each operation, against the marker states measured after it. "
                 + (f"{sum(r['agrees'] for r in cl)} of {len(cl)} judged cells agree. " if cl else "")
                 + "Never: the source did not record this kind of marker before either.", stamp, tex=bool(res["computed_loss"]))
    _write_table(out, "table_premises", res["premises"],
                 "H2, per source: runs in which a record became readable more than 20 minutes after its event; runs in which a reading took longer than "
                 "the planned copy time (seconds); trials in which a record younger than the documented floor was lost. If none broke a premise, at most "
                 "the share in the last column does (95% confidence).", stamp, tex=bool(res["premises"]))
    _write_table(out, "table_floors", res["floors"],
                 "VEPA's floors: the youngest age (hours) at which a stored record was lost, against the documented floor; the largest share of "
                 "such operations that may act sooner (95% confidence); the depth, the age at the operation of the oldest record lost (hours); and "
                 "the share of trials in which a copy started at the operation itself would have ended in time.", stamp, tex=bool(res["floors"]),
                 tex_cols=["arm", "source", "trials", "lost", "documented_floor_h", "youngest_age_h", "acts_sooner_95", "documented_floor_broken", "depth_h", "reacting_saves"])
    _write_table(out, "table_copy_plan", res["copy_plan"],
                 "VEPA's worst case (hours of evidence, summed over the kinds of activity) in the two reference deployments (the reader cannot be locked out), planned with "
                 "documented and with measured floors, and that of one common interval for all sources at the same cost.", stamp, tex=bool(res["copy_plan"]))
    _write_table(out, "table_probes", res["probes"],
                 f"ECAL's certificate on blackouts that began at the operation: a random subset of the markers (one in ten, mean spacing "
                 f"{premises.PROBE_SPACING_S / 60:.0f} min) serves as probes. The bound is to cover the true length in 95% of trials.", stamp, tex=bool(res["probes"]))
    _write_table(out, "table_rq3_cost", res["rq3"], "RQ3: compute cost per event of TEDD's score and VEPA's planners on the evaluation machine.", stamp, tex_cols=["component", "per_event_us", "events"])
    _write_table(out, "table_rq3_components", res["rq3_components"], "RQ3 per-component API calls, bytes transferred, vault storage and estimated cost.", stamp, tex_cols=["component", "events_or_sessions", "per_event_us", "api_calls", "bytes_transferred", "storage_bytes", "planned_copy_units", "estimated_cost"])
    (out / "paper_macros.tex").write_text(paper_macros(res, provenance), encoding="utf-8")
    figs = _figures(out, res, stamp)
    manifest = ["# Evaluation outputs", "", f"Provenance: **{provenance}**. {note}".strip(),
                f"TEDD rule set: {res['tedd_rule_version']}.", "",
                "| Output | Made by |", "|---|---|"] + [f"| {k} | {v} |" for k, v in OUTPUTS.items()]
    manifest += ["", "Baseline approximations:", ""] + [f"- {k}: {v}" for k, v in APPROXIMATIONS.items()]
    if not figs:
        manifest += ["", "Figures not made: matplotlib is not installed."]
    if stamp:
        manifest.insert(0, f"**{stamp}**\n")
    (out / "MANIFEST.md").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    return sorted(p.name for p in out.iterdir())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness.evaluate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("results")
    r.add_argument("out")
    s = sub.add_parser("synth")
    s.add_argument("results")
    s.add_argument("--seed", type=int, default=3)
    a = ap.parse_args(argv)
    if a.cmd == "synth":
        write_synthetic(a.results, seed=a.seed)
        print(f"wrote SYNTHETIC results to {a.results}")
        return 0
    meta, g, runs = load_results(a.results)
    files = write_outputs(evaluate(meta, g, runs), a.out, meta["provenance"], meta.get("note", ""))
    print(("SYNTHETIC – " if meta["provenance"] == "synthetic" else "") + f"wrote {len(files)} files to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
