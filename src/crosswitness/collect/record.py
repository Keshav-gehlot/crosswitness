"""Vault layout, custody entries and export to a results directory (PROTOCOL P7, P10).

Vault layout (raw data never goes into git):

    <vault>/custody.jsonl                         session custody log (hash chain, crosswitness.custody)
    <vault>/<trial>/plan.json                     planned operation time and marker plan
    <vault>/<trial>/markers.jsonl                 every marker write and its outcome
    <vault>/<trial>/t0.json                       the operation's own provider record and normalised event
    <vault>/<trial>/raw/<source>/<offset>.json    every probe response, as read
    <vault>/<trial>/observations.jsonl            one line per (source, offset): found ids, inaccessible, notes
    <vault>/<trial>/states.jsonl                  P4 states written by ``classify``

Every file written is hashed into the custody log with the acting identity, the action and the source.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from ..catalogue import load as load_catalogue
from ..custody import CustodyLog, sha256_bytes, verify
from ..graph import Trial, WitnessArc, dump, from_trials
from ..synthetic import SYNTHETIC_STAMP
from ..tedd import load_rules
from .classify import MarkerState, classify
from .markers import MarkerRecord
from .session import CollectError, Session, format_offset

MODES = ("live", "test")


def _custody(session: Session) -> CustodyLog:
    return CustodyLog(session.custody_path)


def _write(session: Session, rel: str, data: bytes, *, actor: str, action: str, source: str, details=None) -> Path:
    p = session.trial_dir / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "ab" if rel.endswith(".jsonl") else "wb") as f:
        f.write(data)
    _custody(session).append(actor=actor, action=action, source=source, source_sha256=sha256_bytes(data),
                             details={"trial": session.trial, "file": rel, **(details or {})})
    return p


def save_plan(session: Session, planned_t0: datetime, n_times: int, actor: str) -> None:
    data = json.dumps({"trial": session.trial, "kind": session.kind, "planned_t0": planned_t0.isoformat(),
                       "marker_times": n_times, "seed": session.seed}, sort_keys=True).encode()
    _write(session, "plan.json", data, actor=actor, action="plan", source="session")


def load_plan(session: Session) -> dict:
    p = session.trial_dir / "plan.json"
    if not p.exists():
        raise CollectError(f"{p} missing: run 'markers' first")
    return json.loads(p.read_text(encoding="utf-8"))


def save_marker(session: Session, rec: MarkerRecord, actor: str) -> None:
    line = (json.dumps(asdict(rec), sort_keys=True) + "\n").encode()
    _write(session, "markers.jsonl", line, actor=actor, action="marker-write", source=rec.kind,
           details={"marker": rec.id, "ok": rec.ok})


def load_markers(session: Session) -> list[MarkerRecord]:
    p = session.trial_dir / "markers.jsonl"
    if not p.exists():
        return []
    return [MarkerRecord(**json.loads(l)) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def save_t0(session: Session, raw_record: dict, event: dict, actor: str) -> None:
    data = json.dumps({"raw": raw_record, "event": event}, sort_keys=True, default=str).encode()
    _write(session, "t0.json", data, actor=actor, action="t0-record", source=f"{event['provider']}:{event['operation']}")


def load_t0(session: Session) -> datetime:
    """t0 from the operation's provider record (trials) or the planned time (control runs, no operation)."""
    if session.kind == "control":
        return datetime.fromisoformat(load_plan(session)["planned_t0"])
    p = session.trial_dir / "t0.json"
    if not p.exists():
        raise CollectError(f"{p} missing: run 't0' after the operator has run the runbook's command")
    return datetime.fromisoformat(json.loads(p.read_text(encoding="utf-8"))["event"]["timestamp"])


def load_event(session: Session) -> dict:
    return json.loads((session.trial_dir / "t0.json").read_text(encoding="utf-8"))["event"]


def save_observation(session: Session, source: str, offset, result, *, actor: str, mode: str,
                     observed_at: datetime | None = None) -> dict:
    if mode not in MODES:
        raise CollectError(f"mode must be one of {MODES}")
    off = format_offset(offset)
    raw = result.raw()
    _write(session, f"raw/{source}/{off}.json", raw, actor=actor, action="query", source=source,
           details={"offset": off, "calls": result.calls})
    obs = {"source": source, "offset": off, "offset_s": offset.total_seconds(),
           "observed_at": (observed_at or datetime.now(timezone.utc)).isoformat(),
           "found": sorted(result.found), "inaccessible": result.inaccessible, "notes": result.notes,
           "raw_sha256": sha256_bytes(raw), "mode": mode}
    _write(session, "observations.jsonl", (json.dumps(obs, sort_keys=True) + "\n").encode(), actor=actor,
           action="observation", source=source, details={"offset": off})
    return obs


def load_observations(session: Session) -> list[dict]:
    p = session.trial_dir / "observations.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def controls_for(session: Session, others) -> list[dict]:
    """Control runs of the same scenario, arm and configuration (P5), in classify's input form."""
    out = []
    for c in others:
        if c.kind == "control" and (c.scenario, c.arm, c.config) == (session.scenario, session.arm, session.config):
            out.append({"trial": c.trial, "observations": load_observations(c)})
    return out


def classify_session(session: Session, others=()) -> list[MarkerState]:
    return classify(load_markers(session), load_t0(session), load_observations(session), session.sources,
                    controls_for(session, others))


def witness_arcs(sessions, measured_on: str) -> list[WitnessArc]:
    """s' witnesses s if, in every control run, every marker s recorded was also recorded by s'."""
    arcs = set()
    for c in sessions:
        if c.kind != "control":
            continue
        obs = load_observations(c)
        ev = [s.name for s in c.evidence_sources()]
        rec = {s: set().union(*[set(o["found"]) for o in obs if o["source"] == s] or [set()]) for s in ev}
        for s in ev:
            for w in ev:
                if s != w and rec[s] and rec[s] <= rec[w]:
                    arcs.add((s, w))
    return [WitnessArc(s, w, measured_on) for s, w in sorted(arcs)]


def export(results_dir, sessions, analysis: dict, *, allow_partial: bool = False) -> dict:
    """Write meta.json, graph.json and runs.jsonl for crosswitness.evaluate (P10).

    ``analysis`` holds the pre-registered analysis parameters (EXPERIMENT_PLAN.md): budget_per_alert,
    budgets, tedd_threshold, copy_cost, copy_duration_s, shared_budget, shared_window_s. Provenance is "measured" only if every
    observation of every exported session was made by a live probe; anything else is "synthetic".
    """
    need = ("budget_per_alert", "budgets", "tedd_threshold", "copy_cost", "copy_duration_s",
            "shared_budget", "shared_window_s")
    missing = [k for k in need if k not in analysis]
    if missing:
        raise CollectError(f"analysis parameters missing {missing}: take them from the frozen pre-registration")
    cat, rules = load_catalogue(), load_rules()
    trials, trial_rows, runs, modes, report = [], [], [], set(), {"sessions": [], "excluded_uncontrolled": 0}
    for s in sessions:
        if s.kind != "trial":
            continue
        if not verify(s.custody_path).ok:
            raise CollectError(f"{s.trial}: custody log does not verify (P8.2)")
        obs = load_observations(s)
        modes |= {o["mode"] for o in obs}
        last = max((o["offset_s"] for o in obs), default=None)
        if last is None or last < s.horizon.total_seconds():
            if not allow_partial:
                raise CollectError(f"{s.trial}: horizon {format_offset(s.horizon)} not observed yet")
        states = classify_session(s, sessions)
        sig = s_signals(s, rules)
        measured_on = max((o["observed_at"][:10] for o in obs), default="")
        by_source = {}
        for st in states:
            if st.state == "uncontrolled":
                report["excluded_uncontrolled"] += 1
                continue
            if st.state == "not generated":
                continue
            by_source.setdefault(st.source, []).append(st)
        for src, sts in sorted(by_source.items()):
            lost = [x for x in sts if x.lost]
            win = min(((x.window_s or 0.0) for x in lost), default=None)
            tr = Trial(s.operation, s.config, src, bool(lost), win if lost else None, measured_on)
            trials.append(tr)
            trial_rows.append({"trial_id": s.trial, **asdict(tr)})
        groups = {x.name: x.independence_group for x in s.sources}
        survivors = {}
        for st in states:
            if st.state == "surviving":
                survivors.setdefault(st.marker, []).append(st.source)
        markers = []
        for st in states:
            if st.state in ("uncontrolled", "not generated"):
                continue
            wit = next((w for w in survivors.get(st.marker, []) if groups[w] != groups[st.source]), None)
            markers.append({"id": f"{st.marker}@{st.source}", "source": st.source, "lost": st.lost,
                            "deadline_s": st.window_s, "witness": wit, "witness_survives": wit is not None,
                            "integrity_verified": None, "complete": not st.lost,
                            "independence_group": groups[st.source]})
        label = "attack" if cat[s.scenario].kind == "attack" else "benign"
        runs.append({"scenario": s.scenario, "trial_id": s.trial, "label": label, "config": s.config, "signals": sig,
                     "event": load_event(s), "markers": markers})
        report["sessions"].append({"trial": s.trial, "markers": len(markers)})
    if not trials:
        raise CollectError("no trial sessions with classifiable markers to export")
    provenance = "measured" if modes == {"live"} else "synthetic"
    note = "" if provenance == "measured" else f"{SYNTHETIC_STAMP} (collector run on test-mode observations)"
    measured_on = max(t.measured_on for t in trials)
    g = from_trials(trials, provenance=provenance, witness_arcs=witness_arcs(sessions, measured_on), note=note)
    out = Path(results_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"provenance": provenance, "note": note, **{k: analysis[k] for k in need}}
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(dump(g), indent=2) + "\n", encoding="utf-8")
    (out / "runs.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in runs), encoding="utf-8")
    # task 78: raw trials with ids, so the evaluation scores each run with a leave-one-trial-out graph
    (out / "trials.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in trial_rows), encoding="utf-8")
    report["provenance"] = provenance
    return report


def s_signals(session: Session, rules) -> list[str]:
    """Look-alike signals the operator recorded for this run (P10), checked against TEDD's rule set."""
    d = json.loads(session.path.read_text(encoding="utf-8"))
    sig = list(d.get("signals", []))
    known = set(rules.signals)
    bad = [x for x in sig if x not in known]
    if bad:
        raise CollectError(f"{session.trial}: unknown TEDD signals {bad}")
    return sig
