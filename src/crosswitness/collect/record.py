"""Vault layout, custody entries and export to a results directory (PROTOCOL P7, P10).

Vault layout (raw data never goes into git):

    <vault>/custody.jsonl                         session custody log (hash chain, crosswitness.custody)
    <vault>/<trial>/plan.json                     planned operation time and marker plan
    <vault>/<trial>/markers.jsonl                 every marker write and its outcome
    <vault>/<trial>/t0.json                       the operation's own provider record and normalised event
    <vault>/<trial>/raw/<source>/<offset>.json    every probe response, as read
    <vault>/<trial>/configuration/<offset>.json   the logging configuration at each pass, in trials that change it
    <vault>/<trial>/observations.jsonl            one line per (source, offset): found ids, inaccessible, notes
    <vault>/<trial>/windows.json                  S7 only: windows from its 30-s listings, finer than the timing points
    <vault>/<trial>/states.jsonl                  P4 states written by ``classify``

Every file written is hashed into the custody log with the acting identity, the action and the source.
"""

from __future__ import annotations

import json
import math
import shutil
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from ..catalogue import load as load_catalogue
from ..custody import CustodyLog, sha256_bytes, verify
from ..graph import Trial, WitnessArc, dump, from_trials
from ..synthetic import SYNTHETIC_STAMP
from ..tedd import load_rules
from . import logconfig
from .classify import NOT_P4, SETTLE_S, MarkerState, came_back, classify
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
                     observed_at: datetime | None = None, took_s: float | None = None) -> dict:
    if mode not in MODES:
        raise CollectError(f"mode must be one of {MODES}")
    off = format_offset(offset)
    raw = result.raw()
    _write(session, f"raw/{source}/{off}.json", raw, actor=actor, action="query", source=source,
           details={"offset": off, "calls": result.calls})
    obs = {"source": source, "offset": off, "offset_s": offset.total_seconds(),
           "observed_at": (observed_at or datetime.now(timezone.utc)).isoformat(),
           "found": sorted(result.found), "inaccessible": result.inaccessible, "failed": bool(result.failed),
           "notes": result.notes,
           "raw_sha256": sha256_bytes(raw), "mode": mode, "took_s": None if took_s is None else round(took_s, 3),
           "api_calls": len(result.calls), "calls": list(result.calls),
           "bytes_transferred": int(result.bytes_transferred or len(raw)), "storage_bytes": len(raw)}
    _write(session, "observations.jsonl", (json.dumps(obs, sort_keys=True) + "\n").encode(), actor=actor,
           action="observation", source=source, details={"offset": off})
    return obs


def load_observations(session: Session) -> list[dict]:
    p = session.trial_dir / "observations.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def save_configuration(session: Session, offset, state: dict, *, actor: str, mode: str, observed_at: datetime | None = None) -> None:
    off = format_offset(offset)
    data = json.dumps({"offset": off, "offset_s": offset.total_seconds(), "mode": mode, "state": state,
                       "observed_at": (observed_at or datetime.now(timezone.utc)).isoformat()}, sort_keys=True).encode()
    _write(session, f"configuration/{off}.json", data, actor=actor, action="configuration", source="logging configuration", details={"offset": off})


def load_configurations(session: Session) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted((session.trial_dir / "configuration").glob("*.json"))]


def save_windows(session: Session, windows: dict, actor: str) -> None:
    """Recovery windows bounded more closely than by the timing points: source -> (last seen, first missing), in
    seconds after t0. S7's kit lists its resources every 30 s (EXPERIMENT_PLAN, 26 Dec 2026)."""
    _write(session, "windows.json", json.dumps({k: list(v) for k, v in windows.items()}, sort_keys=True).encode(),
           actor=actor, action="windows", source="listings")


def _finer(st: MarkerState, w) -> MarkerState:
    if not w or st.state != "deleted":
        return st
    low, high = w
    if not max(0.0, st.window_low_s or 0.0) <= low < high:
        raise CollectError(f"{st.marker} in {st.source}: the listings give the window ({low}, {high}] s, the timing points start at "
                           f"{st.window_low_s} s; one of the two is wrong")
    return replace(st, window_s=low, window_low_s=low, window_high_s=high)


def controls_for(session: Session, others) -> list[dict]:
    """Control runs of the same scenario, arm and configuration (P5), in classify's input form."""
    out = []
    for c in others:
        if c.kind == "control" and (c.scenario, c.arm, c.config) == (session.scenario, session.arm, session.config):
            t0, ms = load_t0(c), load_markers(c)
            out.append({"trial": c.trial, "observations": load_observations(c), "kinds": {m.id: m.kind for m in ms},
                        "written": {m.id: (datetime.fromisoformat(m.written_at) - t0).total_seconds() for m in ms}})
    return out


def classify_session(session: Session, others=()) -> list[MarkerState]:
    states = classify(load_markers(session), load_t0(session), load_observations(session), session.sources,
                      controls_for(session, others), session.classify_at.total_seconds())
    p = session.trial_dir / "windows.json"
    finer = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    return [_finer(st, finer.get(st.source)) for st in states]


def witness_arcs(sessions, measured_on: str) -> list[WitnessArc]:
    """s' witnesses s if, in every control run, every marker s recorded was also recorded by s'."""
    held, broken = set(), set()
    for c in sessions:
        if c.kind != "control":
            continue
        t0, last = load_t0(c), c.horizon.total_seconds()
        fresh = {m.id for m in load_markers(c) if m.kind != "resource"      # still in flight at the last pass
                 and (datetime.fromisoformat(m.written_at) - t0).total_seconds() > last - SETTLE_S}
        obs = load_observations(c)
        ev = [s.name for s in c.evidence_sources()]
        rec = {s: set().union(*[set(o["found"]) for o in obs if o["source"] == s] or [set()]) - fresh for s in ev}
        for s in ev:
            for w in ev:
                if s != w and rec[s]:
                    (held if rec[s] <= rec[w] else broken).add((s, w))
    arcs = held - broken
    return [WitnessArc(s, w, measured_on) for s, w in sorted(arcs)]


def premise_readings(session: Session, obs: list[dict], states=()) -> list[dict]:
    """What a run says about two premises of VEPA's bound, per source: how long its longest reading took, and how many records
    became readable later than SETTLE_S after their event (some reading after that time lacked a marker that a later one had).
    In a trial, sources that lost evidence are left out: there a late record can be the operation's doing."""
    markers = {m.id: datetime.fromisoformat(m.written_at) for m in load_markers(session) if m.ok and m.kind != "resource"}
    hurt, out = {st.source for st in states if st.lost}, []
    for s in session.evidence_sources():
        reads = sorted(((datetime.fromisoformat(o["observed_at"]), set(o["found"])) for o in obs if o["source"] == s.name and not o.get("failed")), key=lambda x: x[0])
        took = [o["took_s"] for o in obs if o["source"] == s.name and o.get("took_s") is not None and not o.get("failed")]
        came = late = 0
        for m, at in markers.items() if s.name not in hurt else ():
            first = next((t for t, found in reads if m in found), None)
            if first is not None:
                came += 1
                late += any((t - at).total_seconds() > SETTLE_S and t < first for t, _ in reads)
        out.append({"trial_id": session.trial, "kind": session.kind, "scenario": session.scenario, "arm": session.arm, "source": s.name,
                    "readings": len(took), "longest_s": max(took, default=None), "records": came, "late": late})
    return out


def _session_rq3(session: Session, obs: list[dict]) -> dict:
    markers = load_markers(session)
    marker_calls = sum(1 for m in markers if m.kind != "resource")
    t0_calls = 1 if (session.kind == "trial" and (session.trial_dir / "t0.json").is_file()) else 0
    probe_calls = sum(int(o.get("api_calls", 0)) for o in obs)
    bytes_tx = sum(int(o.get("bytes_transferred", 0)) for o in obs)
    storage = sum(p.stat().st_size for p in session.trial_dir.rglob("*") if p.is_file()) if session.trial_dir.is_dir() else 0
    return {
        "marker_api_calls": marker_calls,
        "t0_api_calls": t0_calls,
        "probe_api_calls": probe_calls,
        "api_calls": marker_calls + t0_calls + probe_calls,
        "bytes_transferred": bytes_tx,
        "storage_bytes": storage,
    }


def _trial_interval(sts: list[MarkerState], lost: list[MarkerState]) -> tuple[float | None, float | None]:
    """Conservative (L, R] recovery-window interval across a trial's markers in one source."""
    if lost:
        if any(x.window_low_s is None for x in lost):
            return (None, None)
        best = min(lost, key=lambda x: (x.window_low_s, math.inf if x.window_high_s is None else x.window_high_s))
        return (best.window_low_s, best.window_high_s)
    with_iv = [x for x in sts if x.window_low_s is not None]
    if not with_iv:
        return (None, None)
    best = min(with_iv, key=lambda x: (x.window_low_s, math.inf if x.window_high_s is None else x.window_high_s))
    return (best.window_low_s, best.window_high_s)


def export(results_dir, sessions, analysis: dict, *, allow_partial: bool = False, anchor_path=None) -> dict:
    """Write meta.json, graph.json and runs.jsonl for crosswitness.evaluate (P10).

    ``analysis`` holds the pre-registered analysis parameters (EXPERIMENT_PLAN.md): budget_per_alert,
    budgets, tedd_threshold, copy_cost, copy_duration_s, shared_budget, shared_window_s. Provenance is "measured" only if every
    observation of every exported session was made by a live probe; anything else is "synthetic".

    The custody logs are copied into ``custody/``. Their head hashes are written to a separate anchor
    file outside ``results_dir`` (by default ``<results_dir>.custody-anchor.json``); keep that file
    apart from the bundle so the app can check the logs against an independently held head.
    """
    need = ("budget_per_alert", "budgets", "tedd_threshold", "copy_cost", "copy_duration_s",
            "shared_budget", "shared_window_s")
    missing = [k for k in need if k not in analysis]
    if missing:
        raise CollectError(f"analysis parameters missing {missing}: take them from the frozen pre-registration")
    cat, rules = load_catalogue(), load_rules()
    sessions = list(sessions)
    seen_trials = set()
    for s in sessions:
        if s.trial in seen_trials:
            raise CollectError(f"duplicate trial id in export: {s.trial}")
        seen_trials.add(s.trial)
    out = Path(results_dir)
    out_resolved = out.resolve()
    anchor = Path(anchor_path) if anchor_path is not None else out.parent / f"{out.name}.custody-anchor.json"
    anchor = anchor.resolve()
    if anchor == out_resolved or anchor.is_relative_to(out_resolved):
        raise CollectError("the custody anchor must be stored outside the results directory")
    trials, trial_rows, runs, states_rows, modes = [], [], [], [], set()
    custody_heads = {}
    rq3_totals = {"sessions": len(sessions), "trials": 0, "controls": 0,
                  "marker_api_calls": 0, "t0_api_calls": 0, "probe_api_calls": 0,
                  "api_calls": 0, "bytes_transferred": 0, "storage_bytes": 0}
    for s in sessions:
        check = verify(s.custody_path)
        if not check.ok:
            raise CollectError(f"{s.trial}: custody log does not verify (P8.2)")
        custody_heads[s.trial] = check.head
    report = {"sessions": [], "excluded_uncontrolled": 0, "excluded_unobserved": 0, "excluded_in_flight": 0, "excluded_missed": 0, "trials_without_markers": [],
              "trials_without_configuration": []}
    back_rows, loss_rows, premise_rows = [], [], []
    for s in sessions:
        obs = load_observations(s)
        s_rq3 = _session_rq3(s, obs)
        rq3_totals["trials" if s.kind == "trial" else "controls"] += 1
        for k in ("marker_api_calls", "t0_api_calls", "probe_api_calls", "api_calls", "bytes_transferred", "storage_bytes"):
            rq3_totals[k] += s_rq3[k]
        modes |= {o["mode"] for o in obs}          # controls too: they decide whether an absence counts
        if s.kind != "trial":
            premise_rows += premise_readings(s, obs)
            continue
        at_end = {o["source"] for o in obs if o["offset_s"] == s.classify_at.total_seconds() and not o.get("failed")}
        unread = [x.name for x in s.sources if x.name not in at_end]
        if unread and not allow_partial:
            raise CollectError(f"{s.trial}: horizon {format_offset(s.classify_at)} not observed yet for {', '.join(unread)} "
                               "(no reading, or it failed): run that pass again")
        states = classify_session(s, sessions)
        premise_rows += premise_readings(s, obs, states)
        observed_on = max((o["observed_at"] for o in obs), default=None)
        states_rows.extend({"trial_id": s.trial, "scenario": s.scenario, "arm": s.arm,
                            "operation": s.operation, "config": s.config,
                            "observed_on": observed_on, **st.as_dict()} for st in states)
        if s.classify_at < s.horizon:
            back_rows += [{"trial_id": s.trial, "scenario": s.scenario, "arm": s.arm, **x}
                          for x in came_back(states, obs, s.classify_at.total_seconds())]
        if logconfig.changes_logging(s):
            readings = load_configurations(s)
            modes |= {r["mode"] for r in readings}
            if (tedd := logconfig.computed(s, readings)) is None:
                report["trials_without_configuration"].append(s.trial)
            else:
                loss_rows += logconfig.against(s, tedd, states)
        sig = s_signals(s, rules)
        measured_on = max((o["observed_at"][:10] for o in obs), default="")
        by_source = {}
        for st in states:
            if st.state in NOT_P4:
                report["excluded_" + st.state.replace(" ", "_")] += 1
                continue
            if st.state == "not generated":
                continue
            by_source.setdefault(st.source, []).append(st)
        for src, sts in sorted(by_source.items()):
            lost = [x for x in sts if x.lost]
            win = min(((x.window_s or 0.0) for x in lost), default=None)
            t_lo, t_hi = _trial_interval(sts, lost)
            tr = Trial(s.operation, s.config, src, bool(lost), win if lost else None, measured_on, t_lo, t_hi)
            trials.append(tr)
            trial_rows.append({"trial_id": s.trial, "scenario": s.scenario, "arm": s.arm, **asdict(tr)})
        groups = {x.name: x.independence_group for x in s.sources}
        survivors = {}
        for st in states:
            if st.state == "surviving":
                survivors.setdefault(st.marker, []).append(st.source)
        markers = []
        for st in states:
            if st.state in (*NOT_P4, "not generated"):
                continue
            # The surviving witness (paper: markers still retrievable in another source). An independent source is preferred;
            # a copy of the same stream still saves the evidence, but its group keeps it from counting as corroboration.
            others = [w for w in survivors.get(st.marker, []) if w != st.source]
            wit = next((w for w in others if groups[w] != groups[st.source]), others[0] if others else None)
            markers.append({"id": f"{st.marker}@{st.source}", "source": st.source, "lost": st.lost,
                            "deadline_s": None if st.window_s is None else max(0.0, st.window_s), "window_low_s": st.window_low_s, "window_high_s": st.window_high_s,
                            "witness": wit, "witness_survives": wit is not None, "witness_group": groups.get(wit),
                            "integrity_verified": None, "complete": not st.lost,
                            "independence_group": groups[st.source]})
        if not markers:                    # nothing to preserve or lose: no coverage exists for it, so it is named, not scored
            report["trials_without_markers"].append(s.trial)
            continue
        label = "attack" if cat[s.scenario].kind == "attack" else "benign"
        runs.append({"scenario": s.scenario, "trial_id": s.trial, "label": label, "config": s.config, "signals": sig,
                     "event": load_event(s), "markers": markers, "rq3": s_rq3})
        report["sessions"].append({"trial": s.trial, "markers": len(markers), **s_rq3})
    if not trials:
        raise CollectError("no trial sessions with classifiable markers to export")
    provenance = "measured" if modes == {"live"} else "synthetic"
    note = "" if provenance == "measured" else f"{SYNTHETIC_STAMP} (collector run on test-mode observations)"
    measured_on = max(t.measured_on for t in trials)
    g = from_trials(trials, provenance=provenance, witness_arcs=witness_arcs(sessions, measured_on), note=note)
    out.mkdir(parents=True, exist_ok=True)
    custody_dir = out / "custody"
    if custody_dir.exists():
        if custody_dir.is_symlink() or not custody_dir.is_dir():
            raise CollectError(f"{custody_dir} is not a plain directory")
        shutil.rmtree(custody_dir)
    custody_dir.mkdir(parents=True)
    for s in sessions:
        shutil.copyfile(s.custody_path, custody_dir / f"{s.trial}.jsonl")
    custody_bytes = sum(p.stat().st_size for p in custody_dir.glob("*.jsonl"))
    rq3_totals["storage_bytes"] += custody_bytes
    meta = {"provenance": provenance, "note": note, "custody_heads": custody_heads,
            "rq3_collection": rq3_totals,
            "excluded": {k: report[k] for k in ("excluded_uncontrolled", "excluded_unobserved", "excluded_in_flight", "excluded_missed", "trials_without_markers", "trials_without_configuration")},
            **{k: analysis[k] for k in need}}
    if "cost_weights" in analysis:
        meta["cost_weights"] = analysis["cost_weights"]
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(dump(g), indent=2) + "\n", encoding="utf-8")
    (out / "runs.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in runs), encoding="utf-8")
    # task 78: raw trials with ids, so the evaluation scores each run with a leave-one-trial-out graph
    (out / "trials.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in trial_rows), encoding="utf-8")
    (out / "states.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in states_rows), encoding="utf-8")
    (out / "came_back.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in back_rows), encoding="utf-8")
    (out / "premises.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in premise_rows), encoding="utf-8")
    (out / "computed_loss.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in loss_rows), encoding="utf-8")
    anchor.parent.mkdir(parents=True, exist_ok=True)
    anchor.write_text(json.dumps({"custody_heads": custody_heads}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report["custody_anchor"] = str(anchor)
    report["provenance"] = provenance
    return report


def bundle(results_dir, archive_path=None) -> Path:
    """Package an exported results directory for transfer to the web application."""
    root = Path(results_dir).resolve()
    if not root.is_dir():
        raise CollectError(f"results directory does not exist: {root}")
    destination = Path(archive_path) if archive_path else root.with_suffix(".zip")
    destination = destination.resolve()
    if destination.is_relative_to(root):
        raise CollectError("the archive must be outside the results directory")
    if destination.exists():
        raise CollectError(f"archive already exists: {destination}")
    members = [root / name for name in ("meta.json", "graph.json", "runs.jsonl", "trials.jsonl", "states.jsonl", "came_back.jsonl", "computed_loss.jsonl", "premises.jsonl")]
    members.extend(sorted((root / "custody").glob("*.jsonl")) if (root / "custody").is_dir() else [])
    missing = [p.name for p in members[:3] if not p.is_file()]
    if missing:
        raise CollectError(f"results directory lacks {', '.join(missing)}")
    if any(p.is_symlink() or not p.resolve().is_relative_to(root) for p in members if p.exists()):
        raise CollectError("refusing to package symlinked results")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(destination, "x", compression=ZIP_DEFLATED) as archive:
        for path in members:
            if path.is_file():
                archive.write(path, path.relative_to(root).as_posix())
    return destination


def s_signals(session: Session, rules) -> list[str]:
    """Look-alike signals the operator recorded for this run (P10), checked against TEDD's rule set."""
    d = json.loads(session.path.read_text(encoding="utf-8"))
    sig = list(d.get("signals", []))
    known = set(rules.signals)
    bad = [x for x in sig if x not in known]
    if bad:
        raise CollectError(f"{session.trial}: unknown TEDD signals {bad}")
    return sig
