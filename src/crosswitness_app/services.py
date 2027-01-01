"""Business logic: import results, run evaluations, build the console, plan collector sessions.

Everything delegates to the `crosswitness` package so the app gives the same answers as the
command-line tools and the paper's tables.
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import io
import json
import re
import shutil
import time
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from crosswitness import catalogue, console, evaluate
from crosswitness.collect.classify import NOT_P4
from crosswitness.collect.markers import marker_kinds, marker_times
from crosswitness.collect.session import TEMPLATE, format_offset, load_session

RESULT_FILES = ("meta.json", "graph.json", "runs.jsonl")
OPTIONAL_FILES = ("trials.jsonl", "states.jsonl", "came_back.jsonl", "computed_loss.jsonl", "premises.jsonl")


class AppError(Exception):
    """A request the app refuses; the message is shown to the user."""


# ---------------------------------------------------------------- catalogue and predictions
def scenarios() -> list[dict]:
    from importlib import resources
    preds = doc_predictions()
    source_rows = json.loads(resources.files("crosswitness").joinpath("data/doc_predictions.json").read_text(encoding="utf-8"))
    out = []
    for s in catalogue.load().values():
        arms = [r for r in preds if r["scenario"] == s.id]
        out.append({
            "id": s.id, "kind": s.kind, "provider": s.provider, "title": s.title,
            "operations": list(s.operations), "lookalikes": list(s.lookalikes),
            "variant_of": list(s.variant_of), "resembles": list(s.resembles), "held_out": s.held_out,
            "evidence_at_risk": list(s.evidence_at_risk),
            "documented_wait": [w.__dict__ if hasattr(w, "__dict__") else w for w in s.documented_wait],
            "predictions_frozen_on": source_rows.get("frozen_on"),
            "arms": arms,
        })
    return out


def doc_predictions() -> list[dict]:
    from importlib import resources
    text = resources.files("crosswitness").joinpath("data/doc_predictions.json").read_text(encoding="utf-8")
    return json.loads(text)["rows"]


def campaign(repo_root: Path | None) -> dict:
    if repo_root is None:
        raise AppError("campaign size needs the runbooks: set CW_REPO_ROOT to the repository checkout")
    script = repo_root / "scripts" / "campaign_size.py"
    spec = importlib.util.spec_from_file_location("cw_campaign_size", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rows = mod.cells(repo_root / "docs" / "runbooks")
    return {"rows": rows, "cells": sum(r["configs"] for r in rows), "runs": sum(r["runs"] for r in rows),
            "trial_days": round(sum(r["trial_days"] for r in rows), 1),
            "rules": "Sample sizes, exclusions and horizons are read from the campaign rules and runbooks.",
            "sources": ["scripts/campaign_size.py", "docs/runbooks/*.md", "docs/paper/EXPERIMENT_PLAN.md"]}


# ---------------------------------------------------------------- results import
def _digest(results: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(p for p in results.rglob("*") if p.is_file()):
        rel = path.relative_to(results).as_posix()
        h.update(rel.encode()); h.update(b"\0"); h.update(path.read_bytes())
    return h.hexdigest()


def check_unchanged(results: Path, sha256: str) -> None:
    """Refuse a dataset whose files no longer match the hash recorded, and audited, when it was imported."""
    if not results.is_dir() or _digest(results) != sha256:
        raise AppError("the files of this dataset are not the ones that were imported (SHA-256 differs); "
                       "nothing was computed from them. Import the results again from the original")


def _anchor_heads(anchor) -> dict[str, str]:
    """Parse the separately held custody anchor exported beside a results directory."""
    if anchor is None:
        raise AppError("measured results need the custody anchor file exported beside the results directory")
    if isinstance(anchor, (bytes, bytearray)):
        try:
            anchor = bytes(anchor).decode("utf-8")
        except UnicodeDecodeError as e:
            raise AppError("custody anchor file is not UTF-8 JSON") from e
    if isinstance(anchor, str):
        try:
            data = json.loads(anchor)
        except json.JSONDecodeError as e:
            raise AppError("custody anchor file is not valid JSON") from e
    else:
        data = anchor
    if isinstance(data, dict) and "custody_heads" in data:
        data = data["custody_heads"]
    if not isinstance(data, dict) or not data or not all(
            isinstance(k, str) and isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)
            for k, v in data.items()):
        raise AppError("custody anchor file must hold a non-empty custody_heads map of trial id to SHA-256 hex")
    return data


def summarise_runs(results: Path, *, anchor=None) -> tuple[dict, list[dict]]:
    """Validate a results directory with the evaluation loader and return (meta, run rows).

    Measured results are verified against the separately held custody anchor (see
    ``crosswitness.collect.record.export``), not only against the manifest inside the bundle.
    """
    missing = [n for n in RESULT_FILES if not (results / n).is_file()]
    if missing:
        raise AppError(f"results directory lacks {', '.join(missing)}")
    try:
        meta, _graph, runs = evaluate.load_results(results)
    except Exception as e:  # the loader's own message says what is wrong
        raise AppError(f"results do not load: {e}") from e
    raw = [json.loads(l) for l in (results / "runs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    provenance = meta.get("provenance")
    states_path = results / "states.jsonl"
    state_rows = []
    if states_path.is_file():
        from crosswitness.collect.classify import STATES
        for line_number, line in enumerate(states_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                required = ("trial_id", "scenario", "operation", "config", "source", "observed_on")
                if row.get("state") not in STATES or not all(row.get(k) for k in required):
                    raise ValueError("missing required state fields or unknown state")
                utc(row["observed_on"])
            except (ValueError, TypeError, json.JSONDecodeError) as e:
                raise AppError(f"invalid P4 state record at line {line_number}: {e}") from e
            state_rows.append(row)
    custody_logs = sorted((results / "custody").glob("*.jsonl")) if (results / "custody").is_dir() else []
    if provenance == "measured" and (not custody_logs or not state_rows):
        raise AppError("measured results must include P4 state records and custody logs")
    if custody_logs:
        from crosswitness.custody import verify
        heads = meta.get("custody_heads", {})
        if not isinstance(heads, dict) or set(heads) != {log.stem for log in custody_logs}:
            raise AppError("custody head manifest does not match the bundled custody logs")
        if provenance == "measured":
            anchored = _anchor_heads(anchor)
            if anchored != heads:
                raise AppError("custody head manifest does not match the custody anchor file")
            expected_heads = anchored
        else:
            expected_heads = heads
        for log in custody_logs:
            expected = expected_heads.get(log.stem)
            if not expected:
                raise AppError(f"custody head is missing for {log.stem}")
            checked = verify(log, expected_head=expected)
            if not checked.ok:
                raise AppError(f"custody log {log.stem} failed verification: {checked.problems[0]}")

    run_trials = {}
    for r in raw:
        tid = r.get("trial_id")
        if tid:
            run_trials.setdefault(tid, []).append(r)
    if state_rows or provenance == "measured":
        if not run_trials:
            raise AppError("results contain no trial runs")
        if provenance == "measured":
            custody_stems = {log.stem for log in custody_logs}
            missing_logs = sorted(set(run_trials) - custody_stems)
            if missing_logs:
                raise AppError(f"custody log is missing for trial(s): {', '.join(missing_logs)}")
        for row in state_rows:
            tid = row["trial_id"]
            matches = run_trials.get(tid)
            if not matches:
                raise AppError(f"P4 state record names trial {tid!r} with no matching run")
            same_trial = any(
                m.get("scenario") == row["scenario"] and m.get("config") == row["config"]
                and str((m.get("event") or {}).get("operation", "")).lower() == str(row["operation"]).lower()
                for m in matches)
            if not same_trial:
                raise AppError(f"P4 state record for trial {tid!r} does not match its run")
    trials_path = results / "trials.jsonl"
    if provenance == "measured" and not trials_path.is_file():
        raise AppError("measured results must include trial records")
    trial_pairs = set()
    if trials_path.is_file():
        trial_ids = set()
        for line_number, line in enumerate(trials_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                trow = json.loads(line)
            except json.JSONDecodeError as e:
                raise AppError(f"invalid trial record at line {line_number}: {e}") from e
            if not isinstance(trow, dict) or not trow.get("trial_id") or not trow.get("source"):
                raise AppError(f"invalid trial record at line {line_number}: missing trial_id or source")
            if run_trials and trow["trial_id"] not in run_trials:
                raise AppError(f"trial record names trial {trow['trial_id']!r} with no matching run")
            trial_ids.add(trow["trial_id"])
            trial_pairs.add((trow["trial_id"], trow["source"]))
        if provenance == "measured" and not trial_ids:
            raise AppError("measured results must include trial records")
    for row in state_rows:
        if row["state"] not in (*NOT_P4, "not generated") and (row["trial_id"], row["source"]) not in trial_pairs:
            raise AppError(f"P4 state record for trial {row['trial_id']!r}, source {row['source']!r} has no matching trial record")
    rows = []
    for i, r in enumerate(raw):
        markers = r.get("markers", [])
        ev = r.get("event", {})
        rows.append({"seq": i, "scenario": r.get("scenario", ""), "label": r.get("label", ""),
                     "config": r.get("config", ""), "operation": ev.get("operation", ""),
                     "timestamp": ev.get("timestamp", ""), "trial_id": r.get("trial_id"),
                     "markers": len(markers), "markers_lost": sum(1 for m in markers if m.get("lost")),
                     "data": r})
    meta = {k: v for k, v in meta.items() if not k.startswith("_")}
    return meta, rows


def make_synthetic(target: Path, seed: int, runs_per_scenario: int) -> Path:
    if not (1 <= runs_per_scenario <= 60):
        raise AppError("runs per scenario must be 1–60")
    evaluate.write_synthetic(target, seed=seed, runs_per_scenario=runs_per_scenario)
    return target


def extract_upload(blob: bytes, target: Path, max_bytes: int) -> Path:
    """Unpack a zip of a results directory safely (no paths outside target, size-capped)."""
    if len(blob) > max_bytes:
        raise AppError("upload too large")
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as e:
        raise AppError("not a zip file") from e
    wanted = set(RESULT_FILES + OPTIONAL_FILES)
    total, found = 0, {}
    for info in zf.infolist():
        if info.is_dir():
            continue
        parts = [p for p in info.filename.replace("\\", "/").split("/") if p not in ("", ".")]
        if ".." in parts or not parts:
            raise AppError("unsafe path in results zip")
        if len(parts) >= 2 and parts[-2] == "custody":
            leaf = parts[-1]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.jsonl", leaf):
                raise AppError("invalid custody log filename")
            name = f"custody/{leaf}"
        else:
            name = parts[-1]
        if name not in wanted and not name.startswith("custody/"):
            continue
        if name in found:
            raise AppError(f"the zip holds more than one {name}")
        total += info.file_size
        if total > max_bytes * 4:
            raise AppError("unpacked upload too large")
        found[name] = info
    missing = [n for n in RESULT_FILES if n not in found]
    if missing:
        raise AppError(f"the zip lacks {', '.join(missing)}")
    target.mkdir(parents=True, exist_ok=False)
    for name, info in found.items():
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(zf.read(info))
    return target


def rq0_states(results: Path, *, scenario: str | None = None, limit: int = 200, offset: int = 0) -> dict:
    """Return paper-protocol marker-state counts and a page of source observations."""
    path = results / "states.jsonl"
    if not path.is_file():
        return {"available": False, "total": 0, "counts": {}, "uncontrolled": 0, "delayed": 0,
                "observed_on": None, "rows": []}
    counts, delayed, total, rows, observed_on = Counter(), 0, 0, [], None
    uncontrolled, latest = 0, None
    end = offset + limit
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            if scenario and row.get("scenario") != scenario:
                continue
            state = row["state"]
            if state in NOT_P4:
                uncontrolled += 1
            else:
                counts[state] += 1
            if state == "surviving" and row.get("delayed"):
                delayed += 1
            if row.get("observed_on"):
                try:
                    when = utc(row["observed_on"])
                except (TypeError, ValueError):
                    when = None
                if when is not None and (latest is None or when > latest):
                    latest, observed_on = when, row["observed_on"]
            if offset <= total < end:
                rows.append(row)
            total += 1
    return {"available": True, "total": total, "counts": dict(sorted(counts.items())),
            "uncontrolled": uncontrolled, "delayed": delayed, "observed_on": observed_on, "rows": rows}


# ---------------------------------------------------------------- evaluation
def run_evaluation(results: Path, out: Path) -> tuple[list[str], dict, float]:
    t0 = time.perf_counter()
    meta, g, runs = evaluate.load_results(results)
    res = evaluate.evaluate(meta, g, runs)
    if out.exists():
        shutil.rmtree(out)
    files = evaluate.write_outputs(res, out, meta["provenance"], meta.get("note", ""))
    tables = {"notes": [{"reach": res.get("reach_note", ""), **res.get("tedd_reach", {})}]}
    for p in sorted(out.glob("table_*.csv")):
        lines = [l for l in p.read_text(encoding="utf-8").splitlines() if not l.startswith("#")]
        tables[p.stem] = list(csv.DictReader(lines))
    return files, tables, round(time.perf_counter() - t0, 2)


def build_console(results: Path) -> str:
    return console.render(console.build_data(results))


# ---------------------------------------------------------------- collector sessions (dry run only)
def new_session_body(trial: str, scenario: str, arm: str, overrides: dict | None) -> dict:
    cat = catalogue.load()
    if scenario not in cat:
        raise AppError(f"unknown scenario {scenario}")
    body = json.loads(json.dumps(TEMPLATE))
    body.update({"trial": trial, "scenario": scenario, "arm": arm,
                 "operation": cat[scenario].operations[0]})
    unknown = sorted(set(overrides or {}) - set(body))
    if unknown:
        raise AppError(f"unknown session setting(s): {', '.join(unknown)}")
    for k, v in (overrides or {}).items():
        if k not in ("trial", "scenario", "arm"):
            body[k] = v
    return body


def plan_session(path: Path, planned_t0: datetime) -> dict:
    """What `collect check` and `collect markers` would do, without --execute."""
    s = load_session(path)
    times = marker_times(s, planned_t0)
    return {
        "trial": s.trial, "kind": s.kind, "scenario": s.scenario, "arm": s.arm,
        "operation": s.operation, "config": s.config,
        "offsets": [format_offset(o) for o in s.offsets], "horizon": format_offset(s.horizon),
        "sources": [{"name": x.name, "probe": x.probe, "recovers": x.recovers} for x in s.sources],
        "marker_kinds": marker_kinds(s), "marker_count": len(times),
        "first_marker": times[0].isoformat(), "last_marker": times[-1].isoformat(),
        "executes": False,
        "note": "Dry run. The app may check AWS/Azure identities with read-only calls, but does not write markers "
                "or run source observations. Use the collector CLI after the legal confirmation (task 54) and "
                "pre-registration freeze; run the scenario operation manually from its runbook.",
    }


def utc(text: str) -> datetime:
    # Python 3.10 takes at most six fractional digits; normalise Z and longer fractions first.
    t = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00")))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
