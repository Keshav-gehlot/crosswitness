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
import shutil
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from crosswitness import catalogue, console, evaluate
from crosswitness.collect.markers import marker_kinds, marker_times
from crosswitness.collect.session import TEMPLATE, format_offset, load_session

RESULT_FILES = ("meta.json", "graph.json", "runs.jsonl")
OPTIONAL_FILES = ("trials.jsonl",)


class AppError(Exception):
    """A request the app refuses; the message is shown to the user."""


# ---------------------------------------------------------------- catalogue and predictions
def scenarios() -> list[dict]:
    preds = doc_predictions()
    out = []
    for s in catalogue.load().values():
        arms = [r for r in preds if r["scenario"] == s.id]
        out.append({
            "id": s.id, "kind": s.kind, "provider": s.provider, "title": s.title,
            "operations": list(s.operations), "lookalikes": list(s.lookalikes),
            "variant_of": list(s.variant_of), "resembles": list(s.resembles), "held_out": s.held_out,
            "evidence_at_risk": list(s.evidence_at_risk),
            "documented_wait": [w.__dict__ if hasattr(w, "__dict__") else w for w in s.documented_wait],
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
            "rules": "n = 39 for horizons <= 7 d, 12 longer; S8 and B5 n = 3; one control per 3 trials (>= 3); "
                     "Lake arms excluded (accounts after 31 May 2026)"}


# ---------------------------------------------------------------- results import
def _digest(results: Path) -> str:
    h = hashlib.sha256()
    for name in RESULT_FILES:
        h.update(name.encode()); h.update((results / name).read_bytes())
    return h.hexdigest()


def summarise_runs(results: Path) -> tuple[dict, list[dict]]:
    """Validate a results directory with the evaluation loader and return (meta, run rows)."""
    missing = [n for n in RESULT_FILES if not (results / n).is_file()]
    if missing:
        raise AppError(f"results directory lacks {', '.join(missing)}")
    try:
        meta, _graph, runs = evaluate.load_results(results)
    except Exception as e:  # the loader's own message says what is wrong
        raise AppError(f"results do not load: {e}") from e
    raw = [json.loads(l) for l in (results / "runs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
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
        name = Path(info.filename).name
        if name not in wanted:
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
        (target / name).write_bytes(zf.read(info))  # flat names only: no path traversal
    return target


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
    for k, v in (overrides or {}).items():
        if k in body and k not in ("trial", "scenario", "arm"):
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
        "note": "Dry run. The app never writes markers or calls a cloud API; run the collector with --execute "
                "from a terminal after the legal confirmation (task 54) and the pre-registration freeze.",
    }


def utc(text: str) -> datetime:
    t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
