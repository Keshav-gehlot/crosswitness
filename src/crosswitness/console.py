"""Analyst console: export a results directory as one self-contained HTML page.

    python -m crosswitness.console build RESULTS_DIR OUT.html [--custody LOG.jsonl]
    python -m crosswitness.console export RESULTS_DIR OUT.json

The console shows what the pipeline decided and why: events ranked by TEDD's evidence-at-risk score,
each event's at-risk sources against their deadlines, which shipped rules fired and when, what VEPA
preserved under each budget, the ECAL profile of each run, the evaluation tables and the custody
log's verification. It is read-only; it never calls a cloud API.

Synthetic results are stamped on every view. The page template is packaged as
``crosswitness/data/console.html``; the data goes in a
``<script type="application/json" id="cw-data">`` block, so the page works offline from a file.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from . import vepa
from .baseline_engine import APPROXIMATIONS, BaselineEngine
from .custody import CustodyLog, verify
from .evaluate import _copies, evaluate, graph_resolver, load_results, preserved, run_profile
from .synthetic import SYNTHETIC_STAMP
from .tedd import TEDD

BUDGETS = (0, 1, 2, 3, 5, 8)


def _short(op: str) -> str:
    if ".amazonaws.com:" in op:
        svc, name = op.split(":", 1)
        return f"{svc.split('.')[0]}:{name}"
    return op.removeprefix("Microsoft.")


def build_data(results, custody_path=None) -> dict:
    meta, g, runs = load_results(results)
    eng, tedd = BaselineEngine(), TEDD(g)
    G = graph_resolver(meta, g, runs)        # as in the evaluation: a run is never scored with its own trial
    scorers: dict[int, TEDD] = {}

    def score(r):
        gr = G(r)
        return scorers.setdefault(id(gr), TEDD(gr)).score(r["event"], r["config"], r["signals"])
    alerts = eng.run_each([r["event"] for r in runs])
    by_event: dict[int, list] = {}
    for a in alerts:
        if a.rule in ("ANY", "ANY-SUCCESS"):
            continue
        by_event.setdefault(id(a.event), []).append(a)
    tau = meta["tedd_threshold"]
    budgets = sorted(set(BUDGETS) | set(meta.get("budgets", [])) | {meta["budget_per_alert"]})

    # Custody: replay VEPA's copies at the default budget into a log, unless a real log is given.
    tmp = None
    if custody_path is None:
        tmp = tempfile.TemporaryDirectory()
        custody_path = Path(tmp.name) / "custody.jsonl"
        custody_path.touch()               # nothing alerted, nothing copied: an empty log, not a missing one
        log = CustodyLog(custody_path)
        for r in runs:
            d = score(r)
            if d.score >= tau:
                start = r["event"].timestamp
                plan = vepa.greedy(_copies(G(r), r, start, meta), start, meta["budget_per_alert"])
                if plan.copies:
                    vepa.simulate(plan, start, log, actor="cw-reader (simulated)", vault="vault (simulated)")
    ver = verify(custody_path)
    entries = [json.loads(x) for x in Path(custody_path).read_text(encoding="utf-8").splitlines() if x.strip()]

    out_runs = []
    for i, r in enumerate(runs):
        ev = r["event"]
        d = score(r)
        flagged = d.score >= tau
        rules = sorted({(a.rule, a.time) for a in by_event.get(id(ev), [])}, key=lambda x: (x[1], x[0]))
        pres = {}
        for b in budgets:
            p = preserved(G(r), r, ev.timestamp if flagged else None, b, meta)
            prof = run_profile(r, p)
            pres[str(b)] = {"preserved": sorted(p), "coverage": prof.coverage}
        base_prof = run_profile(r, {})
        out_runs.append({
            "i": i, "scenario": r["scenario"], "label": r["label"], "provider": ev.provider,
            "operation": ev.operation, "op": _short(ev.operation), "time": ev.timestamp.isoformat(),
            "actor": ev.actor, "resource": ev.resource, "outcome": ev.outcome,
            "userAgent": ev.attributes.get("userAgent", ""),
            "score": round(d.score, 4), "raw": round(d.raw_risk, 4), "rho": round(d.rho, 4),
            "flagged": flagged, "signals": list(d.signals), "noArc": d.no_arc, "explanation": d.explanation,
            "atRisk": [{"source": a.source, "deadline": a.deadline.isoformat(), "p": round(a.p_loss, 3),
                        "ci": [round(a.ci[0], 3), round(a.ci[1], 3)], "witnesses": list(a.witnesses)}
                       for a in d.at_risk],
            "rules": [{"rule": k, "time": t.isoformat(),
                       "delayS": (t - ev.timestamp).total_seconds()} for k, t in rules],
            "markers": [{"id": m["id"], "source": m["source"], "lost": m["lost"], "deadlineS": m["deadline_s"],
                         "witness": m.get("witness"), "witnessSurvives": m.get("witness_survives", False)}
                        for m in r["markers"]],
            "noResponseCoverage": base_prof.coverage,
            "preservation": pres,
        })
    res = evaluate(meta, g, runs)
    data = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "provenance": meta["provenance"], "stamp": SYNTHETIC_STAMP if meta["provenance"] == "synthetic" else "",
        "note": meta.get("note", ""), "threshold": tau, "defaultBudget": meta["budget_per_alert"],
        "budgets": budgets, "ruleVersion": tedd.rules.version,
        "signals": {k: {"discount": s.discount, "meaning": s.meaning} for k, s in tedd.rules.signals.items()},
        "rules": {k: {"name": r.name, "vendor": r.vendor, "version": r.version or r.last_modified}
                  for k, r in eng.rules.items()},
        "approximations": APPROXIMATIONS,
        "runs": out_runs,
        "evaluation": res,
        "custody": {"ok": ver.ok, "entries": ver.entries, "head": ver.head, "problems": list(ver.problems),
                    "simulated": tmp is not None, "recent": entries[-40:][::-1]},
    }
    if tmp is not None:
        tmp.cleanup()
    return data


def template() -> str:
    return resources.files("crosswitness").joinpath("data/console.html").read_text(encoding="utf-8")


def render(data: dict, page: str | None = None) -> str:
    page = page or template()
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    marker = '<script type="application/json" id="cw-data">{}</script>'
    if marker not in page:
        raise ValueError("template has no empty cw-data block")
    return page.replace(marker, f'<script type="application/json" id="cw-data">{blob}</script>', 1)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness.console")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("build", "export"):
        p = sub.add_parser(name)
        p.add_argument("results")
        p.add_argument("out")
        p.add_argument("--custody", default=None)
    a = ap.parse_args(argv)
    data = build_data(a.results, a.custody)
    if a.cmd == "export":
        Path(a.out).write_text(json.dumps(data, indent=1), encoding="utf-8")
    else:
        Path(a.out).write_text(render(data), encoding="utf-8")
    print(("SYNTHETIC – " if data["provenance"] == "synthetic" else "") + f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
