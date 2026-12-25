"""Results that need no cloud account: documentation analysis, rule reach, public-log replay, VEPA planner.

    python scripts/desk_results.py replay CLONES_DIR   # reads the public logs, writes docs/data/public-log-replay.json
    python scripts/desk_results.py bench               # random planner instances, writes docs/data/vepa-benchmark.json
    python scripts/desk_results.py tex                 # documentation counts + the two files above -> generated/desk_results.tex

None of these is an RQ0-RQ3 result. The documentation counts say what providers PROMISE, not what happens;
the public logs do not record which evidence survived; the planner instances are random and describe the
algorithm, not a cloud. They are exploratory (not pre-registered) and the paper says so.
"""
from __future__ import annotations

import collections
import json
import platform
import random
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from crosswitness import vepa  # noqa: E402
from crosswitness.baseline_engine import BaselineEngine  # noqa: E402
from crosswitness.baselines import load_baselines, rules_for_operation  # noqa: E402
from crosswitness.catalogue import load  # noqa: E402
from crosswitness.normalise import from_cloudtrail  # noqa: E402

DATA = ROOT / "src" / "crosswitness" / "data"
OUT = ROOT / "docs" / "data"
TEX = ROOT / "docs" / "paper" / "generated" / "desk_results.tex"
REPLAY, BENCH = OUT / "public-log-replay.json", OUT / "vepa-benchmark.json"

BOUNDED, OPEN, ZERO, SILENT = "bounded", "open-ended", "zero", "silent"
_KIND = {"fixed": BOUNDED, "typical": BOUNDED, "unbounded": OPEN, "zero": ZERO, "undocumented": SILENT}


def arms() -> list[dict]:
    """One row per attack arm: documented read-only window kind, owner window, and the pinned rules that
    match one of the arm's operations (an upper bound on firing: rule conditions are not applied)."""
    pred = json.loads((DATA / "doc_predictions.json").read_text(encoding="utf-8"))["rows"]
    amap = json.loads((DATA / "arm_operations.json").read_text(encoding="utf-8"))
    cat, rules = load(), load_baselines()
    out = []
    for r in pred:
        key = f"{r['scenario']} {r['arm']}"
        ops = amap["arms"][key]
        unknown = set(ops) - set(cat[r["scenario"]].operations)
        if unknown:
            raise ValueError(f"{key}: {sorted(unknown)} not in the catalogue scenario")
        out.append({"arm": key, "class": r["class"], "no_loss": key in amap["no_loss"],
                    "read_only": _KIND[r["window_read_only"]["kind"]], "owner": _KIND[r["window_owner"]["kind"]],
                    "rules": sorted({k for o in ops for k in rules_for_operation(o, rules)})})
    return out


def documentation(rows=None) -> dict:
    rows = rows or arms()
    lossy = [r for r in rows if not r["no_loss"]]
    table = {}
    for kind in (ZERO, BOUNDED, OPEN, SILENT):
        g = [r for r in lossy if r["read_only"] == kind]
        table[kind] = {"arms": [r["arm"] for r in g], "n": len(g),
                       "matched": [r["arm"] for r in g if r["rules"]], "n_matched": sum(bool(r["rules"]) for r in g)}
    return {"arms": len(rows), "no_loss": len(rows) - len(lossy), "lossy": len(lossy),
            "classes": dict(collections.Counter(r["class"] for r in rows)), "table": table,
            "owner_only": [r["arm"] for r in lossy if r["read_only"] == ZERO and r["owner"] in (BOUNDED, OPEN)]}


def rule_reach() -> dict:
    cat, rules = load(), load_baselines()
    att = {k: s for k, s in cat.items() if s.kind == "attack"}
    ops = sorted({o for s in att.values() for o in s.operations})
    return {"rules": len(rules), "attack_scenarios": len(att), "operations": len(ops),
            "operations_matched": sum(bool(rules_for_operation(o, rules)) for o in ops),
            "scenarios_matched": sorted(k for k, s in att.items() if any(rules_for_operation(o, rules) for o in s.operations))}


def replay(clones: Path) -> dict:
    from public_logs import SOURCES, records
    seen, evs, origin = set(), [], {}
    raw = []
    for name, pattern in SOURCES.items():
        for f in sorted(p for p in clones.glob(pattern) if p.is_file()):
            for rec in records(f.read_bytes().decode("utf-8", "replace")):
                raw.append((name, rec))
    t0 = time.perf_counter()
    for name, rec in raw:
        ev = from_cloudtrail(rec)
        key = rec.get("eventID") or ev.raw_ref
        if key in seen:
            continue
        seen.add(key)
        evs.append(ev)
        origin[id(ev)] = name
    t_norm = time.perf_counter() - t0
    engine = BaselineEngine()
    t0 = time.perf_counter()
    alerts = engine.run(evs)
    t_rules = time.perf_counter() - t0
    by = collections.defaultdict(set)
    for a in alerts:
        by[id(a.event)].add(a.rule)
    hits = [e for e in evs if "ANY" in by[id(e)]]
    rows = [{"dataset": origin[id(e)], "operation": e.operation, "outcome": e.outcome,
             "time": e.timestamp.isoformat(), "raw_ref": e.raw_ref,
             "rules": sorted(by[id(e)] - {"ANY", "ANY-SUCCESS"})} for e in sorted(hits, key=lambda e: (e.operation, e.timestamp, e.raw_ref))]
    return {"_note": "Exploratory replay of the pinned rules on public CloudTrail records; see public-control-plane-logs.md. No evidence outcome was recorded in these logs.",
            "records": len(evs), "per_dataset": dict(collections.Counter(origin.values())), "events": rows,
            "timing": {"records_parsed": len(raw), "normalise_us": round(1e6 * t_norm / len(raw), 1),
                       "rules_us": round(1e6 * t_rules / len(evs), 1), "machine": platform.machine(),
                       "python": platform.python_version()}}


def replay_summary(d: dict) -> dict:
    ok = [e for e in d["events"] if e["outcome"] == "success"]
    silent = collections.Counter(e["operation"].split(":")[1] for e in ok if not e["rules"])
    return {"records": d["records"], "impairing": len(d["events"]), "succeeded": len(ok),
            "failed": len(d["events"]) - len(ok), "operations": len({e["operation"] for e in d["events"]}),
            "alerted": sum(bool(e["rules"]) for e in ok), "silent": dict(silent),
            "failed_alerted": sum(bool(e["rules"]) for e in d["events"] if e["outcome"] != "success"),
            "one_rule": sum(len(e["rules"]) == 1 for e in ok)}


# ---- planner benchmark -------------------------------------------------------------------------------------------
START = datetime(2027, 1, 1, tzinfo=timezone.utc)
SIZES, SLACKS, SHARES, REPS, SEED = (5, 10, 20), (0.5, 1.0, 2.0), (0.25, 0.5, 0.75), 300, 20261225


def instance(rng: random.Random, n: int, slack: float) -> list[vepa.Copy]:
    """n copies: value U{1..20}, cost U{1..4}, duration U{1..10} time units; deadline uniform between the copy's own
    duration and slack x the total duration of all copies (slack < 1: even an unlimited budget cannot run them all)."""
    dur = [rng.randint(1, 10) for _ in range(n)]
    total = sum(dur)
    return [vepa.Copy(f"c{i:02}", "random", "s3:GetObject", rng.randint(1, 20), rng.randint(1, 4), 30.0 * d,
                      START + timedelta(seconds=30 * rng.randint(d, max(d, round(slack * total))))) for i, d in enumerate(dur)]


def bench(reps: int = REPS, sizes=SIZES) -> dict:
    cells = []
    for n in sizes:
        for slack in SLACKS:
            for share in SHARES:
                rng = random.Random(f"{SEED}/{n}/{slack}/{share}")
                g, e, bind, tg, td = [], [], 0, [], []
                for _ in range(reps):
                    cs = instance(rng, n, slack)
                    budget = max(1, round(share * sum(c.cost for c in cs)))
                    a = time.perf_counter(); pg = vepa.greedy(cs, START, budget); b = time.perf_counter()
                    opt = vepa.dp(cs, START, budget); c = time.perf_counter()
                    free = vepa.dp(cs, START, budget, ignore_deadlines=True)
                    tg.append(b - a); td.append(c - b)
                    g.append(vepa.optimality_gap(pg, opt)); e.append(vepa.optimality_gap(vepa.edf(cs, START, budget), opt))
                    bind += free.value > opt.value + 1e-9
                q = lambda xs: sorted(xs)[int(0.95 * (len(xs) - 1))]
                cells.append({"n": n, "slack": slack, "budget_share": share, "instances": reps,
                              "greedy_gap_mean": statistics.fmean(g), "greedy_gap_p95": q(g), "greedy_gap_max": max(g),
                              "greedy_optimal": sum(x < 1e-9 for x in g) / reps, "edf_gap_mean": statistics.fmean(e),
                              "deadline_binds": bind / reps, "greedy_ms": 1e3 * statistics.median(tg), "dp_ms": 1e3 * statistics.median(td)})
    return {"_note": "Random planner instances (scripts/desk_results.py instance()); a property of the algorithm, not of any cloud.",
            "seed": SEED, "python": platform.python_version(), "machine": platform.machine(), "cells": cells}


def pool(cells, **sel) -> dict:
    cs = [c for c in cells if all(c[k] == v for k, v in sel.items())]
    m = lambda k: statistics.fmean(c[k] for c in cs)
    return {"greedy": m("greedy_gap_mean"), "edf": m("edf_gap_mean"), "binds": m("deadline_binds"),
            "optimal": m("greedy_optimal"), "max": max(c["greedy_gap_max"] for c in cs), "instances": sum(c["instances"] for c in cs)}


# ---- TeX ---------------------------------------------------------------------------------------------------------
def tex() -> str:
    doc, reach = documentation(), rule_reach()
    rep_doc = json.loads(REPLAY.read_text(encoding="utf-8"))
    rep, b = replay_summary(rep_doc), json.loads(BENCH.read_text(encoding="utf-8"))["cells"]
    t = doc["table"]
    p1 = lambda x: f"{100 * x:.1f}\\%"
    p0 = lambda x: f"{100 * x:.0f}\\%"
    timed = t[BOUNDED]["n"] + t[OPEN]["n"]
    allc = pool(b)
    mac = {"DKArms": doc["arms"], "DKNoLoss": doc["no_loss"], "DKLossy": doc["lossy"], "DKZero": t[ZERO]["n"],
           "DKZeroPct": p0(t[ZERO]["n"] / doc["lossy"]), "DKBounded": t[BOUNDED]["n"], "DKOpen": t[OPEN]["n"], "DKTimed": timed,
           "DKSilent": t[SILENT]["n"], "DKZeroMatched": t[ZERO]["n_matched"],
           "DKTimedMatched": t[BOUNDED]["n_matched"] + t[OPEN]["n_matched"], "DKOwnerOnly": len(doc["owner_only"]),
           "DKRules": reach["rules"], "DKScen": reach["attack_scenarios"], "DKScenMatched": len(reach["scenarios_matched"]),
           "DKOps": reach["operations"], "DKOpsMatched": reach["operations_matched"],
           "DKRecords": f"{rep['records']:,}".replace(",", "{,}"), "DKImpairing": rep["impairing"], "DKSucceeded": rep["succeeded"],
           "DKFailed": rep["failed"], "DKPubOps": rep["operations"], "DKAlerted": rep["alerted"],
           "DKMissed": rep["succeeded"] - rep["alerted"], "DKFailedAlerted": rep["failed_alerted"],
           "DKNormUs": f"{rep_doc['timing']['normalise_us']:.0f}", "DKRulesUs": f"{rep_doc['timing']['rules_us']:.0f}",
           "DKInst": f"{allc['instances']:,}".replace(",", "{,}"), "DKGreedyGap": p1(allc["greedy"]), "DKEdfGap": p1(allc["edf"]),
           "DKGreedyMax": p0(allc["max"]), "DKGreedyOpt": p0(allc["optimal"])}
    out = ["% Written by scripts/desk_results.py tex. Do not edit: rerun it. Not campaign results."]
    out += [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in mac.items()]
    row = lambda name, k: f"{name} & {t[k]['n']} & {t[k]['n_matched']}\\\\"
    out += ["\\newcommand{\\DKwindowrows}{%", row("Zero: nothing left to copy at $t_0$", ZERO),
            row("Positive, time stated", BOUNDED), row("Positive, no completion time stated", OPEN), row("Documentation silent", SILENT),
            "}", "\\newcommand{\\DKplannerrows}{%"]
    for s in SLACKS:
        c = pool(b, slack=s)
        out.append(f"{s:g} & {p1(c['greedy'])} & {p0(c['max'])} & {p1(c['edf'])} & {p0(c['binds'])}\\\\")
    out.append("}")
    out.append("\\newcommand{\\DKplannercells}{%")
    for c in b:
        out.append(f"{c['n']} & {c['slack']:g} & {c['budget_share']:g} & {p1(c['greedy_gap_mean'])} & {p1(c['greedy_gap_p95'])} & {p1(c['greedy_gap_max'])} & {p0(c['greedy_optimal'])} & {p1(c['edf_gap_mean'])} & {p0(c['deadline_binds'])} & {c['greedy_ms']:.2f} & {c['dp_ms']:.2f}\\\\")
    out.append("}")
    tab = collections.defaultdict(lambda: [0, 0, set()])
    for e in rep_doc["events"]:
        r = tab[e["operation"].split(":")[1]]
        r[0 if e["outcome"] == "success" else 1] += 1
        if e["outcome"] == "success":
            r[2] |= set(e["rules"])
    out.append("\\newcommand{\\DKreplayrows}{%")
    out += [f"\\texttt{{{op}}} & {a} & {f} & {', '.join(sorted(rs)) or 'none'}\\\\" for op, (a, f, rs) in sorted(tab.items())]
    out.append("}")
    out.append("\\newcommand{\\DKarmrows}{%")
    for name, k in (("Zero", ZERO), ("Time stated", BOUNDED), ("No completion time", OPEN), ("Silent", SILENT)):
        m = set(t[k]["matched"])
        out.append(
            name + " & " + ", ".join(a.replace(" ", r"\,") + ("$^{*}$" if a in m else "") for a in t[k]["arms"]) + r"\\")
    out.append("}")
    return "\n".join(out) + "\n"


def main(argv) -> int:
    cmd = argv[0] if argv else "tex"
    if cmd == "replay":
        d = replay(Path(argv[1]))
        REPLAY.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps(replay_summary(d)), d["timing"])
    elif cmd == "bench":
        BENCH.write_text(json.dumps(bench(), indent=1) + "\n", encoding="utf-8")
    elif cmd == "tex":
        TEX.write_text(tex(), encoding="utf-8")
        print(json.dumps({"documentation": {k: (v["n"], v["n_matched"]) for k, v in documentation()["table"].items()}, "reach": rule_reach()}, indent=1))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
