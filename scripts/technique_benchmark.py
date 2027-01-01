"""The technique (TEDD, VEPA, ECAL, version 2) against its first version, without a cloud account.

    python scripts/technique_benchmark.py run                # documentation arms, copy plans, attacker simulations, selector changes
    python scripts/technique_benchmark.py public CLONES_DIR  # the exact comparison on real configuration changes (public-control-plane-logs.md)
    python scripts/technique_benchmark.py tex                # docs/data/technique-*.json -> docs/paper/generated/technique.tex

None of this is an RQ0-RQ3 result. The arm table rests on provider documentation, the plans on assumed copy times and equal
values, the simulations test the theorems and the code, and the public records say nothing about what survived. Version 1 is given
every advantage: it is told of the operation at once, and a copy takes it no time.
"""
from __future__ import annotations

import collections
import itertools
import json
import math
import random
import re
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from crosswitness import ahead, probes  # noqa: E402
from crosswitness.ahead import DAY, Source, Step  # noqa: E402
from crosswitness.copier import Copier, Item, check_vault  # noqa: E402
from crosswitness.coverage import covers, example, follow, lifecycle_region, selector_region, trail_keys  # noqa: E402
from crosswitness.tedd import selectors_superset  # noqa: E402

DATA, OUT = ROOT / "src" / "crosswitness" / "data", ROOT / "docs" / "data"
RESULTS, PUBLIC = OUT / "technique-benchmark.json", OUT / "technique-public-changes.json"
TEX = ROOT / "docs" / "paper" / "generated" / "technique.tex"
SEED, BUDGET, BUDGETS = 20261228, 8.0, (2, 4, 8, 16, 24, 48, 96, 144, 288)
HOUR = 3600.0


# --- what each version can keep, arm by arm, by documentation --------------------------------------------------------

def arms() -> dict:
    """Version 1 copies after the operation: it needs a documented read-only window. Version 2 copies ahead: nothing is
    lost if the floor is at least a day, else at most the last copy interval. Both can read an untouchable source."""
    eff = json.loads((DATA / "effects.json").read_text(encoding="utf-8"))["arms"]
    pred = {f"{r['scenario']} {r['arm']}": r["window_read_only"]["kind"] for r in
            json.loads((DATA / "doc_predictions.json").read_text(encoding="utf-8"))["rows"]}
    rows = []
    for a, x in eff.items():
        window = pred[a] in ("fixed", "typical", "unbounded")
        if x["effect"] == "removes":
            new = "nothing lost" if x["floor_hours"] >= 24 else "last interval"
            old = "window" if window else "unknown" if pred[a] == "undocumented" else "none"
        elif x["effect"] == "stops":
            new = old = "kept elsewhere" if x["kept_in"] else "until repaired"
        else:
            new = old = "cannot be copied"
        rows.append({"arm": a, "effect": x["effect"], "floor_hours": x.get("floor_hours"), "documented_window": pred[a], "v1": old, "v2": new})
    amap = json.loads((DATA / "arm_operations.json").read_text(encoding="utf-8"))["arms"]
    ruled = {o for r in json.loads((DATA / "baselines.json").read_text(encoding="utf-8"))["rules"] for o in r["matched_operations"]}
    for r in rows:
        r["rule"] = any(o in ruled for o in amap[r["arm"]])
    c1, c2 = (collections.Counter(r[v] for r in rows) for v in ("v1", "v2"))
    return {"rows": rows, "v1": dict(c1), "v2": dict(c2), "effects": dict(collections.Counter(r["effect"] for r in rows)),
            "window_and_floor": sum(r["v1"] == "window" and r["v2"] == "nothing lost" for r in rows),
            "window_but_no_floor": [r["arm"] for r in rows if r["v1"] == "window" and r["v2"] == "last interval"],
            "window_and_rule": [r["arm"] for r in rows if r["v1"] == "window" and r["rule"]]}


# --- plans for the two reference deployments -------------------------------------------------------------------------

def plans() -> dict:
    out = {}
    for name in ("aws", "azure"):
        d = ahead.load_deployment(name=name)
        acts, srcs, floors, ops = ahead.read_deployment(d)
        rows = []
        for b in BUDGETS:
            p, q = ahead.plan(acts, srcs, floors, b), ahead.equal_intervals(acts, srcs, floors, b)
            rows.append({"budget": b, "plan_h": p.worst / HOUR, "equal_h": q.worst / HOUR})
        p, q = ahead.plan(acts, srcs, floors, BUDGET), ahead.equal_intervals(acts, srcs, floors, BUDGET)
        # The strongest form of one common interval: a hand-picked set of sources that leaves nothing out and repeats nothing.
        picked = [ahead.equal_intervals([ahead.Activity(a.name, (s,), a.rate) for a, s in zip(acts, pick)], srcs, floors, BUDGET)
                  for pick in itertools.product(*(a.sources for a in acts))]
        out[name] = {"sources": len({s for a in acts for s in a.sources}), "activities": len(acts), "curve": rows,
                     "steps": [{"source": s.source, "every_h": s.every_s / HOUR, "floor_h": s.floor_s / HOUR if math.isfinite(s.floor_s) else None,
                                "lossless": s.lossless, "age_h": s.age_s / HOUR} for s in p.steps],
                     "worst_h": {k: v / HOUR for k, v in p.worst_s.items()}, "equal_worst_h": {k: v / HOUR for k, v in q.worst_s.items()},
                     "picked_sum_h": min(x.worst for x in picked) / HOUR, "picked_each_h": min(max(x.worst_s.values()) for x in picked) / HOUR,
                     "after": ahead.outlook(acts, ops), "operations": len(ops)}
    d = ahead.load_deployment(name="azure")
    worst = lambda **k: ahead.plan(*ahead.read_deployment({**d, "reader_repair_days": 0, **k})[:3], BUDGET).worst / HOUR
    out["disk_floor"] = [{"floor_h": f, "plan_h": worst(measured_floor_hours={"azure.disks": f, "azure.snapshots": f}) if f else worst()}
                         for f in (0, 1, 6, 12, 24, 48, 96)]
    return out


# --- Theorem 1 against an attacker who picks the worst moment --------------------------------------------------------

def attack_bound(cases: int = 400) -> dict:
    rng, reached, broken, attacks = random.Random(SEED), [], 0, 0
    for _ in range(cases):
        src = Source("e", rng.choice([0, 300, 600, 1200]), rng.choice([0, 30, 600, 1800]), busy=rng.choice([0, 0, .05, .2]))
        every = max(math.exp(rng.uniform(math.log(300), math.log(DAY))), src.fastest_s, 1.0)
        y, step, phase, copy = src.age_s(every), src.age_s(every) / 300, rng.uniform(0, every), src.copy_s + src.busy * every
        floor = rng.choice([0.0, 0.0, 0.25 * y, 0.9 * y, y, 2 * y])
        notice, young = rng.choice([(floor, 0.0), (0.0, floor), (floor, floor)])
        worst = 0.0
        for k in range(50):
            t0 = 50 * y + k * every / 50
            late = (lambda: src.delay_s) if k % 2 else (lambda: rng.uniform(0, src.delay_s))
            lost = 0.0
            for i in range(700):                          # records from the last 700 steps before the operation
                s = t0 - i * step
                start = phase + math.ceil((s + late() - phase) / every) * every
                lost += step * (start + copy > max(t0 + notice, s + young) + 1e-6)
            worst = max(worst, lost)
            attacks += 1
            broken += lost > (0.0 if y <= floor * (1 + 1e-12) else y) + 1.01 * step
        if floor == 0:
            reached.append(worst / y)
    return {"cases": cases, "attacks": attacks, "beyond_bound": broken, "reached_min": min(reached), "reached_median": statistics.median(reached)}


class Clock:
    """Simulated time for the copier."""
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


def rehearse(rng: random.Random, vault: Path) -> dict:
    """The copier itself (crosswitness.copier) on a simulated log. After a few copies the attacker stops the log and removes
    every record that the floor does not protect, half of the time just before a copy ends. What does the vault lack?"""
    src = Source("log", rng.choice([0, 600, 1200]), rng.choice([30, 600, 1800]))
    every = max(math.exp(rng.uniform(math.log(900), math.log(DAY))), 1.05 * src.copy_s)
    y, floor = src.age_s(every), 0.0
    if rng.random() < .5:
        floor = 1.5 * y
    begin, clock = 1.8e9, Clock(1.8e9)
    strike = begin + every * rng.randint(3, 6) + (rng.uniform(0, every) if rng.random() < .5 else rng.uniform(.8, 1) * src.copy_s)
    events = {f"r{i}": (at, at + rng.uniform(0, src.delay_s)) for i, at in enumerate(sorted(rng.uniform(begin - every, strike + every) for _ in range(400)))}

    def there(name: str, now: float) -> bool:
        at, readable = events[name]
        return readable <= now and (now < strike or (readable <= strike and now - at < floor))

    def read(since, until, have):
        todo = [e for e in events if events[e][0] >= since and there(e, until)]
        took = rng.uniform(.9, 1) * src.copy_s
        for e in todo:
            clock.sleep(took / len(todo))
            if there(e, clock()):
                yield Item(e, events[e][0], None if have(e) else e)
        if not todo:
            clock.sleep(took)

    c = Copier(src, Step("log", every, floor, y, ()), read, vault, clock=clock, sleep=clock.sleep, first_s=every)
    early = []
    c.run(strike + max(floor, y) + every, tell=lambda _, p: early.append(p) if p.end < strike else None)
    lost = [e for e, (at, _) in events.items() if begin <= at < strike and e not in c.items]
    promised = [e for e in lost if (events[e][1] <= strike if y <= floor else events[e][0] < strike - y)]
    return {"floor": floor > 0, "lost": len(lost), "broken": len(promised), "depth": max([(strike - events[e][0]) / y for e in lost], default=0.0),
            "false_reports": sum(bool(p.problems) for p in early), "vault": check_vault(vault)}


def rehearsals(runs: int = 400) -> dict:
    rng, out = random.Random(SEED + 4), []
    for _ in range(runs):
        with tempfile.TemporaryDirectory() as d:
            out.append(rehearse(rng, Path(d)))
    return {"runs": runs, "broken": sum(r["broken"] > 0 for r in out), "false_reports": sum(r["false_reports"] for r in out),
            "vault_problems": sum(bool(r["vault"]) for r in out), "with_floor": sum(r["floor"] for r in out),
            "deepest_no_floor": max(r["depth"] for r in out if not r["floor"])}


def plan_gain(cases: int = 20000) -> dict:
    """Worst case of equal intervals over the plan's, at the same cost, when costs and rates differ (a property of the rule)."""
    rng, out = random.Random(SEED + 1), []
    for _ in range(cases):
        n = rng.randint(2, 6)
        draw = lambda: math.exp(rng.uniform(math.log(.1), math.log(10)))
        srcs = [Source(f"s{i}", 0, 0, cost=draw()) for i in range(n)]
        acts = [ahead.Activity(f"a{i}", (f"s{i}",), rate=draw()) for i in range(n)]
        fl = {s.name: 0.0 for s in srcs}
        out.append(ahead.equal_intervals(acts, srcs, fl, 24).worst / ahead.plan(acts, srcs, fl, 24).worst)
    out.sort()
    return {"cases": cases, "median": statistics.median(out), "p95": out[int(.95 * cases)], "min": out[0]}


# --- ECAL: random probes and fixed heartbeats ------------------------------------------------------------------------

def probe_study(runs: int = 200000) -> dict:
    """An attacker who sees every past probe blinds the log in pieces until ``target`` seconds are reached or a probe is lost."""
    gamma, beat = 600.0, 900.0
    target = probes.longest_unnoticed(gamma)
    rng, won = random.Random(SEED + 2), {}
    pieces = {"one piece": lambda since: target, "one-minute pieces": lambda since: 60.0, "right after each probe": lambda since: 120.0 if since < 5 else 0.0}
    for name, piece in pieces.items():
        ok = 0
        for _ in range(runs):
            blind, since, gap = 0.0, 0.0, rng.expovariate(1 / gamma)
            while blind < target:
                want = min(piece(since), target - blind)
                if want <= 0:                              # wait for the next probe, then strike
                    since, gap = 0.0, rng.expovariate(1 / gamma)
                    continue
                if gap < want:
                    break
                blind, since, gap = blind + want, since + want + 5, gap - want - 5
                if gap <= 0:
                    since, gap = 0.0, rng.expovariate(1 / gamma)
            ok += blind >= target
        won[name] = ok / runs
    return {"spacing_s": gamma, "bound_s": target, "runs": runs, "unnoticed": won,
            "heartbeat_s": beat, "heartbeat_blind_share": (beat - 60) / beat, "other_timings": other_timings()}


def other_timings(runs: int = 20000) -> dict:
    """As many probes as in :func:`probe_study`, but spread more evenly, against an attacker who blinds the log only while a probe is
    unlikely. *One in every interval, at a random moment*: once it has arrived, the rest of the interval is free, half of the time on
    average. *Two-stage gaps* (sums of two exponential ones): a tenth of the spacing after each probe, until ``target`` is reached."""
    gamma, rng = 600.0, random.Random(SEED + 9)
    target, piece, ok = probes.longest_unnoticed(gamma), gamma / 10, 0
    for _ in range(runs):
        ok += all(rng.expovariate(2 / gamma) + rng.expovariate(2 / gamma) >= piece for _ in range(round(target / piece)))
    free = [1 - rng.random() for _ in range(runs)]
    return {"runs": runs, "one per interval, blind share": sum(free) / runs, "two-stage gaps, unnoticed": ok / runs}


def polling() -> dict:
    """Asking S3 for new CloudTrail files every minute instead of following a budget. List price in us-east-1, read on 28 Dec 2026:
    0.005 USD per 1,000 LIST requests (https://aws.amazon.com/s3/pricing/)."""
    src = next(s for s in ahead.read_deployment(ahead.load_deployment(name="aws"))[1] if s.name == "aws.trail_s3")
    return {"every_s": 60, "worst_s": src.age_s(60), "usd_per_day": 1440 * 0.005 / 1000}


# --- TEDD: harmless and harmful selector changes ---------------------------------------------------------------------

BUCKETS = ["arn:aws:s3:::pay/", "arn:aws:s3:::pay/2026/", "arn:aws:s3:::hr/", "arn:aws:s3:::web/", "arn:aws:s3:::logs/"]
FUNCS = ["arn:aws:lambda:ap-south-1:111122223333:function:pay", "arn:aws:lambda:ap-south-1:111122223333:function:payments"]
WHO = ["arn:aws:iam::111122223333:user/mallory", "arn:aws:iam::111122223333:role/app"]
S3, LAM = "AWS::S3::Object", "AWS::Lambda::Function"


def universe() -> list[dict]:
    """Every event that the generated selectors can tell apart."""
    ev = [{"eventCategory": "Management", "eventSource": s, "resources.type": "", "resources.ARN": ""}
          for s in ("iam.amazonaws.com", "s3.amazonaws.com", "kms.amazonaws.com", "rdsdata.amazonaws.com")]
    ev += [{"eventCategory": "Data", "eventSource": "s3.amazonaws.com", "resources.type": S3, "resources.ARN": a + "x"} for a in BUCKETS + ["arn:aws:s3:::other/"]]
    ev += [{"eventCategory": "Data", "eventSource": "lambda.amazonaws.com", "resources.type": LAM, "resources.ARN": a} for a in FUNCS + [FUNCS[0][:-3] + "other"]]
    return [{**e, "readOnly": r, "userIdentity.arn": w} for e in ev for r in ("true", "false") for w in WHO + ["arn:aws:iam::111122223333:role/ops"]]


def logged(e: dict, cfg: dict) -> bool:
    """CloudTrail's rules read straight from the documentation, written apart from crosswitness.coverage."""
    for s in cfg.get("AdvancedEventSelectors", []):
        ok = True
        for f in s["FieldSelectors"]:
            v, get = e.get(f["Field"], ""), lambda k: f.get(k, [])
            sel = [v == x for x in get("Equals")] + [v.startswith(x) for x in get("StartsWith")] + [v.endswith(x) for x in get("EndsWith")]
            bad = [v == x for x in get("NotEquals")] + [v.startswith(x) for x in get("NotStartsWith")] + [v.endswith(x) for x in get("NotEndsWith")]
            ok &= (any(sel) or not sel) and not any(bad)
        if ok:
            return True
    for s in cfg.get("EventSelectors", []):
        if s["ReadWriteType"] != "All" and (s["ReadWriteType"] == "ReadOnly") != (e["readOnly"] == "true"):
            continue
        if e["eventCategory"] == "Management":
            if s["IncludeManagementEvents"] and e["eventSource"] not in s.get("ExcludeManagementEventSources", []):
                return True
        else:
            for r in s.get("DataResources", []):
                if r["Type"] == e["resources.type"] and any(
                        e["resources.ARN"].startswith(v + ":") if v.count(":") == 2 else e["resources.ARN"].startswith(v) if r["Type"] == S3 else e["resources.ARN"] == v
                        for v in r["Values"]):
                    return True
    return False


def _basic(rng) -> dict:
    s = {"ReadWriteType": rng.choice(["All", "All", "WriteOnly"]), "IncludeManagementEvents": rng.random() < .9,
         "ExcludeManagementEventSources": rng.choice([[], [], ["kms.amazonaws.com"]]), "DataResources": []}
    if rng.random() < .7 or not s["IncludeManagementEvents"]:
        s["DataResources"].append({"Type": S3, "Values": ["arn:aws:s3"] if rng.random() < .3 else sorted(rng.sample(BUCKETS, rng.randint(1, 3)))})
    if rng.random() < .3:
        s["DataResources"].append({"Type": LAM, "Values": ["arn:aws:lambda"] if rng.random() < .5 else [rng.choice(FUNCS)]})
    return {"EventSelectors": [s]}


def _advanced(cfg: dict) -> dict:
    """The same recording, written with advanced selectors."""
    out = []
    for s in cfg["EventSelectors"]:
        ro = [] if s["ReadWriteType"] == "All" else [{"Field": "readOnly", "Equals": ["true" if s["ReadWriteType"] == "ReadOnly" else "false"]}]
        if s["IncludeManagementEvents"]:
            skip = s.get("ExcludeManagementEventSources")
            out.append([{"Field": "eventCategory", "Equals": ["Management"]}, *ro, *([{"Field": "eventSource", "NotEquals": skip}] if skip else [])])
        for r in s.get("DataResources", []):
            f = [{"Field": "eventCategory", "Equals": ["Data"]}, {"Field": "resources.type", "Equals": [r["Type"]]}, *ro]
            vals = [v for v in r["Values"] if v.count(":") != 2]
            if len(vals) == len(r["Values"]):
                f.append({"Field": "resources.ARN", "StartsWith" if r["Type"] == S3 else "Equals": vals})
            out.append(f)
    return {"AdvancedEventSelectors": [{"FieldSelectors": f} for f in out]}


def _copy(x):
    return json.loads(json.dumps(x))


def _rewrite(rng, cfg):
    """Change how the configuration is written, not what it records."""
    new = _copy(cfg)
    s = new["EventSelectors"][0]
    kind = rng.choice(["advanced", "split", "order", "twice"])
    if kind == "advanced":
        return _advanced(new)
    if kind == "split" and s["ReadWriteType"] == "All":
        new["EventSelectors"] = [{**_copy(s), "ReadWriteType": t} for t in ("ReadOnly", "WriteOnly")]
    elif kind == "order":
        for r in s["DataResources"]:
            r["Values"] = r["Values"][::-1]
    else:
        new["EventSelectors"].append(_copy(s))
    return new


def _widen(rng, cfg):
    new = _copy(cfg)
    s = new["EventSelectors"][0]
    rng.choice([lambda: s.update(ExcludeManagementEventSources=[]), lambda: s.update(ReadWriteType="All"), lambda: s.update(IncludeManagementEvents=True),
                lambda: s["DataResources"].append({"Type": S3, "Values": ["arn:aws:s3"]}),
                lambda: s["DataResources"].append({"Type": LAM, "Values": ["arn:aws:lambda"]})])()
    return new if rng.random() < .6 else _advanced(new)


def _narrow(rng, cfg):
    new = _copy(cfg)
    s = new["EventSelectors"][0]
    kind = rng.choice(["rw", "mgmt", "source", "drop", "identity", "bucket"])
    if kind == "rw":
        s["ReadWriteType"] = "WriteOnly" if s["ReadWriteType"] == "All" else "ReadOnly"
    elif kind == "mgmt":
        s["IncludeManagementEvents"] = False
    elif kind == "source":
        s["ExcludeManagementEventSources"] = ["kms.amazonaws.com", "rdsdata.amazonaws.com"]
    elif kind == "drop" and s["DataResources"]:
        r = rng.choice(s["DataResources"])
        r["Values"] = r["Values"][1:]
        s["DataResources"] = [x for x in s["DataResources"] if x["Values"]]
    else:
        adv = _advanced(new)
        f = rng.choice(adv["AdvancedEventSelectors"])["FieldSelectors"]
        if kind == "bucket" and any(x["Field"] == "resources.type" and x["Equals"] == [S3] for x in f):
            f.append({"Field": "resources.ARN", "NotStartsWith": [rng.choice(BUCKETS)]}) if not any(x["Field"] == "resources.ARN" for x in f) else \
                next(x for x in f if x["Field"] == "resources.ARN").update(NotStartsWith=[rng.choice(BUCKETS)])
        else:
            f.append({"Field": "userIdentity.arn", "NotEquals": [WHO[0]]})
        return adv
    return new


def selector_changes(pairs: int = 20000) -> dict:
    rng, events = random.Random(SEED + 3), universe()
    n = collections.Counter()
    times = []
    for _ in range(pairs):
        old = _basic(rng)
        kind = rng.choice(["rewrite", "widen", "narrow", "both"])
        new = {"rewrite": _rewrite, "widen": _widen, "narrow": _narrow, "both": lambda r, c: _narrow(r, _widen_basic(r, c))}[kind](rng, old)
        if rng.random() < .25:                             # a quarter of the trails already use advanced selectors
            old = _advanced(old)
        truth = not any(logged(e, old) and not logged(e, new) for e in events)
        t = time.perf_counter()
        v2 = covers(selector_region(new) if _records(new) else (), selector_region(old) if _records(old) else ())
        times.append(time.perf_counter() - t)
        v1 = selectors_superset(old, new)
        n["harmless" if truth else "harmful"] += 1
        n["v1 wrong on harmless"] += truth and not v1
        n["v1 wrong on harmful"] += (not truth) and v1
        n["v2 wrong"] += truth != v2
    return {"pairs": pairs, "events": len(events), **n, "median_us": 1e6 * statistics.median(times), "p99_us": 1e6 * sorted(times)[int(.99 * pairs)]}


def _widen_basic(rng, cfg):
    new = _widen(rng, cfg)
    return new if "EventSelectors" in new else cfg


def _records(cfg) -> bool:
    return bool(cfg.get("AdvancedEventSelectors") or cfg.get("EventSelectors"))


def run() -> dict:
    return {"_note": "Written by scripts/technique_benchmark.py run. Exploratory; not an RQ0-RQ3 result. See the script's first lines for what each part rests on.",
            "seed": SEED, "budget_units_per_day": BUDGET, "arms": arms(), "plans": plans(), "bound": attack_bound(), "rehearsals": rehearsals(), "gain": plan_gain(),
            "probes": probe_study(), "polling": polling(), "selectors": selector_changes()}


# --- real configuration changes --------------------------------------------------------------------------------------

def public(clones: Path) -> dict:
    """Every successful PutEventSelectors, UpdateTrail and lifecycle change in the public records, compared exactly with the
    configuration before it. Trail states come from the same records (crosswitness.coverage.follow); where they do not hold
    the state before, CloudTrail's default is assumed and the row says so."""
    from public_logs import SOURCES, records
    recs: dict[str, list] = {}
    seen = set()
    for name, pattern in SOURCES.items():
        for f in sorted(p for p in clones.glob(pattern) if p.is_file()):
            for r in records(f.read_bytes().decode("utf-8", "replace")):
                if r.get("eventID") not in seen:
                    seen.add(r.get("eventID"))
                    recs.setdefault(name, []).append(r)
    rules = {(e["operation"].split(":")[1], e["time"][:19]): e["rules"] for e in
             json.loads((OUT / "public-log-replay.json").read_text(encoding="utf-8"))["events"]}
    rows = []
    for name, rs in recs.items():
        rs.sort(key=lambda r: r["eventTime"])
        effects = {id(f.record): f for f in follow(rs)}
        for r in rs:
            op, f = r["eventName"], effects.get(id(r))
            row = {"dataset": name, "time": r["eventTime"], "operation": op, "tool": "Stratus Red Team" if "stratus-red-team" in (r.get("userAgent") or "") else "other",
                   "rules": rules.get((op, r["eventTime"][:19]), [])}
            if op == "PutBucketLifecycle" and not r.get("errorCode"):
                p = r["requestParameters"]
                hit = any(example([trail_keys("111111111111"), b]) is not None for b in lifecycle_region(p))
                flt = p["LifecycleConfiguration"]["Rule"].get("Filter") or {}
                row.update(before="any", effect="removes CloudTrail files" if hit else "none",
                           detail=f"prefix {flt['Prefix']!r}, taken literally" if flt else "no filter: every object")
            elif f and op in ("PutEventSelectors", "UpdateTrail"):
                lost = ", ".join(x.kind for x in f.change.losses if x.lost != "nothing")
                row.update(before="default assumed" if f.assumed else "known", effect=f"stops {lost}" if lost else "none", detail=re.sub(r"trail [^\s;]+( to [^\s;]+)?", "the trail", f.change.text()))
            else:
                continue
            rows.append(row)
    rows.sort(key=lambda r: r["time"])
    return {"_note": "Written by scripts/technique_benchmark.py public. What each change did to CloudTrail evidence, by comparing configurations. Names of trails and buckets are left out; no raw record is stored.",
            "changes": rows, "alerted": sum(bool(r["rules"]) for r in rows), "alerted_without_effect": sum(bool(r["rules"]) and r["effect"] == "none" for r in rows)}


# --- TeX -------------------------------------------------------------------------------------------------------------

def _h(x: float) -> str:
    return f"{x:.0f}" if x >= 20 else f"{x:.1f}"


def tex() -> str:
    d, pub = (json.loads(f.read_text(encoding="utf-8")) for f in (RESULTS, PUBLIC))
    a, pl, b, g, pr, s = (d[k] for k in ("arms", "plans", "bound", "gain", "probes", "selectors"))
    n = lambda x: f"{x:,}".replace(",", "{,}")
    pct = lambda x: f"{100 * x:.0f}\\%"
    at8 = {k: next(r for r in pl[k]["curve"] if r["budget"] == BUDGET) for k in ("aws", "azure")}
    disk = {r["floor_h"]: r["plan_h"] for r in pl["disk_floor"]}
    v1, v2 = a["v1"], a["v2"]
    every = lambda k: next(x["every_h"] for x in pl[k]["steps"] if not x["lossless"])
    mac = {"TQRemoves": a["effects"]["removes"], "TQStops": a["effects"]["stops"], "TQVolatile": a["effects"]["volatile"],
           "TQOldWindow": v1["window"], "TQOldNone": v1["none"], "TQOldUnknown": v1["unknown"], "TQFloor": v2["nothing lost"], "TQBounded": v2["last interval"],
           "TQKept": v2["kept elsewhere"], "TQRepair": v2["until repaired"], "TQUnsaved": v2["until repaired"] + v2["cannot be copied"],
           "TQWindowFloor": a["window_and_floor"], "TQWindowNoFloor": len(a["window_but_no_floor"]), "TQWindowRule": len(a["window_and_rule"]),
           "TQOperations": pl["aws"]["operations"], "TQBudget": f"{BUDGET:g}",
           "TQAwsPlan": _h(at8["aws"]["plan_h"]), "TQAwsEqual": _h(at8["aws"]["equal_h"]), "TQAzPlan": _h(at8["azure"]["plan_h"]), "TQAzEqual": _h(at8["azure"]["equal_h"]),
           "TQAwsRatio": f"{at8['aws']['equal_h'] / at8['aws']['plan_h']:.1f}", "TQAzRatio": f"{at8['azure']['equal_h'] / at8['azure']['plan_h']:.1f}",
           "TQAwsEach": _h(max(pl["aws"]["worst_h"].values())), "TQAwsEqualEach": _h(max(pl["aws"]["equal_worst_h"].values())),
           "TQAzEach": _h(max(pl["azure"]["worst_h"].values())), "TQAzEqualEach": _h(max(pl["azure"]["equal_worst_h"].values())),
           "TQAwsPicked": _h(pl["aws"]["picked_each_h"]), "TQAzPicked": _h(pl["azure"]["picked_each_h"]), "TQAwsPickedSum": _h(pl["aws"]["picked_sum_h"]), "TQAzPickedSum": _h(pl["azure"]["picked_sum_h"]),
           "TQAwsEvery": _h(every("aws")), "TQAzEvery": _h(every("azure")), "TQAwsSources": pl["aws"]["sources"], "TQAzSources": pl["azure"]["sources"],
           "TQAwsFast": sum(not x["lossless"] for x in pl["aws"]["steps"]), "TQAzFast": sum(not x["lossless"] for x in pl["azure"]["steps"]),
           "TQDiskNone": _h(disk[0]), "TQDiskDay": _h(disk[24]), "TQGainMedian": f"{g['median']:.1f}", "TQGainHigh": f"{g['p95']:.1f}", "TQGainCases": n(g["cases"]),
           "TQAttacks": n(b["attacks"]), "TQBroken": b["beyond_bound"], "TQTight": pct(b["reached_median"]),
           "TQProbeRuns": n(pr["runs"]), "TQProbeBound": f"{pr['bound_s'] / 60:.0f}", "TQProbeGap": f"{pr['spacing_s'] / 60:.0f}",
           "TQProbeWorst": f"{100 * max(pr['unnoticed'].values()):.1f}\\%", "TQStagesUnnoticed": pct(pr["other_timings"]["two-stage gaps, unnoticed"]),
           "TQPollWorst": f"{d['polling']['worst_s'] / 60:.0f}", "TQPollCents": f"{100 * d['polling']['usd_per_day']:.1f}", "TQBeat": f"{pr['heartbeat_s'] / 60:.0f}", "TQBeatBlind": pct(pr["heartbeat_blind_share"]),
           "TQPairs": n(s["pairs"]), "TQHarmless": n(s["harmless"]), "TQOldFalse": pct(s["v1 wrong on harmless"] / s["harmless"]), "TQOldMissed": s["v1 wrong on harmful"],
           "TQNewWrong": s["v2 wrong"], "TQRehearsals": n(d["rehearsals"]["runs"]), "TQRehearsalsBroken": d["rehearsals"]["broken"], "TQChanges": len(pub["changes"]), "TQChangesAlerted": pub["alerted"],
           "TQChangesEmpty": pub["alerted_without_effect"]}
    out = ["% Written by scripts/technique_benchmark.py tex. Do not edit: rerun it. Not campaign results."]
    out += [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in mac.items()]
    return "\n".join(out) + "\n" + _figure(pl) + _tables(d, pub)


def _esc(t) -> str:
    return "".join({"_": r"\_", "&": r"\&", "%": r"\%", "#": r"\#", "$": r"\$"}.get(c, c) for c in str(t))


def _tables(d: dict, pub: dict) -> str:
    """Rows for the supplement: the effect table, the arms, both plans and the public changes."""
    end = r"\\"
    span = lambda h: f"{h / 24:.0f}\\,d" if h >= 48 else f"{h:.1f}\\,h"
    eff = json.loads((DATA / "effects.json").read_text(encoding="utf-8"))["operations"]
    out, last = [r"\newcommand{\TQeffectrows}{%"], None
    for src, op, i in sorted((x["source"], op, i) for op, o in eff.items() for i, x in enumerate(o["effects"])):
        x = eff[op]["effects"][i]
        name = _esc(op.split(":")[-1].removeprefix("Microsoft.")).replace("/", r"/\allowbreak ")
        mark = "" if eff[op].get("catalogue", True) else r"$^\dagger$"
        floor = "--" if "floor_hours" not in x else f"{x['floor_hours'] / 24:g}\\,d" if x["floor_hours"] else "0"
        out.append(f"{_esc(src) if src != last else ''} & {name}{mark} & {x['effect']} & {floor} & {_esc(x['text'])}{end}")
        last = src
    says = {"nothing lost": "nothing lost", "last interval": "at most the last $y_e$", "kept elsewhere": "kept elsewhere", "until repaired": "lost until repaired",
            "cannot be copied": "lost", "window": "time documented", "none": "no time", "unknown": "undocumented"}
    out += ["}", r"\newcommand{\TQarmrows}{%"]
    for v2 in ("nothing lost", "last interval", "kept elsewhere", "until repaired", "cannot be copied"):
        for v1 in ("window", "none", "unknown", v2):
            g = [r["arm"].replace(" ", r"\,") for r in d["arms"]["rows"] if (r["v1"], r["v2"]) == (v1, v2)]
            if g:
                out.append(f"{says[v2]} & {says[v1]} & {len(g)} & {', '.join(g)}{end}")
    out += ["}", r"\newcommand{\TQplanrows}{%"]
    for k, name in (("aws", "AWS"), ("azure", "Azure")):
        for x in d["plans"][k]["steps"]:
            out.append(f"{name} & {_esc(x['source'])} & {span(x['every_h'])} & {span(x['floor_h']) if x['floor_h'] else '0'} & {span(x['age_h'])}{end}")
    out += ["}", r"\newcommand{\TQchangerows}{%"]
    for r in pub["changes"]:
        out.append(f"{r['time'][:10]} & {r['operation']} & {_esc(', '.join(r['rules']) or 'none')} & {_esc(r['effect'])}"
                   + (f" ({_esc(r['detail'])})" if r["operation"] == "PutBucketLifecycle" else "") + end)
    return "\n".join([*out, "}"]) + "\n"


def _figure(pl: dict) -> str:
    """Worst-case loss against copies per day, on logarithmic axes, as plain TikZ."""
    w, h, x0, x1, y0, y1 = 6.6, 3.5, math.log10(2), math.log10(288), math.log10(1), math.log10(400)
    X = lambda b: w * (math.log10(b) - x0) / (x1 - x0)
    Y = lambda v: h * (math.log10(v) - y0) / (y1 - y0)
    L = ["\\newcommand{\\TQfigure}{%", "\\begin{tikzpicture}[font=\\scriptsize]"]
    L += [f"\\draw[black!15] (0,{Y(v):.3f}) -- ({w},{Y(v):.3f});" for v in (1, 3, 10, 30, 100, 300)]
    L += [f"\\node[left] at (0,{Y(v):.3f}) {{{v}}};" for v in (1, 3, 10, 30, 100, 300)]
    L += [f"\\draw (0,0) -- ({w},0);"] + [f"\\draw ({X(b):.3f},0) -- ({X(b):.3f},-0.06) node[below] {{{b}}};" for b in (2, 8, 24, 96, 288)]
    L += [f"\\node[below] at ({w / 2},-0.36) {{Copies per day}};", f"\\node[rotate=90] at (-0.72,{h / 2}) {{Evidence at stake (h)}};"]
    style = {("aws", "equal_h"): "dashed,black!55", ("aws", "plan_h"): "thick", ("azure", "equal_h"): "dashed,blue!55", ("azure", "plan_h"): "thick,blue!80!black"}
    for (k, col), st in style.items():
        pts = " -- ".join(f"({X(r['budget']):.3f},{Y(r[col]):.3f})" for r in pl[k]["curve"])
        L.append(f"\\draw[{st}] {pts};")
    key = [("dashed,black!55", "AWS, one interval for all sources"), ("dashed,blue!55", "Azure, one interval for all sources"), ("thick", "AWS, VEPA"), ("thick,blue!80!black", "Azure, VEPA")]
    for i, (st, text) in enumerate(key):
        y = h - 0.12 - 0.30 * i
        L.append(f"\\draw[{st}] ({w - 3.95:.2f},{y:.2f}) -- ({w - 3.45:.2f},{y:.2f}) node[right,black] {{{text}}};")
    return "\n".join([*L, "\\end{tikzpicture}}"]) + "\n"


def main(argv) -> int:
    cmd = argv[0] if argv else ""
    if cmd == "run":
        d = run()
        RESULTS.write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
        print(json.dumps({k: d[k] for k in ("bound", "gain", "probes", "selectors")}, indent=1), d["arms"]["v1"], d["arms"]["v2"])
    elif cmd == "public":
        d = public(Path(argv[1]))
        PUBLIC.write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
        for r in d["changes"]:
            print(r["dataset"], r["time"], r["operation"], r["before"], "|", r["effect"], "|", r["detail"][:110], "|", r["rules"])
        print(d["alerted"], "alerted,", d["alerted_without_effect"], "of them without effect")
    elif cmd == "tex":
        TEX.write_text(tex(), encoding="utf-8")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
