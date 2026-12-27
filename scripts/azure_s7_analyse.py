"""S7 (Azure snapshot / disk deletion): turn the kit's raw files into P4 evidence states.

    python scripts/azure_s7_analyse.py runs/P1                   # summary per trial (JSON on stdout)
    python scripts/azure_s7_analyse.py runs/P1 --vault vault/P1  # also collector sessions + custody log, ready for
                                                                 # `python -m crosswitness.collect export`

t0 is the event time of the delete in Azure's own Activity Log (P3), never the operator's clock. A resource is
"gone" from the first successful listing after t0 that lacks it and is followed by no listing that has it; a
failed listing is ignored, never read as an absence. A resource that Azure lists as "Deleting" is gone; one in a state
that says neither (such as "Failed") is not used. The window (L, R] is therefore as tight as the polling:
L = start of the last listing that still had the resource, R = end of the first that did not, both after t0.
L is how long the resource was still listed, not how long it could still be read: the kit's `read` tests that.
The snapshot is a copy of the disk, so both carry the same marker: when only one is deleted, the other is reported as
the surviving copy of the same evidence.
The raw folder holds account names: keep it out of git.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from crosswitness.collect import record                                             # noqa: E402
from crosswitness.collect.markers import MarkerRecord                               # noqa: E402
from crosswitness.collect.probes import ProbeResult, compute_holds                  # noqa: E402
from crosswitness.collect.session import DEFAULT_OFFSETS, load_session, parse_offset  # noqa: E402
from crosswitness.normalise import azure_operations, from_azure_operation            # noqa: E402

OPS = {"snapshot": "Microsoft.Compute/snapshots/delete", "disk": "Microsoft.Compute/disks/delete"}
HIT = {"A": ("snapshot",), "B": ("disk",), "C": ("disk", "snapshot"), "D": ("snapshot",)}
MIN_GAP_S = 1500            # a P3 point is taken from a listing at most this late, or half the gap to the next point


def ts(text: str) -> datetime:
    t = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00")))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def lines(p: Path) -> list[dict]:
    """A raw file of the kit. A line cut short by a power failure is a reading that failed, and is named."""
    out = []
    for i, x in enumerate(p.read_text(encoding="utf-8").splitlines() if p.exists() else (), 1):
        try:
            out += [json.loads(x)] if x.strip() else []
        except ValueError:
            print(f"{p.name} line {i} is not readable: left out", file=sys.stderr)
    return out


def listed(poll: dict, kind: str, name: str) -> bool | None:
    """Did this listing have the resource, whole? None: it cannot say (the listing failed, or an unclear state)."""
    if poll.get(kind) is None:
        return None
    return compute_holds(poll[kind][name]) if name in poll[kind] else False


def deletes(events: list[dict], kind: str, name: str) -> list[dict]:
    """The delete's Activity Log records for one resource, oldest first."""
    tail = f"/{kind}s/{name}".lower()
    hit = [e for e in events if str((e.get("operationName") or {}).get("value", "")).lower() == OPS[kind].lower()
           and str(e.get("resourceId", "")).lower().endswith(tail)]
    return sorted(hit, key=lambda e: ts(e["eventTimestamp"]))


def status(e: dict) -> str:
    return str((e.get("status") or {}).get("value", ""))


def accepted(events: list[dict]) -> list[dict]:
    """Records of the first operation that was not refused. Azure writes several records per operation, joined by
    their correlation id: the final record often has another operationId (P5)."""
    for recs in azure_operations(events):
        if not any(status(e).lower() == "failed" for e in recs):
            return recs
    return []


def window(polls: list[dict], kind: str, name: str, t0: datetime) -> dict:
    """Where the resource stood after t0, from the listings alone."""
    seen = [(ts(p["started"]), ts(p["ended"]), here) for p in polls if (here := listed(p, kind, name)) is not None]
    after = [x for x in seen if x[0] >= t0]
    if not after:
        return {"state": "not observed"}
    present = [x for x in after if x[2]]
    if after[-1][2]:
        return {"state": "surviving", "censored_at_s": round((after[-1][0] - t0).total_seconds(), 1)}
    low = max((x[0] for x in present), default=None)
    first_gone = next(x for x in after if not x[2] and (low is None or x[0] > low))
    return {"state": "deleted", "low_s": 0.0 if low is None else round((low - t0).total_seconds(), 1),
            "high_s": round((first_gone[1] - t0).total_seconds(), 1), "listings_after": len(after)}


def sas_after(log: list[dict], trial: str, t_del: datetime | None) -> dict | None:
    """Arm D: how far the copy got, and whether the open SAS still served bytes after the delete."""
    mine = [x for x in log if x["trial"] == trial and "status" in x]
    if not mine:
        return None
    ok_after = [x for x in mine if t_del and x["status"] == 206 and ts(x["at"]) > t_del]
    bad = [x for x in mine if x["status"] != 206]
    return {"copied_bytes": max(x["copied"] for x in mine), "sha256": next((x["sha256"] for x in mine if "sha256" in x), None),
            "last_read_after_delete_s": round((ts(ok_after[-1]["at"]) - t_del).total_seconds(), 1) if ok_after else None,
            "first_error": {k: bad[0][k] for k in ("status", "code")} if bad else None}


def analyse(run: Path) -> dict:
    plan = json.loads((run / "plan.json").read_text(encoding="utf-8"))
    made = {c["trial"]: c for c in lines(run / "created.jsonl")}
    polls, reads, sas = lines(run / "polls.jsonl"), lines(run / "reads.jsonl"), lines(run / "sas.jsonl")
    logf = run / "activity-log.json"
    events = json.loads(logf.read_text(encoding="utf-8"))["events"] if logf.exists() else []
    out = []
    for r in plan["rows"]:
        if r["trial"] not in made:
            out.append({**r, "problem": "never created"})
            continue
        row = {"trial": r["trial"], "arm": r["arm"], "kind": r["kind"], "readable_before": {}, "resources": {}}
        dels = {k: deletes(events, k, r[k]) for k in ("snapshot", "disk")}
        good = {k: accepted(v) for k, v in dels.items()}
        firsts = [ts(good[k][0]["eventTimestamp"]) for k in HIT[r["arm"]] if good[k]]
        t0 = min(firsts) if r["kind"] == "trial" and firsts else None
        row["t0"] = t0.isoformat() if t0 else None
        if r["kind"] == "control" and any(good.values()):
            row["problem"] = "a control's resource was deleted"
        if r["kind"] == "trial" and t0 is None:
            row["problem"] = "no accepted delete in the Activity Log yet"
        row["refused_deletes"] = sum(1 for v in dels.values() for e in v if status(e).lower() == "failed")
        for k in ("snapshot", "disk"):
            row["readable_before"][k] = any(x["ok"] for x in reads if x["trial"] == r["trial"] and x["resource"] == k
                                            and (t0 is None or ts(x["ended"]) < t0))
            ref = t0 or (ts(polls[0]["started"]) if polls else None)
            w = window(polls, k, r[k], ref) if ref else {"state": "not observed"}
            if t0:
                created_at = ts(made[r["trial"]][k]["timeCreated"])
                w["age_at_t0_h"] = round((t0 - created_at).total_seconds() / 3600, 2)
                late = [x for x in reads if x["trial"] == r["trial"] and x["resource"] == k and ts(x["started"]) > t0]
                w["reads_after"] = {"tried": len(late), "succeeded": sum(1 for x in late if x["ok"])}
            row["resources"][k] = w
        if r["arm"] == "D":
            t_del = ts(good["snapshot"][-1]["eventTimestamp"]) if good["snapshot"] else None
            row["sas"] = sas_after(sas, r["trial"], t_del)
        out.append(row)
    return {"run": plan["run"], "seed": plan["seed"], "rows": out}


def to_vault(run: Path, vault: Path) -> list[Path]:
    """One collector session per row, filled from the listings nearest after each P3 point."""
    plan, res = json.loads((run / "plan.json").read_text(encoding="utf-8")), analyse(run)
    polls = [p for p in lines(run / "polls.jsonl")]
    made = {c["trial"]: c for c in lines(run / "created.jsonl")}
    events = json.loads((run / "activity-log.json").read_text(encoding="utf-8"))["events"]
    t0s = [ts(x["t0"]) for x in res["rows"] if x.get("t0")]
    if not t0s:
        raise SystemExit("no trial has a t0 yet: run the operations and `kit.py log` first")
    if vault.exists() and any(vault.iterdir()):
        raise SystemExit(f"{vault} is not empty: a second pass would record every reading twice. Choose a new folder")
    vault.mkdir(parents=True, exist_ok=True)
    paths, offs = [], [parse_offset(o) for o in DEFAULT_OFFSETS]
    for r, x in zip(plan["rows"], res["rows"]):
        if "problem" in x:
            print(f"{r['trial']}: not exported, {x['problem']}", file=sys.stderr)
            continue
        t0 = ts(x["t0"]) if x["t0"] else min(t0s)       # a control is timed from the wave's first operation
        kind0 = HIT[r["arm"]][0]
        rid = made[r["trial"]][kind0]["id"]
        sub, rg = rid.split("/")[2], rid.split("/")[4]
        sess = {"trial": r["trial"], "kind": r["kind"], "scenario": "S7", "arm": r["arm"], "operation": OPS[kind0],
                "config": "kappa0-new-disk", "seed": plan["seed"], "vault": r["trial"], "offsets": list(DEFAULT_OFFSETS),
                "horizon": "+24h", "aws": None, "signals": [],
                "azure": {"subscription_ids": [sub], "marker_resource_id": f"/subscriptions/{sub}/resourceGroups/{rg}",
                          "target_resource_group": rg},
                "sources": [{"name": f"azure.{k}s", "probe": "azure_compute", "independence_group": "azure-compute",
                             "params": {"resource_group": rg, "kind": k}} for k in ("snapshot", "disk")]}
        p = vault / f"{r['trial']}.json"
        p.write_text(json.dumps(sess, indent=1), encoding="utf-8")
        s = load_session(p)
        record.save_plan(s, t0, 0, actor="operator")
        both = {k: made[r["trial"]][k] for k in ("snapshot", "disk")}
        for m in dict.fromkeys(r[f"{k}_marker"] for k in both):       # one content: written once, held twice
            held = [c for k, c in both.items() if r[f"{k}_marker"] == m]
            record.save_marker(s, MarkerRecord(m, "resource", max(ts(c["timeCreated"]) for c in held).isoformat(), True,
                                               " ".join(c["id"] for c in held)), actor="operator")
        if r["kind"] == "trial":
            recs = accepted(deletes(events, kind0, r[kind0]))
            ev = from_azure_operation(recs)
            record.save_t0(s, {"records": recs}, {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in ev.__dict__.items()}, actor="reader")
            record.save_windows(s, {f"azure.{k}s": (w["low_s"], w["high_s"]) for k, w in x["resources"].items() if w["state"] == "deleted"}, actor="reader")
        for i, off in enumerate(offs):
            due = t0 + off
            gap = ((offs[i + 1] - off) if i + 1 < len(offs) else timedelta(hours=6)) / 2
            limit = due + min(gap, timedelta(seconds=MIN_GAP_S))
            near = [q for q in polls if due <= ts(q["started"]) <= limit and (off >= timedelta(0) or ts(q["ended"]) < t0)]
            for k in ("snapshot", "disk"):
                q = next((q for q in near if listed(q, k, r[k]) is not None), None)
                if q is None:
                    print(f"{r['trial']}: {k} listing missed at {DEFAULT_OFFSETS[i]}", file=sys.stderr)
                    continue
                here = listed(q, k, r[k])
                pr = ProbeResult({r[f"{k}_marker"]} if here else set(), items=[{"name": r[k], "listed": here, "state": q[k].get(r[k])}],
                                 calls=[f"Microsoft.Compute/{k}s/read"])
                record.save_observation(s, f"azure.{k}s", off, pr, actor="reader", mode="live", observed_at=ts(q["started"]))
        paths.append(p)
    return paths


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", type=Path)
    ap.add_argument("--vault", type=Path)
    a = ap.parse_args(argv)
    if a.vault:
        for p in to_vault(a.run, a.vault):
            print(p)
        return
    print(json.dumps(analyse(a.run), indent=1))


if __name__ == "__main__":
    main()
