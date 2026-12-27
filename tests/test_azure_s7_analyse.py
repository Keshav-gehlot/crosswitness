"""S7 analysis on hand-made raw files with a known answer, including planted faults."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import azure_s7_analyse as an  # noqa: E402

from crosswitness.collect.record import classify_session, load_observations  # noqa: E402
from crosswitness.collect.session import load_session  # noqa: E402
from crosswitness.custody import verify  # noqa: E402

T0 = datetime(2027, 1, 5, 10, 0, tzinfo=timezone.utc)
SUB = "11111111-2222-3333-4444-555555555555"
RID = f"/subscriptions/{SUB}/resourceGroups/cw-msobb-rg/providers/Microsoft.Compute"


def iso(s):
    return (T0 + timedelta(seconds=s)).isoformat()


def event(kind, name, s, status="Accepted", op="op1"):
    return {"operationName": {"value": f"Microsoft.Compute/{kind}s/delete"}, "resourceId": f"{RID}/{kind}s/{name}",
            "eventTimestamp": iso(s), "status": {"value": status}, "correlationId": op,
            "operationId": f"{op}-{'end' if status in ('Succeeded', 'Failed') else 'begin'}",      # as Azure writes them
            "caller": "x@example.com"}


def build(tmp_path, *, gone_after=40, drop=(), events=None):
    """A trial (arm A) whose snapshot stays listed for `gone_after` seconds, and one control."""
    run = tmp_path / "P1"
    run.mkdir()
    rows = [{"trial": t, "arm": "A", "kind": k, "disk": f"{t}-disk", "snapshot": f"{t}-snap",
             "snapshot_marker": f"cw-{t}-100000", "disk_marker": f"cw-{t}-100001"}
            for t, k in (("S7-A-P1-T01", "trial"), ("S7-A-P1-K01", "control"))]
    (run / "plan.json").write_text(json.dumps({"run": "P1", "seed": 1, "rows": rows}))
    w = lambda n, xs: (run / n).write_text("".join(json.dumps(x) + "\n" for x in xs))
    w("created.jsonl", [{"trial": r["trial"], "sha256": "x", **{k: {"id": f"{RID}/{k}s/{r[k]}", "timeCreated": iso(-7200)}
                                                                for k in ("disk", "snapshot")}} for r in rows])
    w("reads.jsonl", [{"trial": r["trial"], "resource": k, "ok": True, "started": iso(-400), "ended": iso(-300)}
                      for r in rows for k in ("disk", "snapshot")]
      + [{"trial": rows[0]["trial"], "resource": "snapshot", "ok": False, "started": iso(300), "ended": iso(305)}])
    polls = []
    for s in [*range(-600, 3600, 30), *range(3600, 90000, 600)]:
        snaps = {rows[1]["snapshot"]: "Succeeded"}
        if s < gone_after:
            snaps[rows[0]["snapshot"]] = "Succeeded"
        p = {"started": iso(s), "ended": iso(s + 4), "disk": {r["disk"]: "Succeeded" for r in rows}, "snapshot": snaps}
        if s in drop:
            p["snapshot"], p["error"] = None, "timeout"
        polls.append(p)
    w("polls.jsonl", polls)
    (run / "activity-log.json").write_text(json.dumps({"events": events if events is not None else [
        event("snapshot", rows[0]["snapshot"], 0), event("snapshot", rows[0]["snapshot"], 3, "Succeeded")]}))
    return run


def test_window_is_bounded_by_the_listings(tmp_path):
    t, c = an.analyse(build(tmp_path))["rows"]
    assert t["t0"] == T0.isoformat() and t["readable_before"] == {"snapshot": True, "disk": True}
    s = t["resources"]["snapshot"]
    assert (s["state"], s["low_s"], s["high_s"]) == ("deleted", 30.0, 64.0)      # listed at +30 s, absent at +60 s
    assert s["age_at_t0_h"] == 2.0 and s["reads_after"] == {"tried": 1, "succeeded": 0}
    assert t["resources"]["disk"]["state"] == "surviving"
    assert {x["state"] for x in c["resources"].values()} == {"surviving"} and "problem" not in c


def test_a_failed_listing_widens_the_window_and_is_never_an_absence(tmp_path):
    s = an.analyse(build(tmp_path, drop=(30, 60)))["rows"][0]["resources"]["snapshot"]
    assert (s["low_s"], s["high_s"]) == (0.0, 94.0)


def test_a_refused_delete_does_not_set_t0(tmp_path):
    n = "S7-A-P1-T01-snap"
    evs = [event("snapshot", n, -120, "Started", "refused"), event("snapshot", n, -119, "Failed", "refused"),
           event("snapshot", n, 0, "Accepted", "second")]
    t = an.analyse(build(tmp_path, events=evs))["rows"][0]
    assert t["t0"] == T0.isoformat() and t["refused_deletes"] == 1


def test_vault_is_never_filled_twice(tmp_path):
    run = build(tmp_path)
    an.to_vault(run, tmp_path / "vault")
    with pytest.raises(SystemExit, match="not empty"):
        an.to_vault(run, tmp_path / "vault")


def test_missing_delete_record_and_deleted_control_are_reported(tmp_path):
    t, c = an.analyse(build(tmp_path, events=[event("disk", "S7-A-P1-K01-disk", 5)]))["rows"]
    assert "no accepted delete" in t["problem"] and "control" in c["problem"]


def test_vault_gives_the_same_verdict_as_the_collector(tmp_path):
    run = build(tmp_path)
    trial, ctl = (load_session(p) for p in an.to_vault(run, tmp_path / "vault"))
    got = {(s.marker, s.source): s for s in classify_session(trial, [ctl])}
    snap = got[("cw-S7-A-P1-T01-100000", "azure.snapshots")]
    assert snap.state == "deleted" and snap.lost and (snap.window_low_s, snap.window_high_s) == (30, 64)    # the listings, not the grid
    assert got[("cw-S7-A-P1-T01-100001", "azure.disks")].state == "surviving"
    before = [o for o in load_observations(trial) if o["offset"] == "-5min"]
    assert before and all(datetime.fromisoformat(o["observed_at"]) < T0 for o in before)
    assert verify(trial.custody_path).ok


def test_vault_refuses_before_any_operation(tmp_path):
    with pytest.raises(SystemExit, match="no trial has a t0"):
        an.to_vault(build(tmp_path, events=[]), tmp_path / "v")
