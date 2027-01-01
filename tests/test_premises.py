"""Do the technique's premises hold? (crosswitness.premises), on hand-made and on simulated marker states."""
import random

import pytest

from crosswitness import ahead, premises
from crosswitness.evaluate import evaluate, load_results, write_outputs, write_synthetic

HOUR = 3600.0


def row(arm, source, trial, written_h, state="deleted", low_h=None, high_h=None, kind="aws_management"):
    s, a = arm.split()
    return {"scenario": s, "arm": a, "source": source, "trial_id": trial, "marker": f"{trial}-{written_h}", "written_s": written_h * HOUR,
            "state": state, "lost": state in ("deleted", "not collected", "not recovered"), "kind": kind,
            "window_low_s": None if low_h is None else low_h * HOUR, "window_high_s": None if high_h is None else high_h * HOUR}


def states():
    out = []
    for k in range(12):                       # table retention of 4 days: records go at an age of 96 h or more
        out += [row("S5 B", "azure.workspace", f"b{k}", -120, low_h=0, high_h=.1), row("S5 B", "azure.workspace", f"b{k}", -10, low_h=87 + k, high_h=99 + k),
                row("S5 B", "azure.workspace", f"b{k}", 1, low_h=2, high_h=3), row("S5 B", "azure.workspace", f"b{k}", -5, state="uncontrolled")]
    for k in range(3):                        # a deleted snapshot stays readable for some minutes
        out.append(row("S7 A", "azure.snapshots", f"s{k}", -1, low_h=(k + 1) / 60, high_h=(k + 2) / 60, kind="resource"))
    return out


def test_floors_from_marker_states():
    b, s = premises.floor_rows(states(), copy_s=30)
    assert (b["arm"], b["trials"], b["lost"], b["documented_floor_h"], b["documented_floor_broken"]) == ("S5 B", 12, 12, 96, 0)
    assert b["youngest_age_h"] == pytest.approx(97) and b["acts_sooner_95"] == pytest.approx(0.221, abs=1e-3)
    assert b["depth_h"] == 120 and s["depth_h"] == 1
    assert b["reacting_saves"] == 0                                       # the oldest record goes at once: no copy after the call is in time
    assert s["youngest_age_h"] == pytest.approx(1 + 1 / 60) and s["reacting_saves"] == 1
    assert premises.floor_rows(states(), copy_s=90)[1]["reacting_saves"] == pytest.approx(2 / 3)
    early = states() + [row("S5 B", "azure.workspace", "b0", -20, low_h=30, high_h=31)]
    assert premises.floor_rows(early)[0]["documented_floor_broken"] == 1


def test_measured_floors_keep_the_documented_one_for_what_was_not_measured():
    f = premises.measured_floors(premises.floor_rows(states()))
    assert f["azure.workspace"] == 0                                      # the purge call (V9) was not measured and states no floor
    assert f["azure.snapshots"] == pytest.approx(1 + 1 / 60)
    assert premises.measured_floors([]) == {}


def test_plan_with_measured_floors():
    rows = premises.plan_rows({"azure.disks": 24, "azure.snapshots": 24}, budgets=(8,))
    aws, az = rows
    assert aws["documented_floors_h"] == aws["measured_floors_h"] < aws["equal_intervals_h"]
    assert az["measured_floors_h"] < 0.25 * az["documented_floors_h"]


def test_the_one_confirmatory_statement():
    """H2 is refuted by one broken premise, undecided while a premise was never tested, and carries the plan's own two bounds."""
    ok = {"source": "aws.trail_s3", "late": 0, "runs_delay": 40, "slow": 0, "runs_timed": 40, "floor_broken": 0, "trials_floor": 0}
    disk = {"source": "azure.disks", "late": 0, "runs_delay": 0, "slow": 0, "runs_timed": 40, "floor_broken": 0, "trials_floor": 51}
    arms = [a for a, x in ahead.load_effects()["arms"].items() if x["effect"] == "removes" and x["source"] != "aws.lake"]
    floors = [{"arm": a, "trials": 12 if a in ("S4 C", "S5 A", "S5 B", "S5 E", "V4 B", "V7 A", "V7 B", "V11 A", "V11 B") else 39 + i % 2} for i, a in enumerate(arms)]
    c = premises.confirmatory([ok, disk], floors)
    assert c["verdict"] == "supported" and c["broken"] == "none"
    assert (c["arms_full"], c["trials_full"], c["arms_short"], c["trials_short"]) == (15, 39, 9, 12)
    assert c["breaks_95_full"] == pytest.approx(0.074, abs=5e-4) and c["breaks_95_short"] == pytest.approx(0.221, abs=5e-4)
    for change, what in (({"late": 2}, "delay in 2 of 40"), ({"slow": 1}, "copy time in 1 of 40")):
        c = premises.confirmatory([{**ok, **change}, disk], floors)
        assert c["verdict"] == "not supported" and c["broken"] == f"aws.trail_s3: {what}" and c["breaks_95_full"] is None
    assert premises.confirmatory([ok, {**disk, "floor_broken": 1}], floors)["broken"] == "azure.disks: floor in 1 of 51"
    assert premises.confirmatory([ok], [])["verdict"] == "cannot be decided: no run tested floor"
    assert premises.confirmatory([], [])["verdict"].startswith("cannot be decided")
    part = premises.confirmatory([ok, disk], [{**floors[0], "trials": 11}, *floors[1:-1]])       # a campaign that is not finished decides nothing
    assert part["verdict"] == f"cannot be decided: 2 of {len(arms)} arms with a floor lack trials"


def test_certificate_on_simulated_blackouts():
    rng, out = random.Random(3), []
    for k in range(60):
        for m in range(-10, 60):
            out.append(row("S1 A", "aws.trail_s3", f"t{k}", (m + rng.random() / 2) / 60, "surviving" if m < 0 else "not collected"))
        out.append(row("S1 A", "aws.event_history", f"t{k}", .5, "surviving"))
    r, = premises.probe_rows(out)
    assert (r["trials"], r["expected_covers"]) == (60, 57) and r["bound_covers"] >= 55
    assert r["noticed"] >= 58 and 3 < r["median_first_missing_min"] < 12   # mean spacing 10 min, exponential: median about 7


def test_the_harness_writes_the_tables(tmp_path):
    import json
    write_synthetic(tmp_path / "r", runs_per_scenario=3)
    (tmp_path / "r/states.jsonl").write_text("\n".join(json.dumps(x) for x in states()) + "\n", encoding="utf-8")
    meta, g, runs = load_results(tmp_path / "r")
    files = write_outputs(evaluate(meta, g, runs), tmp_path / "o", meta["provenance"])
    assert {"table_floors.tex", "table_copy_plan.tex", "table_probes.csv"} <= set(files)
    text = (tmp_path / "o/table_floors.tex").read_text(encoding="utf-8")
    assert "S5 B" in text and "SYNTHETIC" in text
    assert len(ahead.load_effects()["arms"]) == 45
