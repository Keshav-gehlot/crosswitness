import json

import pytest

from crosswitness import evaluate as E
from crosswitness.synthetic import SYNTHETIC_STAMP


@pytest.fixture(scope="module")
def synth(tmp_path_factory):
    res = tmp_path_factory.mktemp("res")
    E.write_synthetic(res, runs_per_scenario=3)
    return res


def test_one_command_regenerates_everything_and_stamps_synthetic(synth, tmp_path):
    out = tmp_path / "out"
    assert E.main(["run", str(synth), str(out)]) == 0
    names = {p.name for p in out.iterdir()}
    for k in E.OUTPUTS:
        for part in k.replace(" / ", " ").split():
            if part.startswith("."):
                continue
            base = part.split(".")[0]
            if base.startswith("fig_") and "fig_coverage.png" not in names:
                continue                              # matplotlib absent
            assert any(n.startswith(base) for n in names), part
    for n in names:
        text = (out / n).read_bytes()
        if n.endswith((".csv", ".tex", ".md")):
            assert SYNTHETIC_STAMP.encode() in text, n


def test_deterministic(synth, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    E.main(["run", str(synth), str(a)])
    E.main(["run", str(synth), str(b)])
    for n in ("table_ecal.csv", "table_detection.csv", "table_effects.csv", "table_budget.csv"):
        assert (a / n).read_text() == (b / n).read_text()


def test_alert_only_equals_no_response(synth):
    meta, g, runs = E.load_results(synth)
    res = E.evaluate(meta, g, runs)
    rows = {r["defence"]: r for r in res["ecal"]}
    none = rows["no response"]
    for k, r in rows.items():
        if k.endswith("(alert only)"):
            assert r["coverage"] == none["coverage"] and r["preserved_markers"] == 0
    assert rows["TEDD+VEPA"]["coverage"] >= none["coverage"]
    assert none["copy_cost_attack"] == none["copy_cost_benign"] == 0
    # alerting on everything costs at least as much on benign runs as TEDD's ranking
    assert rows["ANY+VEPA"]["copy_cost_benign"] >= rows["TEDD+VEPA"]["copy_cost_benign"]
    assert all(0 <= r["coverage_ci_low"] <= r["coverage"] <= r["coverage_ci_high"] <= 1 for r in res["ecal"])


def test_measured_outputs_carry_no_stamp_and_provenance_must_agree(synth, tmp_path):
    meta, g, runs = E.load_results(synth)
    out = tmp_path / "m"
    E.write_outputs(E.evaluate(meta, g, runs), out, "measured")
    assert SYNTHETIC_STAMP not in (out / "table_ecal.csv").read_text()
    m = json.loads((synth / "meta.json").read_text())
    bad = tmp_path / "bad"
    bad.mkdir()
    for n in ("graph.json", "runs.jsonl"):
        (bad / n).write_text((synth / n).read_text())
    (bad / "meta.json").write_text(json.dumps(dict(m, provenance="measured")))
    with pytest.raises(E.EvalError):
        E.load_results(bad)


def test_vault_copy_only_counts_before_deadline(synth):
    meta, g, runs = E.load_results(synth)
    run = next(r for r in runs if r["label"] == "attack" and any(m["lost"] and m["deadline_s"] for m in r["markers"]))
    t = run["event"].timestamp
    early = E.preserved(g, run, t, 10, meta)
    from datetime import timedelta
    late = E.preserved(g, run, t + timedelta(days=30), 10, meta)
    assert early and not late


# --- continuous replication, no detector (task 69b) ---------------------------------------------------

def test_continuous_replication_rows_and_shared_budget(synth):
    from crosswitness.evaluate import matched_interval, replication_cost
    meta, g, runs = E.load_results(synth)
    res = E.evaluate(meta, g, runs)
    rows = {r["defence"]: r for r in res["ecal"]}
    rep = [k for k in rows if k.startswith("continuous replication")]
    assert "continuous replication, every 300 s" in rep and "continuous replication, every 3600 s" in rep
    matched = [k for k in rep if "cost matched" in k]
    tv = rows["TEDD+VEPA"]
    spend = tv["copy_cost_attack"] + tv["copy_cost_benign"]
    i = matched_interval(runs, spend, meta)
    if i is None:
        assert not matched and "no cost-matched replication" in res["replication_note"]
    else:
        assert len(matched) == 1
        n = len({m["source"] for r in runs for m in r["markers"]}) * meta["copy_cost"]
        assert abs(replication_cost(runs, i, meta) - spend) <= n
    # with a large spend a matched interval exists and its cost is within one round of the spend
    big = 50 * spend + 1000
    j = matched_interval(runs, big, meta)
    n = len({m["source"] for r in runs for m in r["markers"]}) * meta["copy_cost"]
    assert j and abs(replication_cost(runs, j, meta) - big) <= n
    for r in res["ecal"]:
        assert "total_cost" in r and "coverage_per_cost" in r
    # a shorter interval costs more and preserves at least as much
    assert rows["continuous replication, every 300 s"]["total_cost"] > rows["continuous replication, every 3600 s"]["total_cost"]
    assert rows["continuous replication, every 300 s"]["coverage"] >= rows["continuous replication, every 3600 s"]["coverage"]


def test_replication_copy_counts_only_before_deadline():
    from datetime import datetime, timedelta, timezone
    from crosswitness.evaluate import replicated
    t0 = datetime(2026, 12, 20, tzinfo=timezone.utc)
    run = {"event": type("E", (), {"timestamp": t0 + timedelta(seconds=10)})(),
           "markers": [{"id": "a", "deadline_s": 400}, {"id": "b", "deadline_s": 100}, {"id": "c", "deadline_s": None}]}
    # ticks at t0, t0+300 s, …: the first after the event is t0+300 s, finishing at t0+330 s (= event + 320 s)
    got = replicated(run, t0, 300, {"copy_duration_s": 30})
    assert set(got) == {"a"}            # planted fault: b's deadline passes before the copy finishes; c had none


def test_rq1_reported_apart_on_held_out_benign_runs(synth):
    meta, g, runs = E.load_results(synth)
    res = E.evaluate(meta, g, runs)
    held = {"B13", "B14", "B15"}
    n_held = sum(r["label"] == "benign" and r["scenario"] in held for r in runs)
    n_der = sum(r["label"] == "benign" and r["scenario"] not in held for r in runs)
    assert n_held > 0 and n_der > 0
    for row in res["detection"]:
        assert row["benign_held_out_runs"] == n_held and row["benign_derived_runs"] == n_der
        assert row["benign_held_out_alerted"] + row["benign_derived_alerted"] == row["benign_alerted"]
