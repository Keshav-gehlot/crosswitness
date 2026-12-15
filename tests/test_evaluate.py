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


def test_held_out_lookalikes_are_reported_apart(synth):
    """Task 72: RQ1 reports derived (B1-B12) and held-out (H1-H3) look-alike runs separately."""
    meta, g, runs = E.load_results(synth)
    res = E.evaluate(meta, g, runs)
    held = sum(1 for r in runs if r.get("held_out"))
    derived = sum(1 for r in runs if r["label"] == "benign" and not r.get("held_out"))
    assert held == 3 * 3 and derived == 12 * 3
    for row in res["detection"]:
        assert row["heldout_runs"] == held and row["benign_runs"] == derived
    assert all("copy_cost_heldout" in r for r in res["ecal"])


def _run(markers):
    from datetime import datetime, timezone
    from crosswitness.schema import CloudEvent
    ev = CloudEvent(provider="aws", operation="logs.amazonaws.com:DeleteLogGroup",
                    timestamp=datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc), actor="a", resource="r",
                    outcome="success", attributes={})
    return {"event": ev, "markers": markers}


def test_replication_keeps_only_markers_copied_between_write_and_deadline():
    """Task 69: continuous replication keeps a marker iff a scheduled copy starts after the marker was
    written and finishes before its deadline; copies made before the event count from t0."""
    meta = {"copy_duration_s": 30.0}
    old = {"id": "old", "source": "s", "lost": True, "deadline_s": 0, "age_s": 7200}
    fresh = {"id": "fresh", "source": "s", "lost": True, "deadline_s": 0, "age_s": 60}
    slow = {"id": "slow", "source": "s", "lost": True, "deadline_s": 3600, "age_s": 60}
    kept = {"id": "kept", "source": "s", "lost": False, "deadline_s": None, "age_s": 60}
    r = _run([old, fresh, slow, kept])
    v = E.replicated(r, 3600, 600, meta)          # last copy 10 min before the event
    assert set(v) == {"old", "slow", "kept"}       # 'fresh' was written after the last copy and lost at once
    assert all(t >= r["event"].timestamp for t in v.values())
    assert set(E.replicated(r, 86400, 43200, meta)) == {"kept"}   # last copy 12 h before, next 12 h after: only the unlost marker survives
    with pytest.raises(E.EvalError):
        E.replicated(r, 0, 0, meta)


def test_replication_table_is_reported(synth):
    meta, g, runs = E.load_results(synth)
    rows = E.evaluate(meta, g, runs)["replication"]
    rep = [x for x in rows if x["defence"].startswith("continuous replication")]
    assert [x["copy_cost_per_day"] for x in rep] == sorted((x["copy_cost_per_day"] for x in rep), reverse=True)
    covs = [x["coverage"] for x in rep]
    assert covs == sorted(covs, reverse=True), "a shorter interval never keeps less (same phases)"
    assert rows[-1]["defence"] == "TEDD+VEPA"
