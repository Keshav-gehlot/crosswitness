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
    meta = json.loads((synth / "meta.json").read_text())
    assert meta["generated_at"]
    first = json.loads((synth / "runs.jsonl").read_text().splitlines()[0])
    assert first["event"]["timestamp"].startswith(meta["generated_at"][:10])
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


def test_reacting_defences_get_the_exact_plan(monkeypatch):
    """The paper gives every reacting defence the best copies that can still be made. The quick method keeps 12 of 18 here."""
    from datetime import datetime, timedelta, timezone
    import random
    from crosswitness import vepa
    t0 = datetime(2026, 12, 29, tzinfo=timezone.utc)
    copy = lambda i, v, c, dl=9e9, d=1.0: vepa.Copy(id=f"c{i}", source=f"s{i}", api="s3:GetObject", value=v, cost=c, duration_s=d,
                                                  deadline=t0 + timedelta(seconds=min(dl, 1e6)), markers=(f"m{i}",))
    hard = [copy(0, 12, 6), copy(1, 9, 5), copy(2, 9, 5)]
    monkeypatch.setattr(E, "_copies", lambda *a: hard)
    assert vepa.greedy(hard, t0, 10).value == 12 and E.react(None, None, t0, 10, {}).value == 18
    # with one cost and one duration for all, as in the analysis, both keep the same
    rng = random.Random(29)
    for _ in range(300):
        cs = [copy(i, rng.randint(1, 20), 1, rng.uniform(30, 400), 30.0) for i in range(rng.randint(1, 8))]
        assert vepa.greedy(cs, t0, 4).value == pytest.approx(vepa.dp(cs, t0, 4).value)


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


# --- task 78: no run is scored with a graph built from itself ------------------------------------------

def _trials():
    from crosswitness.graph import Trial
    op = "cloudtrail.amazonaws.com:StopLogging"
    # trial t1 is the only one that lost the marker; the others did not
    return [("t1", Trial(op, "k0", "aws:cloudtrail:s3", True, 600.0, "2026-12-20")),
            ("t2", Trial(op, "k0", "aws:cloudtrail:s3", False, None, "2026-12-20")),
            ("t3", Trial(op, "k0", "aws:cloudtrail:s3", False, None, "2026-12-20"))]


def test_leave_one_trial_out_graph_excludes_the_run():
    from crosswitness.graph import from_trials
    trials = _trials()
    g = from_trials([t for _, t in trials], provenance="measured")
    G = E.graph_resolver({"provenance": "measured", "_trials": trials}, g, [{"trial_id": "t1"}, {"trial_id": "t2"}])
    full = g.loss_arcs[0].p_loss
    own = G({"trial_id": "t1"}).loss_arcs[0].p_loss
    other = G({"trial_id": "t2"}).loss_arcs[0].p_loss
    assert full == pytest.approx(1 / 3)
    assert own == 0.0, "planted fault: run t1's own loss must not raise the p̂ used to score it"
    assert other == pytest.approx(0.5)


def test_measured_evaluation_without_independent_graph_is_refused():
    from crosswitness.graph import from_trials
    g = from_trials([t for _, t in _trials()], provenance="measured")
    with pytest.raises(E.EvalError, match="circular"):
        E.graph_resolver({"provenance": "measured"}, g, [{"scenario": "S2"}])
    assert E.graph_resolver({"provenance": "measured", "graph_independent_of_runs": True}, g, [{}])({}) is g


def test_effects_are_paired_and_clustered_and_rq1_has_a_scenario_table(synth):
    meta, g, runs = E.load_results(synth)
    res = E.evaluate(meta, g, runs)
    n_scen = len({r["scenario"] for r in runs if r["label"] == "attack"})
    assert all(e["scenarios"] == n_scen for e in res["effects"])
    rows = {r["scenario"]: r for r in res["detection_by_scenario"]}
    assert set(rows) == {r["scenario"] for r in runs}
    assert rows["B13"]["held_out"] and not rows["B1"]["held_out"]
    assert all(0.0 <= r["TEDD_alert_fraction"] <= 1.0 for r in rows.values())


def test_effects_report_reach_and_power(synth):
    """Every baseline row says how many savable markers its alerts reach and how many scenarios can differ;
    a baseline that reaches none ties with no response, and every p respects the sign-flip floor."""
    from crosswitness import evaluate
    meta, g, runs = evaluate.load_results(synth)
    res = evaluate.evaluate(meta, g, runs)
    assert "savable" in res["reach_note"]
    for e in res["effects"]:
        assert e["p"] >= e["min_attainable_p"] - 1e-12
        if e["savable_markers_reached"] == 0:
            assert e["same_as_no_response"]
        assert 0 <= e["informative_scenarios"] <= e["scenarios"]


def test_signflip_contrast_is_single_and_honest(synth):
    """The first version against one shipped rule, descriptive since 29 Dec 2026: one row, one-sided, a shipped rule (never ANY), selection named,
    and a verdict that refuses to decide when too few scenarios can differ."""
    import json
    from crosswitness import evaluate
    meta, g, runs = evaluate.load_results(synth)
    res = evaluate.evaluate(meta, g, runs)
    (c,) = res["signflip"]
    assert c["contrast"].split(" vs ")[1].removesuffix("+VEPA") not in ("ANY", "ANY-SUCCESS")
    assert c["baseline_selection"].startswith("exploratory")
    assert c["p_one_sided"] >= c["min_attainable_p"] - 1e-12
    if c["min_attainable_p"] > 0.05:
        assert c["verdict"].startswith("cannot be decided")
    pinned = dict(meta, confirmatory_baseline="SEN-01")
    (c2,) = evaluate.evaluate(pinned, g, runs)["signflip"]
    assert c2["contrast"].endswith("SEN-01+VEPA") and c2["baseline_selection"] == "pre-specified on the pilot"
    with pytest.raises(evaluate.EvalError):
        evaluate.evaluate(dict(meta, confirmatory_baseline="ANY"), g, runs)


def test_discount_sensitivity_table(synth):
    """RQ1 sensitivity the paper promises: as fixed, all discounts 1, and each of the eight signals halved and
    doubled; rates and AUC are probabilities, and removing every discount cannot lower the benign alert rate."""
    from crosswitness import evaluate
    meta, g, runs = evaluate.load_results(synth)
    rows = evaluate.evaluate(meta, g, runs)["tedd_sensitivity"]
    assert len(rows) == 2 + 2 * 8
    base, ones = rows[0], rows[1]
    assert base["variant"].startswith("as fixed") and ones["variant"] == "all discounts set to 1"
    assert ones["benign_rate"] >= base["benign_rate"]
    for r in rows:
        for k in ("attack_rate", "benign_rate", "auc_attack_over_benign"):
            assert 0.0 <= r[k] <= 1.0


def _res(synth, **meta_changes):
    meta, g, runs = E.load_results(synth)
    meta.update(meta_changes)
    return E.evaluate(meta, g, runs)


def test_shared_budget_is_drawn_by_every_alert(synth):
    # paper, Defences compared: one budget per window shared by all of a defence's alerts, benign ones included
    res = _res(synth)
    rows = {r["defence"]: r for r in res["shared_budget"]}
    assert "TEDD+VEPA" in rows and "no response" not in rows
    for r in rows.values():
        assert r["alerts_starved"] <= r["alerts"]
        assert (r["shared_budget"], r["window_s"]) == (E.PREREGISTERED_SHARED_BUDGET, E.PREREGISTERED_SHARED_WINDOW_S)
    # a shared pool can never preserve more than the same amount given afresh to every alert
    afresh = {b["budget"]: b["coverage"] for b in res["budget"]}[E.PREREGISTERED_SHARED_BUDGET]
    assert rows["TEDD+VEPA"]["coverage"] <= afresh + 1e-9
    tiny = {r["defence"]: r for r in _res(synth, shared_budget=1.0, shared_window_s=10**9)["shared_budget"]}
    assert tiny["ANY+VEPA"]["copy_cost_attack"] + tiny["ANY+VEPA"]["copy_cost_benign"] <= 1.0 + 1e-9
    assert tiny["ANY+VEPA"]["alerts_starved"] > 0


def test_measured_results_must_use_the_preregistered_shared_budget(synth):
    meta, g, runs = E.load_results(synth)
    meta.update(provenance="measured", shared_budget=6.0)
    with pytest.raises(E.EvalError, match="pre-registered shared budget"):
        E._shared_budget({}, runs, [], None, meta)


def test_shared_budget_absent_without_values(synth):
    res = _res(synth, shared_budget=None)
    assert res["shared_budget"] == [] and "not set" in res["shared_note"]


def test_paper_macros_fill_every_default_and_stamp_synthetic(synth, tmp_path):
    import re
    from pathlib import Path
    res = _res(synth)
    syn = E.paper_macros(res, "synthetic")
    meas = E.paper_macros(res, "measured")
    assert r"\CWsynthetictrue" in syn and r"\CWsynthetictrue" not in meas
    assert r"\CWresultstrue" in meas
    defaults = (Path(__file__).resolve().parents[1] / "docs" / "paper" / "results_defaults.tex").read_text()
    declared = set(re.findall(r"\\newcommand\{\\(CW\w+)\}", defaults))
    renewed = set(re.findall(r"\\renewcommand\{\\(CW\w+)\}", meas))
    assert renewed and renewed <= declared, renewed - declared
    # the headline table's cells are all filled
    for tag in ("None", "Any", "Best", "Tedd"):
        for col in ("Att", "Ben", "Cov", "Cost"):
            assert f"CW{tag}{col}" in renewed


def test_no_synthetic_results_committed_to_the_paper():
    from pathlib import Path
    p = Path(__file__).resolve().parents[1] / "docs" / "paper" / "results" / "paper_macros.tex"
    if p.exists():
        assert r"\CWsynthetictrue" not in p.read_text(), "synthetic results must never be built into the paper"


def test_rq0_and_rq3_summaries(synth):
    res = _res(synth)
    rq0 = res["rq0"]
    assert rq0["lost_arcs"] <= rq0["loss_arcs"] == len(rq0["arcs"])
    assert all(0 <= a["ci_low"] <= a["p_loss"] <= a["ci_high"] <= 1 for a in rq0["arcs"])
    comps = {r["component"] for r in res["rq3"]}
    assert comps == {"TEDD score", "VEPA greedy plan", "VEPA exact plan (dp)"}
    assert all(r["per_event_us"] is None or r["per_event_us"] > 0 for r in res["rq3"])
    assert {r["component"] for r in res["rq3_components"]} == {
        "RQ0 collector", "TEDD score", "VEPA greedy plan", "VEPA exact plan (dp)"
    }


def test_tex_escape_handles_specials():
    assert E._tex_escape("a_b%c&d#e^f~g→h") == r"a\_b\%c\&d\#e\^{}f\textasciitilde{}g$\to$h"
