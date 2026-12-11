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
