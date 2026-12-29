"""Results that need no cloud account (scripts/desk_results.py): counts, committed data and the paper agree."""
import importlib.util
import json
import random
import re
from pathlib import Path

import pytest

from crosswitness import vepa

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("desk_results", ROOT / "scripts" / "desk_results.py")
desk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desk)


def test_arm_map_covers_every_predicted_arm_and_nothing_else():
    amap = json.loads((desk.DATA / "arm_operations.json").read_text(encoding="utf-8"))
    pred = json.loads((desk.DATA / "doc_predictions.json").read_text(encoding="utf-8"))["rows"]
    keys = {f"{r['scenario']} {r['arm']}" for r in pred}
    assert set(amap["arms"]) == keys
    assert set(amap["no_loss"]) < keys


def test_documentation_counts():
    d = desk.documentation()
    t = d["table"]
    assert sum(v["n"] for v in t.values()) == d["lossy"] == d["arms"] - d["no_loss"]
    assert {k: (v["n"], v["n_matched"]) for k, v in t.items()} == {
        "zero": (22, 13), "bounded": (7, 0), "open-ended": (5, 1), "silent": (11, 6)}
    assert t["open-ended"]["matched"] == ["S4 C"]
    assert d["owner_only"] == ["S6 B", "V2 A", "V4 B"]
    timed = {a.split()[0] for k in ("bounded", "open-ended") for a in t[k]["arms"]}
    lake = {"V1", "V2", "V3", "V6"}
    assert timed - lake == {"S4", "S5", "V7", "V8", "V9", "V10", "V11"}   # "seven scenarios" in the paper


def test_an_operation_outside_the_scenario_is_refused(monkeypatch, tmp_path):
    for f in ("doc_predictions.json", "arm_operations.json"):
        (tmp_path / f).write_text((desk.DATA / f).read_text(encoding="utf-8"), encoding="utf-8")
    amap = json.loads((tmp_path / "arm_operations.json").read_text(encoding="utf-8"))
    amap["arms"]["S6 A"] = ["cloudtrail.amazonaws.com:StopLogging"]
    (tmp_path / "arm_operations.json").write_text(json.dumps(amap), encoding="utf-8")
    monkeypatch.setattr(desk, "DATA", tmp_path)
    with pytest.raises(ValueError, match="S6 A"):
        desk.arms()


def test_generated_tex_is_current():
    assert desk.TEX.read_text(encoding="utf-8") == desk.tex(), "rerun: python scripts/desk_results.py tex"


def test_benchmark_is_reproducible_and_exact():
    want = {(c["slack"], c["budget_share"]): c for c in json.loads(desk.BENCH.read_text(encoding="utf-8"))["cells"] if c["n"] == 5}
    got = desk.bench(sizes=(5,))["cells"]
    assert len(got) == len(want) == 9
    for c in got:
        w = want[(c["slack"], c["budget_share"])]
        for k in ("greedy_gap_mean", "greedy_gap_max", "edf_gap_mean", "deadline_binds"):
            assert c[k] == pytest.approx(w[k])
    rng = random.Random(1)
    for _ in range(40):
        cs = desk.instance(rng, 7, 0.7)
        assert vepa.dp(cs, desk.START, 8).value == vepa.exact(cs, desk.START, 8).value


def test_abstract_numbers_match_the_generated_ones():
    tex = (ROOT / "docs/paper/crosswitness.tex").read_text(encoding="utf-8")
    a = " ".join(re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", tex, re.S).group(1).split())
    m = dict(re.findall(r"\\newcommand\{\\(DK\w+)\}\{([^\n]*)\}", desk.TEX.read_text(encoding="utf-8")))
    assert f"only {m['DKTimed']} of the {m['DKLossy']} attack arms that lose evidence leave a read-only defender time" in a
    assert "the pinned vendor rules match one" in tex and m["DKTimedMatched"] == "1"
    t = dict(re.findall(r"\\newcommand\{\\(TY\w+)\}\{([^\n]*)\}", (ROOT / "docs/paper/generated/tally.tex").read_text(encoding="utf-8").replace("{,}", ",")))
    assert (f"On {t['TYRuns']} copies made with real tools from an emulated account of {t['TYListing']} files, it named the files in {t['TYTallyRight']} "
            f"and never wrong ones; choosing the folder by volume was wrong in {t['TYVolumeWrong']}.") in a and t["TYTallyWrong"] == "0"


def test_paper_counts_match_the_catalogue():
    from crosswitness.catalogue import load
    cat = load().values()
    attacks = sum(s.kind == "attack" for s in cat)
    held = sum(bool(getattr(s, "held_out", False)) for s in cat)
    looks = sum(s.kind != "attack" for s in cat) - held
    assert (attacks, looks, held) == (19, 16, 3)
    tex = (ROOT / "docs/paper/crosswitness.tex").read_text(encoding="utf-8")
    assert "19 attack scenarios and 19 benign ones" in tex and "sixteen benign look-alikes (B1--B12, B16--B19) and three held-out benign scenarios" in tex


def test_replay_file_holds_no_raw_records():
    d = json.loads(desk.REPLAY.read_text(encoding="utf-8"))
    assert {k for e in d["events"] for k in e} == {"dataset", "operation", "outcome", "time", "raw_ref", "rules"}
    assert desk.replay_summary(d)["records"] == sum(d["per_dataset"].values())
