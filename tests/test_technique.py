"""The comparison of the technique with its first version (scripts/technique_benchmark.py): numbers, files and paper agree."""
import importlib.util
import json
import math
import random
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("technique_benchmark", ROOT / "scripts" / "technique_benchmark.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)
SAVED = json.loads(bench.RESULTS.read_text(encoding="utf-8"))
MACROS = dict(re.findall(r"\\newcommand\{\\(TQ\w+)\}\{([^\n]*)\}", bench.TEX.read_text(encoding="utf-8")))


def test_generated_tex_is_current():
    assert bench.TEX.read_text(encoding="utf-8") == bench.tex(), "rerun: python scripts/technique_benchmark.py tex"


def test_saved_arms_and_plans_are_reproducible():
    assert bench.arms() == SAVED["arms"], "rerun: python scripts/technique_benchmark.py run"
    again = json.loads(json.dumps(bench.plans()))
    for name in ("aws", "azure"):
        assert again[name]["after"] == SAVED["plans"][name]["after"]
        for a, b in zip(again[name]["curve"], SAVED["plans"][name]["curve"], strict=True):
            assert a == pytest.approx(b)
            assert a["plan_h"] < a["equal_h"]
        p = SAVED["plans"][name]                    # the strongest common interval: hand-picked sources, none repeating another
        assert again[name]["picked_sum_h"] == pytest.approx(p["picked_sum_h"]) and max(p["worst_h"].values()) <= p["picked_each_h"] + 0.05


def test_what_each_version_can_keep():
    a = SAVED["arms"]
    assert a["v1"] == {"window": 12, "none": 6, "unknown": 8, "kept elsewhere": 11, "until repaired": 4, "cannot be copied": 4}
    assert a["v2"] == {"nothing lost": 10, "last interval": 16, "kept elsewhere": 11, "until repaired": 4, "cannot be copied": 4}
    assert a["window_but_no_floor"] == ["S4 C", "S5 C", "V8 A", "V9 A"] and a["window_and_rule"] == ["S4 C"]


def test_simulated_attacks_stay_within_the_bound():
    assert SAVED["bound"]["beyond_bound"] == 0 and SAVED["bound"]["attacks"] == 20000
    again = bench.attack_bound(20)
    assert again["beyond_bound"] == 0 and again["reached_min"] > 0.9
    p = SAVED["probes"]
    assert max(p["unnoticed"].values()) < 0.05 + 3 * (0.05 * 0.95 / p["runs"]) ** 0.5


def test_no_other_timing_of_as_many_probes_is_better():
    """Theorem 3's second sentence. Two-stage gaps: each piece of a tenth survives with exp(-0.2) * 1.2, and thirty are needed."""
    t = SAVED["probes"]["other_timings"]
    assert t["one per interval, blind share"] == pytest.approx(0.5, abs=0.01)
    assert t["two-stage gaps, unnoticed"] == pytest.approx((math.exp(-0.2) * 1.2) ** 30, abs=4 * (0.25 / t["runs"]) ** 0.5)
    assert SAVED["polling"] == {"every_s": 60, "worst_s": 1290.0, "usd_per_day": pytest.approx(0.0072)}


def test_selector_changes_agree_with_an_independent_reading_of_the_documentation():
    s = SAVED["selectors"]
    assert (s["v2 wrong"], s["v1 wrong on harmful"], s["harmless"] + s["harmful"]) == (0, 0, s["pairs"])
    r = bench.selector_changes(1500)
    assert r["v2 wrong"] == 0 and r["v1 wrong on harmless"] > 0.3 * r["harmless"]


def test_public_changes_name_no_account_or_trail():
    text = bench.PUBLIC.read_text(encoding="utf-8")
    assert not re.search(r"\d{12}|arn:|AKIA|s3BucketName", text)
    d = json.loads(text)
    assert (len(d["changes"]), d["alerted"], d["alerted_without_effect"]) == (10, 9, 4)
