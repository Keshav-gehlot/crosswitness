"""Campaign size from the runbooks (task 85): every included arm has a horizon and the rules hold."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("campaign_size", ROOT / "scripts/campaign_size.py")
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


def test_rules():
    assert cs.trials_for("S1", 1) == 39 and cs.trials_for("S5", 34) == 12 and cs.trials_for("S8", 1 / 24) == 3
    assert cs.controls_for(39) == 13 and cs.controls_for(3) == 3


def test_every_arm_sized_and_lake_excluded():
    rows = cs.cells(ROOT / "docs/runbooks")
    names = {(r["scenario"], r["arm"]) for r in rows}
    assert ("S7", "D") in names and ("S5", "E") in names and ("S8", "A") in names
    assert not any(r["scenario"] in cs.EXCLUDED for r in rows)
    assert all(r["horizon_days"] > 0 for r in rows)
    assert sum(r["configs"] for r in rows) == 71
