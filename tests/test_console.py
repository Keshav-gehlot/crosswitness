import json
import re

import pytest

from crosswitness import console as C
from crosswitness.evaluate import write_synthetic


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    res = tmp_path_factory.mktemp("res")
    write_synthetic(res, runs_per_scenario=2)
    return C.build_data(res)


def test_data_shape_and_stamp(data):
    assert data["provenance"] == "synthetic" and "SYNTHETIC" in data["stamp"]
    assert data["runs"] and data["custody"]["ok"] and data["custody"]["simulated"]
    r = data["runs"][0]
    for k in ("score", "rho", "raw", "flagged", "atRisk", "rules", "markers", "preservation", "explanation"):
        assert k in r
    for r in data["runs"]:
        assert set(r["preservation"]) == {str(b) for b in data["budgets"]}
        covs = [r["preservation"][str(b)]["coverage"] for b in sorted(data["budgets"])]
        assert covs == sorted(covs), "more budget never preserves less"
        assert r["preservation"]["0"]["coverage"] == r["noResponseCoverage"]


def test_render_is_self_contained_and_safe(data):
    page = C.render(dict(data, note="</script><script>alert(1)</script>"))
    assert page.count("</script>") == 2, "data cannot close its script block"
    blob = re.search(r'id="cw-data">(.*?)</script>', page, re.S).group(1)
    assert json.loads(blob)["provenance"] == "synthetic"
    assert not re.search(r'(src|href)="https?://', page), "no external resources: works offline"


def test_template_needs_data_block():
    with pytest.raises(ValueError):
        C.render({}, page="<html></html>")


def test_cli(tmp_path):
    res = tmp_path / "res"
    write_synthetic(res, runs_per_scenario=1)
    assert C.main(["build", str(res), str(tmp_path / "c.html")]) == 0
    assert C.main(["export", str(res), str(tmp_path / "c.json")]) == 0
    assert json.loads((tmp_path / "c.json").read_text())["runs"]


def test_history_api_guarded_for_sandboxed_frames():
    """A chat preview runs the console in about:srcdoc, where history.replaceState throws a
    SecurityError (reported 14 Dec 2026); every History call must be inside try/catch."""
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "src/crosswitness/data/console.html").read_text(encoding="utf-8")
    assert html.count("history.replaceState") == 1
    assert 'try { history.replaceState(null, "", "#" + id); } catch' in html
