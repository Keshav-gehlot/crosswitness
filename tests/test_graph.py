import json
from datetime import datetime, timezone

import pytest

from crosswitness import graph as G
from crosswitness.catalogue import load
from crosswitness.synthetic import synthetic_graph

T = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)
OP = "cloudtrail.amazonaws.com:PutEventSelectors"


def _trials():
    # SYNTHETIC: 4 trials, 3 lost with windows 120, 60, 300 s.
    mk = lambda lost, w=None: G.Trial(OP, "default", "aws:cloudtrail:trail", lost, w, "2026-12-11")
    return [mk(True, 120), mk(True, 60), mk(True, 300), mk(False)]


def test_from_trials_aggregates():
    g = G.from_trials(_trials(), provenance="synthetic", note="SYNTHETIC test",
                      witness_arcs=[G.WitnessArc("aws:cloudtrail:trail", "aws:cloudtrail:org-trail", "2026-12-11")])
    (a,) = g.loss_arcs
    assert a.trials == 4 and a.p_loss == 0.75 and a.window_s == 60 and a.window_median_s == 120
    assert a.ci[0] < 0.75 < a.ci[1]
    (r,) = g.at_risk(OP, "default", T)
    assert (r.deadline - T).total_seconds() == 60
    assert r.witnesses == ("aws:cloudtrail:org-trail",) and r.synthetic
    assert g.at_risk(OP, "other-config", T) == []
    assert g.at_risk("cloudtrail.amazonaws.com:putEventSelectors", "default", T)  # case-insensitive key


def test_round_trip(tmp_path):
    g = synthetic_graph(trials_per_cell=5)
    p = tmp_path / "g.json"
    p.write_text(json.dumps(G.dump(g)))
    h = G.load(p)
    assert h.loss_arcs == g.loss_arcs and h.witness_arcs == g.witness_arcs and h.synthetic


def test_synthetic_graph_covers_every_attack_operation():
    cat = load()
    g = synthetic_graph(trials_per_cell=5)
    g.check_against(cat)
    ops = {a.operation for a in g.loss_arcs}
    assert ops == {o for s in cat.values() if s.kind == "attack" for o in s.operations}
    assert "SYNTHETIC" in g.note


def test_witness_hit_by_same_operation_is_not_a_survivor():
    g = G.EvidenceGraph("synthetic", note="SYNTHETIC", loss_arcs=[
        G.LossArc(OP, "k", "a", 0, 1.0, (0.9, 1.0), 10, "2026-12-11"),
        G.LossArc(OP, "k", "b", 0, 1.0, (0.9, 1.0), 10, "2026-12-11")],
        witness_arcs=[G.WitnessArc("a", "b", "2026-12-11"), G.WitnessArc("a", "c", "2026-12-11")])
    risk = {r.source: r for r in g.at_risk(OP, "k", T)}
    assert risk["a"].witnesses == ("c",)


@pytest.mark.parametrize("bad", [
    lambda: G.EvidenceGraph("guessed"),
    lambda: G.EvidenceGraph("synthetic", note="no stamp"),
    lambda: G.LossArc(OP, "k", "s", 0, 1.2, (0, 1), 1, "2026-12-11"),
    lambda: G.LossArc(OP, "k", "s", 0, 0.5, (0.6, 0.9), 1, "2026-12-11"),
    lambda: G.LossArc(OP, "k", "s", -1, 0.5, (0.1, 0.9), 1, "2026-12-11"),
    lambda: G.LossArc(OP, "k", "s", 0, 0.5, (0.1, 0.9), 1, "11 Dec"),
    lambda: G.WitnessArc("a", "a", "2026-12-11"),
    lambda: G.parse({"loss_arcs": []}),
    lambda: G.EvidenceGraph("measured", loss_arcs=[G.LossArc(OP, "k", "s", 0, .5, (.1, .9), 2, "2026-12-11")] * 2),
    lambda: G.EvidenceGraph("measured", loss_arcs=[G.LossArc("ec2.amazonaws.com:RunInstances", "k", "s", 0, .5,
                                                             (.1, .9), 2, "2026-12-11")]).check_against(load()),
    lambda: G.EvidenceGraph("measured").at_risk(OP, "k", datetime(2026, 1, 1)),
])
def test_invalid(bad):
    with pytest.raises((G.GraphError, ValueError)):
        bad()
