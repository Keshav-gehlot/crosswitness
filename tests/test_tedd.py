import json
from datetime import datetime, timedelta, timezone
from importlib import resources

import pytest

from crosswitness import graph as G
from crosswitness import tedd as T
from crosswitness.catalogue import load
from crosswitness.schema import CloudEvent
from crosswitness.synthetic import synthetic_graph, synthetic_runs

NOW = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)
SEL = "cloudtrail.amazonaws.com:PutEventSelectors"


def ev(op=SEL, outcome="success", provider="aws"):
    return CloudEvent(provider=provider, operation=op, timestamp=NOW, actor="a", resource="r", outcome=outcome)


def graph():
    return G.EvidenceGraph("synthetic", note="SYNTHETIC", loss_arcs=[
        G.LossArc(SEL, "default", "trail", 0, 0.8, (0.6, 0.9), 40, "2026-12-11"),
        G.LossArc(SEL, "default", "s3-data", 3600, 0.5, (0.3, 0.7), 40, "2026-12-11")])


def test_rule_set_is_valid_and_covers_every_lookalike():
    cat = load()
    rules = T.load_rules(cat)
    assert rules.version.startswith("TEDD-v1")
    covered = {lk for s in rules.signals.values() for lk in s.lookalikes}
    assert covered == {sid for sid, s in cat.items() if s.kind == "benign" and not s.is_held_out}
    # every look-alike's signals apply to at least one of its own operations
    for s in rules.signals.values():
        for lk in s.lookalikes:
            assert "*" in s.operations or set(s.operations) & set(cat[lk].operations), (s.id, lk)


def test_score_formula_and_values():
    d = T.TEDD(graph()).score(ev(), "default")
    assert d.score == pytest.approx(0.8 + 0.5) and d.rho == 1.0 and not d.no_arc
    assert [r.source for r in d.at_risk] == ["trail", "s3-data"]      # earliest deadline first
    d2 = T.TEDD(graph(), values={"trail": 3.0}).score(ev(), "default")
    assert d2.score == pytest.approx(3 * 0.8 + 0.5)
    assert "SYNTHETIC" in d.explanation and d.synthetic


def test_signals_discount_but_never_clear():
    t = T.TEDD(graph())
    base = t.score(ev(), "default").score
    one = t.score(ev(), "default", ["selector_superset"])
    assert one.score == pytest.approx(base * 0.25) and one.score > 0
    many = t.score(ev(), "default", ["selector_superset", "iac_role_with_change_record"])
    assert many.rho == pytest.approx(max(0.25 * 0.8, t.rules.rho_floor))
    # a signal for another operation is ignored, not applied
    d = t.score(ev(), "default", ["backup_service_newer_snapshot"])
    assert d.rho == 1.0 and d.ignored_signals == ("backup_service_newer_snapshot",)
    with pytest.raises(T.TEDDError):
        t.score(ev(), "default", ["made_up"])


def test_floor_applies():
    doc = json.loads(resources.files("crosswitness").joinpath("data/tedd_rules.json").read_text())
    doc["rho_floor"] = 0.5
    t = T.TEDD(graph(), rules=T.parse_rules(doc))
    assert t.score(ev(), "default", ["selector_superset"]).rho == 0.5


def test_failed_call_and_unknown_operation():
    t = T.TEDD(graph())
    assert t.score(ev(outcome="failure"), "default").score == 0
    d = t.score(ev("cloudtrail.amazonaws.com:StopLogging"), "default")
    assert d.no_arc and d.score == 0 and "no measured arc" in d.explanation


def test_alerts_threshold():
    t = T.TEDD(graph())
    items = [(ev(), "default", []), (ev(), "default", ["selector_superset"])]
    assert len(t.alerts(items, 1.0)) == 1
    with pytest.raises(T.TEDDError):
        t.alerts(items, 0)


def test_selectors_superset():
    old = {"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True,
                               "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::logs/"]}]}]}
    wider = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True,
                                 "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]}
    assert T.selectors_superset(old, wider)
    assert not T.selectors_superset(wider, old)
    no_mgmt = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False,
                                   "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]}
    assert not T.selectors_superset(old, no_mgmt)
    excl = {"EventSelectors": [dict(wider["EventSelectors"][0], ExcludeManagementEventSources=["kms.amazonaws.com"])]}
    assert not T.selectors_superset(old, excl)
    adv = {"AdvancedEventSelectors": [{"Name": "m", "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]}
    assert T.selectors_superset(adv, {"AdvancedEventSelectors": adv["AdvancedEventSelectors"] + [{"Name": "d"}]})
    assert not T.selectors_superset(adv, {"AdvancedEventSelectors": []})
    assert not T.selectors_superset(old, adv)


def test_retention_and_snapshot_checks():
    assert T.retention_not_reduced(30, 90) and T.retention_not_reduced(30, None)
    assert not T.retention_not_reduced(90, 30) and T.retention_not_reduced(90, 30, org_minimum_days=30)
    assert not T.retention_not_reduced(None, 365) and T.retention_not_reduced(None, 365, 180)
    d = {"id": "snap-1", "volume": "vol-1", "created": NOW}
    assert T.newer_snapshot_exists(d, [d, {"id": "snap-2", "volume": "vol-1", "created": NOW + timedelta(hours=1)}])
    assert not T.newer_snapshot_exists(d, [{"id": "snap-0", "volume": "vol-1", "created": NOW - timedelta(hours=1)}])
    assert not T.newer_snapshot_exists(d, [{"id": "snap-3", "volume": "vol-2", "created": NOW + timedelta(hours=1)}])
    assert not T.newer_snapshot_exists(d, [{"id": "snap-4", "volume": "vol-1", "created": NOW + timedelta(hours=1),
                                            "state": "pending"}])


def test_sink_matches():
    old = T.Sink("old", frozenset({"Administrative", "Security"}), 90, frozenset({"reader"}), NOW - timedelta(days=30))
    new = T.Sink("new", frozenset({"Administrative", "Security", "Policy"}), 365, frozenset({"reader", "x"}),
                 NOW - timedelta(hours=1))
    ok = dict(removed_at=NOW, last_event_old=NOW - timedelta(minutes=1), first_event_new=NOW - timedelta(minutes=50))
    assert T.sink_matches(old, new, **ok)
    assert not T.sink_matches(old, T.Sink("n", frozenset({"Administrative"}), 365, new.readers, new.created), **ok)
    assert not T.sink_matches(old, T.Sink("n", new.coverage, 30, new.readers, new.created), **ok)
    assert not T.sink_matches(old, T.Sink("n", new.coverage, 365, frozenset(), new.created), **ok)
    assert not T.sink_matches(old, T.Sink("n", new.coverage, 365, new.readers, NOW), **ok)
    assert not T.sink_matches(old, new, removed_at=NOW, last_event_old=NOW - timedelta(hours=2),
                              first_event_new=NOW)                      # gap
    assert not T.sink_matches(old, new, removed_at=NOW, last_event_old=None, first_event_new=NOW)


def test_synthetic_end_to_end_ranks_attacks_higher():
    # SYNTHETIC check that the pieces fit together, not a result.
    t = T.TEDD(synthetic_graph(trials_per_cell=20))
    runs = synthetic_runs(runs_per_scenario=6)
    dets = {id(r): t.score(r.event, r.config, r.signals) for r in runs}
    att = [dets[id(r)].score for r in runs if r.label == "attack"]
    ben = [dets[id(r)].score for r in runs if r.label == "benign"]
    assert sum(att) / len(att) > sum(ben) / len(ben)
    assert all(dets[id(r)].synthetic for r in runs)


def test_account_retention_shortens_none():
    """B12's check (task 70): the longest applicable policy wins, a policy replaces even a longer own setting,
    and deleting a longer baseline exposes the group's own (possibly masked, shorter) retention."""
    from crosswitness.tedd import account_retention_shortens_none, effective_retention
    groups = {"/cw/v7": 365, "/other": 14}
    base = [{"days": 3653, "prefixes": ["/cw/"]}]
    assert effective_retention("/cw/v7", None, [{"days": 30, "prefixes": []}]) == 30   # replaces never-expire
    assert effective_retention("/cw/v7", 1, base + [{"days": None, "prefixes": ["/cw/v7"]}]) is None
    assert account_retention_shortens_none(groups, [], base)                              # longer baseline created
    assert account_retention_shortens_none(groups, base + [{"days": 400, "prefixes": ["/cw/"]}], base)  # superseded one retired
    assert not account_retention_shortens_none(groups, [], [{"days": 30, "prefixes": []}])  # V7 arm A
    assert not account_retention_shortens_none(groups, base, [{"days": 30, "prefixes": ["/cw/"]}])  # arm B
    assert not account_retention_shortens_none({"/cw/v7": 30}, base, [])                 # arm C, masked own retention
    assert account_retention_shortens_none({"/cw/v7": 30}, base, [], org_minimum_days=30)


def test_no_signal_may_name_a_held_out_lookalike():
    import copy
    cat = load()
    doc = json.loads(resources.files("crosswitness").joinpath("data/tedd_rules.json").read_text())
    bad = copy.deepcopy(doc)
    bad["signals"][1]["lookalikes"].append("H3")
    with pytest.raises(T.TEDDError, match="held-out"):
        T.parse_rules(bad, cat)
