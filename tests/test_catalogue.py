import copy

import pytest

from crosswitness.catalogue import CatalogueError, load, parse, scenarios_for


@pytest.fixture(scope="module")
def cat():
    return load()


def test_all_eight_attack_scenarios_present(cat):
    attacks = sorted(s.id for s in cat.values() if s.kind == "attack")
    assert attacks == [f"S{i}" for i in range(1, 9)]


def test_every_attack_has_confusable_benign_lookalike(cat):
    for s in cat.values():
        if s.kind == "attack":
            assert s.lookalikes and all(cat[b].kind == "benign" for b in s.lookalikes)


def test_lookup_returns_attack_and_lookalike(cat):
    ids = {s.id for s in scenarios_for("aws", "ec2.amazonaws.com:DeleteSnapshot", cat)}
    assert ids == {"S6", "B4"}
    ids = {s.id for s in scenarios_for("azure", "microsoft.insights/diagnosticsettings/DELETE", cat)}
    assert ids == {"S3", "B2"}


def test_unknown_operation_matches_nothing(cat):
    assert scenarios_for("aws", "s3.amazonaws.com:GetObject", cat) == []


def _doc(cat):
    return {"scenarios": [
        {"id": s.id, "kind": s.kind, "provider": s.provider, "title": s.title,
         "operations": list(s.operations), "lookalikes": list(s.lookalikes),
         "evidence_at_risk": list(s.evidence_at_risk),
         "distinguishing_features": list(s.distinguishing_features)} for s in cat.values()]}


@pytest.mark.parametrize("mutate, msg", [
    (lambda d: d["scenarios"].append(copy.deepcopy(d["scenarios"][0])), "duplicate"),
    (lambda d: d["scenarios"][0].update(kind="maybe"), "kind"),
    (lambda d: d["scenarios"][0].update(lookalikes=[]), "look-alike"),
    (lambda d: d["scenarios"][0].update(lookalikes=["S2"]), "not a benign"),
    (lambda d: d["scenarios"][0].update(evidence_at_risk=[]), "evidence_at_risk"),
    (lambda d: d["scenarios"][0].update(operations=["Microsoft.Compute/disks/delete"]), "do not match provider"),
    (lambda d: d["scenarios"][0].pop("title"), "missing field"),
])
def test_invalid_catalogues_rejected(cat, mutate, msg):
    d = _doc(cat)
    mutate(d)
    with pytest.raises(CatalogueError, match=msg):
        parse(d)
