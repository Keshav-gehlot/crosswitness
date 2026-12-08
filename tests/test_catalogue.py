import copy
import re
from pathlib import Path

import pytest

from crosswitness.catalogue import CatalogueError, load, parse, scenarios_for


@pytest.fixture(scope="module")
def cat():
    return load()


NOVELTY = Path(__file__).resolve().parents[1] / "docs" / "NOVELTY.md"
LAKE_OPS = ("EventDataStore", "Federation")


def test_core_attack_scenarios_are_s1_to_s8(cat):
    core = sorted((s.id for s in cat.values() if s.is_core_attack), key=lambda i: int(i[1:]))
    assert core == [f"S{i}" for i in range(1, 9)]


def test_evasive_variants_are_v1_to_v3_and_point_at_core_attacks(cat):
    variants = sorted(s.id for s in cat.values() if s.is_evasive_variant)
    assert variants == ["V1", "V2", "V3"]
    for v in variants:
        assert all(cat[c].is_core_attack for c in cat[v].variant_of)


def test_every_evasive_api_named_in_novelty_doc_is_in_a_variant(cat):
    """NOVELTY.md's 'Evasive variants' bullet names the APIs; each one that is not already a core-scenario
    operation (the bullet may mention StopLogging for comparison) must be an operation of some V scenario."""
    bullet = next(line for line in NOVELTY.read_text(encoding="utf-8").splitlines() if "**Evasive variants.**" in line)
    named = set(re.findall(r"\b(?:Update|Delete|Disable|Stop|Put)[A-Z][A-Za-z]+", bullet))
    assert {"UpdateEventDataStore", "DeleteEventDataStore", "DisableFederation", "StopEventDataStoreIngestion"} <= named
    def names(pred):
        return {op.split(":", 1)[1] for s in cat.values() if pred(s) for op in s.operations if ":" in op}
    core, in_variants = names(lambda s: s.is_core_attack), names(lambda s: s.is_evasive_variant)
    missing = named - core - in_variants
    assert not missing, f"named in NOVELTY.md but in no core attack or evasive variant: {sorted(missing)}"
    assert (named - core) <= in_variants


def test_lake_scenarios_carry_the_availability_note(cat):
    """CloudTrail Lake closed to new customers on 31 May 2026; every attack using a Lake operation must say so."""
    for s in cat.values():
        if s.kind == "attack" and any(k in op for op in s.operations for k in LAKE_OPS):
            assert any("31 May 2026" in n for n in s.notes), s.id


def test_every_attack_has_confusable_benign_lookalike(cat):
    for s in cat.values():
        if s.kind == "attack":
            assert s.lookalikes and all(cat[b].kind == "benign" for b in s.lookalikes)


def test_lookup_returns_attack_and_lookalike(cat):
    ids = {s.id for s in scenarios_for("aws", "ec2.amazonaws.com:DeleteSnapshot", cat)}
    assert ids == {"S6", "B4"}
    ids = {s.id for s in scenarios_for("azure", "microsoft.insights/diagnosticsettings/DELETE", cat)}
    assert ids == {"S3", "B2"}


@pytest.mark.parametrize("op, expected", [
    ("cloudtrail.amazonaws.com:StopEventDataStoreIngestion", {"V1", "B6"}),
    ("cloudtrail.amazonaws.com:DeleteEventDataStore", {"V2", "B7"}),
    ("cloudtrail.amazonaws.com:DisableFederation", {"V2", "B7"}),
    ("cloudtrail.amazonaws.com:UpdateEventDataStore", {"V2", "V3", "B7", "B8"}),
])
def test_lake_operations_map_to_variant_and_lookalike(cat, op, expected):
    assert {s.id for s in scenarios_for("aws", op, cat)} == expected


def test_unknown_operation_matches_nothing(cat):
    assert scenarios_for("aws", "s3.amazonaws.com:GetObject", cat) == []


def _doc(cat):
    return {"scenarios": [
        {"id": s.id, "kind": s.kind, "provider": s.provider, "title": s.title,
         "operations": list(s.operations), "lookalikes": list(s.lookalikes),
         "evidence_at_risk": list(s.evidence_at_risk),
         "distinguishing_features": list(s.distinguishing_features),
         "variant_of": list(s.variant_of), "notes": list(s.notes)} for s in cat.values()]}


def _sc(d, sid):
    return next(s for s in d["scenarios"] if s["id"] == sid)


@pytest.mark.parametrize("mutate, msg", [
    (lambda d: d["scenarios"].append(copy.deepcopy(d["scenarios"][0])), "duplicate"),
    (lambda d: d["scenarios"][0].update(kind="maybe"), "kind"),
    (lambda d: d["scenarios"][0].update(lookalikes=[]), "look-alike"),
    (lambda d: d["scenarios"][0].update(lookalikes=["S2"]), "not a benign"),
    (lambda d: d["scenarios"][0].update(evidence_at_risk=[]), "evidence_at_risk"),
    (lambda d: d["scenarios"][0].update(operations=["Microsoft.Compute/disks/delete"]), "do not match provider"),
    (lambda d: d["scenarios"][0].pop("title"), "missing field"),
    (lambda d: _sc(d, "B1").update(variant_of=["S1"]), "only an attack"),
    (lambda d: _sc(d, "V1").update(variant_of=["V1"]), "itself"),
    (lambda d: _sc(d, "V1").update(variant_of=["V2"]), "not a core attack"),
    (lambda d: _sc(d, "V1").update(variant_of=["S9"]), "not a core attack"),
    (lambda d: _sc(d, "V1").update(variant_of=["B6"]), "not a core attack"),
])
def test_invalid_catalogues_rejected(cat, mutate, msg):
    d = _doc(cat)
    mutate(d)
    with pytest.raises(CatalogueError, match=msg):
        parse(d)


def test_round_trip_of_shipped_catalogue_is_valid(cat):
    assert parse(_doc(cat)) == cat
