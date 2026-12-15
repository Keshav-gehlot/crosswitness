import copy
import dataclasses
import re
from pathlib import Path

import pytest

from crosswitness.catalogue import (CatalogueError, _read, load, load_event_types, logged_by_default, parse,
                                   parse_event_types, scenarios_for)


@pytest.fixture(scope="module")
def cat():
    return load()


ROOT = Path(__file__).resolve().parents[1]
NOVELTY = ROOT / "docs" / "NOVELTY.md"
AUTOPILOT = ROOT / "AUTOPILOT.md"
# CloudTrail resource policies exist only on Lake resources (event data stores, dashboards, channels).
LAKE_OPS = ("EventDataStore", "Federation", "ResourcePolicy")
API_NAME = re.compile(r"\b(?:Update|Delete|Disable|Stop|Start|Put|Schedule|Create|Deregister|Enable)[A-Z][A-Za-z]+")
# APIs a NOVELTY.md technique bullet may name without a catalogue scenario, each with the reason.
NOT_CATALOGUED = {
    "CreateTrail": "creating a trail adds logging rather than impairing it (Unit 42's visibility technique)",
    "PutInsightSelectors": "Insights events are computed from events the trail already logs; turning them off removes an "
                           "anomaly-detection signal, and no recorded API call stops being collected (task 63)",
    "DeregisterOrganizationDelegatedAdmin": "organisation trails and event data stores are not deleted and the management "
                                            "account stays their owner; it removes a member account's admin access (task 63)",
    "PutAuditEvents": "the ingestion call an integration source makes; V6 stops it succeeding, it impairs nothing itself",
}
# The further APIs the Abstract Security post names beyond the Lake chain (task 63).
ABSTRACT_SECURITY_EXTRA = {"PutInsightSelectors", "DeleteResourcePolicy", "DeregisterOrganizationDelegatedAdmin"}


def _bullet(marker):
    return next(line for line in NOVELTY.read_text(encoding="utf-8").splitlines() if marker in line)


def _op_names(cat, pred):
    return {op.split(":", 1)[1] for s in cat.values() if pred(s) for op in s.operations if ":" in op}


def test_core_attack_scenarios_are_s1_to_s8(cat):
    core = sorted((s.id for s in cat.values() if s.is_core_attack), key=lambda i: int(i[1:]))
    assert core == [f"S{i}" for i in range(1, 9)]


def test_evasive_variants_are_v1_to_v8_and_point_at_core_attacks(cat):
    variants = sorted(s.id for s in cat.values() if s.is_evasive_variant)
    assert variants == ["V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8"]
    for v in variants:
        assert all(cat[c].is_core_attack for c in cat[v].variant_of)


def test_every_evasive_api_named_in_novelty_doc_is_in_a_variant(cat):
    """NOVELTY.md's 'Evasive variants' bullet names the APIs; each one that is not already a core-scenario
    operation (the bullet may mention StopLogging for comparison) must be an operation of some V scenario."""
    named = set(API_NAME.findall(_bullet("**Evasive variants.**")))
    assert {"UpdateEventDataStore", "DeleteEventDataStore", "DisableFederation", "StopEventDataStoreIngestion"} <= named
    core, in_variants = _op_names(cat, lambda s: s.is_core_attack), _op_names(cat, lambda s: s.is_evasive_variant)
    missing = named - core - in_variants
    assert not missing, f"named in NOVELTY.md but in no core attack or evasive variant: {sorted(missing)}"
    assert (named - core) <= in_variants


def test_every_unit42_api_named_in_novelty_doc_is_catalogued_or_excluded_with_reason(cat):
    """The Unit 42 bullet names the KMS-key and log-bucket techniques (task 61); each API it names must be an
    operation of a core attack or evasive variant, or be listed in NOT_CATALOGUED with a reason."""
    named = set(API_NAME.findall(_bullet("**Other logging-impairment techniques")))
    assert {"UpdateTrail", "PutKeyPolicy", "DisableKey", "ScheduleKeyDeletion", "DeleteBucket", "PutObject"} <= named
    attacks = _op_names(cat, lambda s: s.kind == "attack")
    missing = named - attacks - set(NOT_CATALOGUED)
    assert not missing, f"named in NOVELTY.md's Unit 42 bullet but not catalogued and not excluded: {sorted(missing)}"
    assert not (set(NOT_CATALOGUED) & attacks), "an API in NOT_CATALOGUED is catalogued after all; drop it from the list"


def _untriaged_problems(novelty: str, queue: str, catalogued: set[str]) -> list[str]:
    """APIs found but not yet triaged stay in a NOVELTY.md bullet saying 'not yet triaged (task N)', tied to an
    unchecked AUTOPILOT task, and leave it once catalogued. No such bullet at all means everything is triaged."""
    problems = []
    for line in novelty.splitlines():
        if "not yet triaged" not in line:
            continue
        m = re.search(r"not yet triaged \(task (\d+)\)", line)
        if not m:
            problems.append("an untriaged bullet names no task")
            continue
        if not re.search(rf"^- \[ \] {m.group(1)}\. ", queue, re.M):
            problems.append(f"task {m.group(1)} is not an open queue task")
        named = set(API_NAME.findall(line))
        if not named:
            problems.append("an untriaged bullet names no API")
        if named & catalogued:
            problems.append(f"catalogued but still listed as untriaged: {sorted(named & catalogued)}")
    return problems


def test_shipped_novelty_doc_has_no_stale_untriaged_bullet(cat):
    novelty, queue = NOVELTY.read_text(encoding="utf-8"), AUTOPILOT.read_text(encoding="utf-8")
    assert _untriaged_problems(novelty, queue, _op_names(cat, lambda s: True)) == []


QUEUE = "- [x] 63. triage done\n- [ ] 64. open triage\n"


@pytest.mark.parametrize("line, msg", [
    ("- **More APIs, not yet triaged (task 63).** PutFooBar", "task 63 is not an open queue task"),
    ("- **More APIs, not yet triaged (task 64).** DeleteResourcePolicy", "catalogued but still listed"),
    ("- **More APIs, not yet triaged.** PutFooBar", "names no task"),
    ("- **More APIs, not yet triaged (task 64).** none named", "names no API"),
])
def test_untriaged_check_rejects_planted_faults(cat, line, msg):
    problems = _untriaged_problems(line, QUEUE, _op_names(cat, lambda s: True))
    assert any(msg in p for p in problems), problems


def test_untriaged_check_accepts_a_valid_open_bullet(cat):
    line = "- **More APIs, not yet triaged (task 64).** PutFooBar"
    assert _untriaged_problems(line, QUEUE, _op_names(cat, lambda s: True)) == []


def test_every_further_abstract_security_api_is_catalogued_or_excluded_with_reason(cat):
    """Task 63 triaged the three further APIs the Abstract Security post names; each API the triage bullet names
    must be an attack operation or be listed in NOT_CATALOGUED with a reason."""
    named = set(API_NAME.findall(_bullet("**Further APIs named by the Abstract Security post")))
    assert ABSTRACT_SECURITY_EXTRA <= named
    attacks = _op_names(cat, lambda s: s.kind == "attack")
    missing = named - attacks - set(NOT_CATALOGUED)
    assert not missing, f"named in the triage bullet but not catalogued and not excluded: {sorted(missing)}"
    assert "DeleteResourcePolicy" in attacks
    assert {"PutInsightSelectors", "DeregisterOrganizationDelegatedAdmin"} <= set(NOT_CATALOGUED) - attacks
    assert all(reason.strip() for reason in NOT_CATALOGUED.values())


def test_v6_is_the_lake_channel_policy_variant(cat):
    v6, b11 = cat["V6"], cat["B11"]
    assert set(v6.variant_of) == {"S1", "S2"} and v6.lookalikes == ("B11",)
    assert set(v6.operations) == {"cloudtrail.amazonaws.com:DeleteResourcePolicy",
                                  "cloudtrail.amazonaws.com:PutResourcePolicy"}
    assert any(n.startswith("Only the channel target is an attack") for n in v6.notes)
    assert any(f.startswith("ResourceArn names an event data store or a dashboard") for f in b11.distinguishing_features)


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
    assert ids == {"S3", "B2", "B14"}


@pytest.mark.parametrize("op, expected", [
    ("cloudtrail.amazonaws.com:StopEventDataStoreIngestion", {"V1", "B6"}),
    ("cloudtrail.amazonaws.com:DeleteEventDataStore", {"V2", "B7"}),
    ("cloudtrail.amazonaws.com:DisableFederation", {"V2", "B7"}),
    ("cloudtrail.amazonaws.com:UpdateEventDataStore", {"V2", "V3", "B7", "B8"}),
    ("cloudtrail.amazonaws.com:UpdateTrail", {"S2", "V4", "B2", "B9", "B13"}),
    ("kms.amazonaws.com:PutKeyPolicy", {"V4", "B9"}),
    ("kms.amazonaws.com:ScheduleKeyDeletion", {"V4", "B9"}),
    ("kms.amazonaws.com:DisableKey", {"V4"}),
    ("s3.amazonaws.com:DeleteBucket", {"V5", "B10"}),
    ("s3.amazonaws.com:DeleteObjects", {"V5", "B10"}),
    ("s3.amazonaws.com:DeleteObject", {"V5", "B10"}),
    ("s3.amazonaws.com:PutObject", {"V5"}),
    ("cloudtrail.amazonaws.com:DeleteResourcePolicy", {"V6", "B11"}),
    ("cloudtrail.amazonaws.com:PutResourcePolicy", {"V6", "B11"}),
    ("logs.amazonaws.com:PutAccountPolicy", {"V7", "B12"}),
    ("logs.amazonaws.com:DeleteAccountPolicy", {"V7", "B12"}),
    ("rbin.amazonaws.com:UnlockRule", {"V8", "B16"}),
    ("rbin.amazonaws.com:DeleteRule", {"V8", "B16"}),
    ("rbin.amazonaws.com:UpdateRule", {"V8", "B16"}),
])
def test_evasive_operations_map_to_variant_and_lookalike(cat, op, expected):
    assert {s.id for s in scenarios_for("aws", op, cat)} == expected


def test_v7_is_the_account_level_retention_policy_variant(cat):
    v7, b12 = cat["V7"], cat["B12"]
    assert v7.variant_of == ("S4",) and v7.lookalikes == ("B12",)
    assert set(v7.operations) == {"logs.amazonaws.com:PutAccountPolicy", "logs.amazonaws.com:DeleteAccountPolicy"}
    assert any(n.startswith("Only the RETENTION_POLICY type is an attack") for n in v7.notes)
    assert any("older than 14 days" in n for n in v7.notes), "seeding constraint stated"
    (w,) = v7.documented_wait
    assert (w.arm, w.kind, w.hours, w.basis) == ("A", "typical", 96, "implied")
    assert any("dryRun" in f or "dry run" in f for f in b12.distinguishing_features)


def test_v8_is_the_locked_recycle_bin_rule_variant(cat):
    """Task 87: V8's documented wait (the unlock delay) gives a read-only defender a positive, fixed
    window; S6's own DeleteSnapshot stays S6's operation, so a snapshot deletion still maps to S6 and B4."""
    v8, b16 = cat["V8"], cat["B16"]
    assert v8.variant_of == ("S6",) and v8.lookalikes == ("B16",) and b16.kind == "benign"
    assert set(v8.operations) == set(b16.operations) == {
        "rbin.amazonaws.com:UnlockRule", "rbin.amazonaws.com:DeleteRule", "rbin.amazonaws.com:UpdateRule"}
    assert "ec2.amazonaws.com:DeleteSnapshot" not in v8.operations
    waits = {w.arm: w for w in v8.documented_wait}
    assert (waits["A"].kind, waits["A"].hours, waits["A"].basis) == ("fixed", 168, "stated")
    assert (waits["B"].kind, waits["B"].hours) == ("fixed", 192)
    assert any("must be 7 to 30 days" in e and "bypass" in e for e in v8.evidence_at_risk)
    assert any("Region-level" in n and "cannot share a Region" in n for n in v8.notes), "isolation constraint stated"
    from crosswitness.catalogue import logged_by_default
    assert all(logged_by_default(o) for o in v8.operations), "Recycle Bin calls are management events"


def test_v4_and_v5_reach_the_effects_of_s2_and_s4(cat):
    assert set(cat["V4"].variant_of) == {"S2", "S4"}
    assert set(cat["V5"].variant_of) == {"S2", "S4"}
    assert cat["V4"].lookalikes == ("B9",) and cat["V5"].lookalikes == ("B10",)


# --- CloudTrail event type of every AWS operation (task 61: what a default trail records) ---

@pytest.fixture(scope="module")
def etypes():
    return load_event_types()


def test_every_aws_catalogue_operation_has_an_event_type(cat, etypes):
    aws_ops = {o.lower() for s in cat.values() for o in s.operations if ".amazonaws.com:" in o}
    assert {k.split("|", 1)[1] for k in etypes} == aws_ops


def test_only_s3_object_operations_are_data_events(etypes):
    data = sorted(k.split("|", 1)[1] for k, v in etypes.items() if v == "data")
    assert data == ["s3.amazonaws.com:deleteobject", "s3.amazonaws.com:deleteobjects", "s3.amazonaws.com:putobject"]


@pytest.mark.parametrize("op, expected", [
    ("s3.amazonaws.com:DeleteBucket", True),
    ("s3.amazonaws.com:PutObject", False),
    ("s3.amazonaws.com:DeleteObjects", False),
    ("kms.amazonaws.com:ScheduleKeyDeletion", True),
    ("cloudtrail.amazonaws.com:StopLogging", True),
])
def test_logged_by_default(etypes, op, expected):
    assert logged_by_default(op, etypes) is expected


def test_logged_by_default_rejects_operation_outside_catalogue(etypes):
    with pytest.raises(CatalogueError, match="not an AWS catalogue operation"):
        logged_by_default("s3.amazonaws.com:GetObject", etypes)


def test_v5_is_the_only_attack_partly_invisible_to_a_default_trail(cat, etypes):
    """V5's deletion leaves DeleteBucket in a default trail, but its overwrite (PutObject) leaves nothing."""
    partly = {s.id for s in cat.values() if s.kind == "attack" and ".amazonaws.com:" in "".join(s.operations)
              and not all(logged_by_default(o, etypes) for o in s.operations if ".amazonaws.com:" in o)}
    assert partly == {"V5"}
    assert logged_by_default("s3.amazonaws.com:DeleteBucket", etypes)
    assert not logged_by_default("s3.amazonaws.com:PutObject", etypes)


def _etype_doc():
    return copy.deepcopy(_read())


@pytest.mark.parametrize("mutate, msg", [
    (lambda d: d["aws_cloudtrail_event_type"]["management"].remove("kms.amazonaws.com:DisableKey"), "no event type"),
    (lambda d: d["aws_cloudtrail_event_type"]["data"].append("s3.amazonaws.com:DeleteBucket"), "more than once"),
    (lambda d: d["aws_cloudtrail_event_type"]["data"].append("s3.amazonaws.com:GetObject"), "not a catalogue operation"),
    (lambda d: d["aws_cloudtrail_event_type"]["management"].append("Microsoft.Compute/disks/delete"), "not an AWS operation"),
    (lambda d: d["aws_cloudtrail_event_type"].update(insights=[]), "unknown event type"),
    (lambda d: d["aws_cloudtrail_event_type"].pop("_source"), "_source"),
    (lambda d: d.pop("aws_cloudtrail_event_type"), "aws_cloudtrail_event_type"),
    (lambda d: _sc(d, "V5").update(notes=[n for n in _sc(d, "V5")["notes"] if "not logged by default" not in n]),
     "data events are not logged by default"),
])
def test_invalid_event_type_maps_rejected(mutate, msg):
    d = _etype_doc()
    mutate(d)
    with pytest.raises(CatalogueError, match=msg):
        parse_event_types(d)


def test_shipped_event_type_map_parses(etypes):
    assert parse_event_types(_etype_doc()) == etypes


def test_unknown_operation_matches_nothing(cat):
    assert scenarios_for("aws", "s3.amazonaws.com:GetObject", cat) == []


def _doc(cat):
    return {"scenarios": [
        {"id": s.id, "kind": s.kind, "provider": s.provider, "title": s.title,
         "operations": list(s.operations), "lookalikes": list(s.lookalikes),
         "evidence_at_risk": list(s.evidence_at_risk),
         "distinguishing_features": list(s.distinguishing_features),
         "variant_of": list(s.variant_of), "notes": list(s.notes),
         "documented_wait": [dataclasses.asdict(w) for w in s.documented_wait],
         "held_out": s.held_out, "resembles": list(s.resembles)} for s in cat.values()]}


def _wait(d, sid, arm):
    return next(w for w in _sc(d, sid)["documented_wait"] if w["arm"] == arm)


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
    (lambda d: _wait(d, "S5", "B").update(kind="soon"), "kind must be one of"),
    (lambda d: _wait(d, "S5", "B").update(hours=None), "positive number"),
    (lambda d: _wait(d, "S5", "B").update(hours=-30), "positive number"),
    (lambda d: _wait(d, "S5", "B").update(read_on="13 Dec 2026"), "YYYY-MM-DD"),
    (lambda d: _wait(d, "S5", "B").update(access="memory"), "access must be one of"),
    (lambda d: _wait(d, "S5", "B").update(basis="assumed"), "basis must be one of"),
    (lambda d: _wait(d, "S5", "B").update(arm="B2"), "one capital letter"),
    (lambda d: _wait(d, "S5", "B").update(source=" "), "source"),
    (lambda d: _wait(d, "S5", "B").pop("what"), "missing field"),
    (lambda d: _wait(d, "S5", "B").update(arm="A"), "more than once"),
    (lambda d: _sc(d, "B3").update(documented_wait=[_wait(d, "S5", "B")]), "only an attack"),
])
def test_invalid_catalogues_rejected(cat, mutate, msg):
    d = _doc(cat)
    mutate(d)
    with pytest.raises(CatalogueError, match=msg):
        parse(d)


def test_round_trip_of_shipped_catalogue_is_valid(cat):
    assert parse(_doc(cat)) == cat



# --- task 72: held-out benign runs ---------------------------------------------------------------------

def test_held_out_runs_are_benign_unpaired_and_resemble_attacks(cat):
    held = sorted(s.id for s in cat.values() if s.held_out)
    assert held == ["B13", "B14", "B15"]
    designed = {lk for s in cat.values() if s.kind == "attack" for lk in s.lookalikes}
    assert not designed & set(held), "a held-out run is listed as a designed look-alike"
    for h in held:
        assert cat[h].resembles and all(cat[a].kind == "attack" for a in cat[h].resembles)
        assert all(f.startswith("Why it is benign (not a TEDD signal)") for f in cat[h].distinguishing_features)


@pytest.mark.parametrize("mutate, msg", [
    (lambda d: _sc(d, "S2")["lookalikes"].append("B13"), "must not be a designed look-alike"),
    (lambda d: _sc(d, "B13").update(resembles=[]), "must name the attacks"),
    (lambda d: _sc(d, "B13").update(resembles=["B2"]), "not an attack"),
    (lambda d: _sc(d, "B15").update(resembles=["S3"]), "shares no operation"),
    (lambda d: _sc(d, "S2").update(held_out=True), "only a benign run"),
])
def test_held_out_planted_faults(cat, mutate, msg):
    d = _doc(cat)
    mutate(d)
    with pytest.raises(CatalogueError, match=msg):
        parse(d)
