"""Load and validate the RQ0 scenario catalogue.

Core attack scenarios are S1-S8. Evasive variants (V1, V2, ...) are attack scenarios that reach the
effect of a core scenario through less-watched operations; each names the core scenario(s) it is a
variant of in ``variant_of``. Every attack has at least one benign look-alike (B1, B2, ...) that
shares an operation with it, so a detector cannot separate them by operation name alone.

``aws_cloudtrail_event_type`` labels every AWS operation as a CloudTrail management event (logged by
default) or data event (logged only when configured); ``logged_by_default`` answers it per operation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources

from .schema import operation_key

KINDS = ("attack", "benign")
PROVIDERS = ("aws", "azure", "multi")


class CatalogueError(ValueError):
    pass


@dataclass(frozen=True)
class Scenario:
    id: str
    kind: str
    provider: str
    title: str
    operations: tuple[str, ...]
    lookalikes: tuple[str, ...]
    evidence_at_risk: tuple[str, ...] = ()
    distinguishing_features: tuple[str, ...] = ()
    variant_of: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def is_core_attack(self) -> bool:
        return self.kind == "attack" and not self.variant_of

    @property
    def is_evasive_variant(self) -> bool:
        return self.kind == "attack" and bool(self.variant_of)


def provider_of(operation: str) -> str:
    """AWS operations look like 'service.amazonaws.com:Name'; Azure ones like 'Microsoft.X/.../verb'."""
    if ".amazonaws.com:" in operation:
        return "aws"
    if operation.startswith("Microsoft.") and "/" in operation:
        return "azure"
    raise CatalogueError(f"cannot tell provider of operation {operation!r}")


def parse(doc: dict) -> dict[str, Scenario]:
    if not isinstance(doc, dict) or not isinstance(doc.get("scenarios"), list):
        raise CatalogueError("catalogue must be an object with a 'scenarios' list")
    out: dict[str, Scenario] = {}
    for raw in doc["scenarios"]:
        try:
            sc = Scenario(
                id=raw["id"], kind=raw["kind"], provider=raw["provider"], title=raw["title"],
                operations=tuple(raw["operations"]), lookalikes=tuple(raw.get("lookalikes", [])),
                evidence_at_risk=tuple(raw.get("evidence_at_risk", [])),
                distinguishing_features=tuple(raw.get("distinguishing_features", [])),
                variant_of=tuple(raw.get("variant_of", [])),
                notes=tuple(raw.get("notes", [])),
            )
        except KeyError as e:
            raise CatalogueError(f"scenario missing field {e}") from None
        if sc.id in out:
            raise CatalogueError(f"duplicate scenario id {sc.id}")
        if sc.kind not in KINDS:
            raise CatalogueError(f"{sc.id}: kind must be one of {KINDS}")
        if sc.provider not in PROVIDERS:
            raise CatalogueError(f"{sc.id}: provider must be one of {PROVIDERS}")
        if not sc.operations:
            raise CatalogueError(f"{sc.id}: needs at least one operation")
        provs = {provider_of(op) for op in sc.operations}
        if sc.provider != "multi" and provs != {sc.provider}:
            raise CatalogueError(f"{sc.id}: operations {sorted(provs)} do not match provider {sc.provider}")
        if sc.kind == "attack" and not sc.evidence_at_risk:
            raise CatalogueError(f"{sc.id}: attack scenario must state evidence_at_risk")
        if sc.kind == "attack" and not sc.lookalikes:
            raise CatalogueError(f"{sc.id}: attack scenario must have at least one benign look-alike")
        if sc.kind == "benign" and not sc.distinguishing_features:
            raise CatalogueError(f"{sc.id}: benign look-alike must state distinguishing_features")
        if sc.variant_of and sc.kind != "attack":
            raise CatalogueError(f"{sc.id}: only an attack scenario can be a variant_of another")
        if sc.id in sc.variant_of:
            raise CatalogueError(f"{sc.id}: a scenario cannot be a variant_of itself")
        out[sc.id] = sc
    for sc in out.values():
        for core in sc.variant_of:
            if core not in out or not out[core].is_core_attack:
                raise CatalogueError(f"{sc.id}: variant_of {core} is not a core attack scenario in the catalogue")
        for lk in sc.lookalikes:
            if lk not in out or out[lk].kind != "benign":
                raise CatalogueError(f"{sc.id}: look-alike {lk} is not a benign scenario in the catalogue")
            shared = {o.lower() for o in sc.operations} & {o.lower() for o in out[lk].operations}
            if not shared:
                raise CatalogueError(f"{sc.id}: look-alike {lk} shares no operation, so it cannot be confused with it")
    return out


EVENT_TYPES = ("management", "data")


def parse_event_types(doc: dict) -> dict[str, str]:
    """CloudTrail event type ('management' or 'data') of every AWS operation in the catalogue.

    Trails log management events by default and data events only when configured, so an attack whose
    operations are data events is invisible to a default trail. The map must cover every AWS operation
    in the scenarios exactly once and nothing else, and an attack scenario with a data-event operation
    must say in its notes that data events are not logged by default.
    """
    scenarios = parse(doc)
    raw = doc.get("aws_cloudtrail_event_type")
    if not isinstance(raw, dict) or not str(raw.get("_source", "")).strip():
        raise CatalogueError("catalogue needs an 'aws_cloudtrail_event_type' object with a '_source'")
    unknown = set(raw) - set(EVENT_TYPES) - {"_source"}
    if unknown:
        raise CatalogueError(f"aws_cloudtrail_event_type: unknown event type(s) {sorted(unknown)}")
    out: dict[str, str] = {}
    for etype in EVENT_TYPES:
        for op in raw.get(etype, []):
            if provider_of(op) != "aws":
                raise CatalogueError(f"aws_cloudtrail_event_type: {op!r} is not an AWS operation")
            key = operation_key("aws", op)
            if key in out:
                raise CatalogueError(f"aws_cloudtrail_event_type: {op} listed more than once")
            out[key] = etype
    used = {operation_key("aws", o) for s in scenarios.values() for o in s.operations if provider_of(o) == "aws"}
    if used - set(out):
        raise CatalogueError(f"aws_cloudtrail_event_type: no event type for {sorted(used - set(out))}")
    if set(out) - used:
        raise CatalogueError(f"aws_cloudtrail_event_type: not a catalogue operation: {sorted(set(out) - used)}")
    for s in scenarios.values():
        has_data_op = any(out.get(operation_key("aws", o)) == "data" for o in s.operations if provider_of(o) == "aws")
        if s.kind == "attack" and has_data_op and not any("not logged by default" in n for n in s.notes):
            raise CatalogueError(f"{s.id}: uses a data-event operation but its notes do not say data events are not logged by default")
    return out


def _read() -> dict:
    return json.loads(resources.files("crosswitness").joinpath("data/scenarios.json").read_text(encoding="utf-8"))


def load() -> dict[str, Scenario]:
    return parse(_read())


def load_event_types() -> dict[str, str]:
    """Map operation_key('aws', op) -> 'management' | 'data' for every AWS catalogue operation."""
    return parse_event_types(_read())


def logged_by_default(operation: str, event_types: dict[str, str] | None = None) -> bool:
    """True if a default trail records this AWS catalogue operation (management event)."""
    types = event_types if event_types is not None else load_event_types()
    key = operation_key("aws", operation)
    if key not in types:
        raise CatalogueError(f"{operation} is not an AWS catalogue operation")
    return types[key] == "management"


def scenarios_for(provider: str, operation: str, catalogue: dict[str, Scenario] | None = None) -> list[Scenario]:
    """All catalogue scenarios (attack and benign) that a given operation could belong to."""
    cat = catalogue if catalogue is not None else load()
    key = operation_key(provider, operation)
    return [s for s in cat.values() if any(operation_key(provider_of(o), o) == key for o in s.operations)]
