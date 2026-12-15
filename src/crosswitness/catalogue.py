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
import re
from dataclasses import dataclass
from importlib import resources

from .schema import operation_key

KINDS = ("attack", "benign")
PROVIDERS = ("aws", "azure", "multi")

# Documented waits (task 67). A provider may document how long after an operation evidence is removed:
#   fixed     - a definite period ("waits 30 days", "PENDING_DELETION ... for 7 days");
#   typical   - a bound without a guarantee ("typically up to 72 hours ... might take longer");
#   unbounded - no completion time ("days or even weeks"); `hours` may give a partial bound
#               (e.g. "up to 24 hours ... for the first execution to start") or be null.
# `basis` says whether the page states the wait for this arm ("stated") or only for a mechanism the
# arm triggers ("implied"). The runbook horizon for the arm must reach required_horizon_hours().
WAIT_KINDS = ("fixed", "typical", "unbounded")
WAIT_BASES = ("stated", "implied")
ACCESS_LABELS = ("read-directly", "abstract-only", "search-summary", "repository", "reasoning")


class CatalogueError(ValueError):
    pass


@dataclass(frozen=True)
class DocumentedWait:
    arm: str
    kind: str
    hours: float | None
    what: str
    source: str
    read_on: str
    access: str
    basis: str = "stated"

    def required_horizon_hours(self) -> float:
        """Shortest horizon that covers the documented wait with margin (docs/runbooks/PROTOCOL.md P3).

        fixed: the wait plus max(24 h, 10 % of the wait); typical: twice the bound; unbounded: twice
        the partial bound if one is documented, else no minimum (the arm is right-censored by design).
        """
        if self.kind == "fixed":
            return self.hours + max(24.0, 0.1 * self.hours)
        if self.kind == "typical":
            return 2.0 * self.hours
        return 2.0 * self.hours if self.hours else 0.0

    @property
    def censored_by_design(self) -> bool:
        """True when the provider gives no guaranteed bound, so survival at the horizon is censored."""
        return self.kind in ("typical", "unbounded")


def _parse_waits(sid: str, raw: object) -> tuple[DocumentedWait, ...]:
    if not isinstance(raw, list):
        raise CatalogueError(f"{sid}: documented_wait must be a list")
    out = []
    for w in raw:
        if not isinstance(w, dict):
            raise CatalogueError(f"{sid}: documented_wait entries must be objects")
        try:
            dw = DocumentedWait(arm=w["arm"], kind=w["kind"], hours=w.get("hours"), what=w["what"],
                                source=w["source"], read_on=w["read_on"], access=w["access"],
                                basis=w.get("basis", "stated"))
        except KeyError as e:
            raise CatalogueError(f"{sid}: documented_wait missing field {e}") from None
        if not (isinstance(dw.arm, str) and len(dw.arm) == 1 and dw.arm.isupper()):
            raise CatalogueError(f"{sid}: documented_wait arm must be one capital letter, got {dw.arm!r}")
        if dw.kind not in WAIT_KINDS:
            raise CatalogueError(f"{sid}: documented_wait kind must be one of {WAIT_KINDS}")
        if dw.basis not in WAIT_BASES:
            raise CatalogueError(f"{sid}: documented_wait basis must be one of {WAIT_BASES}")
        if dw.access not in ACCESS_LABELS:
            raise CatalogueError(f"{sid}: documented_wait access must be one of {ACCESS_LABELS}")
        positive = isinstance(dw.hours, (int, float)) and not isinstance(dw.hours, bool) and dw.hours > 0
        if dw.kind in ("fixed", "typical") and not positive:
            raise CatalogueError(f"{sid}: documented_wait hours must be a positive number for kind {dw.kind}")
        if dw.kind == "unbounded" and dw.hours is not None and not positive:
            raise CatalogueError(f"{sid}: documented_wait hours must be null or positive for kind unbounded")
        if not str(dw.what).strip() or not str(dw.source).strip():
            raise CatalogueError(f"{sid}: documented_wait needs 'what' and a 'source'")
        if not re.fullmatch(r"20\d\d-[01]\d-[0-3]\d", str(dw.read_on)):
            raise CatalogueError(f"{sid}: documented_wait read_on must be a YYYY-MM-DD date")
        out.append(dw)
    arms = [w.arm for w in out]
    if len(arms) != len(set(arms)):
        raise CatalogueError(f"{sid}: documented_wait lists an arm more than once")
    return tuple(out)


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
    documented_wait: tuple[DocumentedWait, ...] = ()
    held_out_for: tuple[str, ...] = ()

    @property
    def is_held_out(self) -> bool:
        """A held-out benign look-alike (queue task 72): written without reference to TEDD's signals, never
        used to write or tune one, and reported separately in RQ1."""
        return bool(self.held_out_for)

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
                documented_wait=_parse_waits(raw.get("id", "?"), raw.get("documented_wait", [])),
                held_out_for=tuple(raw.get("held_out_for", [])),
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
        if sc.documented_wait and sc.kind != "attack":
            raise CatalogueError(f"{sc.id}: only an attack scenario records documented_wait (look-alikes follow their attack)")
        if sc.variant_of and sc.kind != "attack":
            raise CatalogueError(f"{sc.id}: only an attack scenario can be a variant_of another")
        if sc.held_out_for and sc.kind != "benign":
            raise CatalogueError(f"{sc.id}: only a benign scenario can be held out")
        if sc.id in sc.variant_of:
            raise CatalogueError(f"{sc.id}: a scenario cannot be a variant_of itself")
        out[sc.id] = sc
    for sc in out.values():
        for atk in sc.held_out_for:
            if atk not in out or out[atk].kind != "attack":
                raise CatalogueError(f"{sc.id}: held_out_for {atk} is not an attack scenario in the catalogue")
            if not {o.lower() for o in sc.operations} & {o.lower() for o in out[atk].operations}:
                raise CatalogueError(f"{sc.id}: shares no operation with {atk}, so it cannot be confused with it")
        if sc.kind == "attack" and any(out.get(lk) is not None and out[lk].is_held_out for lk in sc.lookalikes):
            raise CatalogueError(f"{sc.id}: a held-out look-alike may not be listed in 'lookalikes', whose features TEDD's signals use")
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
