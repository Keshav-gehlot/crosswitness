"""Load and validate the RQ0 scenario catalogue (attack scenarios S1-S8 and benign look-alikes)."""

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
        out[sc.id] = sc
    for sc in out.values():
        for lk in sc.lookalikes:
            if lk not in out or out[lk].kind != "benign":
                raise CatalogueError(f"{sc.id}: look-alike {lk} is not a benign scenario in the catalogue")
            shared = {o.lower() for o in sc.operations} & {o.lower() for o in out[lk].operations}
            if not shared:
                raise CatalogueError(f"{sc.id}: look-alike {lk} shares no operation, so it cannot be confused with it")
    return out


def load() -> dict[str, Scenario]:
    text = resources.files("crosswitness").joinpath("data/scenarios.json").read_text(encoding="utf-8")
    return parse(json.loads(text))


def scenarios_for(provider: str, operation: str, catalogue: dict[str, Scenario] | None = None) -> list[Scenario]:
    """All catalogue scenarios (attack and benign) that a given operation could belong to."""
    cat = catalogue if catalogue is not None else load()
    key = operation_key(provider, operation)
    return [s for s in cat.values() if any(operation_key(provider_of(o), o) == key for o in s.operations)]
