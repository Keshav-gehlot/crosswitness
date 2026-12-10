"""Load and validate the pinned baseline rule set (task 18).

``data/baselines.json`` pins the shipped detection content CROSSWITNESS is compared against: Elastic
prebuilt rules, SigmaHQ rules, Microsoft Sentinel analytics rules and an Amazon GuardDuty finding type,
each with its rule ID, version (or modified date) and the catalogue operations its query matches.
Task 14 implements the rules; this module only checks that the pin is consistent with the scenario
catalogue and answers which rules can fire on which scenario.

A matched operation means the rule *can* fire on it. Whether it does depends on the rule's
conditions (outcome filters, user-agent exclusions, new-terms or threshold logic) and, for AWS data
events, on whether the trail records them at all. Nothing here is a measured result.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources

from .catalogue import Scenario, load, provider_of
from .schema import operation_key

VENDORS = ("elastic", "sigma", "sentinel", "guardduty")
REQUIRED = ("key", "vendor", "name", "rule_id", "version", "last_modified", "rule_type", "severity",
            "matched_operations", "other_operations", "conditions", "excludes_iac_user_agents", "sources")


class BaselineError(ValueError):
    pass


@dataclass(frozen=True)
class BaselineRule:
    key: str
    vendor: str
    name: str
    rule_id: str
    version: str | None
    last_modified: str | None
    rule_type: str
    severity: str
    matched_operations: tuple[str, ...]
    other_operations: tuple[str, ...]
    conditions: tuple[str, ...]
    excludes_iac_user_agents: bool
    sources: tuple[str, ...]
    notes: str = ""


def _key(op: str) -> str:
    return operation_key(provider_of(op), op)


def catalogue_operation_keys(catalogue: dict[str, Scenario]) -> set[str]:
    return {_key(o) for s in catalogue.values() for o in s.operations}


def parse(doc: dict, catalogue: dict[str, Scenario]) -> dict[str, BaselineRule]:
    """Validate the pinned rule set against the catalogue; raise BaselineError on the first fault."""
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list) or not doc["rules"]:
        raise BaselineError("baselines must be an object with a non-empty 'rules' list")
    if not doc.get("pinned_on"):
        raise BaselineError("baselines must state the date they were pinned ('pinned_on')")
    known = catalogue_operation_keys(catalogue)
    # Bare AWS event names (no event source), for rules such as Sentinel's that match on EventName only.
    known_bare = {o.split(":", 1)[1].lower() for s in catalogue.values() for o in s.operations if ".amazonaws.com:" in o}
    out: dict[str, BaselineRule] = {}
    seen_ids: set[tuple[str, str]] = set()
    for raw in doc["rules"]:
        missing = [f for f in REQUIRED if f not in raw]
        if missing:
            raise BaselineError(f"{raw.get('key', '?')}: missing field(s) {missing}")
        r = BaselineRule(**{**raw, **{f: tuple(raw[f]) for f in
                                      ("matched_operations", "other_operations", "conditions", "sources")}})
        if r.key in out:
            raise BaselineError(f"duplicate rule key {r.key}")
        if r.vendor not in VENDORS:
            raise BaselineError(f"{r.key}: vendor must be one of {VENDORS}")
        if not r.rule_id or (r.vendor, r.rule_id) in seen_ids:
            raise BaselineError(f"{r.key}: rule_id missing or repeated for {r.vendor}")
        seen_ids.add((r.vendor, r.rule_id))
        if not (r.version or r.last_modified) and r.vendor != "guardduty":
            raise BaselineError(f"{r.key}: needs a version or a last_modified date to be pinned")
        if not r.sources:
            raise BaselineError(f"{r.key}: needs at least one source")
        if not r.matched_operations:
            raise BaselineError(f"{r.key}: matches no catalogue operation, so it is not a baseline")
        for op in r.matched_operations:
            try:
                k = _key(op)
            except ValueError:
                raise BaselineError(f"{r.key}: matched operation {op!r} is not a provider operation") from None
            if k not in known:
                raise BaselineError(f"{r.key}: matched operation {op} is not in the scenario catalogue")
        for op in r.other_operations:
            try:
                k = _key(op)
            except ValueError:  # a bare event name, e.g. 'DeleteFlowLogs'
                if op.lower() in known_bare:
                    raise BaselineError(f"{r.key}: {op} names a catalogue operation, so it belongs in "
                                        "matched_operations with its event source") from None
                continue
            if k in known:
                raise BaselineError(f"{r.key}: {op} is a catalogue operation, so it belongs in matched_operations")
        if r.excludes_iac_user_agents != any("Terraform" in c and "Pulumi" in c for c in r.conditions):
            raise BaselineError(f"{r.key}: excludes_iac_user_agents disagrees with the rule's conditions")
        out[r.key] = r
    return out


def _read() -> dict:
    return json.loads(resources.files("crosswitness").joinpath("data/baselines.json").read_text(encoding="utf-8"))


def load_baselines(catalogue: dict[str, Scenario] | None = None) -> dict[str, BaselineRule]:
    return parse(_read(), catalogue if catalogue is not None else load())


def rules_for_operation(op: str, rules: dict[str, BaselineRule]) -> list[str]:
    """Keys of the pinned rules whose query matches this operation (before conditions)."""
    k = _key(op)
    return sorted(r.key for r in rules.values() if any(_key(m) == k for m in r.matched_operations))


def coverage(rules: dict[str, BaselineRule], catalogue: dict[str, Scenario]) -> dict[str, list[str]]:
    """Scenario id -> keys of pinned rules that match at least one of its operations."""
    return {sid: sorted({k for op in s.operations for k in rules_for_operation(op, rules)})
            for sid, s in catalogue.items()}


def unmatched_operations(rules: dict[str, BaselineRule], catalogue: dict[str, Scenario]) -> list[str]:
    """Catalogue operations that no pinned rule matches."""
    ops = {o for s in catalogue.values() for o in s.operations}
    return sorted(o for o in ops if not rules_for_operation(o, rules))
