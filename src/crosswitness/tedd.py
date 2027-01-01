"""TEDD v1: deterministic, evidence-impact-aware detection (task 11). Since 28 Dec 2026 the **reactive baseline**.

The technique's second version replaces it with an exact comparison of logging configurations
(:mod:`crosswitness.coverage`). This one stays as the strongest way of reacting that we could build: it ranks
alerts, and :mod:`crosswitness.vepa` plans copies after them. Each control-plane event is ranked by

    score(o) = Σ_{(e, w) ∈ R(o)} value(e) · p̂_{o,κ,e} · ρ(o)

where R(o) and p̂ come from the evidence dependency graph for the current configuration κ, value(e)
is set by the investigator (all 1 by default, and results are also reported that way), and
ρ(o) ∈ (0, 1] is the product of the discounts of the look-alike signals present, never below the
rule set's floor. A signal lowers the risk; none makes an event benign on its own.

The rule set (signal ids, discounts, which operations each applies to) is versioned in
``data/tedd_rules.json``; every result names the version. The signal *checks* are pure functions over
configuration before and after the change (:func:`selectors_superset`, :func:`retention_not_reduced`,
:func:`newer_snapshot_exists`, :func:`sink_matches`,
:func:`account_policy_shortens_nothing`), so every decision can be explained in a report.
An event whose operation has no arc in the graph scores 0 and says so (``no_arc``): TEDD does not
guess beyond what was measured.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from importlib import resources

from .catalogue import Scenario, provider_of
from .graph import AtRisk, EvidenceGraph
from .schema import CloudEvent, operation_key


class TEDDError(ValueError):
    pass


@dataclass(frozen=True)
class Signal:
    id: str
    discount: float
    lookalikes: tuple[str, ...]
    operations: tuple[str, ...]      # "*" = any operation
    meaning: str

    def applies_to(self, ev: CloudEvent) -> bool:
        if "*" in self.operations:
            return True
        k = operation_key(ev.provider, ev.operation)
        return any(operation_key(provider_of(o), o) == k for o in self.operations)


@dataclass(frozen=True)
class RuleSet:
    version: str
    rho_floor: float
    signals: dict[str, Signal]


def parse_rules(doc: dict, catalogue: dict[str, Scenario] | None = None) -> RuleSet:
    try:
        version, floor = doc["version"], float(doc["rho_floor"])
        raw = doc["signals"]
    except (KeyError, TypeError, ValueError) as e:
        raise TEDDError(f"malformed rule set: {e}") from None
    if not version or not 0 < floor <= 1:
        raise TEDDError("rule set needs a version and a rho_floor in (0, 1]")
    sigs: dict[str, Signal] = {}
    known = None
    if catalogue is not None:
        known = {operation_key(provider_of(o), o) for s in catalogue.values() for o in s.operations}
    for r in raw:
        s = Signal(r["id"], float(r["discount"]), tuple(r["lookalikes"]), tuple(r["operations"]), r["meaning"])
        if s.id in sigs:
            raise TEDDError(f"duplicate signal {s.id}")
        if not 0 < s.discount < 1:
            raise TEDDError(f"{s.id}: discount must be in (0, 1): a signal lowers risk, never clears it")
        if not s.lookalikes or not s.operations:
            raise TEDDError(f"{s.id}: needs look-alikes and operations")
        if catalogue is not None:
            for lk in s.lookalikes:
                if lk not in catalogue or catalogue[lk].kind != "benign":
                    raise TEDDError(f"{s.id}: {lk} is not a benign look-alike in the catalogue")
                if catalogue[lk].held_out:
                    raise TEDDError(f"{s.id}: {lk} is a held-out benign run; no signal may be derived from it (task 72)")
            for o in s.operations:
                if o != "*" and operation_key(provider_of(o), o) not in known:
                    raise TEDDError(f"{s.id}: {o} is not a catalogue operation")
        sigs[s.id] = s
    return RuleSet(version, floor, sigs)


def load_rules(catalogue: dict[str, Scenario] | None = None) -> RuleSet:
    doc = json.loads(resources.files("crosswitness").joinpath("data/tedd_rules.json").read_text(encoding="utf-8"))
    return parse_rules(doc, catalogue)


# --- signal checks ---------------------------------------------------------------------------------

def _arn_covers(new: str, old: str) -> bool:
    """A selector value covers another if equal, if it names a whole service ("arn:aws:s3", "arn:aws:lambda"),
    or, for S3 only, if it is a prefix (bucket and key prefixes). A function or table name is not a prefix:
    ".../function:pay" does not record ".../function:payments"."""
    if new == old:
        return True
    parts = new.split(":")
    if len(parts) == 3:
        return old.startswith(new + ":")
    return parts[2:3] == ["s3"] and old.startswith(new)


def _basic_covers(old: dict, new: dict) -> bool:
    rw = {"All": {"ReadOnly", "WriteOnly"}, "ReadOnly": {"ReadOnly"}, "WriteOnly": {"WriteOnly"}}
    if not rw[old.get("ReadWriteType", "All")] <= rw[new.get("ReadWriteType", "All")]:
        return False
    if old.get("IncludeManagementEvents", True) and not new.get("IncludeManagementEvents", True):
        return False
    if set(new.get("ExcludeManagementEventSources", [])) - set(old.get("ExcludeManagementEventSources", [])):
        return False
    for dr in old.get("DataResources", []):
        values = set(dr.get("Values", []))
        cover = set()
        for ndr in new.get("DataResources", []):
            if ndr.get("Type") == dr.get("Type"):
                cover |= set(ndr.get("Values", []))
        for v in values:
            if not any(_arn_covers(c, v) for c in cover):
                return False
    return True


def selectors_superset(old: dict, new: dict) -> bool:
    """True if the new selector configuration records everything the old one did.

    ``old``/``new`` are GetEventSelectors-shaped: {"EventSelectors": [...]} or {"AdvancedEventSelectors": [...]}.
    Basic selectors: every old selector must be covered by one new selector. Advanced selectors: checked
    conservatively, as "every old advanced selector appears unchanged in the new set" (a superset that is
    written differently is reported False, which raises risk; it never hides a narrowing).
    Switching between basic and advanced selectors is reported False.
    """
    if "AdvancedEventSelectors" in old or "AdvancedEventSelectors" in new:
        if "AdvancedEventSelectors" not in old or "AdvancedEventSelectors" not in new:
            return False
        norm = lambda s: json.dumps(s, sort_keys=True)
        return {norm(s) for s in old["AdvancedEventSelectors"]} <= {norm(s) for s in new["AdvancedEventSelectors"]}
    olds, news = old.get("EventSelectors", []), new.get("EventSelectors", [])
    return all(any(_basic_covers(o, n) for n in news) for o in olds)


def retention_not_reduced(old_days: int | None, new_days: int | None, org_minimum_days: int | None = None) -> bool:
    """None means 'never expire'. True if the new retention keeps at least the old or the organisation's minimum."""
    if new_days is None:
        return True
    if old_days is None:
        return org_minimum_days is not None and new_days >= org_minimum_days
    return new_days >= old_days or (org_minimum_days is not None and new_days >= org_minimum_days)


def account_policy_shortens_nothing(policy_type: str, dry_run: dict | None) -> bool:
    """CloudWatch Logs account-level policy (V7 / B12): True if the policy type is not RETENTION_POLICY, or a dry
    run of the same request (PutAccountPolicy or DeleteAccountPolicy with dryRun=true, botocore 1.44.23
    ``DryRunResult``) reports no log group whose effective retention would become shorter and none it failed
    to analyse. A missing dry run gives False: without it the check cannot say nothing is shortened."""
    if policy_type != "RETENTION_POLICY":
        return True
    if not dry_run:
        return False
    return dry_run.get("decreasedRetentionLogGroupCount", 1) == 0 and dry_run.get("failedAnalysisCount", 0) == 0


def newer_snapshot_exists(deleted: dict, snapshots: list[dict]) -> bool:
    """deleted/snapshots: {"id", "volume", "created": datetime, "state"}; a completed newer snapshot of the same volume."""
    return any(s["volume"] == deleted["volume"] and s["id"] != deleted["id"] and s["created"] > deleted["created"]
               and s.get("state", "completed") == "completed" for s in snapshots)


@dataclass(frozen=True)
class Sink:
    id: str
    coverage: frozenset           # event categories or log categories delivered
    retention_days: int | None    # None = never expires
    readers: frozenset            # principals that can read it
    created: datetime


def sink_matches(removed: Sink, replacement: Sink, removed_at: datetime,
                 last_event_old: datetime | None, first_event_new: datetime | None,
                 max_gap: timedelta = timedelta(minutes=15)) -> bool:
    """The replacement existed before the removal, covers as much, keeps as long, is readable by the
    same principals, and delivered events without a gap (its first event no later than max_gap after
    the last event the removed sink delivered)."""
    if replacement.created >= removed_at:
        return False
    if not removed.coverage <= replacement.coverage or not removed.readers <= replacement.readers:
        return False
    if not retention_not_reduced(removed.retention_days, replacement.retention_days):
        return False
    if last_event_old is None or first_event_new is None:
        return False
    return first_event_new <= last_event_old + max_gap


# --- scoring ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Detection:
    event: CloudEvent
    score: float
    rho: float
    raw_risk: float                 # Σ value · p̂ before the discount
    at_risk: tuple[AtRisk, ...]
    signals: tuple[str, ...]        # signals present and applicable
    ignored_signals: tuple[str, ...]  # signals reported but not applicable to this operation
    rule_version: str
    config: str
    synthetic: bool
    no_arc: bool
    explanation: str = field(default="")


class TEDD:
    def __init__(self, graph: EvidenceGraph, rules: RuleSet | None = None, values: dict | None = None,
                 default_value: float = 1.0):
        self.graph = graph
        self.rules = rules or load_rules()
        self.values = dict(values or {})
        self.default_value = default_value
        if default_value < 0 or any(v < 0 for v in self.values.values()):
            raise TEDDError("evidence values must be non-negative")

    def value(self, source: str) -> float:
        return self.values.get(source, self.default_value)

    def score(self, ev: CloudEvent, config: str, signals=()) -> Detection:
        unknown = set(signals) - set(self.rules.signals)
        if unknown:
            raise TEDDError(f"unknown signal(s) {sorted(unknown)}")
        if ev.outcome == "failure":
            # A failed call changed nothing; it is reported, not scored.
            return Detection(ev, 0.0, 1.0, 0.0, (), (), tuple(sorted(signals)), self.rules.version, config,
                             self.graph.synthetic, False, "call failed: no configuration changed")
        applicable = sorted(s for s in set(signals) if self.rules.signals[s].applies_to(ev))
        ignored = sorted(set(signals) - set(applicable))
        rho = 1.0
        for s in applicable:
            rho *= self.rules.signals[s].discount
        rho = max(rho, self.rules.rho_floor)
        risk = tuple(self.graph.at_risk(ev.operation, config, ev.timestamp))
        raw = sum(self.value(r.source) * r.p_loss for r in risk)
        measured = bool(self.graph.arcs_for(ev.operation, config))
        parts = [f"{r.source}: value {self.value(r.source):g} × p̂ {r.p_loss:.2f} (deadline {r.deadline.isoformat()})"
                 for r in risk]
        expl = ("; ".join(parts) or ("measured: no source lost evidence" if measured else
                                      "no measured arc for this operation and configuration")) + \
               f"; ρ = {rho:.3f} from {applicable or 'no signals'}"
        if self.graph.synthetic:
            expl = "SYNTHETIC graph – " + expl
        return Detection(ev, raw * rho, rho, raw, risk, tuple(applicable), tuple(ignored), self.rules.version,
                         config, self.graph.synthetic, not measured, expl)

    def rank(self, items) -> list[Detection]:
        """items: iterable of (event, config, signals); highest score first, ties by time."""
        dets = [self.score(ev, cfg, sig) for ev, cfg, sig in items]
        return sorted(dets, key=lambda d: (-d.score, d.event.timestamp))

    def alerts(self, items, threshold: float) -> list[Detection]:
        if threshold <= 0:
            raise TEDDError("threshold must be > 0, or every event with no measured risk would alert")
        return [d for d in self.rank(items) if d.score >= threshold]
