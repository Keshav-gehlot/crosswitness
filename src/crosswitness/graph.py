"""Evidence dependency graph: data model and loader (task 10).

As defined in the paper: G = (V_O ∪ V_E, A). A *loss arc* (o, κ, e, w, p̂, I) says that under
configuration κ, operation o leaves evidence in source e unrecovered by the tested methods after the
observed window w, in a fraction p̂ of trials, with confidence interval I. A *witness arc* (e, e') says
that e' records the same activity as e. Arcs carry their measurement date.

The graph is built only from RQ0 trial records (:func:`from_trials`) or loaded from a file written from
them (:func:`load` / :func:`dump`). Until the campaign runs, the only graphs that exist are synthetic:
``provenance`` is then "synthetic" and every query result says so, so no synthetic arc can be passed
off as measured.

Decision (11 Dec 2026): an arc's window w is the *shortest* recovery window observed over the trials in
which the evidence was lost (the most conservative deadline for preservation); the median is kept too.
A trial where the evidence was lost and no tested method ever recovered it has window 0.
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from statistics import median

from .catalogue import Scenario, provider_of
from .schema import operation_key
from .stats import turnbull, wilson

PROVENANCES = ("measured", "synthetic")


class GraphError(ValueError):
    pass


@dataclass(frozen=True)
class LossArc:
    operation: str            # catalogue operation, e.g. "cloudtrail.amazonaws.com:PutEventSelectors"
    config: str               # κ, e.g. "default-trail" or "trail+s3-data-events"
    source: str               # evidence source e, e.g. "aws:cloudtrail:trail"
    window_s: float           # w: shortest observed recovery window over lost trials (seconds)
    p_loss: float             # p̂: fraction of trials in which the evidence was lost
    ci: tuple[float, float]   # I: 95% Wilson interval for p̂
    trials: int
    measured_on: str          # ISO date of the measurement
    window_median_s: float | None = None
    turnbull_intervals: tuple[tuple[float, float | None, float], ...] = ()  # (q, p|None=inf, mass)
    censored_trials: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.p_loss <= 1:
            raise GraphError(f"p_loss must be in [0, 1] ({self.operation} -> {self.source})")
        lo, hi = self.ci
        if not 0 <= lo <= self.p_loss <= hi <= 1:
            raise GraphError(f"ci must contain p_loss ({self.operation} -> {self.source})")
        if self.window_s < 0 or self.trials <= 0:
            raise GraphError("window_s must be >= 0 and trials > 0")
        if not self.config or not self.source:
            raise GraphError("config and source are required")
        date.fromisoformat(self.measured_on)


@dataclass(frozen=True)
class WitnessArc:
    source: str
    witness: str              # e' records the same activity as source e
    measured_on: str

    def __post_init__(self) -> None:
        if self.source == self.witness:
            raise GraphError("a source cannot witness itself")
        date.fromisoformat(self.measured_on)


@dataclass(frozen=True)
class AtRisk:
    source: str
    deadline: datetime        # t + w
    p_loss: float
    ci: tuple[float, float]
    witnesses: tuple[str, ...]
    synthetic: bool


@dataclass
class EvidenceGraph:
    provenance: str
    loss_arcs: list[LossArc] = field(default_factory=list)
    witness_arcs: list[WitnessArc] = field(default_factory=list)
    note: str = ""

    def __post_init__(self) -> None:
        if self.provenance not in PROVENANCES:
            raise GraphError(f"provenance must be one of {PROVENANCES}")
        seen = set()
        for a in self.loss_arcs:
            k = (operation_key(provider_of(a.operation), a.operation), a.config, a.source)
            if k in seen:
                raise GraphError(f"duplicate loss arc {k}")
            seen.add(k)
        if self.provenance == "synthetic" and "SYNTHETIC" not in self.note:
            raise GraphError("a synthetic graph's note must contain the word SYNTHETIC")

    @property
    def synthetic(self) -> bool:
        return self.provenance == "synthetic"

    @property
    def sources(self) -> set[str]:
        return {a.source for a in self.loss_arcs} | {w.source for w in self.witness_arcs} | \
               {w.witness for w in self.witness_arcs}

    def check_against(self, catalogue: dict[str, Scenario]) -> None:
        """Every arc's operation must be a catalogue operation."""
        known = {operation_key(provider_of(o), o) for s in catalogue.values() for o in s.operations}
        for a in self.loss_arcs:
            if operation_key(provider_of(a.operation), a.operation) not in known:
                raise GraphError(f"{a.operation} is not a catalogue operation")

    def witnesses(self, source: str) -> tuple[str, ...]:
        """Sources shown to hold everything ``source`` holds. An arc is one-way: the controls show that the witness
        recorded every marker of the source, not the reverse; when both hold, the graph has both arcs."""
        return tuple(sorted({w.witness for w in self.witness_arcs if w.source == source}))

    def arcs_for(self, operation: str, config: str) -> list[LossArc]:
        key = operation_key(provider_of(operation), operation)
        return [a for a in self.loss_arcs
                if a.config == config and operation_key(provider_of(a.operation), a.operation) == key]

    def at_risk(self, operation: str, config: str, t: datetime) -> list[AtRisk]:
        """R(o) = {(e, t + w)} for an operation observed at t, with the surviving witnesses of each e.

        A witness that the same operation also puts at risk under κ is not offered as a survivor.
        """
        if t.tzinfo is None:
            raise GraphError("t must be timezone-aware")
        arcs = [a for a in self.arcs_for(operation, config) if a.p_loss > 0]
        hit = {a.source for a in arcs}
        return sorted(
            (AtRisk(a.source, t + timedelta(seconds=a.window_s), a.p_loss, a.ci,
                    tuple(w for w in self.witnesses(a.source) if w not in hit), self.synthetic)
             for a in arcs), key=lambda r: (r.deadline, r.source))


@dataclass(frozen=True)
class Trial:
    """One RQ0 trial outcome for one (operation, configuration, source)."""
    operation: str
    config: str
    source: str
    lost: bool                     # marker ended deleted / not collected / not recovered
    recovery_window_s: float | None = None   # lost trials: last offset a tested method still recovered it
    measured_on: str = ""
    window_low_s: float | None = None        # interval-censored (L, R] lower bound (last offset recovered)
    window_high_s: float | None = None       # upper bound (first offset lost; None means +inf / censored)


def from_trials(trials, *, provenance: str, witness_arcs=(), note: str = "") -> EvidenceGraph:
    """Aggregate RQ0 trials into loss arcs (p̂ with a 95% Wilson interval, Turnbull interval window)."""
    groups: dict[tuple, list[Trial]] = {}
    for t in trials:
        k = (operation_key(provider_of(t.operation), t.operation), t.config, t.source)
        groups.setdefault(k, []).append(t)
    arcs = []
    for (_, config, source), ts in sorted(groups.items()):
        lost = [t for t in ts if t.lost]
        # last retrieved before t0 and gone at the first pass after it: no time was left, not a negative time
        windows = [max(0.0, t.recovery_window_s or 0.0) for t in lost]
        censored = sum(1 for t in ts if t.window_low_s is not None and t.window_high_s is None)
        ivs = [(float(t.window_low_s), math.inf if t.window_high_s is None else float(t.window_high_s))
               for t in ts if t.window_low_s is not None and (t.window_high_s is None or t.window_high_s > t.window_low_s)]
        tb: tuple[tuple[float, float | None, float], ...] = ()
        if ivs:
            est = turnbull(ivs)
            # an interval that starts before t0 belongs to evidence gone at the first pass: a window of zero, never a negative one
            tb = tuple((max(0.0, q), None if math.isinf(p) else max(0.0, p), round(w, 9)) for q, p, w in est if w > 1e-12)
        immediate_zero = any(t.window_low_s is None or (t.window_high_s is not None and t.window_high_s <= 0)
                             for t in lost)
        if lost and not immediate_zero and tb:
            # EXPERIMENT_PLAN.md: VEPA's deadline w is the lower end of the lowest positive-mass interval
            win_s = max(0.0, min(q for q, _, _ in tb))
        else:
            win_s = min(windows) if windows else 0.0
        arcs.append(LossArc(
            operation=ts[0].operation, config=config, source=source,
            window_s=win_s,
            p_loss=len(lost) / len(ts), ci=wilson(len(lost), len(ts)), trials=len(ts),
            measured_on=max(t.measured_on for t in ts),
            window_median_s=median(windows) if windows else None,
            turnbull_intervals=tb, censored_trials=censored))
    return EvidenceGraph(provenance=provenance, loss_arcs=arcs, witness_arcs=list(witness_arcs), note=note)


def dump(g: EvidenceGraph) -> dict:
    return {"provenance": g.provenance, "note": g.note,
            "loss_arcs": [dict(asdict(a), ci=list(a.ci),
                               turnbull_intervals=[list(x) for x in a.turnbull_intervals])
                          for a in g.loss_arcs],
            "witness_arcs": [asdict(w) for w in g.witness_arcs]}


def parse(doc: dict) -> EvidenceGraph:
    try:
        return EvidenceGraph(
            provenance=doc["provenance"], note=doc.get("note", ""),
            loss_arcs=[LossArc(**{**a, "ci": tuple(a["ci"]),
                                  "turnbull_intervals": tuple(tuple(x) for x in a.get("turnbull_intervals", ()))})
                       for a in doc.get("loss_arcs", [])],
            witness_arcs=[WitnessArc(**w) for w in doc.get("witness_arcs", [])])
    except (KeyError, TypeError) as e:
        raise GraphError(f"malformed graph document: {e}") from None


def load(path) -> EvidenceGraph:
    with open(path, encoding="utf-8") as f:
        return parse(json.load(f))
