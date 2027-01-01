"""VEPA v1: budgeted, read-only evidence preservation (task 12). Simulation only. Since 28 Dec 2026 the **reactive baseline**.

The technique's second version copies ahead of the attack (:mod:`crosswitness.ahead`, run by :mod:`crosswitness.copier`).
This one starts at an alert, which for most operations is too late. It stays for the comparison, and its read-only allow-list
serves both.

When TEDD flags an operation, VEPA chooses read-only copies of the at-risk evidence into a separate
vault. Each copy has a value, a cost (API calls, bytes and egress folded into one budget unit by the
caller's weights), a duration and a deadline t + w. VEPA picks copies to maximise preserved value
under a budget B, with one copy worker running them one after another, so a chosen set is feasible
only if, run in earliest-deadline-first order, every copy finishes by its deadline (EDF is optimal for
meeting deadlines on one worker, so this test is exact).

This is a deadline-constrained knapsack. Three planners, as the paper describes:
* :func:`greedy` – VEPA's heuristic: value density first, earliest deadline breaking ties; a copy is
  added if the budget and the deadlines still hold. Not optimal in general.
* :func:`edf` – the comparison: earliest deadline first, add while feasible.
* :func:`exact` – exhaustive search with pruning, for instances small enough (≤ 20 copies), so the
  greedy plan's optimality gap can be reported.
* :func:`dp` – an exact dynamic program for instances of any size: copies taken in EDF order, as in
  Lawler & Moore's (1969) recursion for the weighted number of tardy jobs on one machine, with the
  budget as a second resource; each label is (time used, cost used, value) and labels dominated in all
  three are dropped. Exact; pseudo-polynomial when durations and costs are integers (the number of
  non-dominated labels is then bounded by total duration × budget), and capped by ``max_labels``.

:func:`deadline_binds` says whether the deadlines lower the optimum on an instance: the same DP with
every deadline removed, compared with the deadline-constrained optimum (the RQ2 measure of whether
VEPA's scheduling matters at all, from the 13 Dec 2026 adversarial review).

Safety: this module never calls a cloud API. Every copy names the API it would use, and
:func:`check_read_only` rejects any API outside the read-only allowlist for the monitored account.
:func:`simulate` records each simulated copy in the custody log.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from .custody import CustodyLog, sha256_bytes

# APIs VEPA may call against the monitored account: reads only.
READ_ONLY_PREFIXES = ("Get", "List", "Describe", "Lookup", "Search", "Query", "Head", "Select", "Read")
READ_ONLY_EXACT = frozenset({
    "cloudtrail:LookupEvents", "cloudtrail:StartQuery", "cloudtrail:GetQueryResults",  # Lake queries read only
    "logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults",
    "s3:GetObject", "ebs:ListSnapshotBlocks", "ebs:GetSnapshotBlock",
    "Microsoft.Insights/eventtypes/values/read", "Microsoft.OperationalInsights/workspaces/query/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
    "Microsoft.Compute/snapshots/beginGetAccess/action",   # read-only SAS for a snapshot
    "Microsoft.Compute/disks/beginGetAccess/action",
})


class VEPAError(ValueError):
    pass


def is_read_only(api: str) -> bool:
    if api in READ_ONLY_EXACT:
        return True
    if api.startswith("Microsoft."):
        return api.endswith("/read")
    verb = api.split(":", 1)[-1]
    return verb.startswith(READ_ONLY_PREFIXES)


def check_read_only(copies) -> None:
    for c in copies:
        if not is_read_only(c.api):
            raise VEPAError(f"{c.id}: {c.api} is not a read-only API; VEPA never writes to monitored resources")


@dataclass(frozen=True)
class Copy:
    id: str
    source: str
    api: str                 # e.g. "s3:GetObject"
    value: float
    cost: float              # budget units
    duration_s: float
    deadline: datetime
    markers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.value < 0 or self.cost < 0 or self.duration_s < 0:
            raise VEPAError(f"{self.id}: value, cost and duration must be non-negative")
        if self.deadline.tzinfo is None:
            raise VEPAError(f"{self.id}: deadline must be timezone-aware")


@dataclass(frozen=True)
class Plan:
    method: str
    copies: tuple[Copy, ...]       # in execution order (EDF)
    value: float
    cost: float
    budget: float

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(c.id for c in self.copies)


def _edf(chosen) -> list[Copy]:
    return sorted(chosen, key=lambda c: (c.deadline, c.id))


def feasible(chosen, start: datetime, budget: float) -> bool:
    if sum(c.cost for c in chosen) > budget + 1e-9:
        return False
    t = start
    for c in _edf(chosen):
        t = t + timedelta(seconds=c.duration_s)
        if t > c.deadline:
            return False
    return True


def _plan(method, chosen, budget) -> Plan:
    order = _edf(chosen)
    return Plan(method, tuple(order), sum(c.value for c in order), sum(c.cost for c in order), budget)


def _validate(copies, start, budget):
    if budget < 0:
        raise VEPAError("budget must be non-negative")
    if start.tzinfo is None:
        raise VEPAError("start must be timezone-aware")
    ids = [c.id for c in copies]
    if len(ids) != len(set(ids)):
        raise VEPAError("copy ids must be unique")
    check_read_only(copies)


def greedy(copies, start: datetime, budget: float) -> Plan:
    _validate(copies, start, budget)
    density = lambda c: c.value / c.cost if c.cost > 0 else float("inf")
    chosen: list[Copy] = []
    for c in sorted(copies, key=lambda c: (-density(c), c.deadline, c.id)):
        if c.value > 0 and feasible(chosen + [c], start, budget):
            chosen.append(c)
    return _plan("greedy (value density, EDF tie-break)", chosen, budget)


def edf(copies, start: datetime, budget: float) -> Plan:
    _validate(copies, start, budget)
    chosen: list[Copy] = []
    for c in sorted(copies, key=lambda c: (c.deadline, c.id)):
        if c.value > 0 and feasible(chosen + [c], start, budget):
            chosen.append(c)
    return _plan("earliest deadline first", chosen, budget)


MAX_EXACT = 20


def exact(copies, start: datetime, budget: float) -> Plan:
    """Optimal plan by exhaustive search (subsets of every size, largest value kept)."""
    _validate(copies, start, budget)
    cs = [c for c in copies if c.value > 0]
    if len(cs) > MAX_EXACT:
        raise VEPAError(f"exact search is limited to {MAX_EXACT} copies; got {len(cs)}")
    cs.sort(key=lambda c: -c.value)
    best: list[Copy] = []
    best_v = 0.0
    suffix = [0.0] * (len(cs) + 1)
    for i in range(len(cs) - 1, -1, -1):
        suffix[i] = suffix[i + 1] + cs[i].value

    def go(i: int, chosen: list[Copy], v: float, cost: float) -> None:
        nonlocal best, best_v
        if v > best_v:
            best, best_v = list(chosen), v
        if i == len(cs) or v + suffix[i] <= best_v:
            return
        c = cs[i]
        if cost + c.cost <= budget + 1e-9 and feasible(chosen + [c], start, budget):
            chosen.append(c)
            go(i + 1, chosen, v + c.value, cost + c.cost)
            chosen.pop()
        go(i + 1, chosen, v, cost)

    go(0, [], 0.0, 0.0)
    return _plan("exact (exhaustive search)", best, budget)


def dp(copies, start: datetime, budget: float, *, max_labels: int = 200_000, ignore_deadlines: bool = False) -> Plan:
    """Optimal plan by a label-setting dynamic program in EDF order (see the module docstring)."""
    _validate(copies, start, budget)
    cs = _edf(c for c in copies if c.value > 0)
    eps = 1e-9
    # label: (elapsed seconds, cost, value, chosen ids as a tuple)
    labels: list[tuple[float, float, float, tuple]] = [(0.0, 0.0, 0.0, ())]
    for c in cs:
        limit = float("inf") if ignore_deadlines else (c.deadline - start).total_seconds()
        new = []
        for t, k, v, ids in labels:
            t2, k2 = t + c.duration_s, k + c.cost
            if k2 <= budget + eps and t2 <= limit + eps:
                new.append((t2, k2, v + c.value, ids + (c.id,)))
        labels = _pareto(labels + new)
        if len(labels) > max_labels:
            raise VEPAError(f"dp: more than {max_labels} non-dominated labels; raise max_labels or round costs")
    best = max(labels, key=lambda l: (l[2], -l[1], -l[0]))
    by_id = {c.id: c for c in cs}
    chosen = [by_id[i] for i in best[3]]
    name = "exact (dynamic program, deadlines ignored)" if ignore_deadlines else "exact (dynamic program)"
    return _plan(name, chosen, budget)


def _pareto(labels):
    """Drop labels that another label beats or equals in time, cost and value (keeps one of each tie)."""
    labels = sorted(labels, key=lambda l: (l[0], l[1], -l[2]))
    kept: list = []
    for l in labels:
        if any(o[0] <= l[0] + 1e-9 and o[1] <= l[1] + 1e-9 and o[2] >= l[2] - 1e-9 for o in kept):
            continue
        kept.append(l)
    return kept


def deadline_binds(copies, start: datetime, budget: float, **kw) -> bool:
    """True when the deadline-free optimum preserves more value than the deadline-constrained one."""
    return dp(copies, start, budget, ignore_deadlines=True, **kw).value > dp(copies, start, budget, **kw).value + 1e-9


def optimality_gap(plan: Plan, optimum: Plan) -> float:
    """(OPT - value) / OPT; 0 when OPT is 0."""
    return 0.0 if optimum.value == 0 else (optimum.value - plan.value) / optimum.value


def simulate(plan: Plan, start: datetime, custody: CustodyLog, actor: str, vault: str,
             content=lambda c: c.id.encode()) -> dict:
    """Simulate running ``plan``: no cloud call is made. Each copy is timed, hashed (over ``content``,
    synthetic bytes by default) and recorded in the custody log. Returns copy id -> finish time."""
    check_read_only(plan.copies)
    t, done = start, {}
    for c in plan.copies:
        t = t + timedelta(seconds=c.duration_s)
        if t > c.deadline:
            raise VEPAError(f"{c.id} would finish after its deadline; the plan is infeasible")
        custody.append(actor=actor, action=f"simulated-copy:{c.api}", source=c.source,
                       source_sha256=sha256_bytes(content(c)), time=t,
                       details={"copy": c.id, "vault": vault, "markers": list(c.markers),
                                "deadline": c.deadline.isoformat(), "simulated": True})
        done[c.id] = t
    return done


def copies_from_risk(at_risk, markers: dict, start: datetime, value_of=lambda source: 1.0,
                     api_of=lambda source: "s3:GetObject", cost_of=lambda source: 1.0,
                     duration_of=lambda source: 30.0) -> list[Copy]:
    """One copy per at-risk source that has markers: value = value(e) · p̂ · number of markers."""
    out = []
    for r in at_risk:
        ms = tuple(markers.get(r.source, ()))
        if not ms:
            continue
        out.append(Copy(id=f"copy:{r.source}:{start.isoformat()}", source=r.source, api=api_of(r.source),
                        value=value_of(r.source) * r.p_loss * len(ms), cost=cost_of(r.source),
                        duration_s=duration_of(r.source), deadline=max(r.deadline, start), markers=ms))
    return out
