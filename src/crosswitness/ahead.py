"""VEPA v2: copy evidence before the attack, so that the worst case is known in advance.

VEPA v1 planned copies after an alert. For most operations that is too late: the provider gives no time. This module
plans the read-only copies that a defender makes all the time, and says what an attacker can still destroy.

**Floor.** What an attacker can do to a source depends on the operations it may run. The *floor* of a source is the youngest
age at which any of them, with any parameters, can make a record unreadable (:func:`floor_s`, from ``data/effects.json``; 0
where the provider states no limit, and never more than the source's own retention). RQ0 measures floors. An operation that
the table lacks can make a floor above zero wrong, never a floor of zero.

**Bound (Theorem 1).** Copies of a source start every Δ seconds. A copy takes everything readable when it starts and is
done after at most ℓ (``copy_s``, plus ``busy``·Δ if copying takes longer the more is new); a record is readable at most D
(``delay_s``) after its event, and the source itself keeps it for at least y = Δ + ℓ + D. Then every record is in the vault
by the age y. So when an attack begins, whatever its operations, order and timing:

* if y ≤ floor, no record that was readable when it began is lost; only events of the last D seconds, still in flight, can
  be, if an operation stops the source;
* otherwise only records of the last y seconds before it can be lost.

No alert is involved. An attacker can cause false alarms or none; the copies are made either way.

**Intervals (Theorem 2).** Loss is counted as rate × time, summed over the kinds of activity, each at its own worst moment.
Sources that a slow schedule keeps within their floor are copied at that pace; the rest of the budget is split by a
square-root rule, Δ ∝ sqrt(cost / rate). Against an attacker who sees the copies and can wait, no schedule with the same
budget guarantees less: the longest gap decides, so gaps should be equal and chance does not help; and copying one activity
from a mix of its sources is never better than from the best one of them. (Two activities that share a source are the
exception: there a mix can do better, and :func:`plan` does not look for it.) The square-root rule itself is classical
(refresh and checkpoint intervals).

**What copying cannot do.** Records from after the attack that no untouchable source keeps are lost until the owner repairs
the logging, and state that no read-only API returns (memory) cannot be copied. :func:`outlook` says which is which.

This module plans; it calls no cloud API.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import math
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from itertools import product
from pathlib import Path

from .vepa import is_read_only

DAY = 86400.0
LONGEST = 365 * DAY           # a source that nothing endangers is still copied once a year
MAX_COMBINATIONS = 200_000


class AheadError(ValueError):
    pass


# --- what operations can do ------------------------------------------------------------------------------------------

def load_effects() -> dict:
    return json.loads(resources.files("crosswitness").joinpath("data/effects.json").read_text(encoding="utf-8"))


def _statements(policy: Mapping) -> list[tuple[bool, tuple[str, ...], tuple[str, ...]]]:
    """(allow, actions, excluded actions) of an IAM policy document or an Azure role definition."""
    many = lambda x: tuple([x] if isinstance(x, str) else x or ())
    if "Statement" in policy:
        st = policy["Statement"]
        out = []
        for s in [st] if isinstance(st, Mapping) else st:
            allow = s["Effect"] == "Allow"
            if not allow and (s.get("Condition") or many(s.get("Resource", "*")) != ("*",)):
                continue                    # a denial that does not always hold protects nothing for certain
            out.append((allow, many(s["Action"]) if "Action" in s else ("*",), many(s.get("NotAction"))))
        return out
    perms = policy.get("permissions") or [policy]
    return [(True, many(p.get("actions")), many(p.get("notActions"))) for p in perms]


def rights(policies: Iterable[Mapping], effects: Mapping | None = None) -> frozenset[str]:
    """Operations of the effect table that identity policies may allow, on the safe side: conditions and resource limits on an
    Allow are ignored, and only an unconditional Deny on every resource counts."""
    st = [s for p in policies for s in _statements(p)]
    hit = lambda name, pats: any(fnmatch.fnmatchcase(name.lower(), p.lower()) for p in pats)
    out = set()
    for op, d in (effects or load_effects())["operations"].items():
        perm = d["permission"]
        on = [allow for allow, acts, nots in st if hit(perm, acts) and not hit(perm, nots)]
        if on and all(on):
            out.add(op)
    return frozenset(out)


def floor_s(source: str, operations: Iterable[str], effects: Mapping | None = None, keeps_s: float = math.inf) -> float:
    """The source's floor against an attacker who may run ``operations``, never above the source's own retention."""
    e = effects or load_effects()
    if source in e["untouchable"]:
        return min(keeps_s, e["untouchable"][source]["keeps_hours"] * 3600.0)
    hours = [x["floor_hours"] for op in operations for x in e["operations"][op]["effects"]
             if x["source"] == source and x["effect"] in ("removes", "hides")]
    return min([keeps_s, *(h * 3600.0 for h in hours)])


def stoppable(source: str, operations: Iterable[str], effects: Mapping | None = None) -> bool:
    """True if one of ``operations`` ends, or by repeated removal defeats, the recording of later events in ``source``."""
    e = effects or load_effects()
    return source not in e["untouchable"] and any(
        x["source"] == source and (x["effect"] == "stops" or x.get("floor_hours") == 0)
        for op in operations for x in e["operations"][op]["effects"])


def measured_floor_risk(trials: int, confidence: float = 0.95) -> float:
    """After ``trials`` independent trials in which no record disappeared before time f: with this confidence, at most
    this share of such operations acts sooner than f (the exact binomial bound for zero failures)."""
    if trials < 1:
        raise AheadError("need at least one trial")
    return 1.0 - (1.0 - confidence) ** (1.0 / trials)


# --- the plan --------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Source:
    name: str
    delay_s: float                # D: a record is readable at most this long after its event
    copy_s: float                 # ℓ: a copy of everything new takes at most copy_s + busy·Δ
    cost: float = 1.0             # copy units per copy
    min_every_s: float = 0.0      # copies cannot start more often (rate limits)
    keeps_s: float = math.inf     # the source's own retention
    busy: float = 0.0             # seconds of copying per second of new activity
    tail_s: float = 0.0           # events this recent may still be in flight, and lost, when an operation stops the source
    api: str = ""                 # the read-only call a copy uses

    def __post_init__(self) -> None:
        if self.delay_s < 0 or self.copy_s < 0 or self.cost <= 0 or self.min_every_s < 0 or self.keeps_s <= 0 or not 0 <= self.busy < 1:
            raise AheadError(f"{self.name}: delay, copy time and minimum interval must be >= 0, cost and retention > 0, busy in [0, 1)")
        if self.api and not is_read_only(self.api):
            raise AheadError(f"{self.name}: {self.api} is not a read-only API; VEPA never writes to monitored resources")

    def age_s(self, every_s: float) -> float:
        """y: the age by which every record is in the vault when a copy starts every ``every_s`` seconds."""
        return every_s * (1 + self.busy) + self.copy_s + self.delay_s

    def slowest_s(self, age: float, limit: float = LONGEST) -> float:
        """The longest interval, up to ``limit``, with y <= age (negative if there is none)."""
        return min((age - self.copy_s - self.delay_s) / (1 + self.busy), limit)

    @property
    def fastest_s(self) -> float:
        """One copy ends before the next begins."""
        return max(self.min_every_s, self.copy_s / (1 - self.busy))


@dataclass(frozen=True)
class Activity:
    """A kind of evidence and the sources that record it. ``rate``: its value per second (1: loss counted in time)."""
    name: str
    sources: tuple[str, ...]
    rate: float = 1.0

    def __post_init__(self) -> None:
        if self.rate <= 0:
            raise AheadError(f"{self.name}: rate must be positive")


@dataclass(frozen=True)
class Step:
    source: str
    every_s: float                # Δ
    floor_s: float
    age_s: float                  # y = Δ + ℓ + D: every record is in the vault by this age
    protects: tuple[str, ...]

    @property
    def lossless(self) -> bool:
        return self.age_s <= self.floor_s * (1 + 1e-12)


@dataclass(frozen=True)
class Plan:
    steps: tuple[Step, ...]
    worst_s: dict                 # activity -> evidence from before the attack that can be lost, in seconds of activity
    worst: float                  # Σ rate · worst_s
    units_per_day: float
    budget_per_day: float

    def step(self, source: str) -> Step:
        return next(s for s in self.steps if s.source == source)


def _plan(every: Mapping[str, float], keeper: Mapping[str, str], acts: Sequence[Activity], srcs: Mapping[str, Source],
          floors: Mapping[str, float], budget: float) -> Plan:
    steps = tuple(Step(s, every[s], floors[s], srcs[s].age_s(every[s]),
                       tuple(a.name for a in acts if keeper[a.name] == s)) for s in sorted(every))
    loss = {st.source: srcs[st.source].tail_s if st.lossless else st.age_s for st in steps}
    worst = {a.name: min(loss[s] for s in a.sources if s in loss) for a in acts}
    return Plan(steps, worst, sum(a.rate * worst[a.name] for a in acts),
                sum(srcs[s].cost * DAY / every[s] for s in every), budget)


def _split(items: Sequence[tuple[str, float, float, float, float]], per_day: float) -> dict[str, float] | None:
    """Intervals that minimise Σ rate·Δ with Σ cost·DAY/Δ ≤ per_day and fastest ≤ Δ ≤ slowest. The best Δ is proportional to
    sqrt(cost / rate), cut off at the two limits; the common factor is found by bisection. ``None``: the budget is too small.
    items: (name, cost, rate, fastest, slowest)."""
    if sum(c * DAY / slow for _, c, _, _, slow in items) > per_day * (1 + 1e-12):
        return None
    every = lambda k: {n: min(max(k * math.sqrt(c / w), fast), slow) for n, c, w, fast, slow in items}
    cost = lambda k: sum(c * DAY / d for (_, c, *_), d in zip(items, every(k).values()))
    lo, hi = 0.0, 1.0
    while cost(hi) > per_day * (1 + 1e-12):
        lo, hi = hi, 2 * hi
    for _ in range(80):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if mid == 0 or cost(mid) > per_day else (lo, mid)
    return every(hi)


def _check(acts: Sequence[Activity], sources: Sequence[Source], floors: Mapping[str, float], budget: float) -> dict[str, Source]:
    srcs = {s.name: s for s in sources}
    if len(srcs) != len(sources) or len({a.name for a in acts}) != len(acts):
        raise AheadError("source and activity names must be unique")
    for a in acts:
        if not a.sources or any(s not in srcs for s in a.sources):
            raise AheadError(f"{a.name}: needs at least one source, each of them listed")
    if missing := {s for a in acts for s in a.sources} - set(floors):
        raise AheadError(f"no floor for {sorted(missing)}")
    if budget <= 0:
        raise AheadError("budget must be positive")
    return srcs


def plan(acts: Sequence[Activity], sources: Sequence[Source], floors: Mapping[str, float], budget_per_day: float) -> Plan:
    """The copy plan with the smallest worst case within ``budget_per_day`` copy units; among equals, the cheapest.

    Exact: every way of keeping each activity through one of its sources is tried, and for each source whether it is
    copied within its floor (nothing lost) or, without that, by the square-root rule."""
    srcs = _check(acts, sources, floors, budget_per_day)
    if math.prod(len(a.sources) for a in acts) > MAX_COMBINATIONS:
        raise AheadError("too many combinations of activities and sources")
    slowest = {n: s.slowest_s(floors[n]) for n, s in srcs.items() if n in floors}
    latest = {n: s.slowest_s(s.keeps_s, math.inf) for n, s in srcs.items()}      # later, and records expire uncopied
    best: Plan | None = None
    seen = set()
    for choice in product(*(a.sources for a in acts)):
        keeper = {a.name: s for a, s in zip(acts, choice)}
        load = {s: sum(a.rate for a in acts if keeper[a.name] == s) for s in sorted(set(choice))}
        if tuple(load.items()) in seen:
            continue
        seen.add(tuple(load.items()))
        able = [s for s in load if slowest[s] >= srcs[s].fastest_s and slowest[s] > 0]
        for within in product((True, False), repeat=len(able)):
            every = {s: slowest[s] for s, on in zip(able, within) if on}
            left = budget_per_day - sum(srcs[s].cost * DAY / v for s, v in every.items())
            rest = [(s, srcs[s].cost, w * (1 + srcs[s].busy), srcs[s].fastest_s, latest[s]) for s, w in load.items() if s not in every]
            if left < -1e-9 or (rest and left <= 1e-9) or any(fast > late or late <= 0 for *_, fast, late in rest):
                continue
            if rest:
                split = _split(rest, left)
                if split is None:
                    continue
                every.update(split)
            p = _plan(every, keeper, acts, srcs, floors, budget_per_day)
            if best is None or p.worst < best.worst * (1 - 1e-12) or (
                    p.worst <= best.worst * (1 + 1e-12) and p.units_per_day < best.units_per_day - 1e-9):
                best = p
    if best is None:
        raise AheadError("the budget does not pay for a plan")
    return best


def equal_intervals(acts: Sequence[Activity], sources: Sequence[Source], floors: Mapping[str, float], budget_per_day: float) -> Plan:
    """The usual alternative at the same cost: every source is copied at one common interval (sooner, at no charge, where the
    source's own retention demands it)."""
    srcs = _check(acts, sources, floors, budget_per_day)
    used = sorted({s for a in acts for s in a.sources})
    common = sum(srcs[x].cost for x in used) * DAY / budget_per_day
    every = {s: max(min(common, srcs[s].slowest_s(srcs[s].keeps_s, math.inf)), srcs[s].fastest_s) for s in used}
    age = {s: srcs[s].age_s(every[s]) for s in used}
    keeper = {a.name: min(a.sources, key=lambda s: 0.0 if age[s] <= floors[s] else age[s]) for a in acts}
    return _plan(every, keeper, acts, srcs, floors, budget_per_day)


def reaction_saves(floor: float, notice_s: float, copy_s: float) -> bool:
    """Whether copying that starts at an alert, ``notice_s`` after the operation, can end before the evidence goes: the
    condition of time-based security, protection time ≥ detection time + reaction time."""
    return floor >= notice_s + copy_s


def exposed_since(now_s: float, last_start_s: float, source: Source) -> float:
    """Events after this time may still exist only in the source: what an attack at ``now_s`` could destroy."""
    return min(now_s, last_start_s - source.delay_s)


def outlook(acts: Sequence[Activity], operations: Iterable[str], effects: Mapping | None = None) -> dict[str, str]:
    """After an attack has begun: 'kept' if a source of the activity can be neither stopped nor emptied by the
    operations, else 'until repaired': events are lost from then until the owner restores the logging."""
    ops, e = list(operations), effects or load_effects()
    return {a.name: "kept" if any(not stoppable(s, ops, e) for s in a.sources) else "until repaired" for a in acts}


# --- command line ----------------------------------------------------------------------------------------------------

def load_deployment(path=None, name: str | None = None) -> dict:
    """A deployment from a file, or one of the two reference deployments in ``data/deployments.json``."""
    if path:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    d = json.loads(resources.files("crosswitness").joinpath("data/deployments.json").read_text(encoding="utf-8"))["deployments"]
    if name not in d:
        raise AheadError(f"unknown deployment {name!r}; choose one of {sorted(d)}")
    return d[name]


def read_deployment(d: Mapping, effects: Mapping | None = None) -> tuple[list[Activity], list[Source], dict[str, float], list[str]]:
    """(activities, sources, floors, operations). ``operations``: "all", a list, or taken from ``policies``;
    ``measured_floor_hours`` replaces documented floors; ``reader_repair_days`` is kept free in every floor."""
    e = effects or load_effects()
    ops = sorted(e["operations"]) if d.get("operations", "all") == "all" else list(d["operations"])
    if d.get("policies"):
        ops = sorted(rights(d["policies"], e))
    stopped = {x["source"] for op in ops for x in e["operations"][op]["effects"] if x["effect"] == "stops"}
    srcs = [Source(s["name"], s["delay_s"], s["copy_s"], s.get("cost", 1.0), s.get("min_every_s", 0.0),
                   s["keeps_days"] * DAY if s.get("keeps_days") else math.inf, s.get("busy", 0.0),
                   s["delay_s"] if s["name"] in stopped else 0.0, s.get("api", "")) for s in d["sources"]]
    acts = [Activity(a["name"], tuple(a["sources"]), a.get("rate", 1.0)) for a in d["activities"]]
    floors = {s.name: floor_s(s.name, ops, e, s.keeps_s) for s in srcs}
    for name, hours in (d.get("measured_floor_hours") or {}).items():
        floors[name] = min(hours * 3600.0, next(s.keeps_s for s in srcs if s.name == name))
    repair = d.get("reader_repair_days", 0.0) * DAY
    # An attacker may also lock the reader out. That destroys nothing: a record not yet copied still lasts until its floor.
    return acts, srcs, {n: max(0.0, f - repair) for n, f in floors.items()}, ops


def _span(s: float) -> str:
    for size, unit in ((DAY, "days"), (3600, "h"), (60, "min")):
        if s >= size * (2 if unit == "days" else 1):
            return f"{s / size:.1f} {unit}"
    return f"{s:.0f} s"


def report(d: Mapping, budget: float) -> str:
    acts, srcs, floors, ops = read_deployment(d)
    p, after, api = plan(acts, srcs, floors, budget), outlook(acts, ops), {s.name: s.api for s in srcs}
    out = [f"{len(ops)} operations the attacker may run; {p.units_per_day:.2f} of {budget:g} copy units a day", "", "Copies"]
    for s in p.steps:
        why = f"within the floor of {_span(s.floor_s)}" if s.lossless else f"every record is safe by age {_span(s.age_s)}"
        out.append(f"  {s.source}: every {_span(s.every_s)} with {api[s.source] or 'a read-only call'}, for {', '.join(s.protects)} ({why})")
    out += ["", "Worst case"]
    for a in acts:
        safe = any(s.lossless and s.source in a.sources for s in p.steps)
        before = "nothing" if p.worst_s[a.name] == 0 else f"the last {_span(p.worst_s[a.name])}" + (", still in flight" if safe else "")
        out.append(f"  {a.name}: before the attack, {before}; after it, {after[a.name]}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness.ahead", description="Copy plan and worst-case evidence loss for a deployment.")
    ap.add_argument("deployment", help="'aws', 'azure' (reference deployments) or a JSON file in the same form")
    ap.add_argument("--budget", type=float, default=8.0, help="copy units per day (default 8)")
    a = ap.parse_args(argv)
    d = load_deployment(a.deployment) if Path(a.deployment).is_file() else load_deployment(name=a.deployment)
    print(report(d, a.budget))
    return 0


if __name__ == "__main__":
    sys.exit(main())
