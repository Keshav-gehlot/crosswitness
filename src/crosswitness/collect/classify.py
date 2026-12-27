"""Classify observations into PROTOCOL P4 evidence states (pure functions, no cloud access).

Input for one trial: the markers that were written (``MarkerRecord``), t0 from the provider's record,
and observations ``{"offset_s", "source", "found": [...], "inaccessible": bool}``, one per source and
timing point. Control runs of the same scenario, arm and configuration are passed in the same form.

Final state of marker m in evidence source s at the horizon (the last observed offset):

* surviving      – s retrieves m at the horizon (``delayed`` is set if s missed it at an earlier offset
                   taken after the marker was written);
* deleted        – s retrieved m earlier but not at the horizon; a listed recovery method for s may
                   still retrieve it (then the window is censored at the horizon);
* not recovered  – deleted from s, s has listed recovery methods, and none retrieves m at the horizon;
* inaccessible   – s shows content exists but the reader cannot read it at the horizon;
* not generated  – no source, original or recovery, ever retrieved m, and either the controls do not show that s
                   would have, or an independent source that recorded every control marker of its kind lacks m too:
                   the provider made no record of it;
* not collected  – s never had m, although s recorded every control marker of its kind (P5, after Dhooghe et al.: an
                   absence counts only if the controls record it). Another source has m, or none that is independent
                   of s records its kind: blob writes reach one table (S3 arm B), data events one trail (S1 arm D);
* unobserved     – s (or, for "not recovered", one of its recovery methods) was not read at the horizon, or
                   that reading failed, and m was not seen in it. Nothing can be said: not a P4 state, not a
                   loss, excluded from loss estimates and reported. Read the timing point again.
* in flight      – a timed marker written less than SETTLE_S before the classifying pass: its absence, or its
                   presence, says nothing yet. Not a P4 state; excluded and reported.
* missed         – s never showed m, but the first pass that had to show it came more than GAP_S after it was
                   written (late passes are hours or days apart): m may have been there and been removed in
                   between. Neither "never collected" nor a window can be claimed; excluded and reported.
* uncontrolled   – s never had m but the controls do not show that s would have, or s lost m and a control run
                   lost a comparable marker without the operation, or m was already absent before t0: the
                   absence is not attributable to the operation. Not a P4 state; excluded from loss estimates and
                   reported separately so that it is never read as either loss or survival.

``lost`` follows P10: deleted, not collected or not recovered. The observed recovery window
(seconds after t0) is the last offset at which s or a listed recovery method for s retrieved m; it is
``None`` for markers never retrievable (no read-only copy could have obtained them).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import asdict, dataclass
from datetime import datetime

CONTEXT_PROBES = frozenset({"aws_kms_key"})   # mirrors probes.CONTEXT_PROBES (kept import-free here)

LOST_STATES = ("deleted", "not collected", "not recovered")
STATES = ("surviving", "deleted", "not recovered", "inaccessible", "not generated", "not collected", "uncontrolled",
          "unobserved", "in flight", "missed")
NOT_P4 = ("uncontrolled", "unobserved", "in flight", "missed")   # say nothing about the operation; never exported as outcomes

SETTLE_S = 1200.0    # a record may take this long to arrive (EXPERIMENT_PLAN.md, 26 Dec 2026: 3-20 min documented for Azure)
GAP_S = 7200.0       # longest wait for a first look at a marker for which "never there" can still be told from "removed since"
WINDOW_S = 900.0     # "the same time window" of P5: control markers written this close to t0 + the marker's own time


@dataclass(frozen=True)
class MarkerState:
    marker: str
    source: str
    state: str
    lost: bool
    window_s: float | None
    censored: bool
    delayed: bool
    written_s: float           # marker write time, seconds after t0
    window_low_s: float | None = None    # interval-censored (L, R] lower bound (last offset recovered)
    window_high_s: float | None = None   # upper bound (first offset lost; None means +inf / censored)
    kind: str = ""                       # the marker's kind

    def as_dict(self) -> dict:
        return asdict(self)


def _index(observations):
    """(source, offset_s) -> observation; offsets sorted per source."""
    by = {}
    for o in observations:
        k = (o["source"], float(o["offset_s"]))
        if k in by and o.get("failed") and not by[k].get("failed"):
            continue                       # a failed repeat never replaces a good reading; a good repeat does
        by[k] = o
    offsets = sorted({float(o["offset_s"]) for o in observations})
    return by, offsets


class _Controls:
    """What the control runs show, looked up by marker kind and time (P5).

    A marker is compared with the control markers of the same kind written within WINDOW_S of its own time relative to
    t0 ("the same time window"), leaving out those still in flight at the classifying pass. Without the window one
    late record anywhere in one control run would make every absence of the scenario unattributable, and no loss could
    ever be measured (found 26 Dec 2026). Kinds are kept apart because a source that never holds data-event or blob
    markers can still be a full record of management markers. Resource markers, and controls given without marker
    times, have no common schedule and are compared as a whole.
    """

    def __init__(self, controls, evidence_sources, at_s: float):
        self.runs = []
        for ctl in controls:
            kinds, times, held, end = ctl.get("kinds") or {}, ctl.get("written") or {}, {}, {}
            for o in ctl["observations"]:
                if o["source"] in evidence_sources and float(o["offset_s"]) <= at_s:
                    held.setdefault(o["source"], set()).update(o["found"])
                    if float(o["offset_s"]) == at_s and not o.get("failed"):
                        end.setdefault(o["source"], set()).update(o["found"])
            rows = sorted((times.get(m), m) for m in set().union(*held.values()) if times.get(m) is not None
                          and (kinds.get(m) == "resource" or times[m] <= at_s - SETTLE_S))
            rows += [(None, m) for m in set().union(*held.values()) if times.get(m) is None]
            self.runs.append((kinds, rows, held, end, {}))

    def _near(self, run, kind, written_s):
        """(ids of the comparable control markers) – all of the kind, or those of the marker's time window."""
        kinds, rows, _, _, cache = run
        if kind not in cache:
            mine = [(t, m) for t, m in rows if kind is None or kinds.get(m, kind) == kind]
            timed = kind != "resource" and all(t is not None for t, _ in mine)
            cache[kind] = ([t for t, _ in mine] if timed else None, [m for _, m in mine])
        ts, ids = cache[kind]
        if ts is None or written_s is None:
            return ids
        return ids[bisect_left(ts, written_s - WINDOW_S):bisect_right(ts, written_s + WINDOW_S)]

    def record(self, source: str, kind: str | None, written_s: float | None) -> bool:
        """In every control run, ``source`` recorded every comparable marker that any evidence source recorded.
        False without control runs: an absence cannot then be attributed."""
        return bool(self.runs) and all(
            (near := self._near(r, kind, written_s)) and all(m in r[2].get(source, ()) for m in near) for r in self.runs)

    def lose(self, source: str, kind: str | None, written_s: float) -> bool:
        """A control run, where nothing was done, also held a comparable marker and no longer has it at the
        classifying pass: the same disappearance in a trial is not an effect of the operation."""
        return any(source in r[3] and any(m in r[2].get(source, ()) and m not in r[3][source]
                                          for m in self._near(r, kind, written_s)) for r in self.runs)


def classify(markers, t0: datetime, observations, sources, controls=(), at_s: float | None = None) -> list[MarkerState]:
    """P4 state of every (written marker, evidence source).

    ``sources`` is the session's source list (objects with ``name`` and ``recovers``). ``at_s`` is the classifying
    pass in seconds after t0 when it is not the last one (S3, whose setting is re-created after it); later
    observations are then ignored here and read by :func:`came_back`.
    """
    if at_s is not None:
        observations = [o for o in observations if float(o["offset_s"]) <= at_s]
    written = [m for m in markers if m.ok]
    # Context probes (key state and similar) are kept with the trial but are not evidence sources.
    sources = [s for s in sources if getattr(s, "probe", None) not in CONTEXT_PROBES]
    evidence = [s.name for s in sources if not s.recovers]
    recovery = {s.name: [r.name for r in sources if r.recovers == s.name] for s in sources if not s.recovers}
    group = {s.name: getattr(s, "independence_group", None) or s.name for s in sources}
    by, offsets = _index(observations)
    if not offsets:
        return []
    horizon = offsets[-1]
    shown = _Controls(controls, evidence, horizon)

    def has(src, off, mid):
        o = by.get((src, off))
        return bool(o) and mid in o["found"]

    def read(src, off):
        o = by.get((src, off))
        return bool(o) and not o.get("failed")

    def inacc(src, off):
        o = by.get((src, off))
        return bool(o) and bool(o.get("inaccessible"))

    every_source = evidence + [r for rs in recovery.values() for r in rs]
    out = []
    for m in written:
        w_s = (datetime.fromisoformat(m.written_at) - t0).total_seconds()
        kind = getattr(m, "kind", None)
        if kind != "resource" and w_s > horizon - SETTLE_S:
            out += [MarkerState(m.id, s, "in flight", False, None, False, False, w_s, kind=kind or "") for s in evidence]
            continue
        anywhere = any(has(src, off, m.id) for src in every_source for off in offsets)
        for s in evidence:
            seen = [off for off in offsets if has(s, off, m.id)]
            rec_seen = [off for off in offsets for r in recovery[s] if has(r, off, m.id)]
            after_write = [off for off in offsets if off >= w_s and read(s, off)]
            settle = 0.0 if kind == "resource" else SETTLE_S                    # a resource is listed as soon as it exists
            first = next((off for off in after_write if off >= w_s + settle), None)       # the first pass that had to show it
            at_horizon = has(s, horizon, m.id)
            delayed = at_horizon and any(off < seen[0] for off in after_write)
            if at_horizon:
                state, window, cens = "surviving", None, True
                w_lo, w_hi = horizon, None
            elif not read(s, horizon) or ((seen or rec_seen) and not all(
                    read(r, horizon) or has(r, horizon, m.id) for r in recovery[s])):
                state, window, cens = "unobserved", None, False
                w_lo, w_hi = None, None
            elif (seen or rec_seen) and shown.lose(s, kind, w_s):
                state, window, cens = "uncontrolled", None, False
                w_lo, w_hi = None, None
            elif seen or rec_seen:
                last_rec = any(has(r, horizon, m.id) for r in recovery[s])
                if last_rec:
                    state, cens = "deleted", True
                elif recovery[s]:
                    state, cens = "not recovered", False
                else:
                    state, cens = "deleted", False
                window = max(seen + rec_seen)
                w_lo = window
                if cens:
                    w_hi = None
                else:
                    all_src = [s] + recovery[s]     # gone only where every place it could be was read
                    after = [off for off in offsets if off > window and all(read(src, off) for src in all_src)]
                    w_hi = after[0] if after else None
            elif inacc(s, horizon):
                state, window, cens = "inaccessible", None, False
                w_lo, w_hi = None, None
            elif not anywhere and (not shown.record(s, kind, w_s) or any(
                    group[x] != group[s] and read(x, horizon) and shown.record(x, kind, w_s) for x in evidence)):
                state, window, cens = "not generated", None, False
                w_lo, w_hi = None, None
            elif first is not None and first < 0:
                state, window, cens = "uncontrolled", None, False      # already absent before the operation
                w_lo, w_hi = None, None
            elif kind != "resource" and first is not None and first - w_s > GAP_S:
                state, window, cens = "missed", None, False
                w_lo, w_hi = None, None
            elif shown.record(s, kind, w_s):
                state, window, cens = "not collected", None, False
                w_lo, w_hi = None, None
            else:
                state, window, cens = "uncontrolled", None, False
                w_lo, w_hi = None, None
            out.append(MarkerState(m.id, s, state, state in LOST_STATES, window, cens, delayed, w_s, w_lo, w_hi, kind or ""))
    return out


def came_back(states, observations, at_s: float) -> list[dict]:
    """Per source, how many markers lost at the classifying pass a later pass found again. In S3 this is what the
    re-created setting delivered afterwards: reported on its own and never as survival."""
    later: dict[str, dict[str, float]] = {}
    for o in sorted(observations, key=lambda o: float(o["offset_s"])):
        if float(o["offset_s"]) > at_s and not o.get("failed"):
            for m in o["found"]:
                later.setdefault(o["source"], {}).setdefault(m, float(o["offset_s"]))
    out = []
    for src in sorted({s.source for s in states}):
        lost = [s for s in states if s.source == src and s.lost]
        back = [later[src][s.marker] for s in lost if s.marker in later.get(src, {})]
        out.append({"source": src, "lost_at_classification": len(lost), "came_back": len(back),
                    "first_seen_s": min(back, default=None)})
    return out


def summarise(states) -> dict:
    """Counts per (source, state), for the trial report."""
    out = {}
    for st in states:
        out.setdefault(st.source, {}).setdefault(st.state, 0)
        out[st.source][st.state] += 1
    return out
