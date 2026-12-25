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
* not generated  – no source, original or recovery, ever retrieved m;
* not collected  – another source has m, s never had it, and s recorded every control marker
                   (P5, after Dhooghe et al.: an absence counts only if the controls record it);
* unobserved     – s (or, for "not recovered", one of its recovery methods) was not read at the horizon, or
                   that reading failed, and m was not seen in it. Nothing can be said: not a P4 state, not a
                   loss, excluded from loss estimates and reported. Read the timing point again.
* uncontrolled   – s never had m but the controls do not show that s would have: the absence is not
                   attributable to the operation. Not a P4 state; excluded from loss estimates and
                   reported separately so that it is never read as either loss or survival.

``lost`` follows P10: deleted, not collected or not recovered. The observed recovery window
(seconds after t0) is the last offset at which s or a listed recovery method for s retrieved m; it is
``None`` for markers never retrievable (no read-only copy could have obtained them).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime

CONTEXT_PROBES = frozenset({"aws_kms_key"})   # mirrors probes.CONTEXT_PROBES (kept import-free here)

LOST_STATES = ("deleted", "not collected", "not recovered")
STATES = ("surviving", "deleted", "not recovered", "inaccessible", "not generated", "not collected", "uncontrolled",
          "unobserved")
NOT_P4 = ("uncontrolled", "unobserved")       # say nothing about the operation; never exported as outcomes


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


def control_records(source: str, controls, evidence_sources, kind: str | None = None) -> bool:
    """True if, in every control run, s recorded every control marker that any evidence source recorded.

    ``kind`` limits this to control markers of the same kind (``control["kinds"]``: marker id -> kind), because a
    source that never holds data-event or blob markers can still be a full record of management markers.
    With no control runs this is False: without controls an absence cannot be attributed (P5).
    """
    if not controls:
        return False
    for ctl in controls:
        found_in, kinds = {}, ctl.get("kinds") or {}
        for o in ctl["observations"]:
            if o["source"] in evidence_sources:
                for m in o["found"]:
                    if kind is not None and kinds.get(m, kind) != kind:
                        continue
                    found_in.setdefault(m, set()).add(o["source"])
        if not found_in:
            return False
        if any(source not in srcs for srcs in found_in.values()):
            return False
    return True


def classify(markers, t0: datetime, observations, sources, controls=()) -> list[MarkerState]:
    """P4 state of every (written marker, evidence source).

    ``sources`` is the session's source list (objects with ``name`` and ``recovers``).
    """
    written = [m for m in markers if m.ok]
    # Context probes (key state and similar) are kept with the trial but are not evidence sources.
    sources = [s for s in sources if getattr(s, "probe", None) not in CONTEXT_PROBES]
    evidence = [s.name for s in sources if not s.recovers]
    recovery = {s.name: [r.name for r in sources if r.recovers == s.name] for s in sources if not s.recovers}
    by, offsets = _index(observations)
    if not offsets:
        return []
    horizon = offsets[-1]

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
        anywhere = any(has(src, off, m.id) for src in every_source for off in offsets)
        for s in evidence:
            seen = [off for off in offsets if has(s, off, m.id)]
            rec_seen = [off for off in offsets for r in recovery[s] if has(r, off, m.id)]
            after_write = [off for off in offsets if off >= w_s and read(s, off)]
            at_horizon = has(s, horizon, m.id)
            delayed = at_horizon and any(off < seen[0] for off in after_write)
            if at_horizon:
                state, window, cens = "surviving", None, True
                w_lo, w_hi = horizon, None
            elif not read(s, horizon) or ((seen or rec_seen) and not all(
                    read(r, horizon) or has(r, horizon, m.id) for r in recovery[s])):
                state, window, cens = "unobserved", None, False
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
            elif not anywhere:
                state, window, cens = "not generated", None, False
                w_lo, w_hi = None, None
            elif control_records(s, controls, evidence, getattr(m, "kind", None)):
                state, window, cens = "not collected", None, False
                w_lo, w_hi = None, None
            else:
                state, window, cens = "uncontrolled", None, False
                w_lo, w_hi = None, None
            out.append(MarkerState(m.id, s, state, state in LOST_STATES, window, cens, delayed, w_s, w_lo, w_hi))
    return out


def summarise(states) -> dict:
    """Counts per (source, state), for the trial report."""
    out = {}
    for st in states:
        out.setdefault(st.source, {}).setdefault(st.state, 0)
        out[st.source][st.state] += 1
    return out
