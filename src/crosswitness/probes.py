"""ECAL v2's certificate: for how long can a log have been blind without anyone noticing?

"No record" is evidence only if the log was working. A *probe* is a read call of the defender's own that the log must
record, under a name nobody else uses. If it arrives, the log was recording at that moment. Vendors and practitioners
already send such heartbeats, at fixed times. Against an attacker that is not enough: whoever knows the times can stop
the log after each heartbeat and start it again before the next, and no heartbeat is ever missing.

**Random times (Theorem 3).** Send probes at the points of a Poisson process with mean spacing Γ, drawn from a secret seed.
The next probe then cannot be predicted, whatever has been seen so far. For any strategy of the attacker, in one piece or
in many, the chance that the log was blind for b seconds in total while every probe arrived is at most exp(-b/Γ).
So if all probes of a period arrived, then with 95% confidence the log was blind for less than Γ·ln 20 ≈ 3Γ in that whole
period. (Proof: while no probe is missed, exp(blind time so far / Γ) is a martingale. This is why Poisson arrivals see time
averages.) No other timing of as many probes certifies more: an attacker who knows the scheme strikes only while a probe is
unlikely. One probe at a random moment of every interval, for instance, certifies nothing, because once it has arrived the
rest of the interval is free (paper, Theorem 3, and the supplement).

**What a probe shows.** Only that events of its own kind were recorded. A filter can let the probes through and drop the
attacker's own events; the exact comparison of configurations finds that (:mod:`crosswitness.coverage`). A probe finds what
no configuration shows, and needs no list of operations.

Copies of evidence are made at equal intervals (:mod:`crosswitness.ahead`), probes at random times, for the same
reason: the attacker is assumed to watch and to wait. A copy must leave no long gap; a probe must not be foreseeable.
"""

from __future__ import annotations

import math
import random
from collections.abc import Iterable, Sequence
from dataclasses import dataclass


class ProbeError(ValueError):
    pass


def _need(ok: bool, what: str) -> None:
    if not ok:
        raise ProbeError(what)


def probe_times(every_s: float, start_s: float, end_s: float, rng: random.Random) -> list[float]:
    """Send times in [start, end) with exponential gaps of mean ``every_s``. Use a seed the attacker cannot know
    (``random.SystemRandom()`` in operation; a fixed seed only in tests)."""
    _need(every_s > 0 and end_s >= start_s, "need every_s > 0 and end >= start")
    out, t = [], start_s + rng.expovariate(1.0 / every_s)
    while t < end_s:
        out.append(t)
        t += rng.expovariate(1.0 / every_s)
    return out


def pick_from_grid(times: Sequence[float], grid_s: float, every_s: float, rng: random.Random) -> list[float]:
    """Probes as a random subset of events on a fixed grid, such as the campaign's markers every 60 s: each is chosen with
    chance grid/every. The bounds below hold for the choice as well, because (1 - x) <= exp(-x)."""
    _need(0 < grid_s <= every_s, "need 0 < grid_s <= every_s")
    return [t for t in times if rng.random() < grid_s / every_s]


def chance_unnoticed(blind_s: float, every_s: float) -> float:
    """Upper bound on the chance that ``blind_s`` seconds of blind time, in any pieces, meet no probe."""
    _need(blind_s >= 0 and every_s > 0, "need blind_s >= 0 and every_s > 0")
    return math.exp(-blind_s / every_s)


def longest_unnoticed(every_s: float, confidence: float = 0.95) -> float:
    """All probes of a period arrived: with this confidence the total blind time in it was shorter than this."""
    _need(every_s > 0 and 0 < confidence < 1, "need every_s > 0 and confidence in (0, 1)")
    return every_s * math.log(1.0 / (1.0 - confidence))


def spacing_for(blind_s: float, confidence: float = 0.95) -> float:
    """Mean spacing at which ``blind_s`` seconds of blind time are noticed with this confidence."""
    return blind_s / math.log(1.0 / (1.0 - confidence))


def _poisson_cdf(k: int, mean: float) -> float:
    term = total = math.exp(-mean)
    for i in range(1, k + 1):
        term *= mean / i
        total += term
    return total


def longest_after(missing: int, every_s: float, confidence: float = 0.95) -> float:
    """``missing`` >= 1 probes of a period are missing: upper bound on the total blind time in it. The error is split over
    all possible counts (alpha/2, alpha/4, ...), so the bound also holds against an attacker who watches the count."""
    _need(missing >= 1 and every_s > 0 and 0 < confidence < 1, "need missing >= 1, every_s > 0, confidence in (0, 1)")
    alpha = (1.0 - confidence) / 2 ** missing
    lo, hi = 0.0, 10.0 * (missing + 10 + math.log(1 / alpha))
    for _ in range(200):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if _poisson_cdf(missing, mid) > alpha else (lo, mid)
    return hi * every_s


@dataclass(frozen=True)
class Blind:
    """One run of missing probes. The log was blind at ``first_missing`` and ``last_missing``; the blind time began after
    ``not_before`` and ended before ``not_after`` (``None``: it has not been seen to end)."""
    not_before: float
    first_missing: float
    last_missing: float
    not_after: float | None


@dataclass(frozen=True)
class Certificate:
    start_s: float
    end_s: float                  # later probes may still arrive and are not judged
    judged: int
    missing: int
    blind: tuple[Blind, ...]
    bound_s: float                # upper bound on the total blind time in [start, end]
    confidence: float

    def text(self) -> str:
        m = lambda s: f"{s / 60:.0f} min"
        if not self.missing:
            return (f"All {self.judged} probes arrived. With {self.confidence:.0%} confidence the log was blind for less than "
                    f"{m(self.bound_s)} in total between {m(self.start_s)} and {m(self.end_s)}.")
        runs = "; ".join(f"from between {m(b.not_before)} and {m(b.first_missing)} until "
                         + (f"between {m(b.last_missing)} and {m(b.not_after)}" if b.not_after is not None else "now") for b in self.blind)
        return (f"{self.missing} of {self.judged} probes are missing. The log was blind {runs}. With {self.confidence:.0%} confidence the "
                f"total was less than {m(self.bound_s)}.")


def certify(sent: Iterable[float], arrived: Iterable[float], every_s: float, wait_s: float, start_s: float, now_s: float,
            confidence: float = 0.95) -> Certificate:
    """Judge the probes sent in [start, now - wait]. ``arrived`` holds the send times of the probes found in the log.
    ``wait_s`` must cover the log's delivery delay, or a late probe counts as missing."""
    end = now_s - wait_s
    _need(wait_s >= 0 and end > start_s, "nothing can be judged yet: now - wait must be after start")
    got = set(arrived)
    judged = sorted(t for t in sent if start_s <= t <= end)
    runs, prev = [], start_s
    i = 0
    while i < len(judged):
        if judged[i] in got:
            prev = judged[i]
            i += 1
            continue
        j = i
        while j + 1 < len(judged) and judged[j + 1] not in got:
            j += 1
        runs.append(Blind(prev, judged[i], judged[j], judged[j + 1] if j + 1 < len(judged) else None))
        i = j + 1
    missing = sum(t not in got for t in judged)
    bound = longest_after(missing, every_s, confidence) if missing else longest_unnoticed(every_s, confidence)
    return Certificate(start_s, end, len(judged), missing, tuple(runs), min(bound, end - start_s), confidence)
