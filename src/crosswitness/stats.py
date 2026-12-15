"""Statistics for the evaluation (task 15): Wilson and bootstrap 95% intervals, effect sizes, Holm.

Only the standard library is used, so results do not depend on a numerical package's version.
Bootstrap resampling is seeded; the seed is part of every result so a table can be regenerated
exactly.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from statistics import NormalDist, fmean


def _z(confidence: float) -> float:
    if not 0 < confidence < 1:
        raise ValueError("confidence must be in (0, 1)")
    return NormalDist().inv_cdf(0.5 + confidence / 2)


def wilson(successes: int, n: int, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion. n = 0 gives the uninformative (0, 1)."""
    if n < 0 or not 0 <= successes <= n:
        raise ValueError("need 0 <= successes <= n")
    if n == 0:
        return (0.0, 1.0)
    z = _z(confidence)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    lo = 0.0 if successes == 0 else max(0.0, centre - half)
    hi = 1.0 if successes == n else min(1.0, centre + half)
    return (lo, hi)


def wilson_trials_needed(half_width: float, p: float = 0.5, confidence: float = 0.95) -> int:
    """Smallest n whose Wilson interval at proportion p has half-width <= half_width.

    For the paper's rule (±0.15 at p = 0.5) this gives 39. The paper's "about 43" is the Wald
    (normal-approximation) figure, 1.96² · 0.25 / 0.15² ≈ 42.7; :func:`wald_trials_needed` gives it.
    """
    if not 0 < half_width < 0.5:
        raise ValueError("half_width must be in (0, 0.5)")
    n = 1
    while True:
        lo, hi = wilson(round(p * n), n, confidence)
        if (hi - lo) / 2 <= half_width:
            return n
        n += 1


def wald_trials_needed(half_width: float, p: float = 0.5, confidence: float = 0.95) -> int:
    """Normal-approximation sample size, ceil(z² p (1 - p) / h²)."""
    if not 0 < half_width < 0.5:
        raise ValueError("half_width must be in (0, 0.5)")
    return math.ceil(_z(confidence) ** 2 * p * (1 - p) / half_width ** 2)


@dataclass(frozen=True)
class Interval:
    estimate: float
    low: float
    high: float
    method: str
    n: int
    seed: int | None = None


def bootstrap_ci(values, statistic=fmean, confidence: float = 0.95, resamples: int = 10_000,
                 seed: int = 20261211) -> Interval:
    """Percentile bootstrap interval of ``statistic`` over independent trials."""
    xs = list(values)
    if not xs:
        raise ValueError("no values")
    rng = random.Random(seed)
    n = len(xs)
    stats = sorted(statistic([xs[rng.randrange(n)] for _ in range(n)]) for _ in range(resamples))
    a = (1 - confidence) / 2
    lo = stats[max(0, math.floor(a * resamples))]
    hi = stats[min(resamples - 1, math.ceil((1 - a) * resamples) - 1)]
    return Interval(statistic(xs), lo, hi, "percentile bootstrap", n, seed)


def bootstrap_diff_ci(a, b, statistic=fmean, confidence: float = 0.95, resamples: int = 10_000,
                      seed: int = 20261211) -> Interval:
    """Interval for statistic(a) - statistic(b), resampling each group independently."""
    xa, xb = list(a), list(b)
    if not xa or not xb:
        raise ValueError("both groups need values")
    rng = random.Random(seed)
    diffs = sorted(
        statistic([xa[rng.randrange(len(xa))] for _ in xa]) - statistic([xb[rng.randrange(len(xb))] for _ in xb])
        for _ in range(resamples))
    q = (1 - confidence) / 2
    lo = diffs[max(0, math.floor(q * resamples))]
    hi = diffs[min(resamples - 1, math.ceil((1 - q) * resamples) - 1)]
    return Interval(statistic(xa) - statistic(xb), lo, hi, "percentile bootstrap (difference)",
                    len(xa) + len(xb), seed)


def cliffs_delta(a, b) -> float:
    """Cliff's delta: P(A > B) - P(A < B); in [-1, 1], 0 = no difference."""
    xa, xb = list(a), list(b)
    if not xa or not xb:
        raise ValueError("both groups need values")
    gt = sum(1 for x in xa for y in xb if x > y)
    lt = sum(1 for x in xa for y in xb if x < y)
    return (gt - lt) / (len(xa) * len(xb))


def cliffs_magnitude(delta: float) -> str:
    """Romano et al. (2006) thresholds."""
    d = abs(delta)
    return "negligible" if d < 0.147 else "small" if d < 0.33 else "medium" if d < 0.474 else "large"


def risk_difference(s1: int, n1: int, s2: int, n2: int, confidence: float = 0.95) -> Interval:
    """Difference of two proportions with Newcombe's hybrid Wilson interval (method 10)."""
    if n1 <= 0 or n2 <= 0:
        raise ValueError("both groups need trials")
    p1, p2 = s1 / n1, s2 / n2
    l1, u1 = wilson(s1, n1, confidence)
    l2, u2 = wilson(s2, n2, confidence)
    d = p1 - p2
    lo = d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    hi = d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return Interval(d, max(-1.0, lo), min(1.0, hi), "Newcombe hybrid Wilson", n1 + n2)


def holm(pvalues: dict) -> dict:
    """Holm-Bonferroni adjusted p-values (step-down, monotone, capped at 1)."""
    items = sorted(pvalues.items(), key=lambda kv: kv[1])
    m = len(items)
    out, running = {}, 0.0
    for i, (k, p) in enumerate(items):
        if not 0 <= p <= 1:
            raise ValueError(f"p-value for {k} outside [0, 1]")
        running = max(running, min(1.0, (m - i) * p))
        out[k] = running
    return out


def permutation_pvalue(a, b, statistic=fmean, resamples: int = 10_000, seed: int = 20261211) -> float:
    """Two-sided permutation test of statistic(a) - statistic(b) (add-one estimate)."""
    xa, xb = list(a), list(b)
    if not xa or not xb:
        raise ValueError("both groups need values")
    obs = abs(statistic(xa) - statistic(xb))
    pool = xa + xb
    rng = random.Random(seed)
    hits = 0
    for _ in range(resamples):
        rng.shuffle(pool)
        if abs(statistic(pool[:len(xa)]) - statistic(pool[len(xa):])) >= obs - 1e-12:
            hits += 1
    return (hits + 1) / (resamples + 1)


# --- paired, clustered comparisons (task 79, internal review #1) ------------------------------------------
# Runs of one scripted scenario are not independent, and two defences are evaluated on the same runs. The
# unit is therefore the scenario (cluster), each with equal weight: the per-run paired differences are
# averaged within each scenario first, then tested and bootstrapped over scenarios.

def cluster_means(diffs, clusters) -> dict:
    """Mean paired difference per cluster (equal weight per run within a cluster)."""
    out: dict = {}
    for d, c in zip(diffs, clusters):
        out.setdefault(c, []).append(d)
    return {c: fmean(v) for c, v in out.items()}


def signflip_pvalue(cluster_diffs, resamples: int = 10_000, seed: int = 20261211,
                    alternative: str = "two-sided") -> float:
    """Paired sign-flip permutation test of mean(cluster_diffs) = 0 over clusters (add-one estimate when
    sampled). Exact enumeration when there are at most 16 clusters. ``alternative="greater"`` tests the
    one-sided hypothesis mean > 0, used only for a single directional contrast fixed in advance."""
    if alternative not in ("two-sided", "greater"):
        raise ValueError("alternative must be 'two-sided' or 'greater'")
    xs = list(cluster_diffs)
    if not xs:
        raise ValueError("no clusters")
    stat = (lambda m: abs(m)) if alternative == "two-sided" else (lambda m: m)
    n = len(xs)
    obs = stat(fmean(xs))
    nz = [x for x in xs if abs(x) > 1e-12]
    k = len(nz)
    if k == 0:
        return 1.0
    if k <= 16:
        hits = 0
        for mask in range(1 << k):
            s = sum(x if (mask >> i) & 1 else -x for i, x in enumerate(nz)) / n
            hits += stat(s) >= obs - 1e-12
        return hits / (1 << k)
    rng = random.Random(seed)
    hits = sum(stat(sum(x if rng.random() < 0.5 else -x for x in nz) / n) >= obs - 1e-12 for _ in range(resamples))
    return (hits + 1) / (resamples + 1)


def signflip_floor(informative_clusters: int, alternative: str = "two-sided") -> float:
    """Smallest two-sided p the exact sign-flip test can return with k clusters whose difference is not zero:
    only the observed sign pattern and its mirror are as extreme, so p >= 2 / 2^k. Zero-difference clusters do
    not move the statistic and add nothing. With k = 5 the floor is 0.0625, so no single comparison can reach
    0.05, whatever the effect."""
    k = int(informative_clusters)
    if k <= 0:
        return 1.0
    return min(1.0, 2.0 ** (1 - k) if alternative == "two-sided" else 2.0 ** (-k))


def cluster_bootstrap_ci(cluster_diffs, confidence: float = 0.95, resamples: int = 10_000,
                         seed: int = 20261211) -> Interval:
    """Percentile bootstrap of the mean over clusters (resampling whole clusters)."""
    iv = bootstrap_ci(list(cluster_diffs), confidence=confidence, resamples=resamples, seed=seed)
    return Interval(iv.estimate, iv.low, iv.high, "cluster bootstrap (scenarios, equal weight)", iv.n, seed)


# --- interval-censored windows (task 80, internal review #1) ----------------------------------------------
# A trial observes a loss only between two query offsets: the evidence was still recoverable at L and gone at
# R, so its window lies in (L, R]; still recoverable at the horizon gives (horizon, inf). The minimum over
# trials is therefore not the window. Turnbull's non-parametric maximum-likelihood estimate gives the
# distribution of the window from such intervals.

def turnbull(intervals, tol: float = 1e-9, max_iter: int = 10_000) -> list[tuple[float, float, float]]:
    """Turnbull NPMLE for interval-censored data. ``intervals`` are (L, R] pairs (R may be math.inf).
    Returns [(q, p, mass)]: the innermost intervals (q, p] and the probability mass on each."""
    iv = [(float(l), float(r)) for l, r in intervals]
    if not iv:
        raise ValueError("no intervals")
    if any(r <= l for l, r in iv):
        raise ValueError("each interval needs L < R")
    lefts = sorted({l for l, _ in iv})
    rights = sorted({r for _, r in iv})
    # innermost intervals: a left end followed by a right end with no endpoint between them
    pts = sorted([(l, 0) for l in lefts] + [(r, 1) for r in rights], key=lambda x: (x[0], -x[1]))
    support = []
    for (a, ka), (b, kb) in zip(pts, pts[1:]):
        if ka == 0 and kb == 1:
            support.append((a, b))
    alpha = [[1.0 if (l <= q and p <= r) else 0.0 for (q, p) in support] for (l, r) in iv]
    m = len(support)
    s = [1.0 / m] * m
    for _ in range(max_iter):
        new = [0.0] * m
        for row in alpha:
            den = sum(a * x for a, x in zip(row, s))
            for j in range(m):
                if row[j]:
                    new[j] += row[j] * s[j] / den
        new = [x / len(iv) for x in new]
        if max(abs(a - b) for a, b in zip(new, s)) < tol:
            s = new
            break
        s = new
    return [(q, p, w) for (q, p), w in zip(support, s)]
