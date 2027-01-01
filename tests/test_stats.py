import pytest

from crosswitness import stats


def test_wilson_reference_values():
    # Reference: Newcombe (1998) Table I, 15/148 -> (0.0624, 0.1605); 0/20 -> (0, 0.1611).
    lo, hi = stats.wilson(15, 148)
    assert lo == pytest.approx(0.0624, abs=5e-4) and hi == pytest.approx(0.1605, abs=5e-4)
    lo, hi = stats.wilson(0, 20)
    assert lo == 0.0 and hi == pytest.approx(0.1611, abs=5e-4)
    assert stats.wilson(0, 0) == (0.0, 1.0)


def test_sample_size_rule_matches_paper():
    # The paper says a Wilson half-width of at most 0.15 at p = 0.5 needs "about 43 trials".
    # Wilson actually needs 39 (half-width 0.1497 at n = 39, 0.1515 at n = 38); 43 is the Wald figure.
    n = stats.wilson_trials_needed(0.15)
    assert n == 39
    assert stats.wald_trials_needed(0.15) == 43
    lo, hi = stats.wilson(round(0.5 * n), n)
    assert (hi - lo) / 2 <= 0.15


def test_newcombe_reference():
    # Newcombe (1998) example (method 10): 56/70 vs 48/80 -> d = 0.2, CI (0.0524, 0.3339).
    iv = stats.risk_difference(56, 70, 48, 80)
    assert iv.estimate == pytest.approx(0.2)
    assert iv.low == pytest.approx(0.0524, abs=1e-3) and iv.high == pytest.approx(0.3339, abs=1e-3)


def test_holm():
    adj = stats.holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert adj == pytest.approx({"a": 0.03, "c": 0.06, "b": 0.06})
    assert stats.holm({"x": 0.6, "y": 0.9}) == {"x": 1.0, "y": 1.0}


def test_cliffs_delta():
    assert stats.cliffs_delta([3, 4, 5], [1, 2]) == 1.0
    assert stats.cliffs_delta([1, 2], [1, 2]) == 0.0
    assert stats.cliffs_magnitude(0.5) == "large" and stats.cliffs_magnitude(0.1) == "negligible"


def test_bootstrap_is_seeded_and_brackets_the_estimate():
    xs = [0.2, 0.4, 0.5, 0.6, 0.9, 0.3, 0.7]
    a = stats.bootstrap_ci(xs, resamples=2000)
    b = stats.bootstrap_ci(xs, resamples=2000)
    assert a == b and a.low <= a.estimate <= a.high and a.seed is not None
    d = stats.bootstrap_diff_ci([1, 1, 1, 0.9], [0, 0.1, 0, 0.2], resamples=2000)
    assert d.low > 0


def test_permutation():
    assert stats.permutation_pvalue([10, 11, 12, 13, 14], [0, 1, 2, 3, 4], resamples=2000) < 0.05
    assert stats.permutation_pvalue([1, 2, 3], [1, 2, 3], resamples=500) > 0.5


@pytest.mark.parametrize("bad", [
    lambda: stats.wilson(5, 3), lambda: stats.wilson(1, 2, confidence=1.0),
    lambda: stats.bootstrap_ci([]), lambda: stats.cliffs_delta([], [1]),
    lambda: stats.holm({"a": 1.5}), lambda: stats.risk_difference(1, 0, 1, 1),
    lambda: stats.wilson_trials_needed(0.6),
])
def test_bad_input(bad):
    with pytest.raises(ValueError):
        bad()


# --- task 79: paired, clustered comparisons -------------------------------------------------------------

def test_signflip_and_cluster_weighting():
    from crosswitness import stats as S
    assert S.signflip_pvalue([0.0, 0.0, 0.0]) == 1.0
    assert S.signflip_pvalue([0.2, 0.3, 0.25, 0.4, 0.1, 0.2, 0.3, 0.35]) <= 2 / 256 + 1e-12   # exact, all positive
    # planted fault (pseudo-replication): one scenario with 100 identical runs must count once, not 100 times
    diffs = [1.0] * 100 + [-1.0, -1.0, -1.0]
    clusters = ["S1"] * 100 + ["S2", "S3", "S4"]
    cm = S.cluster_means(diffs, clusters)
    assert cm == {"S1": 1.0, "S2": -1.0, "S3": -1.0, "S4": -1.0}
    assert S.signflip_pvalue(list(cm.values())) > 0.5          # pooled over runs it would look decisive
    iv = S.cluster_bootstrap_ci(cm.values(), resamples=500)
    assert iv.estimate == -0.5 and iv.n == 4


def test_turnbull_interval_censored_windows():
    import math
    from crosswitness import stats as S
    # windows known only between offsets: two trials lost between 1 h and 6 h, one between 6 h and 24 h,
    # one still recoverable at the 48 h horizon (right-censored)
    est = S.turnbull([(3600, 21600), (3600, 21600), (21600, 86400), (172800, math.inf)])
    mass = {(q, p): round(w, 6) for q, p, w in est}
    assert mass == {(3600.0, 21600.0): 0.5, (21600.0, 86400.0): 0.25, (172800.0, math.inf): 0.25}
    assert abs(sum(w for *_, w in est) - 1) < 1e-9
    with pytest.raises(ValueError):
        S.turnbull([(5, 5)])          # planted fault: an exact window is not an interval here


def test_signflip_floor_matches_exact_test():
    """With k informative clusters all of one sign, the exact two-sided sign-flip p equals 2^(1-k), and
    zero-difference clusters change nothing (14 Dec 2026: the RQ2 power floor)."""
    from crosswitness.stats import signflip_floor, signflip_pvalue
    for k in range(1, 9):
        assert signflip_pvalue([0.1] * k + [0.0] * 6) == pytest.approx(signflip_floor(k))
    assert signflip_floor(0) == 1.0 and signflip_floor(5) == 0.0625


def test_one_sided_signflip_and_floor():
    """The contrast with the best shipped rule (table_signflip) is one-sided: with k informative clusters all positive the exact p is 2^-k,
    all negative gives 1, and k = 5 can reach 0.05 where the two-sided floor (0.0625) cannot."""
    from crosswitness.stats import signflip_floor, signflip_pvalue
    assert signflip_pvalue([0.1] * 5 + [0.0] * 10, alternative="greater") == pytest.approx(2 ** -5)
    assert signflip_pvalue([-0.1] * 5, alternative="greater") == pytest.approx(1.0)
    assert signflip_floor(5, "greater") == pytest.approx(0.03125)
    assert signflip_floor(5, "greater") < 0.05 < signflip_floor(5)
    with pytest.raises(ValueError):
        signflip_pvalue([0.1], alternative="less")
