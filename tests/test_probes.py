"""ECAL v2's certificate (crosswitness.probes): the bound holds against attackers who watch the probes."""
import math
import random

import pytest

from crosswitness.probes import (ProbeError, certify, chance_unnoticed, longest_after, longest_unnoticed, pick_from_grid,
                                 probe_times, spacing_for)

GAMMA = 600.0


def test_the_numbers():
    assert longest_unnoticed(GAMMA) == pytest.approx(GAMMA * math.log(20))
    assert chance_unnoticed(longest_unnoticed(GAMMA), GAMMA) == pytest.approx(0.05)
    assert longest_unnoticed(spacing_for(1800)) == pytest.approx(1800)
    # exact Poisson limits: 1 missing at one-sided 97.5% is 5.572 spacings, 2 missing at 98.75% is 8.0-8.9
    assert longest_after(1, 1.0) == pytest.approx(5.5716, abs=1e-3)
    assert longest_after(1, GAMMA) < longest_after(2, GAMMA) < longest_after(3, GAMMA)


def test_probe_times_have_the_stated_mean():
    ts = probe_times(GAMMA, 0, 4000 * GAMMA, random.Random(7))
    assert 3800 < len(ts) < 4200 and ts == sorted(ts)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    assert sum(g > 3 * GAMMA for g in gaps) / len(gaps) == pytest.approx(math.exp(-3), abs=0.012)


def _attack(strategy, rng, target):
    """Blind time collected until ``target`` is reached or a probe is missed; the strategy sees all past probes."""
    blind, t, past, upcoming = 0.0, 0.0, [], rng.expovariate(1 / GAMMA)
    while blind < target:
        go, wait, length = strategy(t, past, blind)
        t = max(t + wait, upcoming if not go else 0.0)       # a strategy that waits, waits for the next probe
        while upcoming <= t:
            past.append(upcoming)
            upcoming += rng.expovariate(1 / GAMMA)
        if not go:
            continue
        length = min(length, target - blind)
        if upcoming < t + length:
            return None                                      # this probe is lost: noticed
        blind += length
        t += length
    return blind


STRATEGIES = {
    "one long blackout": lambda t, past, b: (True, 0.0, 1e9),
    "many short ones": lambda t, past, b: (True, 30.0, 60.0),
    "right after each probe": lambda t, past, b: (bool(past) and t - past[-1] < 5, 1.0, 120.0),
    "only after a long silence": lambda t, past, b: (True, max(0.0, (past[-1] if past else 0.0) + GAMMA - t) + 5.0, 90.0),
    "right after two close probes": lambda t, past, b: (len(past) > 1 and past[-1] - past[-2] < 200 and t - past[-1] < 5, 1.0, 200.0),
}


@pytest.mark.parametrize("name", STRATEGIES)
def test_no_strategy_beats_the_bound(name):
    rng, target, n = random.Random(name), longest_unnoticed(GAMMA), 4000
    won = sum(_attack(STRATEGIES[name], rng, target) is not None for _ in range(n))
    assert won / n < 0.05 + 3 * math.sqrt(0.05 * 0.95 / n)      # 5%, with three standard errors
    assert won / n > 0.02                                       # and the bound is not far from what an attacker can reach


def test_fixed_heartbeats_are_evaded_completely():
    """Every 15 minutes, as practitioners recommend: blind for 14 of 15 minutes, and no heartbeat is missing."""
    beat, day = 900.0, 86400.0
    beats = [k * beat for k in range(int(day / beat))]
    blind = [(b + 30, b + beat - 30) for b in beats]
    assert not any(a <= b < e for b in beats for a, e in blind)
    assert sum(e - a for a, e in blind) / day == pytest.approx(14 / 15)
    ts = probe_times(beat, 0, day, random.Random(3))
    assert any(a <= t < e for t in ts for a, e in blind)


def test_a_random_choice_among_the_campaigns_markers_works_too():
    grid, rng, n = [60.0 * k for k in range(60)], random.Random(5), 6000       # a marker every 60 s for an hour, all lost
    unnoticed = sum(not pick_from_grid(grid, 60.0, GAMMA * 2, rng) for _ in range(n)) / n
    assert unnoticed <= chance_unnoticed(3600.0, GAMMA * 2) + 3 * math.sqrt(0.05 / n)
    with pytest.raises(ProbeError):
        pick_from_grid(grid, 60.0, 30.0, rng)


def test_certificate_of_a_clean_period():
    sent = probe_times(GAMMA, 0, 86400, random.Random(11))
    c = certify(sent, sent, GAMMA, 1200, 0, 86400)
    assert c.missing == 0 and c.blind == () and c.bound_s == pytest.approx(longest_unnoticed(GAMMA))
    assert c.judged == sum(t <= 86400 - 1200 for t in sent) and "All" in c.text() and "30 min in total" in c.text()


def test_certificate_brackets_a_blackout():
    sent = probe_times(GAMMA, 0, 86400, random.Random(12))
    a, b = 40000.0, 43600.0
    c = certify(sent, [t for t in sent if not a <= t < b], GAMMA, 1200, 0, 86400)
    assert len(c.blind) == 1 and c.missing == sum(a <= t < b for t in sent) > 0
    x = c.blind[0]
    assert x.not_before < a <= x.first_missing <= x.last_missing < b <= x.not_after
    assert c.bound_s >= b - a and "missing" in c.text()


def test_a_probe_still_on_its_way_is_not_judged():
    c = certify([100.0, 5000.0], [100.0], GAMMA, 1200, 0, 6000)
    assert (c.judged, c.missing) == (1, 0)
    late = certify([100.0, 4000.0], [100.0], GAMMA, 1200, 0, 6000)
    assert late.missing == 1 and late.blind[0].not_after is None and "until now" in late.text()
    with pytest.raises(ProbeError, match="yet"):
        certify([100.0], [100.0], GAMMA, 1200, 0, 1000)


def test_bound_after_missing_probes_covers_the_truth():
    """An attacker who may stop at any moment, for example when the count looks low, still stays under the bound."""
    rng, n, bad = random.Random(21), 3000, 0
    for _ in range(n):
        k, blind, worst = 0, 0.0, False
        while blind < 12 * GAMMA:                 # one long blackout, checked at every probe: the best moment to stop is just before
            gap = rng.expovariate(1 / GAMMA)
            if k >= 1 and blind + gap > longest_after(k, GAMMA):
                worst = True
            blind += gap
            k += 1
        bad += worst
    assert bad / n <= 0.05


@pytest.mark.parametrize("call", [lambda: probe_times(0, 0, 1, random.Random(1)), lambda: longest_unnoticed(10, 1.0),
                                  lambda: longest_after(0, 10), lambda: chance_unnoticed(-1, 10)])
def test_refusals(call):
    with pytest.raises(ProbeError):
        call()
