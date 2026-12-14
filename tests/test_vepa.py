import itertools
import json
import random
from datetime import datetime, timedelta, timezone

import pytest

from crosswitness import vepa as V
from crosswitness.custody import CustodyLog, verify
from crosswitness.graph import AtRisk

T0 = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)


def C(i, value, cost, dur=10, dl=3600, api="s3:GetObject"):
    return V.Copy(f"c{i}", f"src{i}", api, value, cost, dur, T0 + timedelta(seconds=dl))


def test_greedy_is_not_optimal_and_gap_is_reported():
    # Density favours c1 (10/5 = 2) but c2 + c3 (9 + 9 = 18 for cost 10) beat c1 + nothing else.
    cs = [C(1, 10, 5), C(2, 9, 5), C(3, 9, 5)]
    g, opt = V.greedy(cs, T0, 10), V.exact(cs, T0, 10)
    assert g.value == 19 and opt.value == 19          # here greedy happens to be optimal...
    cs = [C(1, 12, 6), C(2, 9, 5), C(3, 9, 5)]       # ...here it is not: density 2.0 > 1.8
    g, opt = V.greedy(cs, T0, 10), V.exact(cs, T0, 10)
    assert g.ids == ("c1",) and opt.value == 18
    assert V.optimality_gap(g, opt) == pytest.approx(6 / 18)


def test_deadlines_are_respected_and_order_is_edf():
    cs = [C(1, 5, 1, dur=60, dl=50), C(2, 5, 1, dur=30, dl=40), C(3, 5, 1, dur=30, dl=100)]
    for planner in (V.greedy, V.edf, V.exact):
        p = planner(cs, T0, 100)
        assert "c1" not in p.ids                       # 60 s copy cannot finish by 50 s
        assert V.feasible(p.copies, T0, 100)
        assert list(p.copies) == sorted(p.copies, key=lambda c: c.deadline)


def test_budget_respected():
    cs = [C(i, 1, 3) for i in range(5)]
    for planner in (V.greedy, V.edf, V.exact):
        assert planner(cs, T0, 7).cost <= 7


def _brute(cs, budget):
    best = 0.0
    for r in range(len(cs) + 1):
        for sub in itertools.combinations(cs, r):
            if V.feasible(list(sub), T0, budget):
                best = max(best, sum(c.value for c in sub))
    return best


def test_exact_matches_brute_force_on_random_instances():
    rng = random.Random(7)
    for _ in range(40):
        cs = [C(i, rng.randint(0, 20), rng.randint(1, 8), dur=rng.randint(5, 60), dl=rng.randint(10, 200))
              for i in range(rng.randint(1, 8))]
        b = rng.randint(0, 25)
        opt = V.exact(cs, T0, b)
        assert opt.value == _brute(cs, b)
        assert V.greedy(cs, T0, b).value <= opt.value and V.edf(cs, T0, b).value <= opt.value


def test_read_only_enforced():
    for api in ("ec2:DeleteSnapshot", "ec2:ModifySnapshotAttribute", "cloudtrail:StopLogging",
                "s3:PutObject", "Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Compute/snapshots/write"):
        with pytest.raises(V.VEPAError):
            V.greedy([C(1, 1, 1, api=api)], T0, 10)
    for api in ("s3:GetObject", "cloudtrail:LookupEvents", "ec2:DescribeSnapshots",
                "Microsoft.Compute/snapshots/beginGetAccess/action", "Microsoft.Insights/diagnosticSettings/read"):
        assert V.is_read_only(api)


def test_simulate_writes_custody(tmp_path):
    cs = [C(1, 5, 1, dur=20, dl=100), C(2, 5, 1, dur=20, dl=60)]
    plan = V.greedy(cs, T0, 10)
    log = CustodyLog(tmp_path / "c.jsonl")
    done = V.simulate(plan, T0, log, actor="vepa-reader", vault="vault-account")
    assert done["c2"] == T0 + timedelta(seconds=20) and done["c1"] == T0 + timedelta(seconds=40)
    assert verify(log.path).entries == 2
    e = json.loads(log.path.read_text().splitlines()[0])
    assert e["details"]["simulated"] is True and e["action"] == "simulated-copy:s3:GetObject"


def test_copies_from_risk_and_limits():
    r = [AtRisk("a", T0 + timedelta(hours=1), 0.5, (0.3, 0.7), (), True),
         AtRisk("b", T0, 1.0, (0.9, 1), (), True)]
    cs = V.copies_from_risk(r, {"a": ("m1", "m2")}, T0)
    assert len(cs) == 1 and cs[0].value == 1.0 and cs[0].markers == ("m1", "m2")
    with pytest.raises(V.VEPAError):
        V.exact([C(i, 1, 1) for i in range(V.MAX_EXACT + 1)], T0, 100)
    with pytest.raises(V.VEPAError):
        V.greedy([C(1, 1, 1), C(1, 2, 1)], T0, 10)
    with pytest.raises(V.VEPAError):
        V.Copy("x", "s", "s3:GetObject", -1, 1, 1, T0)


def test_dp_equals_exhaustive_search_on_random_instances():
    rng = random.Random(71)
    for _ in range(200):
        cs = [C(i, rng.randint(0, 20), rng.randint(0, 8), dur=rng.randint(0, 60), dl=rng.randint(0, 200))
              for i in range(rng.randint(0, 9))]
        b = rng.randint(0, 25)
        d = V.dp(cs, T0, b)
        assert d.value == _brute(cs, b), (cs, b)
        assert V.feasible(list(d.copies), T0, b)
        assert d.value == V.exact(cs, T0, b).value


def test_dp_scales_beyond_exhaustive_limit():
    rng = random.Random(3)
    cs = [C(i, rng.randint(1, 30), rng.randint(1, 5), dur=rng.randint(10, 120), dl=rng.randint(60, 3000))
          for i in range(60)]
    with pytest.raises(V.VEPAError):
        V.exact(cs, T0, 40)
    d = V.dp(cs, T0, 40)
    assert V.feasible(list(d.copies), T0, 40) and d.value >= V.greedy(cs, T0, 40).value


def test_deadline_binds():
    loose = [C(1, 5, 1, dur=10, dl=1000), C(2, 5, 1, dur=10, dl=1000)]
    tight = [C(1, 5, 1, dur=10, dl=10), C(2, 5, 1, dur=10, dl=10)]   # one worker cannot finish both by t=10 s
    assert not V.deadline_binds(loose, T0, 10) and V.deadline_binds(tight, T0, 10)
    assert not V.deadline_binds(tight, T0, 1), "with budget for one copy only, the deadline does not bind"


def test_dp_label_cap():
    cs = [C(i, i + 1, i + 1, dur=i + 1, dl=10_000) for i in range(12)]
    with pytest.raises(V.VEPAError, match="labels"):
        V.dp(cs, T0, 100, max_labels=3)


@pytest.mark.parametrize("mutation", ["no_deadline_check", "no_budget_check", "wrong_order"])
def test_dp_mutations_are_caught(monkeypatch, mutation):
    """Each mutation of the DP's recursion must make it disagree with exhaustive search somewhere."""
    real_edf = V._edf
    if mutation == "wrong_order":
        monkeypatch.setattr(V, "_edf", lambda cs: sorted(cs, key=lambda c: (-c.deadline.timestamp(), c.id)))
    rng = random.Random(5)
    disagree = False
    for _ in range(300):
        cs = [C(i, rng.randint(1, 20), rng.randint(1, 8), dur=rng.randint(5, 60), dl=rng.randint(10, 150))
              for i in range(rng.randint(2, 7))]
        b = rng.randint(1, 25)
        if mutation == "no_deadline_check":
            got = V.dp(cs, T0, b, ignore_deadlines=True).value
        elif mutation == "no_budget_check":
            got = V.dp(cs, T0, 10**9).value
        else:
            got = V.dp(cs, T0, b).value
        monkeypatch.setattr(V, "_edf", real_edf)
        want = _brute(cs, b)
        if mutation == "wrong_order":
            monkeypatch.setattr(V, "_edf", lambda cs: sorted(cs, key=lambda c: (-c.deadline.timestamp(), c.id)))
        if got != want:
            disagree = True
            break
    assert disagree, f"mutation {mutation} survived"
