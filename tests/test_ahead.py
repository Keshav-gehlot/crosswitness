"""VEPA v2 (crosswitness.ahead): floors, the bound against an attacker who picks the worst moment, and the plan."""
import json
import math
import random
from importlib import resources
from pathlib import Path

import pytest

from crosswitness import ahead
from crosswitness.ahead import (DAY, Activity, AheadError, Source, equal_intervals, exposed_since, floor_s, load_deployment,
                                load_effects, measured_floor_risk, outlook, plan, reaction_saves, read_deployment, rights, stoppable)
from crosswitness.catalogue import load as load_catalogue

DATA = resources.files("crosswitness").joinpath("data")
EFFECTS = load_effects()
PRED = {f"{r['scenario']} {r['arm']}": r for r in json.loads(DATA.joinpath("doc_predictions.json").read_text(encoding="utf-8"))["rows"]}
AMAP = json.loads(DATA.joinpath("arm_operations.json").read_text(encoding="utf-8"))
CELLS = json.loads(DATA.joinpath("prediction_cells.json").read_text(encoding="utf-8"))["cells"]
HOUR = 3600.0


# --- the table of effects ----------------------------------------------------------------------------------------------

def test_every_catalogue_attack_operation_has_its_effects():
    ops = {o for s in load_catalogue().values() if s.kind == "attack" for o in s.operations}
    assert {o for o, d in EFFECTS["operations"].items() if d.get("catalogue", True)} == ops
    assert len(ops) == 40 and len(EFFECTS["operations"]) == 51
    for op, d in EFFECTS["operations"].items():
        assert d["permission"]
        for e in d["effects"]:
            assert e["effect"] in ("stops", "removes", "hides", "volatile") and e["text"]
            if e["effect"] in ("removes", "hides"):
                assert e["floor_hours"] >= 0 and e["ref"] and (e["floor_hours"] > 0) == (e["basis"] == "smallest value"), op


def test_permissions_are_those_of_the_threat_model():
    table = (Path(__file__).resolve().parents[1] / "docs/THREAT_MODEL.md").read_text(encoding="utf-8")
    rows = {c[1].strip(): c[2] for c in (line.split("|") for line in table.splitlines()) if len(c) > 3}
    for op, d in EFFECTS["operations"].items():
        assert not d.get("catalogue", True) or rows[op].strip().startswith(d["permission"]), op


def test_arms_are_the_lossy_arms_and_agree_with_the_frozen_predictions():
    arms = EFFECTS["arms"]
    assert set(arms) == set(PRED) - set(AMAP["no_loss"])
    for a, x in arms.items():
        ro, cell = PRED[a]["window_read_only"], CELLS.get(a)
        if x["effect"] == "volatile":
            assert a.startswith("S8") and cell is None
            continue
        assert x["source"] in {s for s, _ in cell["lost"]}, a
        kept = {(s, w) for s, w in cell["kept"]}
        if x["effect"] == "stops":
            assert ro["kind"] in ("zero", "undocumented")
            untouched = [s for s in EFFECTS["untouchable"] if (s, "all") in kept]
            assert (x["kept_in"] in untouched) if x["kept_in"] else not untouched, a
            assert any("after" in w or w == "all" for s, w in cell["lost"] if s == x["source"]), a
        else:
            if ro["kind"] == "zero":
                assert x["floor_hours"] == 0, a               # a documented zero window is a floor of zero
            if ro["kind"] == "fixed":
                assert x["floor_hours"] <= ro["hours"], a     # never more than the documentation promises
            ops = [e["floor_hours"] for o in AMAP["arms"][a] for e in EFFECTS["operations"][o]["effects"]
                   if e["effect"] in ("removes", "hides") and e["source"] == x["source"]]
            if not a.startswith("V11"):                       # V11 removes through DeleteSnapshot, once its delay is over
                assert min(ops) == x["floor_hours"], a


def test_counts_used_in_the_paper():
    arms = EFFECTS["arms"].values()
    by = lambda **k: sum(all(x.get(f) == v for f, v in k.items()) for x in arms)
    assert (by(effect="removes"), by(effect="stops"), by(effect="volatile")) == (26, 15, 4)
    assert sum(x["effect"] == "removes" and x["floor_hours"] >= 24 for x in arms) == 10
    assert sum(x["effect"] == "stops" and x["kept_in"] is None for x in arms) == 4


# --- floors and rights -------------------------------------------------------------------------------------------------

def test_floor_is_the_worst_operation_and_never_above_the_retention():
    log = "logs.amazonaws.com:"
    assert floor_s("aws.cwlogs", [log + "PutRetentionPolicy"]) == 24 * HOUR
    assert floor_s("aws.cwlogs", [log + "PutRetentionPolicy", log + "DeleteLogGroup"]) == 0
    assert floor_s("aws.cwlogs", [log + "PutAccountPolicy"], keeps_s=5 * DAY) == 5 * DAY
    assert floor_s("aws.cwlogs", []) == math.inf
    everything = EFFECTS["operations"]
    assert floor_s("aws.event_history", everything) == 90 * DAY == floor_s("azure.activity_log", everything)
    assert floor_s("aws.config", everything) == 30 * DAY


def test_rights_from_policies():
    admin = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
    aws = {o for o in EFFECTS["operations"] if ".amazonaws.com:" in o}
    assert rights([admin]) >= aws
    ops = rights([{"Statement": [{"Effect": "Allow", "Action": ["logs:*", "cloudtrail:Stop*"], "Resource": "arn:aws:logs:*"}]}])
    assert "logs.amazonaws.com:DeleteLogGroup" in ops and "cloudtrail.amazonaws.com:StopLogging" in ops
    assert "cloudtrail.amazonaws.com:DeleteTrail" not in ops
    deny = lambda **k: {"Statement": [{"Effect": "Deny", "Action": "cloudtrail:*", "Resource": "*", **k}]}
    assert not any("cloudtrail" in o for o in rights([admin, deny()]))
    assert any("cloudtrail" in o for o in rights([admin, deny(Condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}})]))
    assert any("cloudtrail" in o for o in rights([admin, deny(Resource="arn:aws:cloudtrail:us-east-1:1:trail/x")]))
    keep = rights([{"Statement": [{"Effect": "Allow", "NotAction": "kms:*", "Resource": "*"}]}])
    assert "kms.amazonaws.com:DisableKey" not in keep and "ec2.amazonaws.com:DeleteSnapshot" in keep
    contributor = {"permissions": [{"actions": ["*"], "notActions": ["Microsoft.Compute/disks/delete"]}]}
    az = rights([contributor])
    assert "Microsoft.Compute/snapshots/delete" in az and "Microsoft.Compute/disks/delete" not in az
    assert rights([]) == frozenset()


def test_what_goes_on_after_the_attack():
    acts, _, _, ops = read_deployment(load_deployment(name="aws"))
    assert outlook(acts, ops) == {"management events": "kept", "object-level events": "until repaired", "volume snapshots": "until repaired",
                                  "configuration history": "until repaired", "backups": "until repaired"}
    fixed = [o for o in ops if EFFECTS["operations"][o].get("catalogue", True)]
    assert outlook(acts, fixed)["configuration history"] == "kept"            # no catalogue operation stops AWS Config
    assert not stoppable("aws.event_history", ops) and stoppable("aws.trail_s3", ops)
    assert not stoppable("aws.cwlogs", ["logs.amazonaws.com:PutRetentionPolicy"])


# --- Theorem 1: an attacker who picks the worst moment -----------------------------------------------------------------

def _lost(src, every, t0, notice, young, phase, late, step=20.0):
    """Seconds of activity from before t0 that are in neither the source nor the vault. Records come every ``step`` seconds;
    one from s is readable at s + late(), is taken by the first copy that starts after that, and that copy ends
    copy_s + busy*every later. The operation at t0 may remove it from max(t0 + notice, s + young) on."""
    copy = src.copy_s + src.busy * every
    lost, s = 0.0, t0 - 3 * src.age_s(every) - 5 * step
    while s <= t0:
        ready = s + late()
        start = phase + math.ceil((ready - phase) / every) * every
        if start + copy > max(t0 + notice, s + young):
            lost += step
        s += step
    return lost


def test_no_timing_and_no_operation_beats_the_bound():
    rng, reached = random.Random(4), []
    for _ in range(60):
        src = Source("e", rng.choice([0, 300, 1200]), rng.choice([0, 30, 600]), busy=rng.choice([0, 0.1]))
        every = max(rng.uniform(600, 7200), src.fastest_s)
        y, phase = src.age_s(every), rng.uniform(0, every)
        floor = rng.choice([0.0, 0.0, 0.5 * y, y, 3 * y])
        notice, young = rng.choice([(floor, 0.0), (0.0, floor), (floor, floor)])
        worst = max(_lost(src, every, 1e6 + k * every / 40, notice, young, phase, lambda: src.delay_s) for k in range(40))
        varied = max(_lost(src, every, 1e6 + k * every / 10, notice, young, phase, lambda: rng.uniform(0, src.delay_s)) for k in range(10))
        assert max(worst, varied) <= (0 if y <= floor else y) + 20.0, (src, every, floor)
        if floor == 0:
            reached.append(worst / y)
    assert min(reached) > 0.93                      # the bound is tight: some moment costs almost all of it


def test_copying_after_an_alert_saves_nothing_without_a_floor():
    assert not reaction_saves(0, notice_s=0.0, copy_s=1.0)
    assert reaction_saves(7 * DAY, notice_s=600, copy_s=1800)
    late = [a for a, x in EFFECTS["arms"].items() if x["effect"] == "removes" and not reaction_saves(x["floor_hours"] * HOUR, 0, 30)]
    assert len(late) == 16


def test_what_is_exposed_now():
    assert exposed_since(10_000, 9_000, Source("e", 1200, 30)) == 7_800


# --- Theorem 2: the plan -----------------------------------------------------------------------------------------------

def _random_case(rng, n_sources=4):
    srcs = [Source(f"s{i}", rng.choice([0, 300, 1200]), rng.choice([30, 600]), cost=rng.choice([1, 2, 5]), busy=rng.choice([0, 0, .2])) for i in range(n_sources)]
    acts = [Activity(f"a{i}", tuple(rng.sample([s.name for s in srcs], rng.randint(1, 2))), rate=rng.choice([1, 3, 10])) for i in range(3)]
    floors = {s.name: rng.choice([0.0, 0.0, 6 * HOUR, DAY, 30 * DAY]) for s in srcs}
    return acts, srcs, floors


def test_the_square_root_rule():
    srcs = [Source("a", 0, 0, cost=1), Source("b", 0, 0, cost=4)]
    acts = [Activity("x", ("a",), rate=4), Activity("y", ("b",), rate=1)]
    p = plan(acts, srcs, {"a": 0, "b": 0}, 8)
    # sqrt(c·w) = 2 and 2, so each gets half the budget: 4 copies of a, 1 copy of b a day
    assert p.step("a").every_s == pytest.approx(DAY / 4) and p.step("b").every_s == pytest.approx(DAY)
    assert p.worst == pytest.approx((2 + 2) ** 2 / 8 * DAY) and p.units_per_day == pytest.approx(8)


def test_plan_beats_random_schedules_of_the_same_cost():
    rng = random.Random(9)
    for _ in range(40):
        acts, srcs, floors = _random_case(rng)
        budget = rng.choice([4, 20, 100])
        by = {s.name: s for s in srcs}
        try:
            p = plan(acts, srcs, floors, budget)
        except AheadError:
            continue
        assert p.units_per_day <= budget * (1 + 1e-9)
        assert all(st.every_s >= by[st.source].fastest_s - 1e-6 for st in p.steps)
        for _ in range(400):
            keep = {a.name: rng.choice(a.sources) for a in acts}
            used = sorted(set(keep.values()))
            share = [rng.expovariate(1) for _ in used]
            every = {s: max(by[s].cost * DAY / (budget * x / sum(share)), by[s].fastest_s) for s, x in zip(used, share)}
            q = ahead._plan(every, keep, acts, by, floors, budget)
            assert p.worst <= q.worst * (1 + 1e-9)


def test_plan_is_never_worse_than_equal_intervals():
    rng = random.Random(10)
    ratios = []
    for _ in range(200):
        acts, srcs, floors = _random_case(rng)
        p, q = (f(acts, srcs, floors, 20) for f in (plan, equal_intervals))
        assert p.worst <= q.worst * (1 + 1e-9)
        ratios.append(q.worst / p.worst if p.worst else math.inf)
    assert sorted(ratios)[100] > 1.3


def _worst(copies, sources, period):
    """Largest loss just before a copy ends, over a repeating schedule [(start, source)], when delays are at their longest."""
    out, runs = 0.0, sorted((t + r * period, s) for t, s in copies for r in range(4))
    for t, s in runs:
        if 2 * period <= t < 3 * period:
            end = t + sources[s].copy_s
            saved = [u - sources[v].delay_s for u, v in runs if u + sources[v].copy_s < end - 1e-9]
            out = max(out, end - max(saved))
    return out


def test_no_mix_of_sources_and_no_irregular_schedule_does_better():
    # Theorem 2 for one activity: with worst case L, a schedule costs at least min cost / (L - delay - copy time) per second
    rng = random.Random(12)
    for _ in range(4000):
        srcs = [Source(f"s{i}", rng.choice([0, 1, 5]), rng.choice([0, .5]), cost=rng.choice([1, 2, 4])) for i in range(3)]
        period = rng.uniform(5, 40)
        copies = [(rng.uniform(0, period), rng.randrange(3)) for _ in range(rng.randint(1, 6))]
        worst = _worst(copies, srcs, period)
        spent = sum(srcs[s].cost for _, s in copies) / period
        possible = [s.cost / (worst - s.delay_s - s.copy_s) for s in srcs if worst > s.delay_s + s.copy_s]
        assert possible and spent >= min(possible) * (1 - 1e-9)
    even = [Source("s0", 1, .5, cost=2)] * 3
    assert _worst([(0, 0), (3, 0), (6, 0)], even, 9) == pytest.approx(3 + 1 + .5)        # and equal gaps reach it


def test_records_never_expire_uncopied():
    # half a copy a day would do for the floor-less source, but it keeps its records for a day only
    acts, short = [Activity("x", ("a",)), Activity("y", ("b",))], Source("a", 600, 60, keeps_s=DAY)
    p = plan(acts, [short, Source("b", 0, 0, cost=9)], {"a": 0, "b": 0}, 3)
    assert short.age_s(p.step("a").every_s) <= DAY * (1 + 1e-9) and p.units_per_day <= 3 * (1 + 1e-9)
    with pytest.raises(AheadError, match="budget"):
        plan(acts[:1], [short], {"a": 0}, 0.9)


def test_a_source_nobody_can_touch_carries_the_activity():
    acts, srcs, floors, _ = read_deployment(load_deployment(name="aws"))
    p = plan(acts, srcs, floors, 8)
    assert p.worst_s["management events"] == 0 and "management events" in p.step("aws.event_history").protects
    assert "aws.cwlogs" not in {s.source for s in p.steps}               # a second copy of the same records is not needed
    assert p.step("aws.config").lossless and 22 * DAY < p.step("aws.config").every_s < 23 * DAY


def test_events_in_flight_when_a_source_is_stopped():
    acts, srcs, floors, ops = read_deployment(load_deployment(name="aws"))
    by = {s.name: s for s in srcs}
    assert by["aws.event_history"].tail_s == 0 and by["aws.config"].tail_s == by["aws.config"].delay_s == 1200
    p = plan(acts, srcs, floors, 8)
    assert p.step("aws.config").lossless and p.worst_s["configuration history"] == 1200
    assert "the last 20.0 min, still in flight" in ahead.report(load_deployment(name="aws"), 8)
    kept = [o for o in ops if not any(x["source"] == "aws.config" and x["effect"] == "stops" for x in EFFECTS["operations"][o]["effects"])]
    d = {**load_deployment(name="aws"), "operations": kept}
    assert plan(*read_deployment(d)[:3], 8).worst_s["configuration history"] == 0


def test_every_copy_uses_a_read_only_call():
    for name in ("aws", "azure"):
        d = load_deployment(name=name)
        assert all(s.api for s in read_deployment(d)[1])
        d["sources"][0]["api"] = "s3:PutObject"
        with pytest.raises(AheadError, match="read-only"):
            read_deployment(d)


def test_a_locked_out_reader_leaves_time_to_repair():
    d = load_deployment(name="aws")
    acts, srcs, floors, _ = read_deployment(d)
    _, _, full, _ = read_deployment({**d, "reader_repair_days": 0})
    assert (full["aws.config"] - floors["aws.config"], floors["aws.event_history"]) == (7 * DAY, 83 * DAY)
    st = plan(acts, srcs, floors, 8).step("aws.config")
    # a record not yet copied when the reader is locked out is younger than y: it still exists seven days later
    assert st.age_s + 7 * DAY <= full["aws.config"] * (1 + 1e-9)
    assert read_deployment({**d, "reader_repair_days": 60})[2]["aws.config"] == 0


def test_a_measured_floor_moves_the_budget():
    d = {**load_deployment(name="azure"), "reader_repair_days": 0}
    run = lambda **k: plan(*read_deployment({**d, **k})[:3], 8).worst
    day = run(measured_floor_hours={"azure.disks": 24, "azure.snapshots": 24})
    assert day < 0.25 * run()


def test_a_small_budget_still_gives_a_plan_or_says_so():
    acts, srcs = [Activity("x", ("a",))], [Source("a", 0, 0)]
    assert plan(acts, srcs, {"a": DAY}, 0.5).worst == pytest.approx(2 * DAY)       # cannot meet the floor: half a copy a day
    assert plan(acts, srcs, {"a": DAY}, 2).worst == 0
    assert plan(acts, srcs, {"a": math.inf}, 2).step("a").every_s == ahead.LONGEST


def test_a_large_budget_stops_at_the_fastest_interval():
    acts, srcs = [Activity("x", ("a",)), Activity("y", ("b",))], [Source("a", 0, 600), Source("b", 0, 1)]
    p = plan(acts, srcs, {"a": 0, "b": 0}, 1000)
    assert p.step("a").every_s == 600 and p.step("b").every_s == pytest.approx(DAY / (1000 - 144))


def test_measured_floor_risk():
    assert measured_floor_risk(39) == pytest.approx(0.074, abs=5e-4)
    assert measured_floor_risk(12) == pytest.approx(0.221, abs=5e-4)
    assert measured_floor_risk(59) < 0.05 < measured_floor_risk(58)


@pytest.mark.parametrize("bad", [
    lambda: Source("a", -1, 0), lambda: Source("a", 0, 0, busy=1), lambda: Activity("x", ("a",), rate=0),
    lambda: plan([Activity("x", ("b",))], [Source("a", 0, 0)], {"a": 0}, 1),
    lambda: plan([Activity("x", ("a",))], [Source("a", 0, 0)], {}, 1),
    lambda: plan([Activity("x", ("a",))], [Source("a", 0, 0)], {"a": 0}, 0),
    lambda: plan([Activity("x", ("a",))] * 2, [Source("a", 0, 0)], {"a": 0}, 1),
    lambda: measured_floor_risk(0), lambda: load_deployment(name="gcp")])
def test_refusals(bad):
    with pytest.raises(AheadError):
        bad()


def test_command_line(capsys, tmp_path):
    assert ahead.main(["aws"]) == 0
    out = capsys.readouterr().out
    assert "management events: before the attack, nothing; after it, kept" in out and "until repaired" in out
    d = load_deployment(name="azure")
    d["policies"] = [{"permissions": [{"actions": ["Microsoft.OperationalInsights/workspaces/tables/write"]}]}]
    f = tmp_path / "d.json"
    f.write_text(json.dumps(d), encoding="utf-8")
    assert ahead.main([str(f), "--budget", "4"]) == 0
    assert "1 operations the attacker may run" in capsys.readouterr().out
