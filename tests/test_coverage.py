"""TEDD v2: the exact comparison of two logging configurations (crosswitness.coverage)."""
import itertools
import json
import random

import pytest

from crosswitness import coverage as cv
from crosswitness.coverage import (Box, CoverageError, Recorder, box, compare, cond, covers, diagnostic_region,
                                   event_history_region, example, lifecycle_region, lost_example, records, records_lost,
                                   selector_region, trail_keys, trail_region)

HISTORY = Recorder("Event history", event_history_region(), untouchable=True)
MULTI = {"IsMultiRegionTrail": True, "IncludeGlobalServiceEvents": True}
MGMT = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}
BUCKET = {"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::markers/"]}


def trail(selectors=MGMT, settings=MULTI, logging=True):
    return Recorder("trail", trail_region(settings, selectors, logging=logging, home_region="us-west-2"))


def change(before, after):
    return compare([before, HISTORY], [after, HISTORY])


def lost(c):
    return {x.kind: x.lost for x in c.losses if x.lost != "nothing"}


# --- against brute force: every string that can matter is enumerated ---------------------------------------------------

def _strings(alphabet, length):
    return [""] + ["".join(t) for n in range(1, length + 1) for t in itertools.product(alphabet, repeat=n)]


def _random_cond(rng, alphabet, longest):
    pats = ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, longest))) for _ in range(6)]
    pick = lambda p: [x for x in pats if rng.random() < p]
    return cond(equals=pick(.12), starts=pick(.15), ends=pick(.12), not_equals=pick(.12), not_starts=pick(.12), not_ends=pick(.12))


def test_one_field_agrees_with_enumeration():
    # patterns of at most two letters from {a, b}: a prefix, a letter outside the patterns and a suffix need five
    words, rng, empty = _strings("abc", 5), random.Random(1), 0
    for _ in range(400):
        ins = [box(x=_random_cond(rng, "ab", 2)) for _ in range(rng.randint(1, 2))]
        outs = [box(x=_random_cond(rng, "ab", 2)) for _ in range(rng.randint(0, 3))]
        truth = any(all(b.holds({"x": w}) for b in ins) and not any(b.holds({"x": w}) for b in outs) for w in words)
        e = example(ins, outs)
        assert (e is not None) == truth
        empty += not truth
        if e is not None:
            assert all(b.holds(e) for b in ins) and not any(b.holds(e) for b in outs)
    assert 40 < empty < 360                      # both answers occur often


def test_several_fields_agree_with_enumeration():
    words, rng, empty = _strings("abc", 3), random.Random(2), 0
    events = [{"x": x, "y": y, "readOnly": r} for x in words for y in words for r in ("true", "false")]
    for _ in range(120):
        def b():
            c = {}
            if rng.random() < .8:
                c["x"] = _random_cond(rng, "ab", 1)
            if rng.random() < .8:
                c["y"] = _random_cond(rng, "ab", 1)
            if rng.random() < .5:
                c["readOnly"] = cond(rng.choice(["true", "false"]))
            return box(**c)
        ins, outs = [b()], [b() for _ in range(rng.randint(1, 4))]
        truth = any(ins[0].holds(e) and not any(o.holds(e) for o in outs) for e in events)
        assert (example(ins, outs) is not None) == truth
        empty += not truth
    assert 10 < empty < 110


# --- the catalogue's selector and trail changes ------------------------------------------------------------------------

def test_attacks_on_the_selectors_name_what_is_lost():
    off = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]}
    ro = {"EventSelectors": [{"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True}]}
    no_s3 = {"AdvancedEventSelectors": [{"FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "eventSource", "NotEquals": ["s3.amazonaws.com"]}]}]}
    with_data = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [BUCKET]}]}
    a, b, c, d = (change(trail(x), trail(y)) for x, y in ((MGMT, off), (MGMT, ro), (MGMT, no_s3), (with_data, MGMT)))
    assert lost(a) == {"management reads": "all", "management writes": "all"} and a.severity == 1
    assert lost(b) == {"management writes": "all"} and b.severity == 1
    assert lost(c) == {"management reads": "part", "management writes": "part"}
    assert all(x.example["eventSource"] == "s3.amazonaws.com" for x in c.losses if x.lost == "part")
    # object reads and writes are data events: Event history never has them, so nothing records them any more
    assert lost(d) == {"S3 object reads": "all", "S3 object writes": "all"} and d.severity == 2
    assert "no longer recorded anywhere" in d.text() and "Event history" in a.text()


def test_stopping_deleting_or_narrowing_the_trail():
    stop = change(trail(), trail(logging=False))
    assert lost(stop) == {"management reads": "all", "management writes": "all"} and stop.losses[0].still_in == ("Event history",)
    gone = compare([trail(), HISTORY], [HISTORY])
    assert lost(gone) == lost(stop)
    one_region = change(trail(), trail(settings={"IsMultiRegionTrail": False, "IncludeGlobalServiceEvents": True}))
    assert lost(one_region) == {"management reads": "part", "management writes": "part"}   # UpdateTrail, not in the catalogue
    no_global = change(trail(settings={"IsMultiRegionTrail": False}), trail(settings={"IsMultiRegionTrail": False, "IncludeGlobalServiceEvents": False}))
    assert lost(no_global) == {"management reads": "part", "management writes": "part"}


SAME = [
    {"EventSelectors": [{"ReadWriteType": "ReadOnly"}, {"ReadWriteType": "WriteOnly"}]},
    {"AdvancedEventSelectors": [{"Name": "all management", "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]},
    {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "readOnly", "Equals": [v]}]}
                                for v in ("true", "false")]},
    {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [BUCKET]}]},
]


@pytest.mark.parametrize("new", SAME)
def test_a_rewrite_or_a_wider_setting_loses_nothing(new):
    c = change(trail(), trail(new))
    assert not c.loses_evidence and c.severity == 0 and c.text().startswith("Nothing is lost")


def test_v1_calls_some_of_these_a_narrowing():
    from crosswitness.tedd import selectors_superset
    assert [selectors_superset(MGMT, n) for n in SAME] == [False, False, False, True]


def test_a_filter_on_the_attackers_own_identity_is_found():
    """Advanced selectors can leave out one identity: a trail that looks healthy and passes every heartbeat."""
    new = {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]},
           {"Field": "userIdentity.arn", "NotEquals": ["arn:aws:iam::111122223333:user/mallory"]}]}]}
    c = change(trail(), trail(new))
    assert lost(c) == {"management reads": "part", "management writes": "part"}
    assert c.losses[0].example["userIdentity.arn"].endswith("user/mallory")


def test_a_replacement_trail_counts_only_if_it_records_as_much():
    old, new = trail(), Recorder("new trail", trail_region(MULTI, MGMT))
    assert compare([old, new], [new]).severity == 1                    # one copy fewer, nothing lost
    weak = Recorder("new trail", trail_region(MULTI, {"EventSelectors": [{"ReadWriteType": "WriteOnly"}]}))
    c = compare([old, weak], [weak])
    assert {x.kind for x in c.losses if x.nowhere} == {"management reads"}


def test_two_recorders_can_cover_a_class_together():
    parts = [Recorder(f"trail {v}", trail_region(MULTI, {"EventSelectors": [{"ReadWriteType": v}]})) for v in ("ReadOnly", "WriteOnly")]
    c = compare([trail(), *parts], parts)
    assert c.severity == 1 and all(not x.nowhere for x in c.losses)


# --- Azure -------------------------------------------------------------------------------------------------------------

SUB, ACC = "/subscriptions/S", "/subscriptions/S/resourceGroups/g/providers/Microsoft.Storage/storageAccounts/m"


def test_azure_settings():
    classes = cv.azure_classes(SUB, ACC)
    native = Recorder("Activity Log", cv.activity_log_region(SUB), untouchable=True)
    sub = {"properties": {"logs": [{"category": c, "enabled": True} for c in cv.ACTIVITY_CATEGORIES]}}
    res = lambda *cats: {"logs": [{"category": c, "enabled": True} for c in cats]}
    ws = lambda s, r: Recorder("workspace", diagnostic_region(s, SUB) + diagnostic_region(r, ACC))
    full = res(*cv.STORAGE_CATEGORIES)
    a = compare([ws(sub, full), native], [ws(None, full), native], classes)
    b = compare([ws(sub, full), native], [ws(sub, None), native], classes)
    narrowed = compare([ws(sub, full), native], [ws(sub, res("StorageWrite", "StorageDelete")), native], classes)
    assert lost(a) == {"control-plane operations": "all"} and a.severity == 1
    assert set(lost(b)) == {"blob reads", "blob writes", "blob deletions"} and b.severity == 2
    assert lost(narrowed) == {"blob reads": "all"} and narrowed.severity == 2        # diagnosticSettings/write: no rule, no scenario
    grouped = {"logs": [{"categoryGroup": "allLogs", "enabled": True}]}
    assert not compare([ws(sub, full), native], [ws(sub, grouped), native], classes).loses_evidence


# --- lifecycle rules ---------------------------------------------------------------------------------------------------

def _rule(prefix=None, status="Enabled", days=1):
    return {"Rules": [{"Status": status, "Expiration": {"Days": days}, "Filter": {} if prefix is None else {"Prefix": prefix}}]}


@pytest.mark.parametrize("config, hits", [(_rule(), True), (_rule("AWSLogs/"), True), (_rule("AWSLogs/222222222222/"), False),
                                          (_rule("*"), False), (_rule(status="Disabled"), False)])
def test_which_log_files_a_lifecycle_rule_expires(config, hits):
    region = lifecycle_region(config)
    assert any(example([trail_keys("111111111111"), r]) for r in region) is hits


def test_the_request_as_cloudtrail_records_it():
    """The rule of Stratus Red Team's cloudtrail-lifecycle-rule technique, as in the public records: S3 takes the prefix
    literally, and no CloudTrail file name starts with an asterisk."""
    params = {"LifecycleConfiguration": {"Rule": {"Expiration": {"Days": 1}, "Filter": {"Prefix": "*"}, "ID": "x", "Status": "Enabled"}}}
    region = lifecycle_region(params)
    assert len(region) == 1 and not records(region, {"key": "AWSLogs/111111111111/CloudTrail/x.json.gz"})
    whole = {"LifecycleConfiguration": {"Rule": {"Expiration": {"Days": 2}, "Filter": "", "Status": "Enabled"}}}
    assert records(lifecycle_region(whole), {"key": "anything"})


# --- parsing and refusals ----------------------------------------------------------------------------------------------

def test_both_spellings_and_the_default():
    api = selector_region(MGMT)
    assert api == selector_region({"eventSelectors": [{"readWriteType": "All", "includeManagementEvents": True}]}) == selector_region(None)
    empty = {"eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": False,
                                 "dataResources": [{"type": "AWS::S3::Object", "values": []}]}]}
    assert selector_region(empty) == ()                                 # the public PutEventSelectors: records nothing


def test_function_names_are_exact_and_buckets_are_prefixes():
    f = lambda kind, v: selector_region({"EventSelectors": [{"IncludeManagementEvents": False, "DataResources": [{"Type": kind, "Values": [v]}]}]})
    pay, payments = (f("AWS::Lambda::Function", f"arn:aws:lambda:us-east-1:1:function:{n}") for n in ("pay", "payments"))
    assert not covers(pay, payments)
    assert covers(f("AWS::Lambda::Function", "arn:aws:lambda"), payments)
    assert covers(f("AWS::S3::Object", "arn:aws:s3:::b/"), f("AWS::S3::Object", "arn:aws:s3:::b/logs/"))


def test_refusals():
    with pytest.raises(CoverageError, match="operator"):
        selector_region({"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventName", "Contains": ["x"]}]}]})
    with pytest.raises(CoverageError, match="ReadWriteType"):
        selector_region({"EventSelectors": [{"ReadWriteType": "Both"}]})
    with pytest.raises(CoverageError, match="unique"):
        compare([trail(), trail()], [trail()])
    with pytest.raises(CoverageError, match="category group"):
        diagnostic_region({"logs": [{"categoryGroup": "custom", "enabled": True}]}, SUB)
    with pytest.raises(CoverageError, match="one Cond"):
        Box((("x", cond("a")), ("x", cond("b"))))


def test_replay_counts_real_events():
    evs = [{"eventCategory": "Management", "readOnly": r, "eventSource": s} for r in ("true", "false") for s in ("s3.amazonaws.com", "iam.amazonaws.com")]
    evs.append({"eventCategory": "Data", "readOnly": "true"})
    ro = {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]}
    assert records_lost(evs, [trail()], [trail(ro)]) == (4, 2, 2)
    assert records_lost(evs, [trail(), HISTORY], [trail(ro), HISTORY]) == (4, 2, 0)


def test_a_large_configuration_is_still_fast():
    """CloudTrail allows 500 conditions on a trail."""
    import time
    arns = [f"arn:aws:s3:::bucket-{i:03}/" for i in range(200)]
    sel = lambda xs: {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                      {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}, {"Field": "resources.ARN", "StartsWith": xs}]}]}
    t = time.perf_counter()
    assert covers(selector_region(sel(arns[::-1])), selector_region(sel(arns)))
    e = lost_example(selector_region(sel(arns)), selector_region(sel(arns[:57] + arns[58:])))
    assert e["resources.ARN"].startswith("arn:aws:s3:::bucket-057/")
    assert time.perf_counter() - t < 5
    json.dumps(e)


# --- a stream of audit records -----------------------------------------------------------------------------------------

def _call(call, minute, error=None, **params):
    return {"eventTime": f"2026-12-01T10:{minute:02d}:00Z", "eventName": call, "awsRegion": "ap-south-1", "recipientAccountId": "111122223333",
            "requestParameters": params, **({"errorCode": error} if error else {})}


def test_follow_keeps_the_state_and_judges_each_call():
    ro = [{"readWriteType": "ReadOnly", "includeManagementEvents": True}]
    calls = [_call("CreateTrail", 0, name="t", s3BucketName="b", isMultiRegionTrail=True), _call("StartLogging", 1, name="t"),
             _call("PutEventSelectors", 2, trailName="t", eventSelectors=ro), _call("PutEventSelectors", 3, trailName="t", eventSelectors=ro),
             _call("StopLogging", 4, error="AccessDenied", name="t"), _call("RunInstances", 5), _call("UpdateTrail", 6, name="t", s3BucketName="evil"),
             _call("StopLogging", 7, name="arn:aws:cloudtrail:ap-south-1:111122223333:trail/t"), _call("DeleteTrail", 8, name="t")]
    out = list(cv.follow(calls))
    assert [f.record["eventName"] for f in out] == [c["eventName"] for i, c in enumerate(calls) if i not in (4, 5)]
    assert [f.change.severity for f in out] == [0, 0, 1, 0, 1, 1, 0] and not any(f.assumed for f in out)
    assert lost(out[2].change) == {"management writes": "all"}
    assert lost(out[4].change) == {"management reads": "all"} and out[4].change.losses[0].still_in == ("trail t to evil", "Event history")


def test_follow_says_when_it_had_to_assume_the_state_before():
    f, = cv.follow([_call("StopLogging", 0, name="old")])
    assert f.assumed and f.change.severity == 1
    known = {("111122223333", "old"): {"settings": {"IsMultiRegionTrail": True}, "selectors": {"EventSelectors": [{"IncludeManagementEvents": False, "DataResources": [BUCKET]}]}, "logging": True}}
    f, = cv.follow([_call("StopLogging", 0, name="old")], known)
    assert not f.assumed and lost(f.change) == {"S3 object reads": "all", "S3 object writes": "all"} and f.change.severity == 2


def test_a_second_trail_that_still_records_is_named():
    both = [_call("CreateTrail", 0, name="a", s3BucketName="x", isMultiRegionTrail=True), _call("CreateTrail", 1, name="b", s3BucketName="y", isMultiRegionTrail=True)]
    *_, f = cv.follow([*both, _call("DeleteTrail", 2, name="a")])
    assert f.change.severity == 1 and f.change.losses[0].still_in == ("trail b to y", "Event history")


# --- the frozen predictions --------------------------------------------------------------------------------------------

def test_computed_losses_equal_the_predictions_frozen_before_any_trial():
    """S1 A-D, S2 A-C, S3 A and B, V4 C: what the comparison computes is what was read from the documentation by hand on 14 Dec 2026."""
    from importlib import resources
    cells = json.loads(resources.files("crosswitness").joinpath("data/prediction_cells.json").read_text(encoding="utf-8"))["cells"]
    data = {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [BUCKET]}]}
    mgmt_only = lambda **k: {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [BUCKET], **k}]}
    adv = {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "eventSource", "NotEquals": ["s3.amazonaws.com"]}]}]}
    aws = {"S1 A": trail(mgmt_only(IncludeManagementEvents=False)), "S1 B": trail(mgmt_only(ReadWriteType="ReadOnly")), "S1 C": trail(adv), "S1 D": trail(MGMT),
           "S2 A": trail(logging=False), "S2 B": None, "S2 C": Recorder("trail to another bucket", trail(data).region), "V4 C": Recorder("trail under another key", trail(data).region)}
    for arm, after in aws.items():
        c = compare([trail(data), HISTORY], [*([after] if after else []), HISTORY])
        predicted_lost = {w for s, w in cells[arm]["lost"] if s == "aws.trail_s3"}
        writes = next(x for x in c.losses if x.kind == "management writes")
        # the campaign's management marker is a bucket-tagging call: an S3 management write
        assert (writes.lost != "nothing") == (predicted_lost == {"after"}), arm
        assert (["aws.event_history", "all"] in cells[arm]["kept"]) == ("Event history" in writes.still_in), arm
        assert c.loses_evidence
    sub, acc = "/subscriptions/x", "/subscriptions/x/storageaccounts/m"
    control = diagnostic_region({"logs": [{"category": "Administrative", "enabled": True}]}, sub)
    blobs = diagnostic_region({"logs": [{"categoryGroup": "allLogs", "enabled": True}]}, acc)
    native = Recorder("Activity Log", cv.activity_log_region(sub), untouchable=True)
    full = Recorder("workspace", control + blobs)
    a, b = (compare([full, native], [Recorder("workspace", r), native], cv.azure_classes(sub, acc)) for r in (blobs, control))
    assert a.severity == 1 and lost(a) == {"control-plane operations": "all"} and ["azure.activity_log", "all"] in cells["S3 A"]["kept"]
    assert b.severity == 2 and set(lost(b)) == {"blob reads", "blob writes", "blob deletions"} and cells["S3 B"]["lost"] == [["azure.workspace", "after/azure_blob"]]
