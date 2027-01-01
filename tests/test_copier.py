"""VEPA's runner (crosswitness.copier): simulated sources, botocore's Stubber and a fake az. No cloud account is touched."""
import gzip
import io
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from botocore.response import StreamingBody
from botocore.session import Session as BotoSession
from botocore.stub import Stubber

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import technique_benchmark as bench  # noqa: E402
from crosswitness import copier, tally  # noqa: E402
from crosswitness.ahead import AheadError, Source, Step  # noqa: E402
from crosswitness.collect.session import CollectError, ReadOnlyClient  # noqa: E402
from crosswitness.copier import Copier, Incomplete, Item, check_vault  # noqa: E402

T0 = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc).timestamp()
SRC = Source("log", delay_s=600, copy_s=60, keeps_s=90 * 86400, api="s3:GetObject")
STEP = Step("log", 3600, 0.0, SRC.age_s(3600), ("events",))


class Log:
    """A simulated source: id -> (event time, time it becomes readable)."""

    def __init__(self, records, says_arrival=False, took=30.0):
        self.records, self.says_arrival, self.took = dict(records), says_arrival, took
        self.clock, self.asked, self.unreadable, self.fails = bench.Clock(T0), [], set(), False

    def __call__(self, since, until, have):
        self.asked.append((since, until))
        self.clock.sleep(self.took)
        for k, (at, readable) in sorted(self.records.items()):
            if (readable if self.says_arrival else at) >= since and readable <= until:
                arrived = readable if self.says_arrival else None
                yield Item(k, at, error="AccessDenied") if k in self.unreadable else Item(k, at, None if have(k) else f"body of {k}", arrived)
        if self.fails:
            raise Incomplete("throttled")


def make(tmp_path, log, src=SRC, step=STEP, **kw):
    return Copier(src, step, log, tmp_path / "vault", clock=log.clock, sleep=log.clock.sleep, **kw)


def after(log, seconds):
    log.clock.t = T0 + seconds


def test_the_vault_holds_every_event_the_theorem_promises():
    r = bench.rehearsals(60)
    assert r["broken"] == r["false_reports"] == r["vault_problems"] == 0 and 10 < r["with_floor"] < 50
    assert r["deepest_no_floor"] <= 1.0


def test_the_rehearsal_would_notice_a_bad_runner(monkeypatch):
    late = lambda self: self.clock() if self.started is None else self.started + 2 * self.step.every_s
    monkeypatch.setattr(Copier, "next_start", late)
    r = bench.rehearsals(60)
    assert r["broken"] and r["false_reports"]


def test_a_pass_copies_what_is_new_and_records_it(tmp_path):
    log = Log({"a": (T0 - 9000, T0 - 8900), "b": (T0 - 300, T0 - 200)})
    c = make(tmp_path, log)
    assert c.exposed_since() == float("-inf")
    p = c.copy()
    assert p.complete and p.new == 2 and not p.problems and c.exposed_since(T0 + 99) == T0 - 600
    log.records["c"] = (T0 + 100, T0 + 700)
    after(log, 3600)
    p = c.copy()
    assert p.new == 1 and not p.problems and log.asked[-1] == (T0 - 1200, T0 + 3600)      # reads back twice the delay
    vault = tmp_path / "vault"
    held = [json.loads(x) for f in sorted((vault / "log").glob("*.jsonl")) for x in f.read_text(encoding="utf-8").splitlines()]
    assert [h["id"] for h in held] == ["a", "b", "c"] and held[2]["body"] == "body of c"
    assert check_vault(vault) == []


def test_restart_goes_on_where_it_stopped(tmp_path):
    log = Log({"a": (T0 - 300, T0 - 200)})
    make(tmp_path, log).copy()
    after(log, 1800)
    c = make(tmp_path, log)
    assert c.last == T0 and c.next_start() == T0 + 3600 and "a" in c.items
    after(log, 3600)
    assert c.copy().new == 0 and [f.name for f in sorted((tmp_path / "vault" / "log").glob("pass-*.json"))] == ["pass-000001.json", "pass-000002.json"]


def test_two_processes_share_a_vault(tmp_path):
    log = Log({"a": (T0 - 300, T0 - 200)})
    one, two = make(tmp_path, log), make(tmp_path, log)
    one.copy()
    after(log, 600)
    assert two.copy().new == 0 and two.n == 2 and check_vault(tmp_path / "vault") == []


@pytest.mark.parametrize("says_arrival", [True, False])
def test_a_record_later_than_the_delay_is_copied_and_reported(tmp_path, says_arrival):
    log = Log({}, says_arrival)
    c = make(tmp_path, log)
    c.copy()
    log.records = {"late": (T0 - 900, T0 + 60), "in time": (T0 + 10, T0 + 600)}
    after(log, 3600)
    p = c.copy()
    assert p.new == 2 and len(p.problems) == 1 and p.problems[0].startswith("delay: a record became readable 1")
    log.records["again in time"] = (T0 + 3650, T0 + 4000)
    after(log, 7200)
    assert not c.copy().problems


def test_a_slow_or_late_pass_is_reported(tmp_path):
    log = Log({})
    c = make(tmp_path, log)
    c.copy()
    after(log, 3600)
    log.took = 61
    assert c.copy().problems[0].startswith("time: records reached the vault only at age")
    log.took = 30
    after(log, 7300)                                        # 100 s late, and a copy may take 60 s
    assert c.copy().problems[0].startswith("time:")
    after(log, 7300 + 3600)
    assert not c.copy().problems


def test_a_record_that_vanishes_below_the_floor_is_reported(tmp_path):
    log = Log({"old": (T0 - 1000, T0 - 900), "young": (T0 - 100, T0 - 50)})
    c = make(tmp_path, log, floor=4500)
    c.copy()
    log.records = {}
    after(log, 3600)
    p = c.copy()                                            # their ages are now 4,600 and 3,700 s
    assert p.problems == ("floor: 2 records copied earlier are gone from the source, 1 of them younger than its floor",)


def test_an_unreadable_record_hides_nothing_and_is_read_later(tmp_path):
    log = Log({"a": (T0 - 300, T0 - 200), "z": (T0 - 250, T0 - 150)})
    log.unreadable = {"a"}
    c = make(tmp_path, log)
    p = c.copy()
    assert not p.complete and p.new == 1 and "1 unreadable, the first is a: AccessDenied" in p.problems[0]
    assert c.last is None and c.next_start() == T0 + 360    # soon again
    after(log, 9 * 3600)
    log.unreadable = set()
    assert c.copy().complete and set(c.items) == {"a", "z"}


def test_names_chosen_by_an_attacker_do_no_harm(tmp_path):
    odd = "logs/../../x\u2028{\"seq\": 0}\n\x00"
    log = Log({odd: (T0 - 300, T0 - 200), "locked" + odd: (T0 - 300, T0 - 200)})
    log.unreadable = {"locked" + odd}
    p = make(tmp_path, log).copy()
    assert p.new == 1 and "1 unreadable" in p.problems[0] and check_vault(tmp_path / "vault") == []
    assert {f.name for f in tmp_path.rglob("*") if f.is_file()} == {"custody.jsonl", "custody.jsonl.lock", "copier.lock", "pass-000001.json", "pass-000001.jsonl"}


def test_a_cut_reading_does_not_count(tmp_path):
    log = Log({"a": (T0 - 300, T0 - 200)})
    c = make(tmp_path, log)
    c.copy()
    log.fails = True
    log.records["b"] = (T0 + 100, T0 + 200)
    after(log, 3600)
    p = c.copy()
    assert not p.complete and p.new == 1 and "Incomplete: throttled" in p.problems[0] and c.last == T0 and c.exposed_since() == T0 - 600
    log.fails = False
    after(log, 3960)
    p = c.copy()
    assert p.complete and log.asked[-1][0] == T0 - 1200 and p.problems[0].startswith("time:")


def test_check_vault_finds_changes(tmp_path):
    log = Log({"a": (T0 - 300, T0 - 200), "b": (T0 - 200, T0 - 100)})
    c = make(tmp_path, log)
    c.copy()
    vault = tmp_path / "vault"
    bundle, manifest = vault / "log" / "pass-000001.jsonl", vault / "log" / "pass-000001.json"
    good = bundle.read_text(encoding="utf-8")
    bundle.write_text(good.replace("body of a", "body of A"), encoding="utf-8", newline="\n")
    assert check_vault(vault) == ["log/pass-000001.json: a is missing or changed"]
    bundle.write_text(good, encoding="utf-8", newline="\n")
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace('"complete": true', '"complete": false'), encoding="utf-8", newline="\n")
    assert check_vault(vault) == ["log/pass-000001.json: missing or changed"]
    manifest.write_text(text, encoding="utf-8", newline="\n")
    (vault / "log" / "pass-000002.json").write_text(text, encoding="utf-8", newline="\n")
    assert check_vault(vault) == ["log/pass-000002.json: not in the custody log"]


# --- readers ---------------------------------------------------------------------------------------------------------

def client(service):
    return ReadOnlyClient(BotoSession().create_client(service, region_name="us-east-1", aws_access_key_id="testing",
                                                      aws_secret_access_key="testing"), service)


def log_file(*times):
    data = gzip.compress(json.dumps({"Records": [{"eventTime": t, "eventID": t} for t in times]}).encode())
    return data, {"Body": StreamingBody(io.BytesIO(data), len(data))}


def test_trail_files_are_kept_as_they_are(tmp_path):
    s3, prefix = client("s3"), "AWSLogs/000000000000/CloudTrail/us-east-1/"
    noon = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    data, answer = log_file("2026-12-20T11:50:00Z", "2026-12-20T11:52:00Z")
    junk = b"not a log file"
    entry = lambda k, tag, size: {"Key": prefix + k, "ETag": f'"{tag}"', "LastModified": noon.replace(hour=11, minute=55), "Size": size}
    list1 = {"Bucket": "b", "Prefix": prefix + "2026/12/20/"}
    src = Source("aws.trail_s3", 600, 60, api="s3:GetObject")
    with Stubber(s3._client) as st:
        st.add_response("list_objects_v2", {"IsTruncated": True, "NextContinuationToken": "n", "Contents": [
            entry("2026/12/20/big", "9", 10**12), entry("2026/12/20/junk", "2", 14), entry("2026/12/20/locked", "3", 5)]}, list1)
        st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(junk), len(junk))}, {"Bucket": "b", "Key": prefix + "2026/12/20/junk"})
        st.add_client_error("get_object", "KMS.DisabledException", expected_params={"Bucket": "b", "Key": prefix + "2026/12/20/locked"})
        st.add_response("list_objects_v2", {"IsTruncated": False, "Contents": [entry("2026/12/20/x.json.gz", "1", len(data))]},
                        {**list1, "ContinuationToken": "n"})
        st.add_response("get_object", answer, {"Bucket": "b", "Key": prefix + "2026/12/20/x.json.gz"})
        clock = bench.Clock(noon.timestamp())
        c = Copier(src, Step(src.name, 3600, 0.0, src.age_s(3600), ()), copier.aws_trail_files({"s3": s3}, {"bucket": "b", "prefix": prefix}),
                   tmp_path, clock=clock, sleep=clock.sleep, first_s=3600)
        p = c.copy()
        assert p.new == 2 and not p.complete and p.problems[0].startswith("2 unreadable, the first is") and "larger than" in p.problems[0]
        st.assert_no_pending_responses()
    item = next(i for i in json.loads((tmp_path / "aws.trail_s3" / "pass-000001.json").read_text())["items"] if "x.json.gz" in i["id"])
    assert (tmp_path / "aws.trail_s3" / item["file"]).read_bytes() == data and item["at"] == noon.timestamp() - 600    # its oldest event
    assert check_vault(tmp_path) == []


def test_every_prefix_and_day_is_listed():
    seen, t = [], datetime(2026, 12, 31, 0, 30, tzinfo=timezone.utc).timestamp()
    s3 = type("S3", (), {"list_objects_v2": staticmethod(lambda **k: seen.append(k["Prefix"]) or {})})
    assert list(copier.aws_trail_files({"s3": s3}, {"bucket": "b", "prefix": ["a/", "d/"]})(t, t + 86400, set().__contains__)) == []
    assert seen == [p + d for p in ("a/", "d/") for d in ("2026/12/30/", "2026/12/31/", "2027/01/01/")]       # a year's turn, and the hour before


def test_event_history_and_log_group_page_to_the_end():
    ct, logs, t = client("cloudtrail"), client("logs"), datetime(2026, 12, 20, 11, 0, tzinfo=timezone.utc)
    window = {"StartTime": t, "EndTime": datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc), "MaxResults": 50}
    event = lambda i: {"EventId": i, "EventTime": t, "CloudTrailEvent": f"record {i}"}
    with Stubber(ct._client) as st:
        st.add_response("lookup_events", {"Events": [event("1")], "NextToken": "n"}, window)
        st.add_response("lookup_events", {"Events": [event("2")]}, {**window, "NextToken": "n"})
        got = list(copier.aws_event_history({"cloudtrail": ct}, {"pause_s": 0})(t.timestamp(), t.timestamp() + 3600, {"1"}.__contains__))
    assert [(i.id, i.body, i.at) for i in got] == [("1", None, t.timestamp()), ("2", "record 2", t.timestamp())]
    span = {"logGroupName": "g", "startTime": int(t.timestamp() * 1000), "endTime": int(t.timestamp() * 1000) + 3600000}
    with Stubber(logs._client) as st:
        st.add_response("filter_log_events", {"events": [], "nextToken": "n"}, span)           # an empty page is not the end
        st.add_response("filter_log_events", {"events": [{"eventId": "e", "timestamp": 1000, "ingestionTime": 61000, "message": "m"}]}, {**span, "nextToken": "n"})
        got = list(copier.aws_log_group({"logs": logs}, {"log_group": "g"})(t.timestamp(), t.timestamp() + 3600, set().__contains__))
    assert got == [Item("e", 1.0, "m", 61.0)]


def test_config_history_covers_deleted_resources():
    cfg, t = client("config"), datetime(2026, 12, 20, 11, 0, tzinfo=timezone.utc)
    with Stubber(cfg._client) as st:
        st.add_response("list_discovered_resources", {"resourceIdentifiers": [{"resourceType": "AWS::S3::Bucket", "resourceId": "b", "resourceDeletionTime": t}]},
                        {"resourceType": "AWS::S3::Bucket", "includeDeletedResources": True})
        st.add_response("get_resource_config_history", {"configurationItems": [{"configurationItemCaptureTime": t, "configurationStateId": "7", "configuration": "{}"}]},
                        {"resourceType": "AWS::S3::Bucket", "resourceId": "b", "earlierTime": t, "laterTime": t, "limit": 100})
        got = list(copier.aws_config_history({"config": cfg}, {"types": ["AWS::S3::Bucket"]})(t.timestamp(), t.timestamp(), set().__contains__))
    assert [i.id for i in got] == ["AWS::S3::Bucket/b@7"] and json.loads(got[0].body)["configuration"] == "{}"


def test_azure_readers_use_arrival_times_and_notice_caps():
    calls = []

    def az(args):
        calls.append(args)
        if args[1] == "activity-log":
            return json.dumps([{"eventDataId": "1", "eventTimestamp": "2026-12-20T11:00:00.1234567Z", "submissionTimestamp": "2026-12-20T11:03:00Z"}])
        return json.dumps([{"cw_id": "r", "TimeGenerated": "2026-12-20T11:00:00Z", "cw_arrived": "2026-12-20T11:06:00.5Z"}, {"cw_id": "s", "TimeGenerated": None, "cw_arrived": "2026-12-20T11:07:00Z"}])
    log = copier.azure_activity_log(az, {})
    (it,) = log(T0, T0 + 60, set().__contains__)
    assert round(it.arrived - it.at, 4) == 179.8765 and calls[0][:3] == ["monitor", "activity-log", "list"] and "2026-12-20T12:00:00+00:00" in calls[0]
    with pytest.raises(Incomplete, match="the cap"):
        list(copier.azure_activity_log(az, {"max_events": 1})(T0, T0 + 60, set().__contains__))
    rows = list(copier.azure_table(az, {"table": "StorageBlobLogs", "workspace_id": "w"})(T0, T0 + 60, set().__contains__))
    assert rows[0].arrived - rows[0].at == 360.5 and rows[1].at == rows[1].arrived and "ingestion_time() between (datetime(2026-12-20T12:00:00+00:00)" in calls[-1][-1]
    with pytest.raises(AheadError, match="bad table"):
        copier.azure_table(az, {"table": "T | union Secrets", "workspace_id": "w"})


ACCOUNT = "/subscriptions/0-1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/cwtest"
METER = {"operations": "all", "reader_repair_days": 0,
         "activities": [{"name": "how much was read", "sources": ["azure.meter"]}, {"name": "what there was to read", "sources": ["azure.blobs"]}],
         "sources": [{"name": "azure.meter", "api": "Microsoft.Insights/metrics/read", "delay_s": 600, "copy_s": 30, "keeps_days": 93},
                     {"name": "azure.blobs", "api": "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "delay_s": 0, "copy_s": 60}]}


def test_meter_and_listing_survive_the_account(tmp_path):
    """VEPA copies what TALLY needs; afterwards the account is gone, and TALLY reads the vault."""
    minute = datetime.fromtimestamp(T0 - 1200, timezone.utc).isoformat()
    names, gone = {"a/x.txt": 10, "a/y.txt": 4990, "b/z.txt": 77}, []

    def az(args):
        if gone:
            raise CollectError("ResourceNotFound")
        if args[1] == "metrics":
            assert args[args.index("--resource") + 1] == f"{ACCOUNT}/blobServices/default"
            point = lambda **kw: [{"metadatavalues": [{"name": {"value": "authentication"}, "value": "SAS"}], "data": [{"timeStamp": minute, **kw}]}]
            return json.dumps({"value": [{"name": {"value": "Transactions"}, "timeseries": point(total=2.0)},
                                         {"name": {"value": "Egress"}, "timeseries": point(total=6386.0, minimum=702.0, maximum=5684.0)}]})
        assert args[args.index("--account-name") + 1] == "cwtest"
        return json.dumps([{"name": n, "metadata": None, "properties": {"contentLength": s, "contentSettings": {"contentType": "text/plain"}, "etag": "1"}} for n, s in names.items()])
    clock = bench.Clock(T0)
    cfg = {"deployment": METER, "budget": 8, "vault": "vault", "read": {"azure.meter": {"reader": "azure_meter", "account": ACCOUNT},
                                                                         "azure.blobs": {"reader": "azure_listing", "account": ACCOUNT, "containers": ["box"]}}}
    cs, without = copier.copiers(cfg, {}, az, tmp_path, clock=clock, sleep=clock.sleep)
    assert not without and [c.copy().new for c in cs] == [1, 1]
    clock.t += 3600
    assert [c.copy().new for c in cs] == [0, 0]                       # nothing changed, nothing is stored again
    names["b/late.txt"] = 5
    clock.t += 3600
    passes = {c.source.name: c.copy() for c in cs}
    assert passes["azure.blobs"].new == 1 and not any(p.problems for p in passes.values())
    gone.append(True)
    assert not any(c.copy().complete for c in cs) and check_vault(tmp_path / "vault") == []
    kinds, blobs = tally.from_vault(tmp_path / "vault", T0 + 3600)
    assert [b.name for b in blobs] == ["box/a/x.txt", "box/a/y.txt", "box/b/z.txt"] and len(tally.from_vault(tmp_path / "vault")[1]) == 4
    f = tally.find(tally.together(kinds["SAS"].values()), tally.Listing(blobs))
    assert f.named and f.read == {"box/a/x.txt", "box/a/y.txt"} and tally.main([str(tmp_path / "vault")]) == 0
    with pytest.raises(AheadError, match="storage account"):
        copier.azure_meter(az, {"account": "cwtest' or true"})


@pytest.mark.parametrize("text, tail", [("2026-12-20T12:00:00Z", 0), ("2026-12-20T12:00:00.25Z", .25), ("2026-12-20T17:30:00+05:30", 0), ("2026-12-20T17:30:00.5+0530", .5)])
def test_times(text, tail):
    assert copier._posix(text) == T0 + tail


# --- configuration and command line ----------------------------------------------------------------------------------

def test_copiers_follow_the_plan(tmp_path):
    cs, without = copier.copiers(copier.EXAMPLE, {}, None, tmp_path)
    by = {c.source.name: c for c in cs}
    assert set(by) == {"aws.trail_s3", "aws.event_history", "aws.config", "aws.ebs", "aws.backup"} and without == []
    assert by["aws.config"].floor == 30 * 86400 and by["aws.config"].step.floor_s == 23 * 86400       # the week for the owner is not part of the floor
    with pytest.raises(AheadError, match="unknown reader"):
        copier.copiers({**copier.EXAMPLE, "read": {"aws.trail_s3": {"reader": "rm"}}}, {}, None, tmp_path)


def test_dry_run_calls_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(copier, "_clients", lambda cfg: pytest.fail("a dry run must not make clients"))
    f = tmp_path / "c.json"
    f.write_text(json.dumps({**copier.EXAMPLE, "read": {k: v for k, v in copier.EXAMPLE["read"].items() if k not in ("aws.ebs", "aws.backup")}}), encoding="utf-8")
    assert copier.main([str(f)]) == 0
    out = capsys.readouterr().out
    assert "aws.trail_s3: every 9.1 h with s3:GetObject" in out and "not copied: aws.backup, aws.ebs" in out and "dry run" in out
    assert not (tmp_path / "vault").exists()


def test_execute_checks_the_account_first(tmp_path, monkeypatch):
    import crosswitness.collect.__main__ as cli
    sts = client("sts")
    monkeypatch.setattr(cli, "_botocore_client", lambda profile, service, region: sts._client if service == "sts" else client(service)._client)
    f = tmp_path / "c.json"
    f.write_text(json.dumps(copier.EXAMPLE), encoding="utf-8")
    with Stubber(sts._client) as st:
        st.add_response("get_caller_identity", {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/x", "UserId": "x"}, {})
        with pytest.raises(CollectError, match="not in the session's allow-list"):
            copier.main([str(f), "--execute", "--once"])
    assert not (tmp_path / "vault").exists()


def test_once_runs_every_source(tmp_path, monkeypatch, capsys):
    fake = lambda aws, p: lambda since, until, have: [Item("1", until - 5, "x")]
    monkeypatch.setattr(copier, "_clients", lambda cfg: ({}, None, {"aws": "arn:aws:iam::000000000000:role/cw-reader"}))
    monkeypatch.setattr(copier, "AWS_READERS", {k: fake for k in copier.AWS_READERS})
    f = tmp_path / "c.json"
    f.write_text(json.dumps(copier.EXAMPLE), encoding="utf-8")
    assert copier.main([str(f), "--execute", "--once"]) == 0
    assert capsys.readouterr().out.count(": 1 new") == 5 and check_vault(tmp_path / "vault") == []
    log = [json.loads(x) for x in (tmp_path / "vault" / "custody.jsonl").read_text(encoding="utf-8").splitlines()]
    assert {e["actor"] for e in log} == {"arn:aws:iam::000000000000:role/cw-reader"} and {e["details"]["api"] for e in log} == {
        "s3:GetObject", "cloudtrail:LookupEvents", "config:GetResourceConfigHistory", "ebs:GetSnapshotBlock"}
    assert copier.main([str(f), "--check"]) == 0 and "the vault is whole" in capsys.readouterr().out
    next((tmp_path / "vault").rglob("pass-000001.jsonl")).write_text("", encoding="utf-8")
    assert copier.main([str(f), "--check"]) == 1 and "missing or changed" in capsys.readouterr().out


def test_clients_name_the_identity_they_act_as(monkeypatch):
    import crosswitness.collect.__main__ as cli
    import crosswitness.collect.session as session
    sts, me = client("sts"), {"Account": "000000000000", "Arn": "arn:aws:iam::000000000000:role/cw-reader", "UserId": "x"}
    monkeypatch.setattr(cli, "_botocore_client", lambda profile, service, region: sts._client if service == "sts" else client(service)._client)
    monkeypatch.setattr(session, "az_runner", lambda args, **k: json.dumps({"id": "s", "user": {"name": "reader@example.org"}}))
    with Stubber(sts._client) as st:
        for _ in range(2):
            st.add_response("get_caller_identity", me, {})
        aws, _, who = copier._clients({**copier.EXAMPLE, "azure": {"subscription_ids": ["s"]}})
    assert who == {"aws": me["Arn"], "azure": "reader@example.org"} and "s3" in aws
