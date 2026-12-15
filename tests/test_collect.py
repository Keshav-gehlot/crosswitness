"""RQ0 collector (crosswitness.collect): safety guards, probes, classification and export.

No test touches a cloud account: AWS clients are botocore clients with fake credentials behind
botocore's Stubber (no network), and Azure goes through a fake runner. Every observation written here
is mode "test", so the export must come out "synthetic".
"""
import copy
import gzip
import io
import json
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

import pytest
from botocore.response import StreamingBody
from botocore.session import Session as BotoSession
from botocore.stub import Stubber

from crosswitness.collect import record
from crosswitness.collect.__main__ import main as cli
from crosswitness.collect.classify import classify
from crosswitness.collect.markers import AwsMarkerWriter, MarkerRecord, marker_id, marker_times
from crosswitness.collect.probes import (ProbeResult, aws_cloudwatch_logs, aws_event_history, aws_s3_versions,
                                         aws_trail_s3, azure_activity_log, azure_log_analytics, marker_pattern)
from crosswitness.collect.session import (TEMPLATE, CollectError, ReadOnlyClient, Source, az_runner,
                                          check_aws_account, format_offset, load_session, parse_offset, schedule)
from crosswitness.custody import verify
from crosswitness.evaluate import evaluate, load_results

ACCT = "000000000000"
T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)


def client(service):
    return BotoSession().create_client(service, region_name="us-east-1", aws_access_key_id="testing",
                                       aws_secret_access_key="testing")


def body(data: bytes):
    return StreamingBody(io.BytesIO(data), len(data))


def write_session(tmp_path, name="s.json", **over):
    d = copy.deepcopy(TEMPLATE)
    d["vault"] = str(tmp_path / "vault")
    d.update(over)
    p = tmp_path / name
    p.write_text(json.dumps(d), encoding="utf-8")
    return p


# --- session and guards ----------------------------------------------------------------------------

def test_template_session_loads(tmp_path):
    s = load_session(write_session(tmp_path))
    assert s.horizon == timedelta(hours=24) and s.offsets[0] == timedelta(minutes=-5)
    assert [x.name for x in s.evidence_sources()] == ["aws.event_history", "aws.trail_s3"]


@pytest.mark.parametrize("over, msg", [
    ({"operation": "cloudtrail.amazonaws.com:PutEventSelectors"}, "not an operation of S2"),
    ({"scenario": "S99"}, "not in the catalogue"),
    ({"kind": "pilot"}, "kind"),
    ({"horizon": "+6h"}, "last offset"),
    ({"trial": "bad id with spaces"}, "trial id"),
    ({"aws": {**TEMPLATE["aws"], "operator_profile": "cw-reader"}}, "different identities"),
    ({"aws": {**TEMPLATE["aws"], "account_ids": []}}, "account_ids"),
    ({"sources": [{"name": "x", "probe": "aws_delete_everything"}]}, "unknown probe"),
    ({"sources": [{"name": "x", "probe": "azure_activity_log"}]}, "Azure probe without"),
    ({"sources": [{"name": "v", "probe": "aws_s3_versions", "recovers": "nope"}]}, "recovers unknown"),
])
def test_bad_sessions_rejected(tmp_path, over, msg):
    with pytest.raises(CollectError, match=msg):
        load_session(write_session(tmp_path, **over))


def test_azure_marker_resource_must_be_in_allowed_subscription(tmp_path):
    sub = "11111111-2222-3333-4444-555555555555"
    az = {"subscription_ids": [sub], "marker_resource_id": "/subscriptions/99999999-2222-3333-4444-555555555555/resourceGroups/cw"}
    with pytest.raises(CollectError, match="inside an allow-listed subscription"):
        load_session(write_session(tmp_path, azure=az))


@pytest.mark.parametrize("text, secs", [("-5min", -300), ("+0", 0), ("+15min", 900), ("+2h", 7200),
                                         ("+7d", 604800), ("+7d1h", 608400), ("+34d", 34 * 86400)])
def test_offsets_round_trip(text, secs):
    assert parse_offset(text).total_seconds() == secs
    assert format_offset(parse_offset(text)) == text


@pytest.mark.parametrize("bad", ["15min", "+15m", "+", "+1w", "soon"])
def test_bad_offsets_rejected(bad):
    with pytest.raises(CollectError):
        parse_offset(bad)


def test_schedule_is_t0_plus_offsets(tmp_path):
    s = load_session(write_session(tmp_path))
    sch = dict(schedule(s, T0))
    assert sch["-5min"] == T0 - timedelta(minutes=5) and sch["+24h"] == T0 + timedelta(hours=24)
    with pytest.raises(CollectError):
        schedule(s, T0.replace(tzinfo=None))


def test_read_only_client_refuses_writes():
    s3 = ReadOnlyClient(client("s3"), "s3")
    with Stubber(s3._client) as st:
        st.add_response("get_object", {"Body": body(b"x")}, {"Bucket": "b", "Key": "k"})
        assert s3.get_object(Bucket="b", Key="k")["Body"].read() == b"x"
    for method in ("put_object", "delete_object", "put_bucket_lifecycle_configuration"):
        with pytest.raises(CollectError, match="not read-only"):
            getattr(s3, method)
    ct = ReadOnlyClient(client("cloudtrail"), "cloudtrail")
    for method in ("stop_logging", "delete_trail", "put_event_selectors"):
        with pytest.raises(CollectError, match="not read-only"):
            getattr(ct, method)
    with pytest.raises(CollectError, match="paginators"):
        s3.get_paginator


def test_account_guard():
    sts = ReadOnlyClient(client("sts"), "sts")
    with Stubber(sts._client) as st:
        st.add_response("get_caller_identity", {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/x", "UserId": "x"})
        with pytest.raises(CollectError, match="not in the session's allow-list"):
            check_aws_account(sts, [ACCT])
        st.add_response("get_caller_identity", {"Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/x", "UserId": "x"})
        assert check_aws_account(sts, [ACCT]) == ACCT


def test_az_runner_refuses_before_running():
    for args in (["group", "delete", "--name", "x"], ["monitor", "diagnostic-settings", "delete"],
                 ["tag", "update", "--resource-id", "x"]):            # a write needs allow_write
        with pytest.raises(CollectError, match="refused az command"):
            az_runner(args)
    with pytest.raises(CollectError, match="refused az command"):
        az_runner(["group", "delete", "--name", "x"], allow_write=True)  # not a marker write


# --- markers -----------------------------------------------------------------------------------------

def test_marker_schedule_follows_p2(tmp_path):
    s = load_session(write_session(tmp_path))
    ts = marker_times(s, T0)
    assert ts[0] == T0 - timedelta(minutes=10) and ts[70] == T0 + timedelta(minutes=60)
    assert all(b - a == timedelta(seconds=60) for a, b in zip(ts[:70], ts[1:71]))
    assert ts[71] - ts[70] == timedelta(minutes=15) and ts[-1] <= T0 + timedelta(hours=24)
    assert len(ts) == 71 + 92


def test_marker_ids_never_prefix_each_other():
    pat = marker_pattern("S2-A-001")
    text = json.dumps({"a": marker_id("S2-A-001", 1), "b": marker_id("S2-A-001", 10), "c": "cw-S2-A-0010-1"})
    assert set(pat.findall(text)) == {"cw-S2-A-001-1", "cw-S2-A-001-10"}


def test_aws_marker_writer_only_tags_the_marker_bucket(tmp_path):
    s = load_session(write_session(tmp_path))
    s3, sts = client("s3"), ReadOnlyClient(client("sts"), "sts")
    with Stubber(sts._client) as st_sts, Stubber(s3) as st_s3:
        st_sts.add_response("get_caller_identity", {"Account": ACCT, "Arn": "arn:aws:iam::000000000000:user/op", "UserId": "u"})
        w = AwsMarkerWriter(s, s3, sts)
        st_s3.add_response("put_bucket_tagging", {}, {"Bucket": TEMPLATE["aws"]["marker_bucket"],
                                                      "Tagging": {"TagSet": [{"Key": "cwmarker", "Value": "cw-S2-A-001-0"}]}})
        w.management("cw-S2-A-001-0")
        st_s3.assert_no_pending_responses()
    with Stubber(sts._client) as st_sts:
        st_sts.add_response("get_caller_identity", {"Account": "123456789012", "Arn": "arn:aws:iam::000000000000:user/op", "UserId": "u"})
        with pytest.raises(CollectError):
            AwsMarkerWriter(s, s3, sts)


def test_azure_blob_marker_writes_only_to_the_marker_account():
    """Task 73: the resource-log marker is a blob upload to the session's marker account, nothing else."""
    from crosswitness.collect.markers import AzureMarkerWriter, write_marker
    sub = "00000000-0000-0000-0000-000000000001"
    calls = []

    def run(args, allow_write=False):
        calls.append((tuple(args), allow_write))
        return json.dumps({"id": sub})

    sess = SimpleNamespace(azure={"subscription_ids": [sub], "marker_resource_id": f"/subscriptions/{sub}/resourceGroups/m",
                                  "marker_storage_account": "cwmark12345678"})
    w = AzureMarkerWriter(sess, run)
    rec = write_marker("cw-S5-A-001-3", "azure_blob", None, w)
    assert rec.ok
    args, allowed = calls[-1]
    assert allowed and args[:3] == ("storage", "blob", "upload")
    assert args[args.index("--account-name") + 1] == "cwmark12345678" and args[args.index("--name") + 1] == "cw-S5-A-001-3"
    sess.azure.pop("marker_storage_account")
    assert not write_marker("cw-S5-A-001-4", "azure_blob", None, AzureMarkerWriter(sess, run)).ok


def test_az_runner_refuses_blob_upload_without_write_permission():
    from crosswitness.collect.session import az_runner
    with pytest.raises(CollectError, match="refused"):
        az_runner(["storage", "blob", "upload", "--account-name", "x"])
    with pytest.raises(CollectError, match="refused"):
        az_runner(["storage", "blob", "delete", "--account-name", "x"], allow_write=True)


# --- probes ------------------------------------------------------------------------------------------

TRIAL = "S2-A-001"
START, END = T0 - timedelta(minutes=15), T0 + timedelta(hours=1)


def test_event_history_probe_pages_and_finds_markers():
    ct = ReadOnlyClient(client("cloudtrail"), "cloudtrail")
    ev = lambda i, mid: {"EventId": str(i), "CloudTrailEvent": json.dumps({"requestParameters": {"Tagging": {"TagSet": {"Tag": {"Key": "cwmarker", "Value": mid}}}}})}
    with Stubber(ct._client) as st:
        st.add_response("lookup_events", {"Events": [ev(1, f"cw-{TRIAL}-1"), ev(2, "cw-OTHER-1")], "NextToken": "n"})
        st.add_response("lookup_events", {"Events": [ev(3, f"cw-{TRIAL}-2")]})
        r = aws_event_history(ct, TRIAL, START, END, {})
    assert r.found == {f"cw-{TRIAL}-1", f"cw-{TRIAL}-2"} and ct.calls == ["cloudtrail:LookupEvents"] * 2


def test_trail_s3_probe_reads_gzip_and_flags_inaccessible():
    s3 = ReadOnlyClient(client("s3"), "s3")
    prefix = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/"
    log = gzip.compress(json.dumps({"Records": [{"x": f"cw-{TRIAL}-3"}, {"x": f"cw-{TRIAL}-4"}]}).encode())
    with Stubber(s3._client) as st:
        st.add_response("list_objects_v2", {"Contents": [{"Key": prefix + "2026/12/20/a.json.gz"},
                                                         {"Key": prefix + "2026/12/20/b.json.gz"}], "IsTruncated": False},
                        {"Bucket": "trail", "Prefix": prefix + "2026/12/20/"})
        st.add_response("get_object", {"Body": body(log)})
        st.add_client_error("get_object", service_error_code="AccessDenied", http_status_code=403)
        r = aws_trail_s3(s3, TRIAL, START, END, {"bucket": "trail", "prefix": prefix})
    assert r.found == {f"cw-{TRIAL}-3", f"cw-{TRIAL}-4"} and r.inaccessible
    assert any("AccessDenied" in n for n in r.notes)


def test_versions_probe_reads_only_noncurrent_versions():
    s3 = ReadOnlyClient(client("s3"), "s3")
    prefix = "p/"
    with Stubber(s3._client) as st:
        st.add_response("list_object_versions", {"Versions": [{"Key": "p/2026/12/20/a", "VersionId": "v2", "IsLatest": True},
                                                              {"Key": "p/2026/12/20/a", "VersionId": "v1", "IsLatest": False}],
                                                 "IsTruncated": False})
        st.add_response("get_object", {"Body": body(f"cw-{TRIAL}-5".encode())},
                        {"Bucket": "trail", "Key": "p/2026/12/20/a", "VersionId": "v1"})
        r = aws_s3_versions(s3, TRIAL, START, END, {"bucket": "trail", "prefix": prefix})
    assert r.found == {f"cw-{TRIAL}-5"}


def test_cloudwatch_probe_reports_a_deleted_group_without_crashing():
    logs = ReadOnlyClient(client("logs"), "logs")
    with Stubber(logs._client) as st:
        st.add_client_error("filter_log_events", service_error_code="ResourceNotFoundException", http_status_code=400)
        r = aws_cloudwatch_logs(logs, TRIAL, START, END, {"log_group": "g"})
    assert r.found == set() and not r.inaccessible and "ResourceNotFoundException" in r.notes[0]


def test_azure_probes_use_read_commands_only():
    seen = []

    def run(args):
        seen.append(args)
        if args[:3] == ["monitor", "activity-log", "list"]:
            return json.dumps([{"resourceId": f"/subscriptions/x/resourceGroups/cw/deployments/cw-{TRIAL}-7"}, {"x": "other"}])
        return json.dumps([{"Properties": f"tag cw-{TRIAL}-8"}])
    a = azure_activity_log(run, TRIAL, START, END, {"resource_group": "cw"})
    b = azure_log_analytics(run, TRIAL, START, END, {"workspace_id": "w", "table": "AzureActivity"})
    assert a.found == {f"cw-{TRIAL}-7"} and b.found == {f"cw-{TRIAL}-8"}
    assert all(x[0] == "monitor" for x in seen)
    with pytest.raises(CollectError, match="bad table"):
        azure_log_analytics(run, TRIAL, START, END, {"workspace_id": "w", "table": "X | delete"})


# --- classification (planted cases) ------------------------------------------------------------------

SRC = (Source("A", "aws_trail_s3", "trail"), Source("B", "aws_event_history", "cp"),
       Source("A.v", "aws_s3_versions", "trail", recovers="A"))
OFFS = [-300, 0, 300, 900, 3600, 86400]


def mk(mid, at=-400, ok=True):
    return MarkerRecord(mid, "aws_management", (T0 + timedelta(seconds=at)).isoformat(), ok)


def obs(table):
    """table: source -> {offset: set(found)}; optional (source, 'inacc') -> set(offsets)."""
    out = []
    for src in ("A", "B", "A.v"):
        for off in OFFS:
            out.append({"source": src, "offset_s": off, "found": sorted(table.get(src, {}).get(off, set())),
                        "inaccessible": off in table.get((src, "inacc"), set())})
    return out


def every(*ids, offs=OFFS):
    return {o: set(ids) for o in offs}


def test_every_p4_state_is_reached():
    ms = [mk(m) for m in ("surv", "gone", "gone_rec", "nc", "ng", "inacc", "late")] + [mk("failed", ok=False)]
    a = {o: {"surv"} for o in OFFS}
    for o in OFFS[:3]:
        a[o] |= {"gone", "gone_rec"}
    for o in OFFS[2:]:
        a[o] |= {"late"}
    table = {"A": a, "B": every("surv", "gone", "gone_rec", "nc", "inacc", "late"),
             "A.v": {86400: {"gone_rec"}}, ("A", "inacc"): {86400}}
    controls = [{"observations": [{"source": s, "offset_s": 0, "found": ["c1"], "inaccessible": False} for s in ("A", "B")]}]
    st = {(x.marker, x.source): x for x in classify(ms, T0, obs(table), SRC, controls)}
    assert st[("surv", "A")].state == "surviving" and not st[("surv", "A")].lost
    assert st[("gone", "A")].state == "not recovered" and st[("gone", "A")].window_s == 300
    g = st[("gone_rec", "A")]
    assert (g.state, g.window_s, g.censored, g.lost) == ("deleted", 86400, True, True)
    assert st[("nc", "A")].state == "inaccessible"       # A shows unreadable content at the horizon
    assert st[("ng", "B")].state == "not generated"
    assert st[("ng", "A")].state == "inaccessible"       # unreadable content in A might hold it: not "not generated"
    assert st[("late", "A")].state == "surviving" and st[("late", "A")].delayed
    assert not st[("surv", "A")].delayed
    assert ("failed", "A") not in st                     # failed writes are not markers
    assert {s for (_, s) in st} == {"A", "B"}            # recovery methods are not evidence sources


def test_absence_needs_controls_to_count_as_not_collected():
    ms = [mk("nc")]
    table = {"B": every("nc")}
    ctl_ok = [{"observations": [{"source": s, "offset_s": 0, "found": ["c1"], "inaccessible": False} for s in ("A", "B")]}]
    ctl_miss = [{"observations": [{"source": "B", "offset_s": 0, "found": ["c1"], "inaccessible": False}]}]
    state = lambda c: next(x for x in classify(ms, T0, obs(table), SRC, c) if x.source == "A")
    assert state(ctl_ok).state == "not collected" and state(ctl_ok).lost and state(ctl_ok).window_s is None
    assert state(ctl_miss).state == "uncontrolled" and not state(ctl_miss).lost
    assert state(()).state == "uncontrolled"


def test_deleted_without_recovery_method_stays_deleted():
    src = SRC[:2]
    ms = [mk("gone")]
    table = {"A": {o: {"gone"} for o in OFFS[:4]}, "B": every("gone")}
    x = next(x for x in classify(ms, T0, obs(table), src) if x.source == "A")
    assert (x.state, x.window_s, x.censored) == ("deleted", 900, False)


# --- end to end: vault -> export -> evaluate ---------------------------------------------------------

ANALYSIS = {"budget_per_alert": 2, "budgets": [0, 1, 2], "tedd_threshold": 0.1, "copy_cost": 1, "copy_duration_s": 60}


def _fill(tmp_path, name, kind, found_a, found_b, mode="test", horizon_seen=True):
    p = write_session(tmp_path, name=name, trial=name.split(".")[0], kind=kind)
    s = load_session(p)
    record.save_plan(s, T0, 3, actor="operator")
    for i in range(3):
        record.save_marker(s, MarkerRecord(f"cw-{s.trial}-{i}", "aws_management", (T0 - timedelta(minutes=9 - i)).isoformat(), True), actor="operator")
    if kind == "trial":
        record.save_t0(s, {"eventID": "e"}, {"provider": "aws", "operation": s.operation, "timestamp": T0.isoformat(),
                                             "actor": "arn:aws:iam::0:user/op", "resource": "trail", "outcome": "success",
                                             "account": ACCT, "region": "us-east-1", "raw_ref": "", "attributes": {}}, actor="reader")
    offs = s.offsets if horizon_seen else s.offsets[:-1]
    for off in offs:
        for src, found in (("aws.event_history", found_b), ("aws.trail_s3", found_a(off)), ("aws.trail_s3.versions", set())):
            ids = {f"cw-{s.trial}-{i}" for i in found}
            record.save_observation(s, src, off, ProbeResult(ids), actor="reader", mode=mode, observed_at=T0 + off)
    return p


def test_export_feeds_the_evaluation_harness(tmp_path):
    # Trial: the trail's S3 copy of markers 0-2 disappears after +1h (e.g. log files deleted); Event history keeps them.
    trial = _fill(tmp_path, "T1.json", "trial", lambda off: {0, 1, 2} if off <= timedelta(hours=1) else set(), {0, 1, 2})
    ctl = _fill(tmp_path, "C1.json", "control", lambda off: {0, 1, 2}, {0, 1, 2})
    sessions = [load_session(trial), load_session(ctl)]
    rep = record.export(tmp_path / "results", sessions, ANALYSIS)
    assert rep["provenance"] == "synthetic"              # test-mode observations are never "measured"
    meta, g, runs = load_results(tmp_path / "results")
    arc = next(a for a in g.loss_arcs if a.source == "aws.trail_s3")
    assert arc.p_loss == 1.0 and arc.window_s == 3600 and arc.trials == 1
    assert next(a for a in g.loss_arcs if a.source == "aws.event_history").p_loss == 0.0
    assert any(w.source == "aws.trail_s3" and w.witness == "aws.event_history" for w in g.witness_arcs)
    m = next(x for x in runs[0]["markers"] if x["source"] == "aws.trail_s3")
    assert m["lost"] and m["deadline_s"] == 3600 and m["witness"] == "aws.event_history" and m["witness_survives"]
    assert runs[0]["label"] == "attack" and verify(sessions[0].custody_path).ok
    evaluate(meta, g, runs)                              # the harness accepts what the collector wrote


def test_live_observations_export_as_measured(tmp_path):
    trial = _fill(tmp_path, "T2.json", "trial", lambda off: {0, 1, 2}, {0, 1, 2}, mode="live")
    rep = record.export(tmp_path / "r", [load_session(trial)], ANALYSIS)
    assert rep["provenance"] == "measured"


def test_export_refusals(tmp_path):
    early = _fill(tmp_path, "T3.json", "trial", lambda off: {0}, {0}, horizon_seen=False)
    s = [load_session(early)]
    with pytest.raises(CollectError, match="not observed yet"):
        record.export(tmp_path / "r", s, ANALYSIS)
    with pytest.raises(CollectError, match="analysis parameters missing"):
        record.export(tmp_path / "r", s, {"budgets": [1]})
    record.export(tmp_path / "r", s, ANALYSIS, allow_partial=True)
    s[0].custody_path.write_text(s[0].custody_path.read_text().replace('"operator"', '"someone"', 1))
    with pytest.raises(CollectError, match="custody log does not verify"):
        record.export(tmp_path / "r", s, ANALYSIS, allow_partial=True)


def test_unknown_signal_rejected(tmp_path):
    p = _fill(tmp_path, "T4.json", "trial", lambda off: {0}, {0})
    d = json.loads(p.read_text()); d["signals"] = ["looks_fine_to_me"]; p.write_text(json.dumps(d))
    with pytest.raises(CollectError, match="unknown TEDD signals"):
        record.export(tmp_path / "r", [load_session(p)], ANALYSIS)


# --- command line (dry runs only) --------------------------------------------------------------------

def test_cli_dry_runs(tmp_path, capsys):
    p = tmp_path / "new.json"
    assert cli(["init", str(p)]) == 0 and cli(["init", str(p)]) == 2
    d = json.loads(p.read_text()); d["vault"] = str(tmp_path / "vault"); p.write_text(json.dumps(d))
    assert cli(["check", str(p)]) == 0
    assert cli(["markers", str(p), "--planned-t0", "2026-12-20T10:00:00Z"]) == 0
    assert "dry run" in capsys.readouterr().out
    assert not (tmp_path / "vault").exists()            # a dry run writes nothing
    assert cli(["observe", str(p), "--offset", "+15min"]) == 2   # no plan or t0 yet
    assert cli(["observe", str(p), "--offset", "+16min"]) == 2   # not a timing point


def test_cli_observe_refuses_an_early_timing_point(tmp_path, capsys):
    p = _fill(tmp_path, "T5.json", "trial", lambda off: {0}, {0})
    d = json.loads(p.read_text()); s = load_session(p)
    t0_file = s.trial_dir / "t0.json"
    t0d = json.loads(t0_file.read_text()); t0d["event"]["timestamp"] = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    t0_file.write_text(json.dumps(t0d))
    assert cli(["observe", str(p), "--offset", "+1h"]) == 2
    assert "mislabels" in capsys.readouterr().err
    assert cli(["schedule", str(p)]) == 0


# --- resource probes (task 75) ----------------------------------------------------------------------------

from crosswitness.collect.probes import (aws_ebs_blocks, aws_ebs_recycle_bin, aws_ebs_snapshots, aws_kms_key,  # noqa: E402
                                         aws_lake_store, azure_blob_versions, azure_compute_resources, run_probe)

SNAP = "snap-0123456789abcdef0"
RES = {"resources": {"cw-S6-A-001-0": SNAP}}


def test_ebs_snapshot_probe_finds_completed_snapshot_and_reports_absence():
    ec2 = ReadOnlyClient(client("ec2"), "ec2")
    with Stubber(ec2._client) as st:
        st.add_response("describe_snapshots", {"Snapshots": [{"SnapshotId": SNAP, "State": "completed", "VolumeId": "vol-1"}]},
                        {"SnapshotIds": [SNAP]})
        st.add_client_error("describe_snapshots", "InvalidSnapshot.NotFound", expected_params={"SnapshotIds": [SNAP]})
        assert aws_ebs_snapshots(ec2, TRIAL, START, END, RES).found == {"cw-S6-A-001-0"}
        gone = aws_ebs_snapshots(ec2, TRIAL, START, END, RES)
        assert gone.found == set() and not gone.inaccessible and "InvalidSnapshot.NotFound" in gone.notes[0]
    assert ec2.calls == ["ec2:DescribeSnapshots", "ec2:DescribeSnapshots"]


def test_recycle_bin_probe_marks_inaccessible_never_found():
    ec2 = ReadOnlyClient(client("ec2"), "ec2")
    with Stubber(ec2._client) as st:
        st.add_response("list_snapshots_in_recycle_bin", {"Snapshots": [{"SnapshotId": SNAP}]}, {"SnapshotIds": [SNAP]})
        r = aws_ebs_recycle_bin(ec2, TRIAL, START, END, RES)
    assert r.inaccessible and r.found == set()


def test_ebs_blocks_probe():
    ebs = ReadOnlyClient(client("ebs"), "ebs")
    with Stubber(ebs._client) as st:
        st.add_response("list_snapshot_blocks", {"Blocks": [{"BlockIndex": 0, "BlockToken": "t"}], "VolumeSize": 8},
                        {"SnapshotId": SNAP, "MaxResults": 100})
        st.add_client_error("list_snapshot_blocks", "AccessDeniedException", expected_params={"SnapshotId": SNAP, "MaxResults": 100})
        assert aws_ebs_blocks(ebs, TRIAL, START, END, RES).found == {"cw-S6-A-001-0"}
        assert aws_ebs_blocks(ebs, TRIAL, START, END, RES).inaccessible


def test_kms_key_probe_states():
    kms = ReadOnlyClient(client("kms"), "kms")
    key = "1234abcd-12ab-34cd-56ef-1234567890ab"
    p = {"resources": {"cw-V4-B-001-0": key}}
    with Stubber(kms._client) as st:
        for state in ("Enabled", "PendingDeletion"):
            st.add_response("describe_key", {"KeyMetadata": {"KeyId": key, "KeyState": state,
                                                             "DeletionDate": datetime(2026, 12, 28, tzinfo=timezone.utc)}},
                            {"KeyId": key})
        ok, pending = aws_kms_key(kms, TRIAL, START, END, p), aws_kms_key(kms, TRIAL, START, END, p)
    assert ok.found == {"cw-V4-B-001-0"} and not ok.inaccessible
    assert pending.found == set() and pending.inaccessible and "2026-12-28" in pending.items[0]["deletion_date"]


def test_lake_store_probe_queries_and_handles_pending_deletion():
    ct = ReadOnlyClient(client("cloudtrail"), "cloudtrail")
    arn = "arn:aws:cloudtrail:us-east-1:000000000000:eventdatastore/abcd-1234"
    QID = "00000000-0000-0000-0000-000000000001"
    p = {"resources": {"cw-V2-A-001-0": arn}, "query": True, "poll_s": 0}
    with Stubber(ct._client) as st:
        st.add_response("get_event_data_store", {"Status": "ENABLED", "RetentionPeriod": 30}, {"EventDataStore": arn})
        st.add_response("start_query", {"QueryId": QID})
        st.add_response("get_query_results", {"QueryStatus": "RUNNING"}, {"QueryId": QID, "EventDataStore": arn})
        st.add_response("get_query_results", {"QueryStatus": "FINISHED", "QueryResultRows": [[{"requestParameters": f"cw-{TRIAL}-3"}]],
                                              "NextToken": "page2"}, {"QueryId": QID, "EventDataStore": arn})
        st.add_response("get_query_results", {"QueryStatus": "FINISHED", "QueryResultRows": [[{"requestParameters": f"cw-{TRIAL}-9"}]]},
                        {"QueryId": QID, "EventDataStore": arn, "NextToken": "page2"})
        st.add_response("get_event_data_store", {"Status": "PENDING_DELETION"}, {"EventDataStore": arn})
        found = aws_lake_store(ct, TRIAL, START, END, p, sleep=lambda s: None)
        pending = aws_lake_store(ct, TRIAL, START, END, p, sleep=lambda s: None)
    assert found.found == {f"cw-{TRIAL}-3", f"cw-{TRIAL}-9"}, "markers on a later result page count (Codex review)"
    assert pending.inaccessible and pending.found == set()
    assert "cloudtrail:StartQuery" in ct.calls and "cloudtrail:GetQueryResults" in ct.calls
    # Without a query an enabled store confirms nothing (Codex review): no marker is reported found.
    with Stubber(ct._client) as st:
        st.add_response("get_event_data_store", {"Status": "ENABLED"}, {"EventDataStore": arn})
        bare = aws_lake_store(ct, TRIAL, START, END, {"resources": {"cw-V2-A-001-0": arn}})
    assert bare.found == set() and not bare.inaccessible and "not confirmed" in bare.notes[0]


def test_resource_probes_cannot_write():
    """Planted fault: a write API reached through the reader's client is refused before any request."""
    ec2, kms = ReadOnlyClient(client("ec2"), "ec2"), ReadOnlyClient(client("kms"), "kms")
    with pytest.raises(CollectError, match="not read-only"):
        ec2.delete_snapshot(SnapshotId=SNAP)
    with pytest.raises(CollectError, match="not read-only"):
        ec2.restore_snapshot_from_recycle_bin(SnapshotId=SNAP)
    with pytest.raises(CollectError, match="not read-only"):
        kms.cancel_key_deletion(KeyId="k")
    with pytest.raises(CollectError, match="params.resources"):
        aws_ebs_snapshots(ec2, TRIAL, START, END, {})


def test_azure_resource_and_blob_probes():
    rid = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Compute/snapshots/s1"
    calls = []

    contents = {"y=2026/m=12/d=20/h=10/PT1H.json": f'{{"tags": "cwmarker=cw-{TRIAL}-1"}}', "y=2026/m=12/d=20/h=11/PT1H.json": "{}"}

    def run(args, allow_write=False):
        calls.append(args)
        if args[0] == "snapshot":
            return json.dumps({"provisioningState": "Succeeded"})
        if args[:3] == ["storage", "blob", "download"]:
            name = args[args.index("--name") + 1]
            with open(args[args.index("--file") + 1], "w") as f:
                f.write(contents[name])
            return "{}"
        return json.dumps([{"name": "y=2026/m=12/d=20/h=10/PT1H.json", "versionId": "v1", "deleted": False},
                           {"name": "y=2026/m=12/d=20/h=12/PT1H.json", "deleted": True},
                           {"name": "y=2026/m=12/d=20/h=11/PT1H.json"}])

    r = azure_compute_resources(run, TRIAL, START, END, {"resources": {"cw-S7-A-001-0": rid}})
    assert r.found == {"cw-S7-A-001-0"} and calls[-1][:2] == ["snapshot", "show"]
    b = azure_blob_versions(run, TRIAL, START, END, {"account": "acct", "container": "insights-logs"})
    assert b.found == {f"cw-{TRIAL}-1"} and b.inaccessible, "markers are read from blob contents, not names (Codex review)"
    downloads = [c for c in calls if c[:3] == ["storage", "blob", "download"]]
    assert len(downloads) == 2 and "--version-id" in downloads[0]
    with pytest.raises(CollectError):
        azure_compute_resources(run, TRIAL, START, END, {"resources": {"m": "/subscriptions/0/x/vaults/v"}})


def test_az_runner_allows_the_new_reads_only():
    for cmd in (["snapshot", "delete"], ["disk", "delete"], ["storage", "blob", "undelete"]):
        with pytest.raises(CollectError, match="refused"):
            az_runner(cmd + ["--ids", "x"])


def test_dry_run_walkthrough_per_family():
    """Dry run (no cloud): one session per scenario family, from probe results to P4 states."""
    def obs(src, off, found=(), inacc=False):
        return {"source": src, "offset_s": off, "found": list(found), "inaccessible": inacc}
    mk = [MarkerRecord("cw-T-0", "resource", (T0 - timedelta(hours=2)).isoformat(), True)]
    # S6 arm B: snapshot present, then deleted and held in the Recycle Bin -> inaccessible.
    srcs = [Source("ebs", "aws_ebs_snapshots", "ebs", {}, None), Source("rbin", "aws_ebs_recycle_bin", "rbin", {}, "ebs")]
    st = classify(mk, T0, [obs("ebs", 0, ["cw-T-0"]), obs("ebs", 3600), obs("rbin", 3600, inacc=True)], srcs)
    assert st[0].state == "inaccessible" and not st[0].lost
    # S6 arm A: no Recycle Bin rule -> not recovered (lost), window = last time seen.
    st = classify(mk, T0, [obs("ebs", 0, ["cw-T-0"]), obs("ebs", 3600), obs("rbin", 3600)], srcs)
    assert (st[0].state, st[0].lost, st[0].window_s) == ("not recovered", True, 0.0)
    # V4 arm B: files readable, then the key goes pending deletion -> inaccessible.
    srcs = [Source("trail_s3", "aws_trail_s3", "s3", {}, None), Source("key", "aws_kms_key", "key", {}, "trail_s3")]
    st = classify(mk, T0, [obs("trail_s3", 0, ["cw-T-0"]), obs("trail_s3", 3600), obs("key", 3600, inacc=True)], srcs)
    assert st[0].state == "inaccessible"
    # S7: disk deleted, no recovery method -> deleted (lost).
    srcs = [Source("disk", "azure_compute_resources", "disk", {}, None)]
    st = classify(mk, T0, [obs("disk", 0, ["cw-T-0"]), obs("disk", 3600)], srcs)
    assert (st[0].state, st[0].lost) == ("deleted", True)
    # S5 arm C: exported blob deleted but soft-deleted copy listed -> inaccessible.
    srcs = [Source("blobs", "azure_blob_versions", "blobs", {}, None), Source("soft", "azure_blob_versions", "soft", {}, "blobs")]
    st = classify(mk, T0, [obs("blobs", 0, ["cw-T-0"]), obs("blobs", 86400), obs("soft", 86400, inacc=True)], srcs)
    assert st[0].state == "inaccessible"
