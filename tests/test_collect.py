"""RQ0 collector (crosswitness.collect): safety guards, probes, classification and export.

No test touches a cloud account: AWS clients are botocore clients with fake credentials behind
botocore's Stubber (no network), and Azure goes through a fake runner. Every observation written here
is mode "test", so the export must come out "synthetic".
"""
import copy
import gzip
import io
import json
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

ANALYSIS = {"budget_per_alert": 2, "budgets": [0, 1, 2], "tedd_threshold": 0.1, "copy_cost": 1, "copy_duration_s": 60,
            "shared_budget": 8.0, "shared_window_s": 86400.0}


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
    assert set(meta["custody_heads"]) == {"T1", "C1"}
    from crosswitness.custody import verify as verify_custody
    assert verify_custody(tmp_path / "results" / "custody" / "T1.jsonl", meta["custody_heads"]["T1"]).ok
    state_rows = [json.loads(x) for x in (tmp_path / "results" / "states.jsonl").read_text().splitlines()]
    assert state_rows and {"scenario", "config", "state", "delayed", "observed_on"} <= state_rows[0].keys()
    from zipfile import ZipFile
    archive_path = record.bundle(tmp_path / "results")
    with ZipFile(archive_path) as archive:
        names = set(archive.namelist())
    assert {"meta.json", "graph.json", "runs.jsonl", "trials.jsonl", "states.jsonl",
            "custody/T1.jsonl", "custody/C1.jsonl"} <= names
    from crosswitness_app import services as app_services
    imported = app_services.extract_upload(archive_path.read_bytes(), tmp_path / "app-import", 2_000_000)
    imported_meta, imported_runs = app_services.summarise_runs(imported)
    assert imported_meta["custody_heads"] == meta["custody_heads"] and imported_runs
    state_summary = app_services.rq0_states(imported)
    assert state_summary["available"] and state_summary["total"] == len(state_rows)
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


def test_the_point_before_the_operation_is_taken_before_it(tmp_path, capsys):
    """S7 fault found in the 26 Dec 2026 rehearsal: -5min needed t0, so it could only be taken after the deletion."""
    p = _fill(tmp_path, "T6.json", "trial", lambda off: {0}, {0})
    s = load_session(p)
    plan_file, t0_file = s.trial_dir / "plan.json", s.trial_dir / "t0.json"
    now = datetime.now(timezone.utc)
    t0d = t0_file.read_text(); t0_file.unlink()
    plan = json.loads(plan_file.read_text()); plan["planned_t0"] = (now + timedelta(minutes=4)).isoformat()
    plan_file.write_text(json.dumps(plan))
    assert cli(["observe", str(p), "--offset", "-5min"]) == 0          # before the operation, timed from the plan
    t0_file.write_text(t0d)
    assert cli(["observe", str(p), "--offset", "-5min"]) == 2          # planted fault: after it, refused
    assert "before the operation" in capsys.readouterr().err


def test_a_missed_timing_point_is_not_taken_late(tmp_path, capsys):
    p = _fill(tmp_path, "T7.json", "trial", lambda off: {0}, {0})
    s = load_session(p)
    t0_file = s.trial_dir / "t0.json"
    t0d = json.loads(t0_file.read_text())
    t0d["event"]["timestamp"] = (datetime.now(timezone.utc) - timedelta(minutes=50)).isoformat()
    t0_file.write_text(json.dumps(t0d))
    assert cli(["observe", str(p), "--offset", "+15min"]) == 2 and "missed" in capsys.readouterr().err
    assert cli(["observe", str(p), "--offset", "+30min"]) == 0
