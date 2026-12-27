"""Collector probes for snapshots, disks, blobs, CloudTrail Lake and KMS key state (task 75).

No network: botocore clients with fake credentials behind Stubber, a fake az runner. Each probe has a
planted fault – a case where a careless probe would report a marker it cannot read or miss a refusal –
and the last test walks one dry-run session per scenario family through observe and classify.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.session import Session as BotoSession
from botocore.stub import Stubber

from crosswitness.collect import classify as classify_mod
from crosswitness.collect import probes
from crosswitness.collect.__main__ import RESOURCE_MARKER_BASE
from crosswitness.collect.__main__ import main as cli
from crosswitness.collect.classify import classify
from crosswitness.collect.markers import MarkerRecord
from crosswitness.collect.probes import (aws_ebs_recycle_bin, aws_ebs_snapshots, aws_kms_key, aws_lake, azure_blobs,
                                         azure_compute, run_probe)
from crosswitness.collect.session import (AZ_READ_COMMANDS, PROBES, CollectError, ReadOnlyClient, Source, az_runner)

TRIAL = "T1"
T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
START, END = T0 - timedelta(minutes=15), T0 + timedelta(hours=1)
M = lambda n: f"cw-{TRIAL}-{n}"


def client(service):
    return ReadOnlyClient(BotoSession().create_client(service, region_name="us-east-1", aws_access_key_id="testing",
                                                      aws_secret_access_key="testing"), service)


def snap(sid, marker, state="completed", desc=""):
    return {"SnapshotId": sid, "State": state, "Description": desc,
            "Tags": [{"Key": "cwmarker", "Value": marker}] if marker else []}


# --- EBS snapshots (S6) -------------------------------------------------------------------------------

def test_ebs_snapshots_count_only_completed_and_tagged():
    ec2 = client("ec2")
    with Stubber(ec2._client) as st:
        st.add_response("describe_snapshots", {"Snapshots": [snap("snap-1", M(100000)), snap("snap-2", M(100001), "pending"),
                                                             snap("snap-3", None, desc="no marker")], "NextToken": "n"})
        st.add_response("describe_snapshots", {"Snapshots": [snap("snap-4", "", desc=f"seed {M(100002)}")]})
        r = aws_ebs_snapshots(ec2, TRIAL, START, END, {})
    # planted fault: a pending snapshot is not yet evidence, so its marker must not count
    assert r.found == {M(100000), M(100002)}
    assert any("pending" in n for n in r.notes)
    assert ec2.calls == ["ec2:DescribeSnapshots"] * 2


def test_ebs_direct_refusal_makes_snapshot_inaccessible_not_found():
    ec2, ebs = client("ec2"), client("ebs")
    with Stubber(ec2._client) as s1, Stubber(ebs._client) as s2:
        s1.add_response("describe_snapshots", {"Snapshots": [snap("snap-1", M(100000)), snap("snap-2", M(100001))]})
        s2.add_response("list_snapshot_blocks", {"Blocks": [{"BlockIndex": 0, "BlockToken": "t"}]}, {"SnapshotId": "snap-1", "MaxResults": 100})
        s2.add_client_error("list_snapshot_blocks", service_error_code="AccessDeniedException", http_status_code=403)
        res = run_probe(Source("ebs", "aws_ebs_snapshots", "ebs", {"check_blocks": True}), TRIAL, START, END,
                        aws_clients={"ec2": ec2, "ebs": ebs})
    assert res.found == {M(100000)} and res.inaccessible   # planted fault: snap-2 exists but is unreadable
    assert sorted(res.calls) == ["ebs:ListSnapshotBlocks", "ebs:ListSnapshotBlocks", "ec2:DescribeSnapshots"]


def test_recycle_bin_reads_description_and_says_owner_only():
    ec2 = client("ec2")
    with Stubber(ec2._client) as st:
        st.add_response("list_snapshots_in_recycle_bin", {"Snapshots": [
            {"SnapshotId": "snap-9", "Description": f"cw seed {M(100003)}", "VolumeId": "vol-1"},
            {"SnapshotId": "snap-8", "Description": "unrelated"}]})
        r = aws_ebs_recycle_bin(ec2, TRIAL, START, END, {})
    assert r.found == {M(100003)} and any("owner-only" in n for n in r.notes)


# --- CloudTrail Lake (V1-V3, V6) ---------------------------------------------------------------------

EDS = "arn:aws:cloudtrail:us-east-1:000000000000:eventdatastore/abcd-1234"


def test_lake_queries_and_polls_until_finished():
    ct = client("cloudtrail")
    with Stubber(ct._client) as st:
        st.add_response("get_event_data_store", {"Status": "ENABLED", "RetentionPeriod": 7, "TerminationProtectionEnabled": True})
        st.add_response("start_query", {"QueryId": "11111111-2222-3333-4444-555555555555"})
        st.add_response("get_query_results", {"QueryStatus": "RUNNING"})
        st.add_response("get_query_results", {"QueryStatus": "FINISHED", "QueryResultRows": [
            [{"eventID": "e1"}, {"requestParameters": json.dumps({"tag": M(4)})}], [{"eventID": "e2"}]], "NextToken": "nnnn"})
        st.add_response("get_query_results", {"QueryStatus": "FINISHED", "QueryResultRows": [[{"x": M(5)}]]})
        r = aws_lake(ct, TRIAL, START, END, {"event_data_store": EDS, "sleep": lambda s: None})
    assert r.found == {M(4), M(5)}
    assert r.items[0]["store"]["RetentionPeriod"] == 7
    assert ct.calls == ["cloudtrail:GetEventDataStore", "cloudtrail:StartQuery"] + ["cloudtrail:GetQueryResults"] * 3


def test_lake_pending_deletion_is_inaccessible_and_not_queried():
    ct = client("cloudtrail")
    with Stubber(ct._client) as st:
        st.add_response("get_event_data_store", {"Status": "PENDING_DELETION"})
        r = aws_lake(ct, TRIAL, START, END, {"event_data_store": EDS})
    assert r.inaccessible and not r.found and ct.calls == ["cloudtrail:GetEventDataStore"]


def test_lake_rejects_injected_store_or_event_name():
    ct = client("cloudtrail")
    for bad in ({"event_data_store": "x; DROP"}, {"event_data_store": EDS, "event_name": "a' OR '1'='1"}):
        with pytest.raises(CollectError):
            aws_lake(ct, TRIAL, START, END, bad)


def test_lake_failed_query_finds_nothing():
    ct = client("cloudtrail")
    with Stubber(ct._client) as st:
        st.add_response("get_event_data_store", {"Status": "ENABLED"})
        st.add_response("start_query", {"QueryId": "11111111-2222-3333-4444-555555555555"})
        st.add_response("get_query_results", {"QueryStatus": "FAILED", "ErrorMessage": "boom"})
        r = aws_lake(ct, TRIAL, START, END, {"event_data_store": EDS, "sleep": lambda s: None})
    assert not r.found and "FAILED" in r.notes[0]


# --- KMS key state (V4, context only) -----------------------------------------------------------------

def test_kms_probe_records_state_and_never_yields_markers():
    kms = client("kms")
    with Stubber(kms._client) as st:
        st.add_response("describe_key", {"KeyMetadata": {"KeyId": "k", "KeyState": "PendingDeletion", "Enabled": False,
                                                         "DeletionDate": T0 + timedelta(days=8)}})
        st.add_client_error("describe_key", service_error_code="NotFoundException", http_status_code=400)
        a = aws_kms_key(kms, TRIAL, START, END, {"key_id": "k"})
        b = aws_kms_key(kms, TRIAL, START, END, {"key_id": "k"})
    assert a.inaccessible and not a.found and a.items[0]["KeyState"] == "PendingDeletion"
    assert b.items[0]["key_state"] == "NotFound" and not b.found


def test_context_probes_are_not_classified_as_evidence():
    assert classify_mod.CONTEXT_PROBES == probes.CONTEXT_PROBES
    srcs = (Source("trail", "aws_trail_s3", "trail"), Source("key", "aws_kms_key", "kms"))
    obs = [{"source": s, "offset_s": o, "found": [M(1)] if s == "trail" else [], "inaccessible": s == "key"}
           for s in ("trail", "key") for o in (0, 3600)]
    st = classify([MarkerRecord(M(1), "aws_management", (T0 - timedelta(minutes=5)).isoformat(), True)], T0, obs, srcs)
    assert {x.source for x in st} == {"trail"}   # planted fault: a context probe must not become a lost source


# --- Azure snapshots, disks and blobs (S7, S5 arm C) -------------------------------------------------

def test_azure_compute_counts_succeeded_only():
    seen = []

    def run(args):
        seen.append(args)
        return json.dumps([{"name": "s1", "id": "/x/s1", "provisioningState": "Succeeded", "tags": {"cwmarker": M(100000)}},
                           {"name": "s2", "provisioningState": "Deleting", "tags": {"cwmarker": M(100001)}},
                           {"name": "s3", "provisioningState": "Succeeded", "tags": None}])
    r = azure_compute(run, TRIAL, START, END, {"resource_group": "rg", "kind": "snapshot"})
    assert r.found == {M(100000)} and seen[0][:2] == ["snapshot", "list"]
    with pytest.raises(CollectError):
        azure_compute(run, TRIAL, START, END, {"resource_group": "rg", "kind": "vm"})


def test_azure_blobs_current_versions_and_soft_deleted():
    listing = [{"name": "a.json", "isCurrentVersion": True, "versionId": "v2"},
               {"name": "a.json", "isCurrentVersion": False, "versionId": "v1"},
               {"name": "b.json", "deleted": True}]
    content = {("a.json", None): M(6).encode(), ("a.json", "v1"): f"old {M(7)}".encode()}
    dl = lambda run, base, name, version: content[(name, version)]
    run = lambda args: json.dumps(listing)
    p = {"account": "acct", "container": "insights-logs", "prefix": "", "download": dl}
    cur = azure_blobs(run, TRIAL, START, END, p)
    ver = azure_blobs(run, TRIAL, START, END, {**p, "mode": "versions"})
    assert cur.found == {M(6)} and ver.found == {M(7)}
    # planted fault: the soft-deleted blob is reported, never read or counted
    assert any("soft-deleted" in n for n in cur.notes)


def test_azure_blob_download_goes_through_read_commands_only():
    calls = []

    def run(args):
        calls.append(args)
        if args[:3] == ["storage", "blob", "list"]:
            return json.dumps([{"name": "a.json", "isCurrentVersion": True}])
        out = args[args.index("--file") + 1]
        open(out, "wb").write(M(8).encode())
        return "{}"
    r = azure_blobs(run, TRIAL, START, END, {"account": "acct", "container": "c"})
    assert r.found == {M(8)}
    for a in calls:
        words = tuple(x for x in a if not x.startswith("-"))
        assert any(words[:len(c)] == c for c in AZ_READ_COMMANDS), a
    with pytest.raises(CollectError, match="refused"):
        az_runner(["storage", "blob", "undelete", "--name", "b"])   # owner-only write stays refused
    with pytest.raises(CollectError, match="refused"):
        az_runner(["snapshot", "delete", "--name", "s"])


def test_new_probes_are_known_to_sessions_and_readonly_client_refuses_writes():
    for p in ("aws_ebs_snapshots", "aws_ebs_recycle_bin", "aws_lake", "aws_kms_key", "azure_compute", "azure_blobs"):
        assert p in PROBES
    ec2, kms, ct = client("ec2"), client("kms"), client("cloudtrail")
    for c, op in ((ec2, "restore_snapshot_from_recycle_bin"), (kms, "cancel_key_deletion"),
                  (ct, "restore_event_data_store"), (ec2, "delete_snapshot")):
        with pytest.raises(CollectError, match="not read-only"):
            getattr(c, op)


def test_register_resource_marker_cli(tmp_path, capsys):
    from crosswitness.collect.session import TEMPLATE, load_session
    import copy
    from crosswitness.collect import record
    d = copy.deepcopy(TEMPLATE); d["vault"] = str(tmp_path / "vault")
    p = tmp_path / "s.json"; p.write_text(json.dumps(d))
    assert cli(["register", str(p)]) == 0 and not (tmp_path / "vault").exists()
    assert cli(["register", str(p), "--execute"]) == 2            # needs the resource and its creation time
    assert cli(["register", str(p), "--execute", "--resource-id", "snap-1", "--created-at", "2026-12-19T09:00:00Z"]) == 0
    assert cli(["register", str(p), "--execute", "--resource-id", "snap-2", "--created-at", "2026-12-19T09:05:00Z"]) == 0
    recs = record.load_markers(load_session(p))
    assert [r.id for r in recs] == [f"cw-{d['trial']}-{RESOURCE_MARKER_BASE}", f"cw-{d['trial']}-{RESOURCE_MARKER_BASE + 1}"]
    assert all(r.kind == "resource" for r in recs)


# --- dry-run walkthrough: one session per scenario family ---------------------------------------------

FAMILIES = {
    # family: (sources, what each source holds at the horizon, expected state per source)
    "S6 snapshot deleted with Recycle Bin rule": (
        (Source("ebs", "aws_ebs_snapshots", "ebs"), Source("ebs.bin", "aws_ebs_recycle_bin", "ebs", recovers="ebs")),
        {"ebs": {0: {1}, 86400: set()}, "ebs.bin": {0: set(), 86400: {1}}},
        {"ebs": "deleted"}),
    "S7 Azure snapshot deleted": (
        (Source("snap", "azure_compute", "az"),),
        {"snap": {0: {1}, 86400: set()}},
        {"snap": "deleted"}),
    "S5 arm C blobs expired, versions kept": (
        (Source("blobs", "azure_blobs", "st"), Source("blobs.v", "azure_blobs", "st", {"mode": "versions"}, recovers="blobs")),
        {"blobs": {0: {1}, 86400: set()}, "blobs.v": {0: set(), 86400: set()}},
        {"blobs": "not recovered"}),
    "V2 Lake store pending deletion": (
        (Source("lake", "aws_lake", "lake"),),
        {"lake": {0: {1}, 86400: "inacc"}},
        {"lake": "deleted"}),
    "V4 key disabled (trail files unreadable)": (
        (Source("trail", "aws_trail_s3", "trail"), Source("key", "aws_kms_key", "kms")),
        {"trail": {0: set(), 86400: "inacc"}, "key": {0: set(), 86400: "inacc"}},
        {"trail": "inaccessible"}),
}


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_dry_run_walkthrough_per_family(family):
    srcs, table, want = FAMILIES[family]
    mid = M(RESOURCE_MARKER_BASE)
    obs = []
    for s in srcs:
        for off, held in table[s.name].items():
            obs.append({"source": s.name, "offset_s": off, "found": [mid] if held == {1} else [],
                        "inaccessible": held == "inacc"})
    st = classify([MarkerRecord(mid, "resource", (T0 - timedelta(hours=1)).isoformat(), True)], T0, obs, srcs)
    assert {x.source: x.state for x in st} == want


# --- task 73: the Azure blob marker stream -----------------------------------------------------------

SUB = "11111111-2222-3333-4444-555555555555"


def _azure_session(tmp_path, **azure_over):
    import copy
    from crosswitness.collect.session import TEMPLATE, load_session
    d = copy.deepcopy(TEMPLATE)
    d["vault"] = str(tmp_path / "vault")
    d.update(scenario="S3", operation="Microsoft.Insights/diagnosticSettings/delete", aws=None)
    d["sources"] = [{"name": "azure.workspace", "probe": "azure_log_analytics", "params": {"workspace_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "table": "StorageBlobLogs"}}]
    d["azure"] = {"subscription_ids": [SUB], "marker_resource_id": f"/subscriptions/{SUB}/resourceGroups/cw-msobb-rg",
                  **azure_over}
    p = tmp_path / "az.json"
    p.write_text(json.dumps(d))
    return load_session(p)


def test_blob_marker_kind_writes_only_to_the_marker_container(tmp_path):
    from crosswitness.collect.markers import AzureMarkerWriter, marker_kinds, write_marker
    s = _azure_session(tmp_path, marker_storage_account="cwmk12345678")
    assert marker_kinds(s) == ["azure", "azure_blob"]
    calls = []

    def run(args, allow_write=False):
        calls.append((args, allow_write))
        if args[:2] == ["account", "show"]:
            return json.dumps({"id": SUB})
        return "{}"
    w = AzureMarkerWriter(s, run)
    rec = write_marker(M(1), "azure_blob", None, w)
    assert rec.ok
    args, wr = calls[-1]
    assert wr and args[:3] == ["storage", "blob", "upload"] and args[args.index("--container-name") + 1] == "cwmarkers"
    assert args[args.index("--account-name") + 1] == "cwmk12345678"
    # without the account the kind is not offered, and a direct call fails and is recorded, not raised
    s2 = _azure_session(tmp_path)
    assert marker_kinds(s2) == ["azure"]
    assert not write_marker(M(2), "azure_blob", None, AzureMarkerWriter(s2, run)).ok


def test_bad_marker_storage_account_rejected(tmp_path):
    with pytest.raises(CollectError, match="marker_storage_account"):
        _azure_session(tmp_path, marker_storage_account="Bad_Name!")


def test_upload_is_a_listed_write_and_never_a_read():
    from crosswitness.collect.session import AZ_WRITE_COMMANDS
    assert ("storage", "blob", "upload") in AZ_WRITE_COMMANDS and ("storage", "blob", "upload") not in AZ_READ_COMMANDS
    with pytest.raises(CollectError, match="refused"):
        az_runner(["storage", "blob", "upload", "--name", "x"])        # the reader may not upload


def test_backup_and_config_probes_are_read_only_and_track_bytes():
    from crosswitness.collect.probes import aws_backup_recovery_points, aws_config_history, run_probe
    for p in ("aws_backup_recovery_points", "aws_config_history"):
        assert p in PROBES
    bak = client("backup")
    with Stubber(bak._client) as st:
        st.add_response("list_recovery_points_by_backup_vault", {
            "RecoveryPoints": [{"RecoveryPointArn": "arn:aws:backup:us-east-1:000000000000:recovery-point:rp1",
                                "ResourceArn": "arn:aws:ec2:us-east-1:000000000000:snapshot/snap-1",
                                "Status": "EXPIRED"}]})
        st.add_response("list_tags", {"Tags": {"cwmarker": M(100000)}})
        r = run_probe(Source("aws.backup", "aws_backup_recovery_points", "backup", {"backup_vault": "cw-v8"}),
                      TRIAL, START, END, aws_clients={"backup": bak})
    assert r.found == {M(100000)} and r.bytes_transferred > 0
    assert r.calls == ["backup:ListRecoveryPointsByBackupVault", "backup:ListTags"]

    cfg = client("config")
    with Stubber(cfg._client) as st:
        st.add_response("get_resource_config_history", {
            "configurationItems": [{"configurationItemStatus": "OK",
                                    "tags": {"cwmarker": M(100001)}}]})
        r2 = run_probe(Source("aws.config", "aws_config_history", "config",
                              {"resource_type": "AWS::S3::Bucket", "resource_id": "b"}),
                       TRIAL, START, END, aws_clients={"config": cfg})
    assert r2.found == {M(100001)} and r2.bytes_transferred > 0
    assert r2.calls == ["config:GetResourceConfigHistory"]


def test_rq0_interval_endpoints_flow_from_classify_to_turnbull_and_rq3(tmp_path):
    import copy
    from crosswitness.collect import record
    from crosswitness.collect.probes import ProbeResult
    from crosswitness.collect.session import TEMPLATE, load_session
    from crosswitness.evaluate import evaluate, load_results

    analysis = {"budget_per_alert": 2, "budgets": [0, 1, 2], "tedd_threshold": 0.1,
                "copy_cost": 1, "copy_duration_s": 60, "shared_budget": 8.0, "shared_window_s": 86400.0,
                "cost_weights": {"api_call_cost": 0.001, "gb_read_cost": 0.09, "gb_storage_cost": 0.023}}

    def make_sess(tid, kind, found_a):
        d = copy.deepcopy(TEMPLATE)
        d["vault"] = str(tmp_path / "vault")
        d["trial"] = tid
        d["kind"] = kind
        p = tmp_path / f"{tid}.json"
        p.write_text(json.dumps(d), encoding="utf-8")
        s = load_session(p)
        record.save_plan(s, T0, 2, actor="operator")
        for i in range(2):
            record.save_marker(s, MarkerRecord(f"cw-{tid}-{i}", "aws_management", (T0 - timedelta(minutes=9 - i)).isoformat(), True), actor="operator")
        if kind == "trial":
            record.save_t0(s, {"eventID": f"e-{tid}"}, {"provider": "aws", "operation": s.operation, "timestamp": T0.isoformat(),
                                                         "actor": "arn:aws:iam::0:user/op", "resource": "trail", "outcome": "success",
                                                         "account": "000000000000", "region": "us-east-1", "raw_ref": "", "attributes": {}}, actor="reader")
        for off in s.offsets:
            for src, found in (("aws.event_history", {0, 1}), ("aws.trail_s3", found_a(off)), ("aws.trail_s3.versions", set())):
                record.save_observation(s, src, off, ProbeResult({f"cw-{tid}-{i}" for i in found}), actor="reader", mode="test", observed_at=T0 + off)
        return s

    # Trial 1: lost between +1h (3600 s) and +2h (7200 s) -> (3600, 7200]
    t1 = make_sess("I1", "trial", lambda off: {0, 1} if off <= timedelta(hours=1) else set())
    # Trial 2: lost between +6h (21600 s) and +24h (86400 s) -> (21600, 86400]
    t2 = make_sess("I2", "trial", lambda off: {0, 1} if off <= timedelta(hours=6) else set())
    # Trial 3: survives at +24h (86400 s) -> right-censored (86400, inf]
    t3 = make_sess("I3", "trial", lambda off: {0, 1})
    ctl = make_sess("IC1", "control", lambda off: {0, 1})

    rep = record.export(tmp_path / "results", [t1, t2, t3, ctl], analysis)
    meta, g, runs = load_results(tmp_path / "results")
    arc = next(a for a in g.loss_arcs if a.source == "aws.trail_s3")
    assert arc.censored_trials == 1
    assert arc.window_s == 3600.0
    assert [(q, p, round(m, 4)) for q, p, m in arc.turnbull_intervals] == [
        (3600.0, 7200.0, 0.3333),
        (21600.0, 86400.0, 0.3333),
        (86400.0, None, 0.3333),
    ]
    assert meta["rq3_collection"]["sessions"] == 4
    assert meta["rq3_collection"]["api_calls"] > 0
    assert meta["rq3_collection"]["bytes_transferred"] > 0
    assert meta["rq3_collection"]["storage_bytes"] > 0
    assert rep["sessions"][0]["storage_bytes"] > 0
    res = evaluate(meta, g, runs)
    coll = next(r for r in res["rq3_components"] if r["component"] == "RQ0 collector")
    assert coll["api_calls"] == meta["rq3_collection"]["api_calls"]
    assert coll["bytes_transferred"] == meta["rq3_collection"]["bytes_transferred"]
    assert coll["storage_bytes"] == meta["rq3_collection"]["storage_bytes"]
    assert coll["estimated_cost"] > 0


@pytest.mark.parametrize("kind,first_words", [(None, ["deployment"]), ("tag", ["tag"]), ("both", ["tag", "deployment"])])
def test_azure_marker_default_is_the_one_the_activity_log_can_name(tmp_path, kind, first_words):
    from crosswitness.collect.markers import AzureMarkerWriter, write_marker
    s, calls = _azure_session(tmp_path, **({"marker_kind": kind} if kind else {})), []

    def run(args, allow_write=False):
        calls.append(args)
        return json.dumps({"id": SUB})
    assert write_marker(M(3), "azure", None, AzureMarkerWriter(s, run)).ok
    writes = [c for c in calls if c[0] != "account"]
    assert [c[0] for c in writes] == first_words
    assert all(any(M(3) in a for a in c) for c in writes)


def test_azure_resource_changes_counts_only_the_value_a_change_wrote():
    from crosswitness.collect.probes import azure_resource_changes
    seen = []

    def change(new, old):
        return {"t": "x", "properties": {"changes": {"tags.cwmarker": {"newValue": new, "previousValue": old}}}}

    def run(args):
        seen.append(args)
        if "--skip-token" in args:
            return json.dumps({"data": [change(M(3), "other")]})
        return json.dumps({"data": [change(M(2), M(1)), change(None, M(9)), {"properties": {}}], "skip_token": "n"})
    r = azure_resource_changes(run, TRIAL, START, END, {})
    assert r.found == {M(2), M(3)} and len(r.items) == 2          # M(1) and M(9) appear only as old values
    assert all(a[:2] == ["graph", "query"] for a in seen)
    from crosswitness.collect.session import AZ_READ_COMMANDS
    assert ("graph", "query") in AZ_READ_COMMANDS

    def refused(args):
        raise CollectError("AuthorizationFailed")
    assert azure_resource_changes(refused, TRIAL, START, END, {}).inaccessible
