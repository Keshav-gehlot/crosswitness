"""TEDD on the trial's own configuration (crosswitness.collect.logconfig): fake accounts that the arms' operations change."""
import copy
import json
from datetime import datetime, timedelta, timezone
from importlib import resources

import pytest
from botocore.session import Session as BotoSession
from botocore.stub import Stubber

import crosswitness.collect.__main__ as cli_mod
from crosswitness import premises
from crosswitness.collect import logconfig, record, session
from crosswitness.collect.__main__ import main as cli
from crosswitness.collect.markers import MarkerRecord
from crosswitness.collect.probes import ProbeResult
from crosswitness.collect.session import TEMPLATE, CollectError, ReadOnlyClient, load_session
from crosswitness.evaluate import evaluate, load_results, write_outputs
from crosswitness.normalise import from_azure_operation

T0 = datetime(2027, 1, 5, 10, tzinfo=timezone.utc)
ACC, SUB = "000000000000", "11111111-2222-3333-4444-555555555555"
RG = f"/subscriptions/{SUB}/resourceGroups/cw-msobb-rg"
GUIDS = {"law": "aaaaaaaa-0000-0000-0000-000000000001", "law2": "aaaaaaaa-0000-0000-0000-000000000002"}
ANALYSIS = {"budget_per_alert": 3.0, "budgets": [0, 1, 3], "tedd_threshold": 0.5, "copy_cost": 1.0, "copy_duration_s": 30.0, "shared_budget": 8.0, "shared_window_s": 86400.0}
CELLS = json.loads(resources.files("crosswitness").joinpath("data/prediction_cells.json").read_text(encoding="utf-8"))["cells"]
MGMT = [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": []}]
DATA = [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::cw-markers-000000000000/"]}]}]


class Account:
    """CloudTrail and diagnostic settings, with the calls that a reader makes."""

    def __init__(self):
        self.trails = {"cw": self.trail("cw", "cw-trail-000000000000", DATA)}
        self.settings = {f"/subscriptions/{SUB}": [self.setting("activity", "law", ["Administrative", "Security"], store="cwlogs")],
                         f"{RG}/providers/Microsoft.Storage/storageAccounts/cwmark/blobServices/default": [self.setting("blobs", "law", ["StorageRead", "StorageWrite", "StorageDelete"])]}
        self.broken = False

    def trail(self, name, bucket, selectors, **more):
        return {"on": True, "selectors": {"EventSelectors": selectors}, "row": {
            "Name": name, "S3BucketName": bucket, "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACC}:trail/{name}", "HomeRegion": "us-east-1", "IsMultiRegionTrail": True,
            "IncludeGlobalServiceEvents": True, "KmsKeyId": f"arn:aws:kms:us-east-1:{ACC}:key/1",
            "CloudWatchLogsLogGroupArn": f"arn:aws:logs:us-east-1:{ACC}:log-group:/cw/trail:*", **more}}

    def setting(self, name, workspace, categories, store=None):
        return {"name": name, "workspaceId": f"{RG}/providers/microsoft.operationalinsights/workspaces/{workspace}",
                "storageAccountId": f"{RG}/providers/Microsoft.Storage/storageAccounts/{store}" if store else None,
                "logs": [{"category": c, "enabled": True} for c in categories]}

    def describe_trails(self, includeShadowTrails):
        if self.broken:
            raise RuntimeError("ThrottlingException")
        return {"trailList": [dict(t["row"]) for t in self.trails.values()], "ResponseMetadata": {"x": 1}}

    def _of(self, arn):
        return next(t for t in self.trails.values() if t["row"]["TrailARN"] == arn)

    def get_trail_status(self, Name):
        return {"IsLogging": self._of(Name)["on"], "LatestDeliveryTime": T0, "ResponseMetadata": {"x": 1}}

    def get_event_selectors(self, TrailName):
        return {"TrailARN": TrailName, **self._of(TrailName)["selectors"], "ResponseMetadata": {"x": 1}}

    def az(self, args, allow_write=False):
        if args[:2] == ["account", "show"]:
            return json.dumps({"id": SUB})
        if args[1:4] == ["diagnostic-settings", "subscription", "list"]:
            return json.dumps({"value": self.settings[f"/subscriptions/{SUB}"]})
        if args[1:3] == ["diagnostic-settings", "list"]:
            return json.dumps(next(v for k, v in self.settings.items() if k.lower() == args[4].lower()))
        assert args[1:4] == ["log-analytics", "workspace", "list"]
        return json.dumps([{"id": f"{RG}/providers/Microsoft.OperationalInsights/workspaces/{n}", "customerId": g.upper()} for n, g in GUIDS.items()])


AWS_SOURCES = [("aws.event_history", "aws_event_history", {}), ("aws.trail_s3", "aws_trail_s3", {"bucket": "cw-trail-000000000000", "prefix": f"AWSLogs/{ACC}/CloudTrail/us-east-1/"}),
               ("aws.cwlogs", "aws_cloudwatch_logs", {"log_group": "/cw/trail"})]
AZURE_SOURCES = [("azure.activity_log", "azure_activity_log", {}), ("azure.workspace", "azure_log_analytics", {"workspace_id": GUIDS["law"], "table": "AzureActivity"}),
                 ("azure.blob_log", "azure_log_analytics", {"workspace_id": GUIDS["law"], "table": "StorageBlobLogs"}),
                 ("azure.storage_copy", "azure_blobs", {"account": "cwlogs", "container": "insights-activity-logs"}), ("azure.graph", "azure_resource_changes", {})]


def make(tmp_path, scenario, arm, operation, name="T1", kind="trial", sources=(), extra=()):
    d = copy.deepcopy(TEMPLATE)
    azure = operation.startswith("Microsoft.")
    d.update(trial=f"{scenario}-{arm}-{name}", kind=kind, scenario=scenario, arm=arm, operation=operation, vault=str(tmp_path / "vault"),
             sources=[{"name": n, "probe": p, "params": q, "independence_group": n} for n, p, q in [*(sources or (AZURE_SOURCES if azure else AWS_SOURCES)), *extra]])
    d["aws"]["data_markers"] = True
    if azure:
        on = f"/subscriptions/{SUB}" if arm == "A" else f"{RG}/providers/Microsoft.Storage/storageAccounts/cwmark/blobServices/default"
        d.update(aws=None, azure={"subscription_ids": [SUB], "marker_resource_id": RG, "marker_storage_account": "cwmark",
                                  "target_resource_id": f"{on}/providers/Microsoft.Insights/diagnosticSettings/x"})
    p = tmp_path / f"{scenario}{arm}{name}.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return load_session(p)


def readings(s, account, change):
    out = [{"offset": "-5min", "offset_s": -300.0, "state": logconfig.read(s, {"cloudtrail": account}, account.az)}]
    change(account)
    out.append({"offset": "+5min", "offset_s": 300.0, "state": logconfig.read(s, {"cloudtrail": account}, account.az)})
    return out


def put(**selectors):
    return lambda a: a.trails["cw"].update(selectors=selectors)


def update(**row):
    return lambda a: a.trails["cw"]["row"].update(row)


ADV = lambda *f: {"AdvancedEventSelectors": [{"Name": "x", "FieldSelectors": list(f)}]}
MANAGEMENT, NOT_S3 = {"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "eventSource", "NotEquals": ["s3.amazonaws.com"]}
CT = "cloudtrail.amazonaws.com:"
ATTACKS = {
    "S1 A": (CT + "PutEventSelectors", put(EventSelectors=[{**DATA[0], "IncludeManagementEvents": False}])),
    "S1 B": (CT + "PutEventSelectors", put(EventSelectors=[{**DATA[0], "ReadWriteType": "ReadOnly"}])),
    "S1 C": (CT + "PutEventSelectors", put(**ADV(MANAGEMENT, NOT_S3))),
    "S1 D": (CT + "PutEventSelectors", put(EventSelectors=MGMT)),
    "S2 A": (CT + "StopLogging", lambda a: a.trails["cw"].update(on=False)),
    "S2 B": (CT + "DeleteTrail", lambda a: a.trails.clear()),
    "S2 C": (CT + "UpdateTrail", update(S3BucketName="somewhere-else")),
    "V4 C": (CT + "UpdateTrail", update(KmsKeyId="arn:aws:kms:us-east-1:999999999999:key/2")),
    "S3 A": ("Microsoft.Insights/diagnosticSettings/delete", lambda a: a.settings.update({f"/subscriptions/{SUB}": []})),
    "S3 B": ("Microsoft.Insights/diagnosticSettings/delete", lambda a: a.settings.update({k: [] for k in a.settings if "blobServices" in k})),
}


@pytest.mark.parametrize("arm", ATTACKS)
def test_the_computed_loss_is_the_frozen_prediction(tmp_path, arm):
    """The arms of H1: from the account's own answers, TEDD computes what was read from the documentation before any trial."""
    operation, change = ATTACKS[arm]
    s = make(tmp_path, *arm.split(), operation)
    got = logconfig.computed(s, readings(s, Account(), change))
    lost = {(r["source"], r["kind"]) for r in got["rows"] if r["computed"] == "lost"}
    want = set()
    for source, scope in CELLS[arm]["lost"]:
        kinds = [scope.split("/")[1]] if "/" in scope else ["azure" if source.startswith("azure") else "aws_management"]
        want |= {("azure.blob_log" if kinds == ["azure_blob"] else source, k) for k in kinds}
    if arm in ("S1 A", "S1 B", "S1 C", "S1 D", "S2 A", "S2 B", "S2 C", "V4 C"):       # the predictions name the management marker; data markers go the same way
        want |= {(src, "aws_data") for src, _ in want if arm != "S1 A"} if arm != "S1 D" else {("aws.cwlogs", "aws_data")}
    assert lost == want, (lost, want)
    assert all(r["computed"] != "lost" for r in got["rows"] if [r["source"], "all"] in CELLS[arm]["kept"])
    # 2: some events are recorded nowhere any more (data events have no other source). 1: another source still has all of them.
    assert got["severity"] == {"S1 A": 1, "S2 C": 1, "V4 C": 1, "S3 A": 1}.get(arm, 2)
    assert not any(r["source"] == "azure.graph" for r in got["rows"])                                  # no setting feeds it


@pytest.mark.parametrize("name, operation, change, extra", [
    ("B1 A", CT + "PutEventSelectors", put(EventSelectors=[{**DATA[0], "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]), ()),
    ("B1 B", CT + "PutEventSelectors", put(AdvancedEventSelectors=[{"FieldSelectors": [MANAGEMENT]}, {"FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Data"]}, {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}, {"Field": "resources.ARN", "StartsWith": ["arn:aws:s3:::cw-markers-000000000000/"]}]}]), ()),
    ("B9 A", CT + "UpdateTrail", update(KmsKeyId=f"arn:aws:kms:us-east-1:{ACC}:key/2"), ()),
])
def test_look_alikes_lose_nothing(tmp_path, name, operation, change, extra):
    s = make(tmp_path, *name.split(), operation, extra=extra)
    got = logconfig.computed(s, readings(s, Account(), change))
    assert got["severity"] == 0 and {r["computed"] for r in got["rows"]} <= {"kept", "never"} and any(r["computed"] == "kept" for r in got["rows"])


def test_a_migration_is_kept_in_the_new_sink(tmp_path):
    a = Account()
    a.trails["new"] = a.trail("new", "cw-trail2-000000000000", DATA, CloudWatchLogsLogGroupArn=None, S3KeyPrefix="moved")
    new = ("aws.trail_s3.new", "aws_trail_s3", {"bucket": "cw-trail2-000000000000", "prefix": f"moved/AWSLogs/{ACC}/CloudTrail/us-east-1/"})
    s = make(tmp_path, "B2", "A", CT + "DeleteTrail", sources=AWS_SOURCES[:2], extra=[new])
    got = logconfig.computed(s, readings(s, a, lambda a: a.trails.pop("cw")))
    assert {(r["source"], r["computed"]) for r in got["rows"] if r["kind"] == "aws_data"} == {("aws.trail_s3", "lost"), ("aws.trail_s3.new", "kept"), ("aws.event_history", "never")}
    assert got["severity"] == 1                                                    # a copy ends, the new trail has all of it
    b, sub = Account(), f"/subscriptions/{SUB}"
    b.settings[sub].append(b.setting("second", "law2", ["Administrative", "Security"]))
    second = ("azure.workspace.new", "azure_log_analytics", {"workspace_id": GUIDS["law2"], "table": "AzureActivity"})
    s = make(tmp_path, "B2", "B", "Microsoft.Insights/diagnosticSettings/delete", sources=AZURE_SOURCES[:2], extra=[second])
    got = logconfig.computed(s, readings(s, b, lambda b: b.settings[sub].pop(0)))
    assert {(r["source"], r["computed"]) for r in got["rows"] if r["kind"] == "azure"} == {("azure.workspace", "lost"), ("azure.workspace.new", "kept"), ("azure.activity_log", "kept")}


def test_single_region_and_disabled_categories_record_nothing(tmp_path):
    a = Account()
    a.trails["cw"]["row"].update(IsMultiRegionTrail=False, HomeRegion="eu-west-1")
    s = make(tmp_path, "S2", "A", CT + "StopLogging")
    assert {r["computed"] for r in logconfig.computed(s, readings(s, a, lambda a: None))["rows"] if r["source"] == "aws.trail_s3"} == {"never"}
    b = Account()
    b.settings[f"/subscriptions/{SUB}"][0]["logs"][0]["enabled"] = False
    s = make(tmp_path, "S3", "A", "Microsoft.Insights/diagnosticSettings/delete")
    assert next(r["computed"] for r in logconfig.computed(s, readings(s, b, lambda b: None))["rows"] if (r["source"], r["kind"]) == ("azure.workspace", "azure")) == "never"


def test_the_reading_right_before_re_creation_counts(tmp_path):
    """S3's setting is back after the +1 h pass: a later reading must not undo the loss, and one from before is needed."""
    s, a = make(tmp_path, "S3", "A", "Microsoft.Insights/diagnosticSettings/delete"), Account()
    rs = readings(s, a, ATTACKS["S3 A"][1])
    rs.append({"offset": "+2h", "offset_s": 7200.0, "state": rs[0]["state"]})
    got = logconfig.computed(s, rs)
    assert got["after"] == "+5min" and any(r["computed"] == "lost" for r in got["rows"])
    assert logconfig.computed(s, rs[1:]) is None and logconfig.computed(s, rs[:1]) is None and logconfig.computed(s, []) is None


# --- through the collector's commands ----------------------------------------------------------------------------------

def run(tmp_path, monkeypatch, name, kind, loses=True, reads=True):
    """One simulated S3 arm A run: markers, passes with the logging configuration, t0."""
    s, a = make(tmp_path, "S3", "A", "Microsoft.Insights/diagnosticSettings/delete", name, kind), Account()
    record.save_plan(s, T0, 1, actor="operator")
    rows = []
    for n in range(1, 60):
        w = (n - 10) * 60 + 2
        record.save_marker(s, MarkerRecord(f"cw-{s.trial}-{n}", "azure", (T0 + timedelta(seconds=w)).isoformat(), True), actor="operator")
        rows.append((f"cw-{s.trial}-{n}", w, w + 240))
    if kind == "trial":
        ev = from_azure_operation([{"operationName": {"value": s.operation}, "status": {"value": x}, "correlationId": name, "eventDataId": f"{name}-{x}", "caller": "me",
                                    "eventTimestamp": T0.isoformat(), "subscriptionId": SUB, "resourceId": "x"} for x in ("Started", "Succeeded")])
        record.save_t0(s, {}, {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in ev.__dict__.items()}, actor="reader")
    for off in s.offsets:
        if kind == "trial" and off == timedelta(0):
            ATTACKS["S3 A"][1](a)
        if reads:
            record.save_configuration(s, off, logconfig.read(s, None, a.az), actor="reader", mode="test", observed_at=T0 + off)
        for x in s.sources:
            exported = x.name in ("azure.workspace", "azure.storage_copy")
            got = {m for m, w, seen in rows if seen <= off.total_seconds() and not (exported and loses and kind == "trial" and w > 0)} if x.name != "azure.blob_log" else set()
            record.save_observation(s, x.name, off, ProbeResult(got), actor="reader", mode="test", observed_at=T0 + off)
    return s


def test_the_export_and_the_table_compare_computed_and_measured_loss(tmp_path, monkeypatch):
    ctl = [run(tmp_path, monkeypatch, f"K{i}", "control") for i in range(3)]
    trials = [run(tmp_path, monkeypatch, f"T{i}", "trial", loses=i != 2) for i in range(3)] + [run(tmp_path, monkeypatch, "T9", "trial", reads=False)]
    report = record.export(tmp_path / "res", [*trials, *ctl], ANALYSIS)
    assert report["trials_without_configuration"] == ["S3-A-T9"]
    rows = [json.loads(x) for x in (tmp_path / "res" / "computed_loss.jsonl").read_text(encoding="utf-8").splitlines()]
    assert not any(SUB in json.dumps(r) for r in rows)                              # no account id leaves the vault
    meta, g, r = load_results(tmp_path / "res")
    res = evaluate(meta, g, r)
    by = {(x["source"], x["kind"]): x for x in res["computed_loss"]}
    assert (by["azure.workspace", "azure"]["computed"], by["azure.workspace", "azure"]["judged"], by["azure.workspace", "azure"]["agreeing"], by["azure.workspace", "azure"]["agrees"]) == ("lost", 3, 2, True)
    assert by["azure.activity_log", "azure"]["computed"] == "kept" and by["azure.activity_log", "azure"]["agreeing"] == 3
    assert by["azure.blob_log", "azure_blob"]["agrees"] is None                     # kept, but no such marker was written
    write_outputs(res, tmp_path / "out", meta["provenance"])
    assert "2 of 2 judged cells agree" not in (tmp_path / "out" / "table_computed_loss.tex").read_text(encoding="utf-8")
    assert "3 of 3 judged cells agree" in (tmp_path / "out" / "table_computed_loss.tex").read_text(encoding="utf-8")


def test_premises_from_the_same_runs(tmp_path, monkeypatch):
    """H2: a record that comes after 20 minutes, a slow reading, and a source that lost evidence, which says nothing about delays."""
    ctl = [run(tmp_path, monkeypatch, f"K{i}", "control") for i in range(2)]
    t = run(tmp_path, monkeypatch, "T1", "trial")
    record.export(tmp_path / "res", [t, *ctl], ANALYSIS)
    rows = [json.loads(x) for x in (tmp_path / "res" / "premises.jsonl").read_text(encoding="utf-8").splitlines()]
    pick = lambda trial, source: next(r for r in rows if r["trial_id"] == trial and r["source"] == source)
    assert pick("S3-A-K0", "azure.workspace")["records"] == 59 and pick("S3-A-T1", "azure.workspace")["records"] == 0 and pick("S3-A-T1", "azure.activity_log")["records"] == 59
    assert not any(r["late"] for r in rows) and all(r["longest_s"] is None for r in rows)
    m = f"cw-{ctl[0].trial}-12"                                   # written at about +2 min; missing at +30 min, there at +1 h
    lines = [json.loads(x) for x in (ctl[0].trial_dir / "observations.jsonl").read_text(encoding="utf-8").splitlines()]
    for o in lines:
        if o["source"] == "azure.workspace":
            o["took_s"] = 31.5 if o["offset"] == "+15min" else 2.0
            if o["offset_s"] <= 1800:
                o["found"] = [x for x in o["found"] if x != m]
    (got,) = [r for r in record.premise_readings(ctl[0], lines) if r["source"] == "azure.workspace"]
    assert (got["late"], got["records"], got["longest_s"], got["readings"]) == (1, 59, 31.5, 9)
    by = {r["source"]: r for r in premises.premise_table([got, *(r for r in rows if r["trial_id"] != "S3-A-K0")])}
    assert (by["azure.workspace"]["late"], by["azure.workspace"]["slow"], by["azure.workspace"]["breaks_95"]) == (1, 1, None)
    assert by["azure.activity_log"]["runs_delay"] == 2 and round(by["azure.activity_log"]["breaks_95"], 3) == round(1 - .05**.5, 3) and "azure.graph" not in by
    floor = [{"source": "azure.activity_log", "trials": 3, "documented_floor_broken": 1}]
    assert next(r for r in premises.premise_table(rows, floor) if r["source"] == "azure.activity_log")["breaks_95"] is None


def test_observe_keeps_the_configuration_and_says_when_it_could_not(tmp_path, monkeypatch, capsys):
    s, a = make(tmp_path, "S2", "A", CT + "StopLogging"), Account()
    monkeypatch.setattr(cli_mod, "reader_clients", lambda sess: {"cloudtrail": a})
    monkeypatch.setattr(cli_mod, "run_probe", lambda src, *args, **kw: ProbeResult(set()))
    record.save_plan(s, datetime.now(timezone.utc) + timedelta(minutes=4), 1, actor="operator")
    observe = ["observe", str(s.path), "--offset", "-5min", "--execute"]
    a.broken = True
    assert cli(observe) == 2
    out = capsys.readouterr()
    assert "NOT READ; the trails could not be read" in out.out and "the logging configuration could not be read at -5min" in out.err and record.load_configurations(s) == []
    a.broken = False
    assert cli(observe) == 0 and "logging configuration -5min: kept" in capsys.readouterr().out
    (r,) = record.load_configurations(s)
    assert r["offset_s"] == -300 and r["state"]["aws"]["trails"][0]["status"] == {"IsLogging": True, "LatestDeliveryTime": str(T0)}
    assert cli(observe[:-1]) == 0 and "the logging configuration, for TEDD" in capsys.readouterr().out
    log = [json.loads(x) for x in s.custody_path.read_text(encoding="utf-8").splitlines()]
    assert sum(e["action"] == "configuration" for e in log) == 1
    other = make(tmp_path, "S6", "A", "ec2.amazonaws.com:DeleteSnapshot")
    assert not logconfig.changes_logging(other) and logconfig.changes_logging(s)


def test_the_calls_are_reads(monkeypatch):
    ct = ReadOnlyClient(BotoSession().create_client("cloudtrail", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"), "cloudtrail")
    arn = f"arn:aws:cloudtrail:us-east-1:{ACC}:trail/cw"
    s = type("S", (), {"aws": {"region": "us-east-1"}, "azure": None})
    with Stubber(ct._client) as st:
        st.add_response("describe_trails", {"trailList": [{"Name": "cw", "TrailARN": arn}]}, {"includeShadowTrails": True})
        st.add_response("get_trail_status", {"IsLogging": True}, {"Name": arn})
        st.add_response("get_event_selectors", {"TrailARN": arn, "EventSelectors": MGMT}, {"TrailName": arn})
        assert logconfig.read(s, {"cloudtrail": ct}, None)["aws"]["trails"][0]["status"] == {"IsLogging": True}
    ran = []
    monkeypatch.setattr(session, "_az_run", session._az_run)
    monkeypatch.setattr(session.shutil, "which", lambda _: "az")
    monkeypatch.setattr(session, "_az_cli_python", lambda _: None)
    monkeypatch.setattr(session.subprocess, "run", lambda cmd, **k: ran.append(cmd) or type("P", (), {"returncode": 0, "stdout": "[]", "stderr": ""}))
    for args in (["monitor", "diagnostic-settings", "subscription", "list"], ["monitor", "diagnostic-settings", "list", "--resource", "x"], ["monitor", "log-analytics", "workspace", "list"]):
        assert session.az_runner(args) == "[]"
    for args in (["monitor", "diagnostic-settings", "subscription", "delete", "--name", "x"], ["monitor", "diagnostic-settings", "delete"], ["monitor", "log-analytics", "workspace", "delete"]):
        with pytest.raises(CollectError, match="refused"):
            session.az_runner(args)
    assert len(ran) == 3
