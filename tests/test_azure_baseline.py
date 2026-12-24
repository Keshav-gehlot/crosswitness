"""The Azure logging-intact baseline: matching, completeness, marker checks, and that the paper's numbers come from the JSON."""
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import azure_baseline as ab  # noqa: E402

T = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
at = lambda s: T + timedelta(seconds=s)


def test_matching_is_one_to_one_and_needs_id_status_and_time():
    native = [("a", "Start", at(0)), ("a", "Start", at(0.4)), ("a", "Success", at(0)), ("b", "Start", at(0)), ("c", "Start", at(0))]
    copy = [("a", "Start", at(0.41)), ("a", "Success", at(0.01)), ("c", "Start", at(5))]
    assert ab.match(native, copy) == {1: 0, 2: 1}      # one copy never credits two records; c is too far in time


def test_completeness_separates_backfill_from_delivery_and_leaves_out_records_in_flight():
    created, until = at(200), at(1000)
    native = [("old", "Start", at(0)), ("near", "Start", at(100)), ("x", "Start", at(300)), ("lost", "Start", at(400)), ("late", "Start", at(1100))]
    c = ab.completeness(native, [n for n in native if n[0] in ("near", "x")], created, until)
    assert (c["after_setting"], c["after_setting_delivered"]) == (2, 1)            # "late" is not called lost
    assert (c["before_setting"], c["before_setting_delivered"], c["oldest_delivered_s_before_setting"]) == (2, 1, 100.0)
    assert ab.completeness(native, [("ghost", "Start", at(300))], created, until)["without_native"] == 1


def _run_dir(tmp_path, tag_value_in_record):
    mid = "cw-BASE1225-01-1798140153668"
    t0 = datetime.fromtimestamp(1798140153.668, timezone.utc)
    iso = lambda s: (t0 + timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
    table = lambda cols, rows: json.dumps({"Tables": [{"Columns": [{"ColumnName": c} for c in cols], "Rows": rows}]})
    (tmp_path / "markers.csv").write_text(f"id,tag_start_ms,tag_rc,blob_start_ms,blob_rc,deploy_start_ms,deploy_rc\n{mid},1798140153668,0,1798140156123,0,-,-\n")
    (tmp_path / "la-blob.json").write_text(table(["TimeGenerated", "IngestedAt", "OperationName", "Uri"],
                                                 [[iso(3), iso(63), "PutBlob", f"https://x/cwmarkers/{mid}"], [iso(3), iso(9), "GetBlob", f"https://x/{mid}"]]))
    (tmp_path / "la-activity.json").write_text(table(["TimeGenerated", "IngestedAt", "OperationNameValue", "Marker"],
                                                     [[iso(1), iso(301), "MICROSOFT.RESOURCES/TAGS/WRITE", mid if tag_value_in_record else ""]]))
    (tmp_path / "native-run.json").write_text(json.dumps([{"operationName": {"value": "Microsoft.Resources/tags/write"},
                                                           "properties": mid if tag_value_in_record else "OK"}]))
    e = 1798140153.668
    (tmp_path / "native_seen.csv").write_text(f"e0,{iso(-500)},x,{e - 60},{e - 55},op,Succeeded,c,\ne1,{iso(1)},x,{e + 90},{e + 101},op,Succeeded,c,\n")
    change = {"properties": {"changes": {"tags.cwmarker": {"newValue": mid, "previousValue": "cw-BASE1225-00-1798140000000"}}}}
    (tmp_path / "containerchanges.json").write_text(json.dumps({"data": [change, {"properties": {}}]}))
    return ab.markers(tmp_path)


def test_marker_run_reads_each_source(tmp_path):
    m = _run_dir(tmp_path, tag_value_in_record=False)
    assert (m["written"], m["blob_logged"], m["deployment_ok"], m["resource_graph_named"]) == (1, 1, 0, 1)
    assert m["blob_lag"]["median"] == 60.0 and m["activity_lag"]["median"] == 300.0
    assert m["api_lag"] == {"n": 1, "min": 100.0, "median": 100.0, "p95": 100.0, "max": 100.0}   # e0 predates the first poll
    assert m["tag_records_native"] == 1 and m["tag_records_native_naming"] == m["tag_records_workspace_naming"] == 0


def test_a_tag_record_that_does_carry_the_value_would_be_seen(tmp_path):
    m = _run_dir(tmp_path, tag_value_in_record=True)
    assert m["tag_records_native_naming"] == m["tag_records_workspace_naming"] == 1


def test_paper_numbers_come_from_the_json_and_nothing_personal_is_in_it():
    raw = ab.JSON.read_text(encoding="utf-8")
    d = json.loads(raw)
    assert ab.TEX.read_text(encoding="utf-8") == ab.tex(d)
    assert "Not an RQ0 result" in d["_note"]
    assert not re.search(r"@|[0-9a-f]{8}-[0-9a-f]{4}-|\d+\.\d+\.\d+\.\d+", raw)     # no accounts, ids or addresses
