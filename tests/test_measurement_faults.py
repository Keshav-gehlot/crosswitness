"""One test per fault found in the bug hunt of 26 Dec 2026. Each failed before its fix.

The first group could have changed a result without any error: a reading that failed was counted as evidence lost,
trials lent each other alerts, two arms were averaged into one number.
"""
import copy
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import crosswitness.collect.__main__ as cli_mod
from crosswitness.baseline_engine import BaselineEngine
from crosswitness.collect import record
from crosswitness.collect.__main__ import RESOURCE_MARKER_BASE
from crosswitness.collect.__main__ import main as cli
from crosswitness.collect.classify import classify
from crosswitness.collect.markers import MarkerRecord
from crosswitness.collect.probes import ProbeResult, run_probe
from crosswitness.collect.session import TEMPLATE, CollectError, Source, load_session
from crosswitness.console import build_data
from crosswitness.custody import CustodyLog, verify
from crosswitness.evaluate import evaluate, load_results, write_outputs
from crosswitness.graph import EvidenceGraph, WitnessArc
from crosswitness.normalise import azure_operations, from_azure_operation

SRC = str(Path(__file__).resolve().parents[1] / "src")
SUB = "11111111-2222-3333-4444-555555555555"
RG = f"/subscriptions/{SUB}/resourceGroups/cw-msobb-rg"
T0 = datetime(2027, 1, 5, 10, tzinfo=timezone.utc)
DELETE = "Microsoft.Compute/snapshots/delete"
EXPIRED = CollectError("az disk list failed: AADSTS700082: the refresh token has expired")
ANALYSIS = {"budget_per_alert": 3.0, "budgets": [0, 1, 3], "tedd_threshold": 0.5, "copy_cost": 1.0,
            "copy_duration_s": 30.0, "shared_budget": 8.0, "shared_window_s": 86400.0}


def raises(e):
    def run(args, *a, **k):
        raise e
    return run


def az_record(status, sec=0, name="s1", corr="c1", op=DELETE):
    """As Azure writes them: one correlation id, and another operation id on the final record."""
    return {"operationName": {"value": op}, "status": {"value": status}, "correlationId": corr,
            "operationId": f"{corr}-{'end' if status in ('Succeeded', 'Failed') else 'begin'}", "eventDataId": f"{corr}-{status}",
            "eventTimestamp": (T0 + timedelta(seconds=sec)).isoformat(), "caller": "me@example.com", "subscriptionId": SUB,
            "resourceId": f"{RG}/providers/Microsoft.Compute/snapshots/{name}"}


def azure_trial(tmp_path, trial, kind="trial", scenario="S7", arm="A", operation=DELETE, **over):
    d = copy.deepcopy(TEMPLATE)
    d.update(trial=trial, kind=kind, scenario=scenario, arm=arm, operation=operation, aws=None, config="k0",
             vault=str(tmp_path / "vault"),
             azure={"subscription_ids": [SUB], "marker_resource_id": RG, "target_resource_group": "cw-msobb-rg"},
             sources=[{"name": "azure.snapshots", "probe": "azure_compute", "independence_group": "azure-compute",
                       "params": {"resource_group": "cw-msobb-rg", "kind": "snapshot"}}])
    d.update(over)
    p = tmp_path / f"{trial}.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return p


def filled(tmp_path, trial, present, kind="trial", fail_at=(), skip=(), **over):
    """A recorded run whose one resource marker is listed at offset o where present(o) is true."""
    s = load_session(azure_trial(tmp_path, trial, kind, **over))
    mid = f"cw-{trial}-{RESOURCE_MARKER_BASE}"
    record.save_plan(s, T0, 0, actor="operator")
    record.save_marker(s, MarkerRecord(mid, "resource", (T0 - timedelta(hours=1)).isoformat(), True), actor="operator")
    if kind == "trial":
        ev = from_azure_operation([az_record("Started", 0, trial, trial, s.operation), az_record("Accepted", 1, trial, trial, s.operation),
                                   az_record("Succeeded", 4, trial, trial, s.operation)])
        record.save_t0(s, {}, {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in ev.__dict__.items()}, actor="reader")
    for off in s.offsets:
        if off in skip:
            continue
        res = ProbeResult({mid} if present(off) else set())
        if off in fail_at:
            res = ProbeResult(set(), failed=True, notes=["timeout"])
        record.save_observation(s, "azure.snapshots", off, res, actor="reader", mode="test", observed_at=T0 + off)
    return s


# --- faults that changed results in silence ------------------------------------------------------------

@pytest.mark.parametrize("reading", ["failed", "missing"])
def test_a_source_that_was_not_read_at_the_horizon_is_never_a_loss(reading):
    src = (Source("azure.disks", "azure_compute", "az", {"resource_group": "rg", "kind": "disk"}),
           Source("azure.log", "azure_activity_log", "log", {"resource_group": "rg"}))
    there = lambda args: json.dumps([{"id": "/x", "provisioningState": "Succeeded", "tags": {"cwmarker": "cw-T-1"}}])
    obs = [{"source": "azure.log", "offset_s": 86400, "found": ["cw-T-1"], "inaccessible": False}]
    for off, run in ((0, there), (3600, there), (86400, raises(EXPIRED))):
        r = run_probe(src[0], "T", T0, T0, az=run)
        if reading == "failed" or not r.failed:
            obs.append({"source": "azure.disks", "offset_s": off, "found": sorted(r.found), "inaccessible": r.inaccessible, "failed": r.failed})
    st = {x.source: x for x in classify([MarkerRecord("cw-T-1", "resource", (T0 - timedelta(hours=1)).isoformat(), True)], T0, obs, src)}
    assert st["azure.disks"].state == "unobserved" and not st["azure.disks"].lost


@pytest.mark.parametrize("answer, failed", [(EXPIRED, True), (subprocess.TimeoutExpired("az", 300), True),
                                            (CollectError("(ResourceGroupNotFound) gone"), False),
                                            (CollectError("(AuthorizationFailed) no"), False)])
def test_only_an_answer_that_says_gone_is_an_absence(answer, failed):
    r = run_probe(Source("d", "azure_compute", "g", {"resource_group": "rg"}), "T", T0, T0, az=raises(answer))
    assert r.failed is failed and not r.found and r.inaccessible is ("Authorization" in str(answer))


def test_a_result_cut_off_at_its_cap_is_incomplete():
    r = run_probe(Source("al", "azure_activity_log", "g", {"resource_group": "rg"}), "T", T0, T0,
                  az=lambda a: json.dumps([{"x": i} for i in range(int(a[a.index("--max-events") + 1]))]))
    assert r.failed and "cap" in r.notes[0]


def test_a_throttled_lookup_is_recorded_and_does_not_end_the_pass():
    class Client:
        calls = []

        def lookup_events(self, **k):
            e = Exception("Rate exceeded")
            e.response = {"Error": {"Code": "ThrottlingException"}}
            raise e
    assert run_probe(Source("eh", "aws_event_history", "g"), "T", T0, T0, aws_clients={"cloudtrail": Client()}).failed


def test_a_good_repeat_repairs_a_failed_reading_and_not_the_reverse(tmp_path):
    h = timedelta(hours=24)
    s = filled(tmp_path, "R1", lambda o: True, fail_at=(h,))
    assert record.classify_session(s)[0].state == "unobserved"
    with pytest.raises(CollectError, match="azure.snapshots"):
        record.export(tmp_path / "out", [s], ANALYSIS)
    mid = f"cw-R1-{RESOURCE_MARKER_BASE}"
    record.save_observation(s, "azure.snapshots", h, ProbeResult({mid}), actor="reader", mode="test", observed_at=T0 + h)
    assert record.classify_session(s)[0].state == "surviving"
    record.save_observation(s, "azure.snapshots", h, ProbeResult(set(), failed=True), actor="reader", mode="test", observed_at=T0 + h)
    assert record.classify_session(s)[0].state == "surviving"


def test_an_exported_azure_trial_keeps_the_whole_operation(tmp_path):
    """With the first record alone (Started) no vendor rule could ever fire, while our own detector could."""
    recs = [az_record("Started", 0), az_record("Accepted", 1), az_record("Succeeded", 4)]
    assert [len(g) for g in azure_operations(recs)] == [3]
    ev = from_azure_operation(recs)
    assert ev.timestamp == T0 and ev.outcome == "success"
    assert {"ANY-SUCCESS", "ELZ-02"} <= {a.rule for a in BaselineEngine().run([ev])}
    assert from_azure_operation(recs[:1] + [az_record("Failed", 2)]).outcome == "failure"


def test_vendor_rules_judge_each_trial_on_its_own():
    evs = [from_azure_operation([az_record("Started", i * 60, f"s{i}", f"c{i}"), az_record("Accepted", i * 60 + 1, f"s{i}", f"c{i}")])
           for i in range(4)]
    n = lambda alerts, k: sum(a.rule == k for a in alerts)
    each, pooled = BaselineEngine().run_each(evs), BaselineEngine().run(evs)
    assert (n(each, "ELZ-02"), n(each, "ELZ-03")) == (4, 0)       # one deletion is not a mass deletion
    assert (n(pooled, "ELZ-02"), n(pooled, "ELZ-03")) == (1, 2)   # what one shared log would give


def test_arms_that_share_an_operation_are_reported_apart(tmp_path):
    op, gone, stays = "Microsoft.Insights/diagnosticSettings/delete", lambda o: o < timedelta(0), lambda o: True
    runs = [filled(tmp_path, f"A{i}", gone, scenario="S3", arm="A", operation=op) for i in range(3)]
    runs += [filled(tmp_path, f"B{i}", stays, scenario="S3", arm="B", operation=op) for i in range(3)]
    record.export(tmp_path / "res", [*runs, filled(tmp_path, "K1", stays, "control", scenario="S3", arm="A", operation=op)], ANALYSIS)
    meta, g, r = load_results(tmp_path / "res")
    assert g.loss_arcs[0].p_loss == 0.5                           # the pooled arc describes neither arm
    cells = {c["arm"]: c for c in evaluate(meta, g, r)["rq0_cells"]}
    assert (cells["A"]["p_loss"], cells["A"]["trials"], cells["B"]["p_loss"]) == (1.0, 3, 0.0)


def test_a_witness_arc_is_read_one_way():
    g = EvidenceGraph("measured", [], [WitnessArc("export", "native", "2027-01-05")])
    assert g.witnesses("export") == ("native",) and g.witnesses("native") == ()


def test_a_first_round_without_benign_runs_or_alerts_can_be_evaluated(tmp_path):
    runs = [filled(tmp_path, f"F{i}", lambda o: True) for i in range(3)]
    record.export(tmp_path / "res", [*runs, filled(tmp_path, "K1", lambda o: True, "control")], ANALYSIS)
    meta, g, r = load_results(tmp_path / "res")
    write_outputs(evaluate(meta, g, r), tmp_path / "out", meta["provenance"])
    macros = (tmp_path / "out" / "paper_macros.tex").read_text(encoding="utf-8")
    assert r"\,B}" in macros and r"\{,}" not in macros            # the paper could not be built with results in it
    assert build_data(tmp_path / "res")["runs"]                   # nothing alerted, so no copy and an empty log


# --- faults that stopped or damaged a session ----------------------------------------------------------

def test_two_processes_can_share_the_custody_log(tmp_path):
    p = tmp_path / "custody.jsonl"
    code = (f"import sys; sys.path.insert(0, {SRC!r}); from crosswitness.custody import CustodyLog\n"
            f"for i in range(40): CustodyLog({str(p)!r}).append(actor='a', action='b', source='c', source_sha256='0' * 64)")
    ps = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(2)]
    assert [x.wait() for x in ps] == [0, 0]
    assert verify(p).ok and len(p.read_text(encoding="utf-8").splitlines()) == 80


def test_a_clock_stepped_back_does_not_spoil_the_custody_log(tmp_path):
    log, t = CustodyLog(tmp_path / "c.jsonl"), datetime.now(timezone.utc)
    for x in (t, t - timedelta(seconds=1)):
        log.append(actor="a", action="b", source="c", source_sha256="0" * 64, time=x)
    assert verify(log.path).ok
    last = json.loads(log.path.read_text(encoding="utf-8").splitlines()[-1])
    assert datetime.fromisoformat(last["details"]["stated_time"]) == t - timedelta(seconds=1)      # kept, not hidden


@pytest.mark.parametrize("extra, recs, code", [
    ([], [az_record("Started"), az_record("Accepted", 1), az_record("Succeeded", 4)], 0),
    ([], [az_record("Started", -60, corr="no"), az_record("Failed", -59, corr="no"), az_record("Started"), az_record("Succeeded", 4)], 0),
    ([], [az_record("Started"), az_record("Started", 9, "s2", "c2")], 1),
    (["--event-id", "c2"], [az_record("Started", -9), az_record("Started", 0, "s2", "c2")], 0)])
def test_t0_is_the_first_record_of_the_one_accepted_operation(tmp_path, monkeypatch, extra, recs, code):
    p = azure_trial(tmp_path, "S7-A-001")
    record.save_plan(load_session(p), T0, 0, actor="operator")
    monkeypatch.setattr(cli_mod, "_az", lambda a, allow_write=False: json.dumps({"id": SUB} if a[:2] == ["account", "show"] else recs))
    assert (cli(["t0", str(p), "--execute", *extra]) != 0) == bool(code)
    if not code:
        assert record.load_t0(load_session(p)) == T0


def test_marker_kinds_never_share_an_id():
    bases = [0, RESOURCE_MARKER_BASE, *cli_mod.ID_BASE.values()]
    assert len(set(bases)) == len(bases) and min(b - a for a, b in zip(sorted(bases), sorted(bases)[1:])) >= 100000


def test_a_session_needs_the_settings_of_its_own_cloud(tmp_path):
    with pytest.raises(CollectError, match="'azure' block"):
        load_session(azure_trial(tmp_path, "X1", azure=None, aws=TEMPLATE["aws"], sources=TEMPLATE["sources"]))


def test_evidence_gone_at_the_first_pass_had_no_time_left_not_negative_time(tmp_path):
    """Last seen at -5 min and absent at +0: the export used to stop with 'window_s must be >= 0'."""
    runs = [filled(tmp_path, f"N{i}", lambda o: o < timedelta(0)) for i in range(3)]
    record.export(tmp_path / "res", [*runs, filled(tmp_path, "K1", lambda o: True, "control")], ANALYSIS)
    meta, g, r = load_results(tmp_path / "res")
    assert (g.loss_arcs[0].p_loss, g.loss_arcs[0].window_s, g.loss_arcs[0].window_median_s) == (1.0, 0.0, 0.0)
    assert {x["savable_markers_reached"] for x in evaluate(meta, g, r)["effects"]} == {0}


def test_one_rehearsed_control_makes_the_whole_export_synthetic(tmp_path, monkeypatch):
    trial, ctl = filled(tmp_path, "M1", lambda o: True), filled(tmp_path, "K1", lambda o: True, "control")
    real = record.load_observations
    monkeypatch.setattr(record, "load_observations",
                        lambda s: [{**o, "mode": "live" if s.kind == "trial" else "test"} for o in real(s)])
    assert record.export(tmp_path / "res", [trial, ctl], ANALYSIS)["provenance"] == "synthetic"


def test_a_trial_without_classifiable_markers_does_not_stop_the_evaluation(tmp_path):
    runs = [filled(tmp_path, f"F{i}", lambda o: True) for i in range(2)] + [filled(tmp_path, "E1", lambda o: False)]
    record.export(tmp_path / "res", [*runs, filled(tmp_path, "K1", lambda o: True, "control")], ANALYSIS)
    meta, g, r = load_results(tmp_path / "res")
    evaluate(meta, g, r)
    assert [x["trial_id"] for x in r] == ["F0", "F1"] and meta["excluded"]["trials_without_markers"] == ["E1"]      # named, not hidden


def test_evaluation_and_console_judge_measured_trials_alike(tmp_path):
    """Each trial on its own for the vendor rules, and never with its own outcome in our graph."""
    runs = [filled(tmp_path, f"D{i}", lambda o: o < timedelta(hours=1)) for i in range(4)]
    runs.append(filled(tmp_path, "L1", lambda o: o < timedelta(hours=1), arm="B", operation="Microsoft.Compute/disks/delete"))
    record.export(tmp_path / "res", [*runs, filled(tmp_path, "K1", lambda o: True, "control")], ANALYSIS)
    meta, g, r = load_results(tmp_path / "res")
    fired = {d["detector"]: d["attack_alerted"] for d in evaluate(meta, g, r)["detection"]}
    shown = build_data(tmp_path / "res")["runs"]
    n = lambda rule: sum(any(x["rule"] == rule for x in run["rules"]) for run in shown)
    assert (fired["ELZ-03"], n("ELZ-03")) == (0, 0) and fired["ELZ-02"] == n("ELZ-02") >= 4
    lone = shown[-1]                                              # the only trial of its operation: nothing else to go by
    assert lone["score"] == 0 and all(x["score"] > 0 for x in shown[:4])


def test_a_pass_that_could_not_read_a_source_ends_with_an_error(tmp_path, monkeypatch, capsys):
    p = azure_trial(tmp_path, "O1", "control")
    record.save_plan(load_session(p), datetime.now(timezone.utc) - timedelta(minutes=6), 0, actor="operator")

    def az(args, allow_write=False):
        if args[:2] == ["account", "show"]:
            return json.dumps({"id": SUB})
        raise EXPIRED
    monkeypatch.setattr(cli_mod, "_az", az)
    assert cli(["observe", str(p), "--offset", "+5min", "--execute"]) != 0
    text = "".join(capsys.readouterr())
    assert "NOT READ" in text and "run this pass again" in text
    assert record.load_observations(load_session(p))[0]["failed"]


def test_markers_cannot_be_resumed_with_another_planned_time(tmp_path, capsys):
    p = azure_trial(tmp_path, "P1")
    record.save_plan(load_session(p), T0, 10, actor="operator")
    assert cli(["markers", str(p), "--planned-t0", (T0 + timedelta(hours=1)).isoformat(), "--execute"]) != 0
    assert "was planned for" in "".join(capsys.readouterr())


def test_cron_lines_never_come_before_their_timing_point(tmp_path, capsys):
    p = azure_trial(tmp_path, "C1", "control")
    record.save_plan(load_session(p), T0 + timedelta(seconds=35), 0, actor="operator")
    cli(["schedule", str(p), "--cron"])
    line = next(x for x in capsys.readouterr().out.splitlines() if "--offset +5min" in x)
    assert line.startswith("6 10 5 1 *")                          # due 10:05:35; at 10:05:00 it would be refused


def test_a_refused_aws_call_is_not_t0_unless_it_is_named(tmp_path, monkeypatch):
    d = {**copy.deepcopy(TEMPLATE), "trial": "Q1", "vault": str(tmp_path / "vault")}
    p = tmp_path / "Q1.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    record.save_plan(load_session(p), T0, 0, actor="operator")
    source, name = d["operation"].split(":")
    rec = {"eventVersion": "1.08", "eventID": "e-refused", "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
           "eventTime": "2027-01-05T10:00:00Z", "errorCode": "AccessDenied", "recipientAccountId": "000000000000",
           "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::000000000000:user/op"}, "requestParameters": {"name": "t"}}
    monkeypatch.setattr(cli_mod, "reader_clients", lambda s: {"sts": None, "cloudtrail": None})
    monkeypatch.setattr(cli_mod, "check_aws_account", lambda *a: "000000000000")
    monkeypatch.setattr(cli_mod, "find_t0_aws", lambda *a: [rec])
    assert cli(["t0", str(p), "--execute"]) != 0
    assert cli(["t0", str(p), "--execute", "--event-id", "e-refused"]) == 0


# --- control runs with delivery delays (second pass, 26 Dec 2026) -----------------------------------------
# A pretend export: the provider's own log has a record after 1-3 minutes, the exported copy after 2-10.

S3_DELETE = "Microsoft.Insights/diagnosticSettings/delete"
STREAMS = [{"name": "azure.workspace", "probe": "azure_log_analytics", "independence_group": "export",
            "params": {"workspace_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "table": "AzureActivity"}},
           {"name": "azure.activity_log", "probe": "azure_activity_log", "independence_group": "native"}]


def stream(tmp_path, name, kind="trial", back_after=None, late=(), missing=(), **over):
    """One run with timed markers. In a trial the export stops at t0; with ``back_after`` it is re-created."""
    s = load_session(azure_trial(tmp_path, name, kind, **{"scenario": "S3", "operation": S3_DELETE, "sources": STREAMS, **over}))
    record.save_plan(s, T0, 0, actor="operator")
    rows = []
    for n in range(0, 71 + 40):
        w = (n - 10) * 60 + 2 if n <= 70 else 3600 + (n - 70) * 900 + 2        # the protocol's schedule (P2)
        if w > s.horizon.total_seconds():
            break
        native, export = w + 60 + 120 * (n % 7) / 6, w + 120 + 500 * (n % 11) / 10
        if kind == "trial" and w > 0:
            export = None if back_after is None else max(back_after, export)
        if n in late:
            export = 16 * 3600.0
        rows.append((f"cw-{name}-{n}", w, {"azure.activity_log": None if n in missing else native, "azure.workspace": export}))
        record.save_marker(s, MarkerRecord(rows[-1][0], "azure", (T0 + timedelta(seconds=w)).isoformat(), True), actor="operator")
    if kind == "trial":
        ev = from_azure_operation([az_record("Started", 0, name, name, s.operation), az_record("Succeeded", 4, name, name, s.operation)])
        record.save_t0(s, {}, {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in ev.__dict__.items()}, actor="reader")
    for off in s.offsets:
        for x in STREAMS:
            got = {m for m, _, a in rows if a[x["name"]] is not None and a[x["name"]] <= off.total_seconds()}
            record.save_observation(s, x["name"], off, ProbeResult(got), actor="reader", mode="test", observed_at=T0 + off)
    return s


def judged(trial, controls, source="azure.workspace"):
    out = {}
    for st in record.classify_session(trial, controls):
        if st.source == source:
            part = "before" if st.written_s < 0 else "after" if st.written_s <= 2400 else "last 20 min"
            out.setdefault(part, {}).setdefault(st.state, 0)
            out[part][st.state] += 1
    return out


def test_a_deleted_export_is_measured_as_lost_at_one_hour(tmp_path):
    """Every loss was thrown away as 'uncontrolled', because the controls' last markers were still on their way."""
    ctl = [stream(tmp_path, f"K{i}", "control") for i in range(3)]
    got = judged(stream(tmp_path, "T1"), ctl)
    assert (got["before"], got["after"]) == ({"surviving": 10}, {"not collected": 40}) and set(got["last 20 min"]) == {"in flight"}
    assert judged(stream(tmp_path, "T2"), [])["after"] == {"uncontrolled": 40}                 # still no loss without controls


def test_one_late_record_in_one_control_does_not_erase_every_loss(tmp_path):
    ctl = [stream(tmp_path, "K0", "control", late=(40,))] + [stream(tmp_path, f"K{i}", "control") for i in (1, 2)]
    after = judged(stream(tmp_path, "T1"), ctl)["after"]
    assert set(after) == {"not collected", "uncontrolled"} and after["not collected"] >= 9      # only its own time window


def test_what_a_recreated_setting_brings_back_is_reported_apart(tmp_path):
    ctl = [stream(tmp_path, f"K{i}", "control") for i in range(3)]
    t = stream(tmp_path, "T1", back_after=3700.0)                 # re-created just after the +1 h pass and backfilled
    assert t.classify_at == timedelta(hours=1) and judged(t, ctl)["after"] == {"not collected": 40}
    record.export(tmp_path / "res", [t, *ctl], ANALYSIS)
    back = [json.loads(x) for x in (tmp_path / "res" / "came_back.jsonl").read_text(encoding="utf-8").splitlines()]
    ws = next(x for x in back if x["source"] == "azure.workspace")
    assert (ws["lost_at_classification"], ws["came_back"], ws["first_seen_s"]) == (40, 40, 7200.0)
    meta, g, r = load_results(tmp_path / "res")
    res = evaluate(meta, g, r)
    agree = {x["source"]: x["agrees"] for x in res["doc_agreement"]}
    assert agree == {"azure.workspace": True, "azure.activity_log": True} and res["stop_rule"]["class_a_agreeing"] == 1.0
    with pytest.raises(CollectError, match="classified at"):
        load_session(azure_trial(tmp_path, "T9", scenario="S3", operation=S3_DELETE, classify_at="+24h"))


def test_a_witness_must_hold_in_every_control_run(tmp_path):
    ctl = [stream(tmp_path, "K0", "control", missing=(40,)), stream(tmp_path, "K1", "control")]
    arcs = {(a.source, a.witness) for a in record.witness_arcs(ctl, "2027-01-05")}
    assert ("azure.workspace", "azure.activity_log") not in arcs   # one control contradicts it; one was enough before


def test_what_a_control_run_also_loses_is_not_an_effect(tmp_path):
    gone = lambda o: o < timedelta(hours=6)
    trial = filled(tmp_path, "T1", gone)
    assert record.classify_session(trial, [filled(tmp_path, "K1", lambda o: True, "control")])[0].lost
    st = record.classify_session(trial, [filled(tmp_path, "K2", gone, "control")])[0]
    assert st.state == "uncontrolled" and not st.lost


def test_old_records_can_be_seeded_and_are_read_back(tmp_path, monkeypatch):
    """The retention arms delete old records; every pass used to look back only 15 minutes before t0."""
    p = azure_trial(tmp_path, "S1x", "control", sources=STREAMS, markers={"seed_from_s": 259200, "seed_every_s": 3600})
    s = load_session(p)
    t0 = datetime.now(timezone.utc) - timedelta(minutes=6)
    times = cli_mod.marker_times(s, t0)
    assert times[0] == t0 - timedelta(days=3) and times == sorted(set(times)) and len([t for t in times if t < t0 - timedelta(hours=1)]) == 71
    record.save_plan(s, t0, len(times), actor="operator")
    asked = []

    def az(args, allow_write=False):
        asked.append(args)
        return json.dumps({"id": SUB} if args[:2] == ["account", "show"] else [])
    monkeypatch.setattr(cli_mod, "_az", az)
    assert cli(["observe", str(p), "--offset", "+5min", "--execute"]) == 0
    log = next(a for a in asked if a[:2] == ["monitor", "activity-log"])
    assert datetime.fromisoformat(log[log.index("--start-time") + 1].replace("Z", "+00:00")) <= times[0]
    with pytest.raises(CollectError, match="markers takes"):
        load_session(azure_trial(tmp_path, "S2x", markers={"evry_s": 60}))


def timed(present, w, passes, ctl_present=None, kind="aws_management"):
    """State of one marker in source A (B always has it); passes in hours; present(h) says whether A shows it then."""
    src = (Source("A", "aws_trail_s3", "a"), Source("B", "aws_event_history", "b"))
    run = lambda mid, f: [{"source": s, "offset_s": h * 3600.0, "found": [mid] if h * 3600 > w and (s == "B" or f(h)) else [], "inaccessible": False}
                          for h in passes for s in ("A", "B")]
    ctl = [{"observations": run("k", ctl_present or (lambda h: True)), "kinds": {"k": kind}, "written": {"k": w}}]
    m = MarkerRecord("m", kind, (T0 + timedelta(seconds=w)).isoformat(), True)
    return next(s for s in classify([m], T0, run("m", present), src, ctl) if s.source == "A")


def test_a_marker_missed_between_two_late_passes_is_not_called_never_collected():
    """A retention cut removed records written after t0 before the next pass, days later. They were read as 'never
    collected', which made the recovery window of every retention arm zero."""
    passes = (-0.1, 0, 1, 2, 6, 24, 72, 96, 168)
    assert timed(lambda h: False, 100 * 3600, passes).state == "missed"                 # first look 68 h later
    assert timed(lambda h: False, 1800, passes).state == "not collected"                # first look 30 min later
    gone = timed(lambda h: h < 72, 7200, passes)
    assert (gone.state, gone.window_s) == ("deleted", 24 * 3600)
    assert timed(lambda h: False, -3 * 86400, passes).state == "uncontrolled"           # already absent before the operation


def test_the_control_comparison_stays_fast_on_a_month_of_markers():
    import time
    n = 3400
    ids, ws = [f"m{i}" for i in range(n)], {f"m{i}": i * 900.0 for i in range(n)}
    src = (Source("A", "aws_trail_s3", "a"), Source("B", "aws_event_history", "b"))
    obs = lambda a: [{"source": s, "offset_s": o * 86400.0, "found": {m for m in ids if ws[m] < o * 86400 and (s == "B" or a)}, "inaccessible": False}
                     for o in (0, 1, 7, 34, 36) for s in ("A", "B")]
    ctl = [{"observations": obs(True), "kinds": {m: "aws_management" for m in ids}, "written": ws}] * 13
    t = time.perf_counter()
    classify([MarkerRecord(m, "aws_management", (T0 + timedelta(seconds=ws[m])).isoformat(), True) for m in ids], T0, obs(False), src, ctl)
    assert time.perf_counter() - t < 20


# --- scoring faults (second pass) ------------------------------------------------------------------------

def test_only_s3_selector_values_are_prefixes():
    from crosswitness.tedd import _arn_covers
    fn = "arn:aws:lambda:us-east-1:1:function:"
    assert not _arn_covers(fn + "pay", fn + "payments")                       # another function, not a prefix
    assert _arn_covers("arn:aws:lambda", fn + "pay") and _arn_covers(fn + "pay", fn + "pay")
    assert _arn_covers("arn:aws:s3:::logs/a", "arn:aws:s3:::logs/a/b") and _arn_covers("arn:aws:s3", "arn:aws:s3:::logs/")
    assert not _arn_covers("arn:aws:s3:::logs/a/b", "arn:aws:s3:::logs/a")


def test_the_detector_says_whether_an_operation_was_measured(tmp_path):
    from crosswitness.tedd import TEDD
    record.export(tmp_path / "res", [*[filled(tmp_path, f"F{i}", lambda o: True) for i in range(3)],
                                     filled(tmp_path, "K1", lambda o: True, "control")], ANALYSIS)
    _, g, runs = load_results(tmp_path / "res")
    known = TEDD(g).score(runs[0]["event"], "k0", {})
    other = TEDD(g).score(from_azure_operation([az_record("Started", op=S3_DELETE)]), "k0", {})
    assert known.score == other.score == 0
    assert "no source lost evidence" in known.explanation and "no measured arc" in other.explanation


def test_time_to_preservation_is_the_median_over_markers(tmp_path, monkeypatch):
    from statistics import median

    from crosswitness import evaluate as ev
    ev.write_synthetic(tmp_path / "syn", seed=3, runs_per_scenario=2)
    seen, real = [], ev.profile
    monkeypatch.setattr(ev, "profile", lambda *a, **k: seen.append(real(*a, **k)) or seen[-1])
    row = next(r for r in evaluate(*load_results(tmp_path / "syn"))["ecal"] if r["median_time_to_preservation_s"])
    groups, n = [], len(row and [r for r in load_results(tmp_path / "syn")[2] if r["label"] == "attack"])
    for i in range(0, len(seen) - n + 1):
        t = [x for p in seen[i:i + n] for x in p.time_to_preservation_s.values()]
        groups.append(median(t) if t else None)
    assert row["median_time_to_preservation_s"] in groups


def test_matched_replication_never_costs_more_than_the_defence_it_is_matched_to():
    import random

    from crosswitness.evaluate import matched_interval, replication_cost
    rnd, meta = random.Random(1), {"copy_cost": 1.0}
    for _ in range(300):
        runs = [{"event": type("E", (), {"timestamp": T0 + timedelta(seconds=rnd.uniform(0, 3e6))})(),
                 "markers": [{"source": f"s{j}"} for j in range(rnd.randint(1, 5))]} for _ in range(rnd.randint(2, 20))]
        n, spend = len({m["source"] for r in runs for m in r["markers"]}), rnd.uniform(1, 300)
        iv = matched_interval(runs, spend, meta)
        assert (iv is None) == (spend < 2 * n) and (iv is None or spend - n < replication_cost(runs, iv, meta) <= spend)
