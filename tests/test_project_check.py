"""One test per fault found in the project check of 27 Dec 2026. Each failed before its fix.

They would have spoiled the first Azure rounds: a watch that stopped before the last trials were a day old, a copy
that survived and was not named, an operation the collector could not find.
"""
import copy
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import azure_s7_analyse as an  # noqa: E402
import azure_s7_kit as kit  # noqa: E402

import crosswitness.collect.__main__ as cli_mod  # noqa: E402
from crosswitness.collect import record  # noqa: E402
from crosswitness.collect.__main__ import main as cli  # noqa: E402
from crosswitness.collect.markers import MarkerRecord  # noqa: E402
from crosswitness.collect.probes import ProbeResult, azure_blobs, azure_compute  # noqa: E402
from crosswitness.collect.session import TEMPLATE, CollectError, load_session  # noqa: E402
from crosswitness.evaluate import evaluate, load_results, run_profile, write_outputs  # noqa: E402
from crosswitness.graph import Trial, from_trials  # noqa: E402

T0 = datetime(2026, 12, 20, 10, tzinfo=timezone.utc)
SUB = "11111111-2222-3333-4444-555555555555"
GUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
RG = f"/subscriptions/{SUB}/resourceGroups/cw-msobb-rg"
ANALYSIS = {"budget_per_alert": 3.0, "budgets": [0, 1, 3], "tedd_threshold": 0.5, "copy_cost": 1.0,
            "copy_duration_s": 30.0, "shared_budget": 8.0, "shared_window_s": 86400.0}


# --- S7: the watch, and the copy that is left -----------------------------------------------------------

class World:
    """The real kit against a pretend Azure and a pretend clock. ``delete`` makes a resource vanish as Azure does:
    it is still listed for a few seconds, first as before and then as being deleted."""

    def __init__(self, monkeypatch, tmp_path, *args):
        self.t, self.start, self.at = T0.timestamp(), T0.timestamp(), {}
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(kit, "SUB", SUB)
        for name, f in (("guard", lambda: None), ("clock", lambda run: None), ("now", self.iso), ("az", self.az)):
            monkeypatch.setattr(kit, name, f)
        monkeypatch.setattr(kit, "time", SimpleNamespace(time=lambda: self.t, sleep=self.sleep))
        kit.main(["plan", "P1", *args])
        self.rows, self.stop_at = kit.rows("P1"), None
        for r in self.rows:
            made = self.iso(-3600)
            kit.save("P1", "created.jsonl", {"trial": r["trial"], "sha256": "x", **{
                k: {"id": f"{RG}/providers/Microsoft.Compute/{k}s/{r[k]}", "timeCreated": made} for k in ("disk", "snapshot")}})
            for k in ("snapshot", "disk"):
                kit.save("P1", "reads.jsonl", {"trial": r["trial"], "resource": k, "label": "T-5min", "ok": True,
                                               "started": self.iso(-900), "ended": self.iso(-880)})

    def iso(self, plus=0.0):
        return datetime.fromtimestamp(self.t + plus, timezone.utc).isoformat()

    def sleep(self, s):
        self.t += s
        if self.stop_at and self.t >= self.stop_at:
            raise KeyboardInterrupt

    def az(self, kind, verb, *a):
        self.t += 3
        left = lambda n: self.at.get(n, float("inf")) - self.t
        return [{"name": r[kind], "provisioningState": "Succeeded" if left(r[kind]) > -8 else "Deleting"}
                for r in self.rows if left(r[kind]) > -15]

    def delete(self, name, s):
        self.at[name] = self.start + s

    def delete_all(self, first, gap):
        """Every deletion the plan asks for, by hand, one after another. Returns the time of the last one."""
        names = [r[k] for r in self.rows if r["kind"] == "trial" for k in an.HIT[r["arm"]]]
        for i, n in enumerate(names):
            self.delete(n, first + i * gap)
        return first + (len(names) - 1) * gap

    def polls(self):
        f = Path("runs/P1/polls.jsonl")
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def ran(self):
        return self.t - self.start

    def log(self):
        """The Activity Log records of every deletion so far."""
        ev = []
        for name, at in self.at.items():
            kind = "snapshot" if name.endswith("-snap") else "disk"
            for i, (status, d) in enumerate((("Started", 0), ("Accepted", 1), ("Succeeded", 12))):
                ev.append({"operationName": {"value": f"Microsoft.Compute/{kind}s/delete"}, "status": {"value": status},
                           "resourceId": f"{RG}/providers/Microsoft.Compute/{kind}s/{name}", "correlationId": name,
                           "operationId": f"{name}-{i}", "eventDataId": f"{name}-{i}", "caller": "me@example.com",
                           "subscriptionId": SUB, "eventTimestamp": datetime.fromtimestamp(at + d, timezone.utc).isoformat()})
        Path("runs/P1/activity-log.json").write_text(json.dumps({"events": ev}))

    def results(self, tmp_path):
        self.log()
        sessions = [load_session(p) for p in an.to_vault(Path("runs/P1"), tmp_path / "vault")]
        record.export(tmp_path / "res", sessions, ANALYSIS)
        meta, g, runs = load_results(tmp_path / "res")
        return meta, g, runs, evaluate(meta, g, runs)


def test_the_watch_follows_the_last_delete_for_a_day(monkeypatch, tmp_path, capsys):
    """It counted 24.5 h, and one hour of 30-s listings, from its own start. In the main round the last of 156 deletes
    comes 40 to 80 minutes later: 31 to 73 of 117 trials had no +24 h reading, and the export stopped."""
    w = World(monkeypatch, tmp_path, "--trials", "3", "--controls", "1", "--seed", "7")
    last = w.delete_all(first=400, gap=600)                       # 12 deletes in 110 minutes
    kit.main(["watch", "P1"])
    assert 24 * 3600 < w.ran() - last < 25 * 3600
    assert "24 h" in capsys.readouterr().out.splitlines()[-1]
    meta, g, runs, res = w.results(tmp_path)                      # no trial misses a reading
    x = [r for r in an.analyse(Path("runs/P1"))["rows"] if r["kind"] == "trial"]
    assert len(x) == 9 and max(v["high_s"] - v["low_s"] for r in x for v in r["resources"].values() if v["state"] == "deleted") < 60


def test_the_watch_never_runs_for_ever(monkeypatch, tmp_path, capsys):
    w = World(monkeypatch, tmp_path, "--arms", "A", "--trials", "2", "--controls", "1", "--seed", "7")
    w.delete(next(r["snapshot"] for r in w.rows if r["kind"] == "trial"), 400)         # the other delete never comes
    kit.main(["watch", "P1", "--hours", "3"])
    out = capsys.readouterr().out.splitlines()[-1]
    assert 3 * 3600 <= w.ran() < 3.2 * 3600 and "STOPPED" in out and "1 planned delete" in out


def test_a_restarted_watch_carries_on_where_it_stopped(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, "--arms", "AB", "--trials", "1", "--controls", "1", "--seed", "7")
    last = w.delete_all(first=400, gap=60)
    w.stop_at = w.start + 7200                                     # the PC restarts two hours in
    with pytest.raises(KeyboardInterrupt):
        kit.main(["watch", "P1"])
    w.stop_at = None
    kit.main(["watch", "P1"])
    assert 24 * 3600 < w.ran() - last < 25 * 3600                  # not a day after the restart
    w.results(tmp_path)


def test_a_resource_that_was_only_missed_once_is_not_a_delete(monkeypatch, tmp_path):
    """Azure may leave a resource out of one listing. The watch must not start its 24 hours from that."""
    w = World(monkeypatch, tmp_path, "--arms", "A", "--trials", "1", "--controls", "0", "--seed", "7")
    name, real = w.rows[0]["snapshot"], w.az
    monkeypatch.setattr(kit, "az", lambda *a: [x for x in real(*a) if not (x["name"] == name and 100 < w.ran() < 125)])
    w.delete(name, 7200)
    kit.main(["watch", "P1"])
    assert 24 * 3600 < w.ran() - 7200 < 25 * 3600


def test_arm_d_is_planned_only_when_it_is_asked_for(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, "--seed", "7")
    assert {r["arm"] for r in w.rows} == {"A", "B", "C"}           # decided 26 Dec 2026: arm D waits
    step = (ROOT / "docs/runbooks/S7.md").read_text(encoding="utf-8")
    assert "KIT plan P1 --arms ABC" in step and "all four arms" not in step
    assert kit.DELETES == an.HIT


def test_the_copy_that_is_left_is_named_as_a_survivor(monkeypatch, tmp_path):
    """The snapshot is made from the disk, so both hold the same 20 MiB. Deleting one leaves the evidence in the other;
    the report said it was lost and that nothing survived."""
    w = World(monkeypatch, tmp_path, "--trials", "3", "--controls", "3", "--seed", "7")
    assert all(r["snapshot_marker"] == r["disk_marker"] for r in w.rows)
    w.delete_all(first=400, gap=60)
    kit.main(["watch", "P1"])
    meta, g, runs, res = w.results(tmp_path)
    cells = {(c["arm"], c["source"]): c for c in res["rq0_cells"]}
    got = {k: (c["p_loss"], c["surviving_sources"]) for k, c in cells.items()}
    assert got == {("A", "azure.snapshots"): (1.0, "azure.disks"), ("A", "azure.disks"): (0.0, None),
                   ("B", "azure.snapshots"): (0.0, None), ("B", "azure.disks"): (1.0, "azure.snapshots"),
                   ("C", "azure.snapshots"): (1.0, "none"), ("C", "azure.disks"): (1.0, "none")}
    by_arm = {}
    for r in runs:
        if r["label"] == "attack":
            by_arm.setdefault(r["trial_id"].split("-")[1], set()).add(run_profile(r, {}).coverage)
            assert not run_profile(r, {}).corroboration            # one upload, not two independent records
    assert by_arm == {"A": {1.0}, "B": {1.0}, "C": {0.0}}


def test_an_independent_survivor_is_preferred_to_a_copy_of_the_same_stream(tmp_path):
    """The witness of a lost marker is an independent source where there is one; a copy of the same stream counts for
    coverage, never for corroboration."""
    d = copy.deepcopy(TEMPLATE)
    names = ("aws.trail_s3", "aws.cwlogs", "aws.event_history")
    d.update(trial="W1", vault=str(tmp_path / "vault"), sources=[
        {"name": names[0], "probe": "aws_trail_s3", "independence_group": "trail", "params": {"bucket": "b", "prefix": "p"}},
        {"name": names[1], "probe": "aws_cloudwatch_logs", "independence_group": "trail", "params": {"log_group": "g"}},
        {"name": names[2], "probe": "aws_event_history", "independence_group": "native"}])

    def run(trial, kind, keep):
        d.update(trial=trial, kind=kind)
        p = tmp_path / f"{trial}.json"
        p.write_text(json.dumps(d))
        s, mid = load_session(p), f"cw-{trial}-0"
        record.save_plan(s, T0, 1, actor="operator")
        record.save_marker(s, MarkerRecord(mid, "aws_management", (T0 - timedelta(minutes=9)).isoformat(), True), actor="operator")
        if kind == "trial":
            record.save_t0(s, {}, {"provider": "aws", "operation": s.operation, "timestamp": T0.isoformat(), "actor": "a", "resource": "r",
                                   "outcome": "success", "account": "0", "region": "x", "raw_ref": "", "attributes": {}}, actor="reader")
        for off in s.offsets:
            for n in names:
                record.save_observation(s, n, off, ProbeResult({mid} if off < timedelta(0) or n in keep else set()),
                                        actor="reader", mode="test", observed_at=T0 + off)
        return s
    ctl = run("K1", "control", names)
    for keep, wit in ((names[1:], "aws.event_history"), (names[1:2], "aws.cwlogs"), ((), None)):
        t = run(f"T{len(keep)}", "trial", keep)
        record.export(tmp_path / f"res{len(keep)}", [t, ctl], ANALYSIS)
        r = load_results(tmp_path / f"res{len(keep)}")[2][0]
        m = next(x for x in r["markers"] if x["source"] == names[0])
        assert (m["lost"], m["witness"], m["witness_survives"]) == (True, wit, wit is not None)
        # a lost item is found in its one witness; the two that are left each have a witness in the other group
        assert run_profile(r, {}).corroboration == (pytest.approx(2 / 3) if len(keep) == 2 else 0.0 if keep else None)


def test_a_resource_being_deleted_no_longer_counts(tmp_path):
    """Azure lists a resource while it deletes it. The analysis counted it as still there, the collector did not."""
    poll = lambda s, state: {"started": (T0 + timedelta(seconds=s)).isoformat(), "ended": (T0 + timedelta(seconds=s + 4)).isoformat(),
                             "disk": {}, "snapshot": {"x": state} if state else {}}
    polls = [poll(-30, "Succeeded"), poll(0, "Updating"), poll(30, "Deleting"), poll(60, None)]
    bounds = lambda ps: (lambda w: (w["low_s"], w["high_s"]))(an.window(ps, "snapshot", "x", T0))
    assert bounds(polls) == (0.0, 34.0)
    odd = [*polls[:2], poll(30, "Failed"), poll(60, "Deleting")]                        # says neither: not used
    assert bounds(odd) == (0.0, 64.0)

    def listing(state):
        item = {"name": "s", "id": "/x/s", "provisioningState": state, "tags": {"cwmarker": "cw-T-1"}}
        return azure_compute(lambda a: json.dumps([item]), "T", T0, T0, {"resource_group": "rg", "kind": "snapshot"})
    assert listing("Succeeded").found and listing("Updating").found
    gone, odd = listing("Deleting"), listing("Failed")
    assert not gone.found and not gone.failed and not odd.found and odd.failed


# --- recovery windows and survivors in the tables ---------------------------------------------------------

def test_the_windows_from_the_listings_reach_the_tables(monkeypatch, tmp_path):
    """The plan takes S7's windows from the 30-s listings; the tables showed the 5-minute grid instead."""
    w = World(monkeypatch, tmp_path, "--arms", "AC", "--trials", "3", "--controls", "3", "--seed", "7")
    w.delete_all(first=400, gap=60)
    kit.main(["watch", "P1"])
    meta, g, runs, res = w.results(tmp_path)
    fine = {(r["trial"], f"azure.{k}s"): (v["low_s"], v["high_s"]) for r in an.analyse(Path("runs/P1"))["rows"]
            for k, v in r["resources"].items() if v["state"] == "deleted"}
    lost = {(t["trial_id"], t["source"]): (t["window_low_s"], t["window_high_s"])
            for t in map(json.loads, (tmp_path / "res/trials.jsonl").read_text().splitlines()) if t["lost"]}
    assert lost == fine and len(fine) == 9
    cell = next(c for c in res["rq0_cells"] if (c["arm"], c["source"]) == ("C", "azure.disks"))
    low = min(lo for (t, src), (lo, _) in fine.items() if src == "azure.disks")
    assert cell["shortest_window_h"] * 3600 == low < 60 and " s" in cell["recovery_window"]


def test_each_cell_reports_its_window_distribution_censoring_and_survivors(tmp_path):
    """The paper promises them per cell in the supplement; only the pooled table had them, and it is not printed there."""
    sup = (ROOT / "docs/paper/supplement.tex").read_text(encoding="utf-8")
    printed = set(re.findall(r"\\input\{results/(\w+)\.tex\}", sup))
    ts = [("t1", Trial("Microsoft.Compute/snapshots/delete", "k0", "s", True, 3600.0, "2026-12-20", 3600.0, 7200.0)),
          ("t2", Trial("Microsoft.Compute/snapshots/delete", "k0", "s", True, 0.0, "2026-12-20", -300.0, 0.0)),
          ("t3", Trial("Microsoft.Compute/snapshots/delete", "k0", "s", False, None, "2026-12-20", 86400.0, None))]
    from crosswitness.evaluate import cell_rows
    row = cell_rows([(i, t, "S4", "A") for i, t in ts], [])[0]
    assert (row["trials"], row["censored_trials"]) == (3, 1)
    assert row["recovery_window"] == "0: 0.33; 1 h to 2 h: 0.33; over 24 h: 0.33"
    assert "table_rq0_cells" in printed and {"recovery_window", "censored_trials", "surviving_sources"} <= set(row)


def test_no_reported_window_is_negative(monkeypatch, tmp_path):
    """'Evidence already gone at the first pass has a recovery window of zero, never a negative one' (plan)."""
    ts = [Trial("Microsoft.Compute/snapshots/delete", "k0", "s", True, 0.0, "2026-12-20", -300.0, 0.0), Trial("Microsoft.Compute/snapshots/delete", "k0", "s", True, 0.0, "2026-12-20", 0.0, 300.0)]
    arc = from_trials(ts, provenance="measured").loss_arcs[0]
    assert [x[:2] for x in arc.turnbull_intervals] == [(0.0, 0.0), (0.0, 300.0)] and arc.window_s == 0
    w = World(monkeypatch, tmp_path, "--arms", "A", "--trials", "3", "--controls", "3", "--seed", "7")
    w.delete_all(first=400, gap=60)
    kit.main(["watch", "P1"])
    meta, g, runs, res = w.results(tmp_path)
    write_outputs(res, tmp_path / "out", "measured")
    assert min(m["deadline_s"] for r in runs for m in r["markers"] if m["deadline_s"] is not None) >= 0
    text = "".join((tmp_path / "out" / n).read_text(encoding="utf-8") for n in ("table_rq0_arcs.csv", "table_rq0_cells.csv", "table_rq0_cells.tex"))
    assert "(-" not in text and "-0.08" not in text


# --- S3: finding t0 -----------------------------------------------------------------------------------------

S3_DELETE = "Microsoft.Insights/diagnosticSettings/delete"
SETTING = {"A": f"/subscriptions/{SUB}/providers/Microsoft.Insights/diagnosticSettings/cw-activity-to-law",
           "B": f"{RG}/providers/Microsoft.Storage/storageAccounts/cwmk/blobServices/default/providers/"
                "Microsoft.Insights/diagnosticSettings/cw-marker-bloblogs-to-law"}


class ActivityLog:
    """`az monitor activity-log list` as Azure CLI does it: newest first, 50 records unless --max-events says
    otherwise, only the named resource group's records, only between the two times."""

    def __init__(self, events):
        self.events, self.asked = sorted(events, key=lambda e: e["eventTimestamp"], reverse=True), []

    def __call__(self, args, allow_write=False):
        if args[:2] == ["account", "show"]:
            return json.dumps({"id": SUB})
        self.asked.append(args)
        opt = lambda k, d=None: args[args.index(k) + 1] if k in args else d
        t = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
        out = [e for e in self.events if t(opt("--start-time")) <= t(e["eventTimestamp"]) <= t(opt("--end-time"))
               and (opt("--resource-group") is None or f"/resourcegroups/{opt('--resource-group')}/".lower() in e["resourceId"].lower())]
        return json.dumps(out[:int(opt("--max-events", 50))])


def deletion(arm, s, corr, status="Accepted"):
    return {"operationName": {"value": S3_DELETE}, "status": {"value": status}, "correlationId": corr, "operationId": corr,
            "eventDataId": f"{corr}-{status}", "eventTimestamp": (T0 + timedelta(seconds=s)).isoformat(), "caller": "me@example.com",
            "subscriptionId": SUB, "resourceId": SETTING[arm].replace("cw-", "CW-")}


def marker_noise(minutes, per_minute=10):
    return [{"operationName": {"value": "Microsoft.Resources/deployments/write"}, "status": {"value": "Succeeded"},
             "correlationId": f"m{m}-{i}", "eventTimestamp": (T0 + timedelta(minutes=m, seconds=5 * i)).isoformat(),
             "resourceId": f"{RG}/providers/Microsoft.Resources/deployments/x{m}"} for m in range(-10, minutes) for i in range(per_minute)]


def s3_session(tmp_path, arm="A", **azure):
    d = copy.deepcopy(TEMPLATE)
    d.update(trial=f"S3-{arm}-1", scenario="S3", arm=arm, operation=S3_DELETE, aws=None, config="k0", vault=str(tmp_path / "vault"),
             azure={"subscription_ids": [SUB], "marker_resource_id": RG, "marker_kind": "both", "target_resource_id": SETTING[arm], **azure},
             sources=[{"name": "azure.workspace", "probe": "azure_log_analytics", "independence_group": "export",
                       "params": {"workspace_id": GUID, "table": "AzureActivity"}},
                      {"name": "azure.activity_log", "probe": "azure_activity_log", "independence_group": "native"}])
    p = tmp_path / f"S3-{arm}.json"
    p.write_text(json.dumps(d))
    record.save_plan(load_session(p), T0, 0, actor="operator")
    return p


@pytest.mark.parametrize("arm", ["A", "B"])
@pytest.mark.parametrize("azure", [{}, {"target_resource_id": None, "target_resource_group": "cw-msobb-rg"}])
def test_t0_of_a_deleted_export_setting_is_found(monkeypatch, tmp_path, arm, azure):
    """The subscription's own setting (arm A) belongs to no resource group, so a lookup by group never found its deletion;
    and without --max-events Azure CLI returns the newest 50 records, about five minutes of our own markers."""
    log = ActivityLog([*marker_noise(50), deletion(arm, 20, "c1", "Started"), deletion(arm, 22, "c1")])
    monkeypatch.setattr(cli_mod, "_az", log)
    p = s3_session(tmp_path, arm, **azure)
    assert cli(["t0", str(p), "--execute"]) == 0
    assert record.load_t0(load_session(p)) == T0 + timedelta(seconds=20)


def test_t0_is_not_confused_by_the_other_arm_or_the_next_run(monkeypatch, tmp_path, capsys):
    """Runs of arm A follow each other every few hours, and arm B deletes another setting in the same window."""
    log = ActivityLog([deletion("B", -600, "b1"), deletion("A", 20, "a1"), deletion("A", 3 * 3600, "a2")])
    monkeypatch.setattr(cli_mod, "_az", log)
    p = s3_session(tmp_path, "A")
    assert cli(["t0", str(p), "--execute"]) == 0 and record.load_t0(load_session(p)) == T0 + timedelta(seconds=20)
    late = s3_session(tmp_path / "late" if (tmp_path / "late").mkdir() is None else tmp_path, "A")
    monkeypatch.setattr(cli_mod, "_az", ActivityLog([deletion("A", 2 * 3600, "a9")]))
    assert cli(["t0", str(late), "--execute"]) != 0                # two hours late: say so, and offer a wider look
    assert "--within" in "".join(capsys.readouterr())
    assert cli(["t0", str(late), "--execute", "--within", "3"]) == 0


def test_a_t0_lookup_cut_at_its_cap_stops(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli_mod, "AZ_MAX_EVENTS", 100)
    monkeypatch.setattr(cli_mod, "_az", ActivityLog([*marker_noise(50), deletion("A", 20, "c1")]))
    assert cli(["t0", str(s3_session(tmp_path)), "--execute"]) != 0
    assert "100 records" in "".join(capsys.readouterr())


@pytest.mark.parametrize("bad", [f"{RG}/providers/Microsoft.OperationalInsights/workspaces/cw-msobb-law", "cw-msobb-law", "", None])
def test_a_workspace_is_named_by_its_guid(tmp_path, bad):
    """`az monitor log-analytics query --workspace` takes the GUID. The Terraform output, the guide and the prepared
    session file gave the resource id, so every reading of the workspace would have failed."""
    p = s3_session(tmp_path)
    d = json.loads(p.read_text())
    d["sources"][0]["params"]["workspace_id"] = bad
    p.write_text(json.dumps(d))
    with pytest.raises(CollectError, match="GUID"):
        load_session(p)


def test_terraform_gives_the_guid_and_the_two_settings():
    tf = (ROOT / "infra/azure/outputs.tf").read_text(encoding="utf-8")
    out = dict(re.findall(r'output "(\w+)" \{(.*?)\n\}', tf, re.S))
    assert "logs.workspace_id" in out["workspace_guid"] and "logs.id" in out["workspace_resource_id"]
    assert "providers/Microsoft.Insights/diagnosticSettings/" in out["s3_arm_a_target"]
    assert "/blobServices/default/providers/Microsoft.Insights/diagnosticSettings/" in out["s3_arm_b_target"]


def runbook_sessions():
    text = (ROOT / "docs/runbooks/S3.md").read_text(encoding="utf-8")
    fill = {"<subscription-id>": SUB, "<SUBSCRIPTION-ID>": SUB.upper(), "<workspace-guid>": GUID, "<logs-account>": "cwlogs", "<marker-account>": "cwmk"}
    for block in re.findall(r"```json\n(.*?)```", text, re.S):
        for k, v in fill.items():
            block = block.replace(k, v)
        yield json.loads(block)


def test_the_s3_session_files_in_the_runbook_load_and_match_the_predictions(tmp_path):
    cells = json.loads((ROOT / "src/crosswitness/data/prediction_cells.json").read_text(encoding="utf-8"))["cells"]
    got = {}
    for d in runbook_sessions():
        p = tmp_path / f"{d['trial']}.json"
        p.write_text(json.dumps({**d, "vault": str(tmp_path / "vault")}))
        s = load_session(p)
        assert s.classify_at == timedelta(hours=1) and (s.scenario, s.arm) == ("S3", d["arm"])
        assert s.azure["target_resource_id"].lower() == SETTING[s.arm].lower()
        want = {x[0] for k in ("lost", "kept") for x in cells[f"S3 {s.arm}"][k]}
        assert want <= {x.name for x in s.sources}, "a predicted source is not read"
        got[s.arm] = s
    assert set(got) == {"A", "B"}
    text = (ROOT / "docs/runbooks/S3.md").read_text(encoding="utf-8")
    assert "--resource <marker-storage-account-id>/blobServices/default" in text          # where the baseline's setting is


def test_the_hourly_copy_in_storage_is_read_for_the_trials_hours_only():
    """The Activity Log's storage copy is one file an hour. Reading all of them on every pass takes longer each day."""
    base, asked = f"resourceId=/SUBSCRIPTIONS/{SUB.upper()}/", []
    files = {f"{base}y=2026/m=12/d={d:02}/h={h:02}/m=00/PT1H.json": f'{{"x": "cw-T-{d}{h:02}"}}' for d in (18, 19, 20, 21) for h in range(24)}

    def run(args):
        opt = lambda k: args[args.index(k) + 1]
        if args[:3] == ["storage", "blob", "list"]:
            asked.append(opt("--prefix"))
            return json.dumps([{"name": n} for n in files if n.startswith(opt("--prefix"))])
        Path(opt("--file")).write_text(files[opt("--name")])
        return "{}"
    ist = timezone(timedelta(hours=5, minutes=30))                  # a time written with another offset names the same hours
    r = azure_blobs(run, "T", (T0 - timedelta(minutes=15)).astimezone(ist), T0 + timedelta(hours=16), {"account": "a", "container": "insights-activity-logs",
                                                                                    "prefix": base, "hourly": True})
    assert asked == [f"{base}y=2026/m=12/d=20/", f"{base}y=2026/m=12/d=21/"]
    assert r.found == {f"cw-T-20{h:02}" for h in range(9, 24)} | {f"cw-T-21{h:02}" for h in range(0, 3)}


# --- can every arm measure the loss it is about? ----------------------------------------------------------------

CELLS = json.loads((ROOT / "src/crosswitness/data/prediction_cells.json").read_text(encoding="utf-8"))["cells"]
DOCUMENTED = {f"{r['scenario']} {r['arm']}": r for r in
              json.loads((ROOT / "src/crosswitness/data/doc_predictions.json").read_text(encoding="utf-8"))["rows"]}
GROUP = {"aws.trail_s3": "trail", "aws.cwlogs": "trail", "azure.workspace": "export", "azure.storage_copy": "export"}
ONLY = {"aws.event_history": "aws_management", "azure.activity_log": "azure", "azure.storage_copy": "azure"}   # no data events, no blob writes
RESOURCES = {"aws.ebs", "azure.snapshots", "azure.disks", "aws.backup"}


def as_documented(arm, run, trial):
    """One run whose markers behave exactly as the frozen prediction says, delivered 200 s after they were written."""
    c, sid = CELLS[arm], arm.split()[0]
    names = list(dict.fromkeys(n for n, _ in c["lost"] + c["kept"]))
    w = DOCUMENTED[arm]["window_owner" if c.get("window") == "owner" else "window_read_only"]
    gone = {"typical": 0.6, "unbounded": 0}.get(w["kind"], 1) * 3600 * (w.get("hours") or 0) + (108_000 if w["kind"] == "unbounded" else 0)
    offs = sorted({-300, 0, 300, 900, 3600, 7200, 21600, 86400} | ({gone - 7200, gone + 7200, gone + 86400} if gone else set()))
    old = max([float(sc.split("/")[0][6:]) for _, sc in c["lost"] if sc.startswith("older:")], default=0)
    kinds = {sc.partition("/")[2] for _, sc in c["lost"] + c["kept"]} - {""} | {"azure" if names[0].startswith("azure") else "aws_management"}
    rows = [(k, t) for k in sorted(kinds) for t in (-86400 * (old + 0.5), -7200.0, *range(-600, 3601, 300))] + [("resource", -7200.0)]
    ms, found, fate = [], {(n, o): set() for n in names for o in offs}, {}
    for i, (kind, t) in enumerate(rows):
        ms.append(MarkerRecord(f"cw-{run}-{i}", kind, (T0 + timedelta(seconds=t)).isoformat(), True))
        for n in names:
            if (n in RESOURCES) != (kind == "resource") or kind not in (ONLY.get(n, kind),):
                continue
            hit = [sc.split("/")[0] for x, sc in c["lost"] if x == n and sc.partition("/")[2] in ("", kind)]
            never = trial and t > 0 and bool({"after", "all"} & set(hit))
            later = trial and t <= 0 and any(sc in ("before", "all") or sc.startswith("older:") and -t >= float(sc[6:]) * 86400 for sc in hit)
            fate[ms[-1].id, n] = never or later
            for o in offs:
                if t + 200 <= o and not never and not (later and o >= gone and o >= 0):
                    found[n, o].add(ms[-1].id)
    return ms, [{"source": n, "offset_s": o, "found": sorted(f), "inaccessible": False} for (n, o), f in found.items()], names, fate


@pytest.mark.parametrize("arm", list(CELLS))
def test_a_loss_as_documented_is_measured_in_every_arm(arm):
    """S3 arm B and S1 arm D would have reported that nothing was lost. Blob writes reach one table and data events one
    trail; once that source had lost them no source had them, and this was read as 'the provider made no record'."""
    from crosswitness import agreement
    from crosswitness.collect.classify import LOST_STATES, classify
    from crosswitness.collect.session import CLASSIFY_AT, Source, parse_offset
    ms, seen, names, fate = as_documented(arm, "T", True)
    controls = []
    for i in range(3):
        cm, co, _, _ = as_documented(arm, f"K{i}", False)
        controls.append({"observations": co, "kinds": {m.id: m.kind for m in cm},
                         "written": {m.id: (datetime.fromisoformat(m.written_at) - T0).total_seconds() for m in cm}})
    at = CLASSIFY_AT.get(tuple(arm.split()))
    st = classify(ms, T0, seen, [Source(n, "x", GROUP.get(n, n), {}) for n in names], controls, parse_offset(at).total_seconds() if at else None)
    judged = {(x.marker, x.source): x.state for x in st if (x.marker, x.source) in fate}
    assert not [k for k, v in judged.items() if v in LOST_STATES and not fate[k]], "a loss that is none"
    assert not [k for k, v in judged.items() if v == "surviving" and fate[k]], "a loss that was missed"
    for n in {n for n, _ in CELLS[arm]["lost"]}:
        assert [k for k, v in judged.items() if k[1] == n and fate[k] and v in LOST_STATES], f"no loss measured in {n}"
    sc, a = arm.split()
    rows = agreement.compare([{"scenario": sc, "arm": a, "trial_id": "T", **x.as_dict()} for x in st])
    assert rows and all(r["agrees"] is not False for r in rows)


def test_a_marker_that_no_source_ever_showed(tmp_path):
    """Seen nowhere: the provider made no record if an independent source would have shown it, or if nothing would have."""
    from crosswitness.collect.classify import classify
    from crosswitness.collect.session import Source
    offs = (-300, 0, 3600, 86400)
    obs = lambda names, ids: [{"source": n, "offset_s": o, "found": ids if o > 900 else [], "inaccessible": False} for n in names for o in offs]
    m = MarkerRecord("cw-T-1", "aws_data", (T0 + timedelta(seconds=60)).isoformat(), True)
    state = lambda groups, ctl: {x.source: x.state for x in classify([m], T0, obs(groups, []), [Source(n, "x", g, {}) for n, g in groups.items()], ctl)}
    ctl = lambda names: [{"observations": obs(names, ["cw-K-1"]), "kinds": {"cw-K-1": "aws_data"}, "written": {"cw-K-1": 60.0}}]
    assert state({"s3": "trail", "logs": "trail"}, ctl(["s3", "logs"])) == {"s3": "not collected", "logs": "not collected"}
    assert state({"s3": "trail", "native": "native"}, ctl(["s3", "native"])) == {"s3": "not generated", "native": "not generated"}
    assert state({"s3": "trail", "native": "native"}, ctl(["s3"])) == {"s3": "not collected", "native": "not generated"}
    assert state({"s3": "trail"}, []) == {"s3": "not generated"}


# --- documents and backup -------------------------------------------------------------------------------------

def test_no_runbook_asks_azure_for_an_empty_range():
    """`--start-time X --offset 0` means from X to X: it returns nothing, which reads like evidence lost."""
    for p in (ROOT / "docs/runbooks").glob("*.md"):
        assert "--offset 0" not in p.read_text(encoding="utf-8"), p.name


def test_filled_session_files_stay_out_of_the_public_repository(tmp_path):
    """They hold the subscription id and account names. Their vault is the repository's own, which the backup copies."""
    assert {"sessions/", "vault/", "runs/", "cw-data/", "*.tfstate"} <= set((ROOT / ".gitignore").read_text(encoding="utf-8").split())
    (tmp_path / "sessions").mkdir()
    for d in runbook_sessions():
        p = tmp_path / "sessions" / f"{d['trial']}.json"
        p.write_text(json.dumps(d))
        assert load_session(p).vault == (tmp_path / "vault").resolve()


def test_the_backup_takes_single_files_too(tmp_path, monkeypatch):
    """The Terraform state is one file on one disk, and S3 needs it to put the deleted setting back."""
    import backup_evidence as be
    src = tmp_path / "terraform.tfstate"
    src.write_text("{}")
    (tmp_path / "vault").mkdir()
    (tmp_path / "vault" / "a.json").write_text("1")
    monkeypatch.setattr(sys, "argv", ["backup_evidence.py", str(tmp_path / "vault"), str(src), "--to", str(tmp_path / "out")])
    assert not be.main()
    import zipfile
    z = zipfile.ZipFile(next((tmp_path / "out").glob("*.zip")))
    assert {n.rsplit("/", 1)[-1] for n in z.namelist()} >= {"a.json", "terraform.tfstate"}
    assert "terraform.tfstate" in (ROOT / "README.md").read_text(encoding="utf-8")
