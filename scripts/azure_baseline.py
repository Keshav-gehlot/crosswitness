"""Azure delivery with logging INTACT: how late, and how completely, records reach each source.

    python scripts/azure_baseline.py analyse RAW_DIR   # raw exports -> docs/data/azure-baseline.json (aggregates only)
    python scripts/azure_baseline.py tex               # -> docs/paper/generated/azure_baseline.tex

Measured in the project's own subscription on 15-25 Dec 2026. No scenario operation was run, so this is
NOT an RQ0 result: it is the undisturbed behaviour that RQ0's control runs must allow for. It was collected
before the pre-registration was frozen and is reported as exploratory.

RAW_DIR (kept out of git) holds:
  azureactivity-rows.csv   workspace rows with ingestion_time(), exported from Log Analytics
  native-activity-log.csv  the subscription's Activity Log, downloaded from the portal
  run/la-blob.json         StorageBlobLogs rows of the marker run with ingestion_time()
  run/la-activity.json     AzureActivity rows of the marker run with ingestion_time()
  run/native-run.json      the same period from the Activity Log API
  run/markers.csv          one line per marker: id, write times (epoch ms), exit codes
  run/native_seen.csv      first time a poller (10 s pause) saw each Activity Log event through the API
  run/containerchanges.json  Azure Resource Graph change records of the resource group
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import re
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from crosswitness.stats import wilson  # noqa: E402

JSON = ROOT / "docs" / "data" / "azure-baseline.json"
TEX = ROOT / "docs" / "paper" / "generated" / "azure_baseline.tex"
STATUS = {"Started": "Start", "Succeeded": "Success", "Accepted": "Accept", "Running": "Unknown"}
SETTLE_MIN = 20       # Microsoft documents 3 to 20 minutes for the Activity Log
MARK = re.compile(r"cw-BASE1225-\d\d-(\d{13})")


def rows(p: Path) -> list[dict]:
    with open(p, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def t_kql(s: str) -> datetime:
    return datetime.strptime(s, "%m/%d/%Y, %I:%M:%S.%f %p").replace(tzinfo=timezone.utc)


def t_iso(s: str) -> datetime:
    a, _, f = re.sub(r"(Z|\+00:00)$", "", s).partition(".")
    return datetime.fromisoformat(f"{a}.{(f + '000000')[:6]}").replace(tzinfo=timezone.utc)


def lags(xs) -> dict:
    """n, min, median, 95th percentile (nearest rank) and max, in seconds."""
    xs = sorted(xs)
    if not xs:
        return {"n": 0}
    return {"n": len(xs), "min": round(xs[0], 1), "median": round(statistics.median(xs), 1),
            "p95": round(xs[math.ceil(0.95 * len(xs)) - 1], 1), "max": round(xs[-1], 1)}


Rec = tuple[str, str, datetime]      # correlation id, status, event time


def match(native: list[Rec], copy: list[Rec], tol_s: float = 1.0) -> dict[int, int]:
    """native index -> index in the exported copy: same correlation id and status, closest time within
    tol_s, one to one. (Event ids differ between the sources, and the times by a few milliseconds.)"""
    by: dict[tuple, list[int]] = {}
    for j, w in enumerate(copy):
        by.setdefault(w[:2], []).append(j)
    cand = [(dt, i, j) for i, n in enumerate(native) for j in by.get(n[:2], [])
            if (dt := abs((n[2] - copy[j][2]).total_seconds())) <= tol_s]
    out, used = {}, set()
    for _, i, j in sorted(cand):
        if i not in out and j not in used:
            out[i] = j
            used.add(j)
    return out


def completeness(native: list[Rec], copy: list[Rec], created: datetime, until: datetime) -> dict:
    """Did an exported copy hold every native record, before and after the export setting was created?
    Records after ``until`` are left out: they may still have been in flight when the copy was read."""
    m = match(native, copy)
    after = [i for i, n in enumerate(native) if created <= n[2] <= until]
    before = [i for i, n in enumerate(native) if n[2] < created]
    earliest = min((native[i][2] for i in m), default=created)
    k = sum(i in m for i in after)
    return {"records": len(copy), "without_native": len(copy) - len(m),
            "after_setting": len(after), "after_setting_delivered": k, "after_ci": [round(x, 4) for x in wilson(k, len(after))],
            "before_setting": len(before), "before_setting_delivered": sum(i in m for i in before),
            "oldest_delivered_s_before_setting": round((created - earliest).total_seconds(), 1),
            "before_last_135s": sum((created - native[i][2]).total_seconds() <= 135.5 for i in before),
            "before_last_135s_delivered": sum(i in m and (created - native[i][2]).total_seconds() <= 135.5 for i in before)}


def archive(d: Path) -> list[dict]:
    """Records of the storage-account copy: hourly PT1H.json files, one JSON object per line."""
    return [json.loads(x) for f in sorted(d.rglob("PT1H.json")) for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]


def analyse(d: Path) -> dict:
    ws, portal = rows(d / "azureactivity-rows.csv"), rows(d / "native-activity-log.csv")
    run = d / "run"
    act = la(run / "la-activity.json")
    api = json.loads((run / "native-run.json").read_text(encoding="utf-8"))
    lag = lambda w: (t_kql(w["IngestedAt [UTC]"]) - t_kql(w["TimeGenerated [UTC]"])).total_seconds()
    st = lambda x: STATUS.get(x, x)
    native: list[Rec] = [(r["Correlation id"].lower(), st(r["Status"]), t_iso(r["Time"])) for r in portal]
    last = max(n[2] for n in native)
    native += [n for e in api if (n := (e["correlationId"].lower(), st(e["status"]["value"]), t_iso(e["eventTimestamp"])))[2] > last]
    workspace: list[Rec] = [(r["CorrelationId"].lower(), r["ActivityStatusValue"], t_kql(r["TimeGenerated [UTC]"])) for r in ws]
    workspace += [(r["CorrelationId"].lower(), r["ActivityStatusValue"], t_iso(r["TimeGenerated"])) for r in act]
    storage: list[Rec] = [(r["correlationId"].lower(), r["resultType"], t_iso(r["time"])) for r in archive(run / "st")]
    created = min(t_iso(r["Time"]) for r in portal if r["Status"] == "Succeeded"
                  and r["Resource"].lower().endswith("diagnosticsettings/cw-activity-to-law"))
    until = t_iso((run / "exported.txt").read_text().strip()) - timedelta(minutes=SETTLE_MIN)
    return {"_note": "Logging intact, no scenario operation. Not an RQ0 result; exploratory, collected before the pre-registration freeze. "
                     "Aggregates only; raw exports stay in the local evidence folder and are referenced by hash.",
            "region": "Central India", "collected": "2026-12-25", "export_setting_created": created.isoformat(),
            "settle_minutes": SETTLE_MIN,
            "raw_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in sorted([*d.glob("*.csv"), *run.glob("*.json"), *run.glob("*.csv")])},
            "organic": {c.lower(): lags(lag(w) for w in ws if w["CategoryValue"] == c) for c in ("Administrative", "Recommendation")},
            "native_records": len(native),
            "workspace": completeness(native, workspace, created, until),
            "storage": completeness(native, storage, created, until),
            "markers": markers(run)}


def la(p: Path) -> list[dict]:
    """Rows of a workspace query saved from the Azure Resource Manager query API (first table is the result)."""
    t = json.loads(p.read_text(encoding="utf-8"))["Tables"][0]
    names = [c["ColumnName"] for c in t["Columns"]]
    return [dict(zip(names, r)) for r in t["Rows"]]


def cells(p: Path) -> list[list[str]]:
    with open(p, newline="", encoding="utf-8") as fh:
        return [r for r in csv.reader(fh) if r]


def named(obj) -> set[str]:
    return {m.group(0) for m in MARK.finditer(json.dumps(obj))}


def markers(d: Path) -> dict:
    """The marker run: how late each source shows a write, and whether its record names the marker."""
    ms = [r for r in cells(d / "markers.csv") if r[0].startswith("cw-BASE1225")]
    ok = lambda c: {r[0] for r in ms if r[c] == "0"}
    tag, blob, dep = ok(2), ok(4), ok(6)
    late = lambda r: (t_iso(r["IngestedAt"]) - t_iso(r["TimeGenerated"])).total_seconds()
    blob_rows = [r for r in la(d / "la-blob.json") if r["OperationName"] == "PutBlob" and named(r["Uri"])]
    first: dict[str, float] = {}
    for r in blob_rows:
        m = named(r["Uri"]).pop()
        first[m] = min(late(r), first.get(m, math.inf))
    act = la(d / "la-activity.json")
    native = json.loads((d / "native-run.json").read_text(encoding="utf-8"))
    is_tag = lambda op: op.lower() == "microsoft.resources/tags/write"
    tag_native = [e for e in native if is_tag(e["operationName"]["value"])]
    tag_ws = [r for r in act if is_tag(r["OperationNameValue"])]
    seen = cells(d / "native_seen.csv")
    first_poll = min(float(r[3]) for r in seen)
    fresh = [r for r in seen if t_iso(r[1]).timestamp() >= first_poll]    # older ones have no measurable first sighting
    changes = json.loads((d / "containerchanges.json").read_text(encoding="utf-8"))["data"]
    new_values = named([c.get("newValue") for r in changes for c in (r["properties"].get("changes") or {}).values()])
    return {"written": len(ms), "tag_ok": len(tag), "blob_ok": len(blob), "deployment_ok": len(dep),
            "minutes": round((int(ms[-1][1]) - int(ms[0][1])) / 60000, 1),
            "blob_logged": len(set(first) & blob), "blob_lag": lags(first.values()),
            "activity_lag": lags(late(r) for r in act), "api_lag": lags(float(r[4]) - t_iso(r[1]).timestamp() for r in fresh),
            "tag_records_native": len(tag_native), "tag_records_native_naming": sum(bool(named(e)) for e in tag_native),
            "tag_records_workspace": len(tag_ws), "tag_records_workspace_naming": sum(bool(r["Marker"]) for r in tag_ws),
            "deployment_named_native": len(named(native) & dep), "deployment_named_workspace": len({r["Marker"] for r in act} & dep),
            "resource_graph_named": len(new_values & tag)}


def tex(d: dict) -> str:
    w, a, m = d["workspace"], d["storage"], d["markers"]
    mins = lambda s: f"{s / 60:.1f}"
    act = [d["organic"]["administrative"], m["activity_lag"]]
    mac = {"ABafter": w["after_setting"], "ABafterLo": f"{100 * w['after_ci'][0]:.1f}\\%",
           "ABworst": mins(max(x["max"] for x in act)), "ABmedLo": mins(min(x["median"] for x in act)), "ABmedHi": mins(max(x["median"] for x in act)),
           "ABapiMed": mins(m["api_lag"]["median"]), "ABblobMed": mins(m["blob_lag"]["median"]),
           "ABbefore": w["before_setting"], "ABwsBack": w["before_setting_delivered"], "ABwsBackMin": mins(w["oldest_delivered_s_before_setting"]),
           "ABstBack": a["before_setting_delivered"], "ABstBackH": f"{a['oldest_delivered_s_before_setting'] / 3600:.1f}",
           "ABmk": m["written"], "ABtagRec": m["tag_records_native"], "ABdep": m["deployment_ok"], "ABgraph": m["resource_graph_named"]}
    assert w["after_setting"] == w["after_setting_delivered"] == a["after_setting_delivered"], "the text says every record arrived"
    assert m["tag_records_native_naming"] == m["tag_records_workspace_naming"] == 0, "the text says no tag record names its marker"
    assert m["deployment_named_native"] == m["deployment_named_workspace"] == m["deployment_ok"], "the text says every deployment is named"
    assert m["blob_logged"] == m["blob_ok"] == m["written"], "the text says every blob write was logged"
    r = lambda name, x: f"{name} & {x['n']} & {mins(x['min'])} & {mins(x['median'])} & {mins(x['p95'])} & {mins(x['max'])}\\\\"
    return "\n".join(["% Written by scripts/azure_baseline.py tex. Do not edit: rerun it. Logging intact; not an RQ0 result."]
                     + [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in mac.items()]
                     + ["\\newcommand{\\ABrows}{%", r("Activity Log, workspace, 15--24 Dec.", act[0]), r("Activity Log, workspace, marker run", act[1]),
                        r("Activity Log, provider API, marker run", m["api_lag"]), r("Blob writes, workspace, marker run", m["blob_lag"]), "}"]) + "\n"


def main(argv) -> int:
    if argv[:1] == ["analyse"] and len(argv) == 2:
        JSON.write_text(json.dumps(analyse(Path(argv[1])), indent=1) + "\n", encoding="utf-8")
        print(JSON.read_text(encoding="utf-8"))
        return 0
    if argv[:1] == ["tex"]:
        TEX.write_text(tex(json.loads(JSON.read_text(encoding="utf-8"))), encoding="utf-8")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
