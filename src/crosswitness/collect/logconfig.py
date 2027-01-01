"""The logging configuration around a trial, and the loss that TEDD computes from it (RQ1, H1).

In every trial that changes a trail or a diagnostic setting, each pass also reads what is configured to be recorded, with
read-only calls, and keeps the answers as they came. :func:`computed` takes the last reading before the operation and the last one
up to the classifying pass (S3's setting is re-created right after that pass), and lets :mod:`crosswitness.coverage` decide for
every kind of marker and every evidence source whether the source still records it. :func:`against` puts that beside the measured
marker states. So TEDD is judged on the account's own configuration and not on the runbook's text.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from ..coverage import AWS_CLASSES, Recorder, activity_log_region, azure_classes, compare, diagnostic_region, event_history_region, records, trail_region
from .markers import marker_kinds
from .session import CollectError, Session

TRAIL_CALLS = ("PutEventSelectors", "StopLogging", "StartLogging", "CreateTrail", "UpdateTrail", "DeleteTrail")
SETTING = "/providers/microsoft.insights/diagnosticsettings/"


def changes_logging(session: Session) -> bool:
    """Does the trial's operation change what a trail or a diagnostic setting records?"""
    source, _, name = session.operation.partition(":")
    return source == "cloudtrail.amazonaws.com" and name in TRAIL_CALLS or session.operation.lower().startswith("microsoft.insights/diagnosticsettings/")


def _scopes(z: Mapping) -> tuple[str, list[str]]:
    """The subscription, and the resources whose own settings matter: the operation's target and the marker account's blobs."""
    subscription, out = f"/subscriptions/{z['subscription_ids'][0]}", []
    target = str(z.get("target_resource_id") or "").rstrip("/")
    if SETTING in target.lower() and (scope := target[:target.lower().index(SETTING)]).lower() != subscription.lower():
        out.append(scope)
    if z.get("marker_storage_account"):
        out.append(f"{z['marker_resource_id'].rstrip('/')}/providers/Microsoft.Storage/storageAccounts/{z['marker_storage_account']}/blobServices/default")
    return subscription, list({s.lower(): s for s in reversed(out)}.values())


def read(session: Session, clients: Mapping | None, az) -> dict:
    """What is configured now. A call that fails makes the reading fail: half a configuration would show losses that are none."""
    out: dict = {}
    if session.aws:
        ct, trails = clients["cloudtrail"], []
        try:
            for t in ct.describe_trails(includeShadowTrails=True).get("trailList", []):
                status, chosen = ct.get_trail_status(Name=t["TrailARN"]), ct.get_event_selectors(TrailName=t["TrailARN"])
                trails.append({"trail": t, "status": _plain(status), "selectors": _plain(chosen)})
        except Exception as e:  # noqa: BLE001
            raise CollectError(f"the trails could not be read: {type(e).__name__}: {e}"[:300]) from None
        out["aws"] = {"region": session.aws["region"], "trails": trails}
    if session.azure:
        subscription, scopes = _scopes(session.azure)
        rows = lambda args: (lambda x: x.get("value", []) if isinstance(x, dict) else x)(json.loads(az(args)))
        out["azure"] = {"subscription": subscription, "settings": {subscription: rows(["monitor", "diagnostic-settings", "subscription", "list"]),
                                                                   **{s: rows(["monitor", "diagnostic-settings", "list", "--resource", s]) for s in scopes}},
                        "workspaces": {w["id"].lower(): w["customerId"].lower() for w in rows(["monitor", "log-analytics", "workspace", "list"])}}
    return json.loads(json.dumps(out, default=str))


def _plain(answer: Mapping) -> dict:
    return {k: v for k, v in answer.items() if k != "ResponseMetadata"}


def _event(kind: str, session: Session, state: Mapping) -> dict[str, str]:
    """The record that a marker of this kind makes, in the fields that selectors and settings look at."""
    if kind == "aws_management":
        return {"eventCategory": "Management", "readOnly": "false", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketTagging",
                "region": state["aws"]["region"], "global": "false"}
    if kind == "aws_data":
        return {"eventCategory": "Data", "readOnly": "false", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "resources.type": "AWS::S3::Object",
                "resources.ARN": f"arn:aws:s3:::{session.aws['marker_bucket']}/markers/x", "region": state["aws"]["region"], "global": "false"}
    if kind == "azure":
        return {"scope": state["azure"]["subscription"].lower(), "category": "Administrative"}
    account = _scopes(session.azure)[1]
    return {"scope": next(s for s in account if f"/storageaccounts/{session.azure['marker_storage_account']}/".lower() in s.lower()).lower(), "category": "StorageWrite"}


def _account(arn: str) -> str:
    return arn.split(":")[4] if arn.count(":") >= 5 else ""


def region_of(probe: str, params: Mapping, state: Mapping):
    """The events that reach an evidence source under the configuration ``state``; ``None`` if no trail or setting feeds it.
    Log files under another account's key count as not recorded: the trail delivers them, but a reader cannot open them."""
    if probe == "aws_event_history":
        return event_history_region()
    if probe == "azure_activity_log":
        return activity_log_region(state["azure"]["subscription"])
    out: list = []
    if probe in ("aws_trail_s3", "aws_cloudwatch_logs"):
        for x in state["aws"]["trails"]:
            t = x["trail"]
            if probe == "aws_trail_s3":
                place = f"{t['S3KeyPrefix'].strip('/')}/AWSLogs/" if t.get("S3KeyPrefix") else "AWSLogs/"
                key = str(t.get("KmsKeyId") or "")
                here = t.get("S3BucketName") == params["bucket"] and str(params.get("prefix", place)).startswith(place) and _account(key) in ("", _account(t["TrailARN"]))
            else:
                here = f":log-group:{params['log_group']}:" in str(t.get("CloudWatchLogsLogGroupArn") or "") + ":"
            if here:
                out += trail_region(t, x["selectors"], logging=bool(x["status"].get("IsLogging")))
        return tuple(out)
    if probe in ("azure_log_analytics", "azure_blobs"):
        for scope, settings in state["azure"]["settings"].items():
            for s in settings:
                d = {**s, **(s.get("properties") or {})}
                to = state["azure"]["workspaces"].get(str(d.get("workspaceId") or "").lower()) == str(params.get("workspace_id", "")).lower() \
                    if probe == "azure_log_analytics" else str(d.get("storageAccountId") or "").lower().endswith(f"/storageaccounts/{params['account']}".lower())
                table = {"AzureActivity": state["azure"]["subscription"].lower() == scope.lower(),
                         "StorageBlobLogs": scope.lower().endswith("/blobservices/default")}.get(params.get("table", ""), True)
                if to and table:
                    out += diagnostic_region(s, scope)
        return tuple(out)
    return None


def computed(session: Session, readings: list[dict]) -> dict | None:
    """TEDD on the trial's own configurations: per evidence source and kind of marker "kept", "lost", or "never" (not recorded
    before either). ``None`` without a reading from before the operation and one from after it."""
    good = sorted(readings, key=lambda r: r["offset_s"])
    before = [r for r in good if r["offset_s"] < 0]
    after = [r for r in good if 0 <= r["offset_s"] <= session.classify_at.total_seconds()]
    if not before or not after:
        return None
    a, b = before[-1]["state"], after[-1]["state"]
    rows, sides = [], ([], [])
    for s in session.evidence_sources():
        old, new = region_of(s.probe, s.params, a), region_of(s.probe, s.params, b)
        if old is None:
            continue
        for side, region in zip(sides, (old, new)):
            side.append(Recorder(s.name, region))
        for kind in marker_kinds(session):
            e = _event(kind, session, a)
            if kind.split("_")[0] == s.probe.split("_")[0]:
                rows.append({"source": s.name, "kind": kind, "computed": "never" if not records(old, e) else "kept" if records(new, e) else "lost"})
    classes = dict(AWS_CLASSES) if session.aws else {}
    if session.azure:
        subscription, scopes = _scopes(session.azure)
        classes.update({k: v for k, v in azure_classes(subscription, (scopes or ["-"])[0]).items() if scopes or not k.startswith("blob")})
    return {"before": before[-1]["offset"], "after": after[-1]["offset"], "severity": compare(*sides, classes).severity, "rows": rows}


def against(session: Session, result: Mapping, states) -> list[dict]:
    """The computed loss beside the measured one, for the markers written after the operation. A trial agrees when every judged
    marker does: lost (or there but unreadable) where a loss was computed, still retrievable where none was."""
    from ..agreement import _in_scope
    from .classify import NOT_P4
    out = []
    for r in result["rows"]:
        judged = [s for s in (x.as_dict() for x in states) if s["source"] == r["source"] and s["state"] not in (*NOT_P4, "not generated")
                  and _in_scope(s, f"after/{r['kind']}")]
        gone = sum(s["lost"] or s["state"] == "inaccessible" for s in judged)
        out.append({"trial_id": session.trial, "scenario": session.scenario, "arm": session.arm, **r, "severity": result["severity"], "markers": len(judged),
                    "measured_lost": gone, "agrees": None if r["computed"] == "never" or not judged else gone == (len(judged) if r["computed"] == "lost" else 0)})
    return out
