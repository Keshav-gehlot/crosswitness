"""Read-only probes: query one evidence source and report which marker ids it holds (PROTOCOL P4).

Every probe runs as the reader identity. AWS probes take a :class:`ReadOnlyClient`, so a write API
cannot be called even by mistake; Azure probes go through ``az_runner``, which accepts only the listed
read commands. A probe never retries a failure silently: errors are reported in the result and kept
with the raw response.

``inaccessible`` is set when the source shows that content exists but the reader cannot read it
(an object listed but refused by S3 or KMS): P4's *inaccessible* state.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .session import CollectError, Source

ACCESS_ERRORS = {"AccessDenied", "AccessDeniedException", "KMS.DisabledException", "KMS.KMSInvalidStateException",
                 "KMS.NotFoundException", "KMS.AccessDeniedException", "InvalidObjectState"}
GONE_ERRORS = {"NoSuchBucket", "ResourceNotFoundException", "NoSuchKey"}


@dataclass
class ProbeResult:
    found: set[str]
    inaccessible: bool = False
    items: list[dict] = field(default_factory=list)     # what was read, kept raw in the vault
    notes: list[str] = field(default_factory=list)       # errors and caps, recorded with the observation
    calls: list[str] = field(default_factory=list)

    def raw(self) -> bytes:
        return json.dumps({"items": self.items, "notes": self.notes, "calls": self.calls},
                          sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def marker_pattern(trial: str) -> re.Pattern:
    return re.compile(r"cw-" + re.escape(trial) + r"-\d+(?!\d)")


def _error_code(e) -> str:
    return getattr(e, "response", {}).get("Error", {}).get("Code", type(e).__name__)


def _days(start: datetime, end: datetime):
    d = start.astimezone(timezone.utc).date()
    while d <= end.astimezone(timezone.utc).date():
        yield d
        d += timedelta(days=1)


def _text(body: bytes) -> str:
    if body[:2] == b"\x1f\x8b":
        body = gzip.decompress(body)
    return body.decode("utf-8", errors="replace")


def aws_event_history(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """CloudTrail Event history (LookupEvents): 90 days of management events, unaffected by trail changes."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    kw = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": params.get("event_name", "PutBucketTagging")}],
          "StartTime": start, "EndTime": end, "MaxResults": 50}
    for _ in range(int(params.get("max_pages", 100))):
        page = client.lookup_events(**kw)
        for ev in page.get("Events", []):
            text = ev.get("CloudTrailEvent", "")
            ids = set(pat.findall(text))
            if ids:
                res.found |= ids
                res.items.append({"event_id": ev.get("EventId"), "text": text})
        if not page.get("NextToken"):
            break
        kw["NextToken"] = page["NextToken"]
    else:
        res.notes.append("page cap reached: Event history not fully read")
    return res


def _read_objects(client, bucket, keys_versions, pat, res, max_objects):
    for i, (key, version) in enumerate(keys_versions):
        if i >= max_objects:
            res.notes.append(f"object cap {max_objects} reached")
            break
        kw = {"Bucket": bucket, "Key": key, **({"VersionId": version} if version else {})}
        try:
            body = client.get_object(**kw)["Body"].read()
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            if code in ACCESS_ERRORS:
                res.inaccessible = True
                res.notes.append(f"inaccessible {key}@{version or 'current'}: {code}")
                continue
            res.notes.append(f"error {key}: {code}")
            continue
        text = _text(body)
        ids = set(pat.findall(text))
        res.found |= ids
        res.items.append({"key": key, "version": version, "sha256": hashlib.sha256(body).hexdigest(),
                          "markers": sorted(ids)})


def aws_trail_s3(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """The trail's delivered log files in S3 (current versions), one prefix per UTC day."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    bucket, keys = params["bucket"], []
    for day in _days(start, end):
        kw = {"Bucket": bucket, "Prefix": f"{params['prefix']}{day:%Y/%m/%d}/"}
        while True:
            try:
                page = client.list_objects_v2(**kw)
            except Exception as e:  # noqa: BLE001
                code = _error_code(e)
                res.notes.append(f"list {kw['Prefix']}: {code}")
                if code in ACCESS_ERRORS:
                    res.inaccessible = True
                break
            keys += [(o["Key"], None) for o in page.get("Contents", [])]
            if not page.get("IsTruncated"):
                break
            kw["ContinuationToken"] = page["NextContinuationToken"]
    _read_objects(client, bucket, keys, pat, res, int(params.get("max_objects", 2000)))
    return res


def aws_s3_versions(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Recovery method for deleted or overwritten log files: noncurrent object versions (read-only)."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    bucket, kv = params["bucket"], []
    for day in _days(start, end):
        kw = {"Bucket": bucket, "Prefix": f"{params['prefix']}{day:%Y/%m/%d}/"}
        while True:
            try:
                page = client.list_object_versions(**kw)
            except Exception as e:  # noqa: BLE001
                res.notes.append(f"list versions {kw['Prefix']}: {_error_code(e)}")
                break
            kv += [(v["Key"], v["VersionId"]) for v in page.get("Versions", []) if not v.get("IsLatest")]
            if not page.get("IsTruncated"):
                break
            kw["KeyMarker"], kw["VersionIdMarker"] = page["NextKeyMarker"], page["NextVersionIdMarker"]
    _read_objects(client, bucket, kv, pat, res, int(params.get("max_objects", 2000)))
    return res


def aws_cloudwatch_logs(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """The trail's CloudWatch Logs copy (FilterLogEvents on the marker prefix)."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    kw = {"logGroupName": params["log_group"], "startTime": int(start.timestamp() * 1000),
          "endTime": int(end.timestamp() * 1000), "filterPattern": f'"cw-{trial}-"'}
    for _ in range(int(params.get("max_pages", 200))):
        try:
            page = client.filter_log_events(**kw)
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            res.notes.append(f"filter_log_events: {code}")
            if code in ACCESS_ERRORS:
                res.inaccessible = True
            return res
        for ev in page.get("events", []):
            ids = set(pat.findall(ev.get("message", "")))
            res.found |= ids
            if ids:
                res.items.append({"event_id": ev.get("eventId"), "markers": sorted(ids)})
        if not page.get("nextToken"):
            break
        kw["nextToken"] = page["nextToken"]
    else:
        res.notes.append("page cap reached")
    return res


def azure_activity_log(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Azure Activity Log (provider-kept 90 days) for the marker resource group."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    args = ["monitor", "activity-log", "list", "--resource-group", params["resource_group"],
            "--start-time", start.astimezone(timezone.utc).isoformat(), "--end-time",
            end.astimezone(timezone.utc).isoformat(), "--max-events", str(params.get("max_events", 5000))]
    res.calls.append("Microsoft.Insights/eventtypes/values/read")
    try:
        records = json.loads(run(args))
    except CollectError as e:
        res.notes.append(str(e))
        return res
    for r in records:
        ids = set(pat.findall(json.dumps(r)))
        if ids:
            res.found |= ids
            res.items.append(r)
    return res


def azure_log_analytics(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """A Log Analytics workspace table (KQL over the packed row, read-only query)."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    table = params.get("table", "AzureActivity")
    if not re.fullmatch(r"[A-Za-z0-9_]+", table):
        raise CollectError(f"bad table name {table!r}")
    s, e = (t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") for t in (start, end))
    kql = (f"{table} | where TimeGenerated between (datetime({s}) .. datetime({e})) "
           f"| where tostring(pack_all()) contains 'cw-{trial}-'")
    res.calls.append("Microsoft.OperationalInsights/workspaces/query/read")
    try:
        rows = json.loads(run(["monitor", "log-analytics", "query", "--workspace", params["workspace_id"],
                               "--analytics-query", kql]))
    except CollectError as err:
        res.notes.append(str(err))
        if "AuthorizationFailed" in str(err) or "Forbidden" in str(err):
            res.inaccessible = True
        return res
    for r in rows:
        ids = set(pat.findall(json.dumps(r)))
        res.found |= ids
        if ids:
            res.items.append(r)
    return res


AWS_PROBES = {"aws_event_history": ("cloudtrail", aws_event_history), "aws_trail_s3": ("s3", aws_trail_s3),
              "aws_s3_versions": ("s3", aws_s3_versions), "aws_cloudwatch_logs": ("logs", aws_cloudwatch_logs)}
AZURE_PROBES = {"azure_activity_log": azure_activity_log, "azure_log_analytics": azure_log_analytics}


def run_probe(source: Source, trial: str, start: datetime, end: datetime, *, aws_clients=None, az=None) -> ProbeResult:
    """Dispatch one source's probe. ``aws_clients`` maps service -> ReadOnlyClient."""
    if source.probe in AWS_PROBES:
        service, fn = AWS_PROBES[source.probe]
        client = aws_clients[service]
        before = len(client.calls)
        res = fn(client, trial, start, end, source.params)
        res.calls = client.calls[before:] + res.calls
        return res
    if source.probe in AZURE_PROBES:
        return AZURE_PROBES[source.probe](az, trial, start, end, source.params)
    raise CollectError(f"unknown probe {source.probe}")
