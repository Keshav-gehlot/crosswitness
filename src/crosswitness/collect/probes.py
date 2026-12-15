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


# --- Resource probes (queue task 75) -------------------------------------------------------------------
# Snapshots, disks, keys and event data stores are evidence resources, not log streams. The session maps
# each resource to the marker id that stands for it (params["resources"]: {marker_id: resource_id}), so a
# resource probe reports the same thing as a log probe: which marker ids the reader can still read
# (found), and whether something exists that the reader cannot read (inaccessible, P4).

NOT_FOUND_ERRORS = {"InvalidSnapshot.NotFound", "ResourceNotFoundException", "NotFoundException",
                    "EventDataStoreNotFoundException", "ValidationException"}


def _resources(params: dict) -> dict:
    res = params.get("resources")
    if not isinstance(res, dict) or not res:
        raise CollectError("resource probe needs params.resources: {marker_id: resource_id}")
    return res


def aws_ebs_snapshots(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """EC2 DescribeSnapshots per snapshot: a completed snapshot is readable evidence (S6)."""
    res = ProbeResult(set())
    for mid, sid in _resources(params).items():
        try:
            snaps = client.describe_snapshots(SnapshotIds=[sid]).get("Snapshots", [])
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            res.notes.append(f"{sid}: {code}")
            if code in ACCESS_ERRORS:
                res.inaccessible = True
            continue
        for s in snaps:
            res.items.append({"snapshot": s.get("SnapshotId"), "state": s.get("State"), "volume": s.get("VolumeId")})
            if s.get("State") == "completed":
                res.found.add(mid)
    return res


def aws_ebs_recycle_bin(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """EC2 ListSnapshotsInRecycleBin (S6 arm B): a deleted snapshot retained by a rule exists, but only a
    restore (a write) makes it readable again, so for the reader it is inaccessible, never found."""
    res = ProbeResult(set())
    ids = _resources(params)
    try:
        page = client.list_snapshots_in_recycle_bin(SnapshotIds=list(ids.values()))
    except Exception as e:  # noqa: BLE001
        res.notes.append(f"list_snapshots_in_recycle_bin: {_error_code(e)}")
        return res
    for s in page.get("Snapshots", []):
        res.inaccessible = True
        res.items.append({"snapshot": s.get("SnapshotId"), "entered": str(s.get("RecycleBinEnterTime")),
                          "exits": str(s.get("RecycleBinExitTime"))})
    return res


def aws_ebs_blocks(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """EBS direct ListSnapshotBlocks (first page): the reader can read the snapshot's blocks (S6 recovery method)."""
    res = ProbeResult(set())
    for mid, sid in _resources(params).items():
        try:
            page = client.list_snapshot_blocks(SnapshotId=sid, MaxResults=100)
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            res.notes.append(f"{sid}: {code}")
            if code in ACCESS_ERRORS:
                res.inaccessible = True
            continue
        n = len(page.get("Blocks", []))
        res.items.append({"snapshot": sid, "blocks_first_page": n, "volume_size_gib": page.get("VolumeSize")})
        if n:
            res.found.add(mid)
    return res


LAKE_READABLE = {"ENABLED", "STOPPED_INGESTION", "STOPPING_INGESTION", "STARTING_INGESTION"}


def aws_lake_store(client, trial: str, start: datetime, end: datetime, params: dict, sleep=None) -> ProbeResult:
    """CloudTrail Lake event data store (V1-V3, V6): GetEventDataStore gives its status; a store pending
    deletion exists but cannot be queried (inaccessible). With params.query, a read-only Lake query
    (StartQuery, GetQueryResults) looks for the trial's marker ids in the store."""
    import time
    sleep = sleep or time.sleep
    pat, res = marker_pattern(trial), ProbeResult(set())
    for mid, arn in _resources(params).items():
        try:
            st = client.get_event_data_store(EventDataStore=arn)
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            res.notes.append(f"{arn}: {code}")
            if code in ACCESS_ERRORS:
                res.inaccessible = True
            continue
        status = st.get("Status")
        res.items.append({"store": arn, "status": status, "retention_days": st.get("RetentionPeriod")})
        if status == "PENDING_DELETION":
            res.inaccessible = True
            continue
        if status not in LAKE_READABLE:
            continue
        if not params.get("query"):
            # An enabled store says nothing about whether the trial's markers were ingested: without a query the
            # marker stays unconfirmed (not found), and the status is kept as an item.
            res.notes.append(f"{arn}: status {status}; no query, markers not confirmed")
            continue
        store_id = arn.rsplit("/", 1)[-1]
        s, e = (x.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") for x in (start, end))
        event_name = params.get("event_name", "PutBucketTagging")
        if not re.fullmatch(r"[A-Za-z]+", event_name) or not re.fullmatch(r"[A-Za-z0-9-]+", store_id):
            raise CollectError("bad event name or store id for a Lake query")
        sql = (f"SELECT eventID, requestParameters FROM {store_id} WHERE eventTime >= '{s}' AND eventTime <= '{e}' "
               f"AND eventName = '{event_name}'")
        try:
            qid = client.start_query(QueryStatement=sql)["QueryId"]
            for _ in range(int(params.get("max_polls", 30))):
                out = client.get_query_results(QueryId=qid, EventDataStore=arn)
                if out.get("QueryStatus") in ("FINISHED", "FAILED", "CANCELLED", "TIMED_OUT"):
                    break
                sleep(float(params.get("poll_s", 2)))
            else:
                res.notes.append(f"{arn}: query not finished after polling cap")
                continue
        except Exception as ex:  # noqa: BLE001
            res.notes.append(f"{arn}: query {_error_code(ex)}")
            continue
        if out.get("QueryStatus") != "FINISHED":
            res.notes.append(f"{arn}: query {out.get('QueryStatus')}")
            continue
        rows = list(out.get("QueryResultRows", []))
        token, pages = out.get("NextToken"), 1
        try:
            while token and pages < int(params.get("max_pages", 100)):
                nxt = client.get_query_results(QueryId=qid, EventDataStore=arn, NextToken=token)
                rows += nxt.get("QueryResultRows", [])
                token, pages = nxt.get("NextToken"), pages + 1
        except Exception as ex:  # noqa: BLE001
            res.notes.append(f"{arn}: result page {pages + 1}: {_error_code(ex)}")
        if token:
            res.notes.append(f"{arn}: result page cap reached; later pages not read")
        ids = set(pat.findall(json.dumps(rows)))
        res.found |= ids
        res.items.append({"store": arn, "query": qid, "markers": sorted(ids)})
    return res


def aws_kms_key(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """KMS DescribeKey (V4): an enabled key keeps files under it readable; a disabled key or one pending
    deletion leaves them inaccessible; DeletionDate is recorded for the horizon (PROTOCOL P3)."""
    res = ProbeResult(set())
    for mid, key in _resources(params).items():
        try:
            md = client.describe_key(KeyId=key)["KeyMetadata"]
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            res.notes.append(f"{key}: {code}")
            if code in ACCESS_ERRORS:
                res.inaccessible = True
            continue
        state = md.get("KeyState")
        res.items.append({"key": md.get("KeyId"), "state": state, "deletion_date": str(md.get("DeletionDate"))})
        if state == "Enabled":
            res.found.add(mid)
        elif state in ("Disabled", "PendingDeletion", "PendingReplicaDeletion", "Unavailable"):
            res.inaccessible = True
    return res


def azure_compute_resources(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Azure managed snapshots and disks (S7): `az snapshot show` / `az disk show` as the reader. Microsoft
    documents no soft delete for either (docs/DOC_PREDICTIONS.md), so a missing resource is absent."""
    res = ProbeResult(set())
    for mid, rid in _resources(params).items():
        kind = "snapshot" if "/snapshots/" in rid.lower() else "disk" if "/disks/" in rid.lower() else None
        if kind is None:
            raise CollectError(f"{rid}: not a snapshot or disk resource id")
        try:
            obj = json.loads(run([kind, "show", "--ids", rid]))
        except CollectError as e:
            res.notes.append(str(e))
            if "AuthorizationFailed" in str(e) or "Forbidden" in str(e):
                res.inaccessible = True
            continue
        res.items.append({"resource": rid, "state": obj.get("provisioningState")})
        if obj.get("provisioningState") == "Succeeded":
            res.found.add(mid)
    return res


def azure_blob_versions(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Exported log blobs, their versions and soft-deleted blobs (S5 arm C). Marker ids sit inside the exported
    records, not in the time-partitioned blob names, so every current blob and version under the prefix is
    downloaded (read-only) and searched. A soft-deleted blob needs Undelete, a write, before it can be read, so
    any soft-deleted blob under the prefix makes the source inaccessible (its contents cannot be checked)."""
    import os
    import tempfile
    pat, res = marker_pattern(trial), ProbeResult(set())
    base = ["--auth-mode", "login", "--account-name", params["account"], "--container-name", params["container"]]
    args = ["storage", "blob", "list", *base, "--include", "vd", "--num-results", str(params.get("max_blobs", 5000))]
    if params.get("prefix"):
        args += ["--prefix", params["prefix"]]
    try:
        blobs = json.loads(run(args))
    except CollectError as e:
        res.notes.append(str(e))
        if "AuthorizationFailed" in str(e) or "AuthorizationPermissionMismatch" in str(e):
            res.inaccessible = True
        return res
    cap = int(params.get("max_downloads", 2000))
    for i, b in enumerate(blobs):
        name, version = b.get("name"), b.get("versionId")
        if b.get("deleted"):
            res.inaccessible = True
            res.items.append({"name": name, "version": version, "deleted": True})
            continue
        if i >= cap:
            res.notes.append(f"download cap {cap} reached")
            break
        fd, path = tempfile.mkstemp(suffix=".blob")
        os.close(fd)
        try:
            dl = ["storage", "blob", "download", *base, "--name", name, "--file", path]
            if version:
                dl += ["--version-id", version]
            run(dl)
            with open(path, "rb") as f:
                body = f.read()
        except CollectError as e:
            res.notes.append(f"download {name}@{version or 'current'}: {e}")
            if "AuthorizationPermissionMismatch" in str(e) or "AuthorizationFailed" in str(e):
                res.inaccessible = True
            continue
        finally:
            os.unlink(path)
        ids = set(pat.findall(_text(body)))
        res.found |= ids
        res.items.append({"name": name, "version": version, "sha256": hashlib.sha256(body).hexdigest(),
                          "markers": sorted(ids)})
    return res


AWS_PROBES = {"aws_event_history": ("cloudtrail", aws_event_history), "aws_trail_s3": ("s3", aws_trail_s3),
              "aws_s3_versions": ("s3", aws_s3_versions), "aws_cloudwatch_logs": ("logs", aws_cloudwatch_logs),
              "aws_ebs_snapshots": ("ec2", aws_ebs_snapshots), "aws_ebs_recycle_bin": ("ec2", aws_ebs_recycle_bin),
              "aws_ebs_blocks": ("ebs", aws_ebs_blocks), "aws_lake_store": ("cloudtrail", aws_lake_store),
              "aws_kms_key": ("kms", aws_kms_key)}
AZURE_PROBES = {"azure_activity_log": azure_activity_log, "azure_log_analytics": azure_log_analytics,
                "azure_compute_resources": azure_compute_resources, "azure_blob_versions": azure_blob_versions}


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
