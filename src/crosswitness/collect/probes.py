"""Read-only probes: query one evidence source and report which marker ids it holds (PROTOCOL P4).

Every probe runs as the reader identity. AWS probes take a :class:`ReadOnlyClient`, so a write API
cannot be called even by mistake; Azure probes go through ``az_runner``, which accepts only the listed
read commands. A probe never retries a failure silently: errors are reported in the result and kept
with the raw response.

``inaccessible`` is set when the source shows that content exists but the reader cannot read it
(an object listed but refused by S3 or KMS): P4's *inaccessible* state.

``failed`` is set when the source was not read, or not read completely: throttling, a timeout, an expired
sign-in, a result cut off at a cap. Such a reading proves nothing about the markers it lacks, so
``classify`` never counts it as an absence. Only an answer that says the resource is gone (``GONE_ERRORS``,
``AZ_GONE``) or a complete reading without the marker is one.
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
GONE_ERRORS = {"NoSuchBucket", "ResourceNotFoundException", "NoSuchKey", "NoSuchVersion", "NotFoundException",
               "InvalidSnapshot.NotFound", "EventDataStoreNotFoundException", "ResourceNotDiscoveredException"}
AZ_GONE = re.compile(r"\b(ResourceGroupNotFound|ResourceNotFound|WorkspaceNotFound|ContainerNotFound)\b")
AZ_DENIED = re.compile(r"\b(AuthorizationFailed|AuthorizationPermissionMismatch|Forbidden)\b")


@dataclass
class ProbeResult:
    found: set[str]
    inaccessible: bool = False
    items: list[dict] = field(default_factory=list)     # what was read, kept raw in the vault
    notes: list[str] = field(default_factory=list)       # errors and caps, recorded with the observation
    calls: list[str] = field(default_factory=list)
    bytes_transferred: int = 0                           # payload bytes returned or downloaded by the probe
    failed: bool = False                                 # not read, or not read completely: absences mean nothing

    def aws_error(self, what: str, code: str) -> None:
        """Record a refused or failed AWS call: gone (a real absence), inaccessible, or failed."""
        self.notes.append(f"{what}: {code}")
        if code in ACCESS_ERRORS or code == "UnauthorizedOperation":
            self.inaccessible = True
        elif code not in GONE_ERRORS:
            self.failed = True

    def az_error(self, err) -> None:
        text = str(err)
        self.notes.append(text)
        if AZ_DENIED.search(text):
            self.inaccessible = True
        elif not AZ_GONE.search(text):
            self.failed = True

    def incomplete(self, note: str) -> None:
        self.notes.append(note)
        self.failed = True

    def raw(self) -> bytes:
        return json.dumps({"items": self.items, "notes": self.notes, "calls": self.calls,
                           "bytes_transferred": self.bytes_transferred, "failed": self.failed},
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
        try:
            page = client.lookup_events(**kw)
        except Exception as e:  # noqa: BLE001 - LookupEvents is throttled at two calls a second
            res.aws_error("lookup_events", _error_code(e))
            return res
        res.bytes_transferred += len(json.dumps(page, default=str).encode("utf-8"))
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
        res.incomplete("page cap reached: Event history not fully read")
    return res


def _read_objects(client, bucket, keys_versions, pat, res, max_objects):
    for i, (key, version) in enumerate(keys_versions):
        if i >= max_objects:
            res.incomplete(f"object cap {max_objects} reached")
            break
        kw = {"Bucket": bucket, "Key": key, **({"VersionId": version} if version else {})}
        try:
            body = client.get_object(**kw)["Body"].read()
            res.bytes_transferred += len(body)
        except Exception as e:  # noqa: BLE001
            code = _error_code(e)
            if code in ACCESS_ERRORS:
                res.inaccessible = True
                res.notes.append(f"inaccessible {key}@{version or 'current'}: {code}")
                continue
            res.aws_error(f"error {key}", code)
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
                res.aws_error(f"list {kw['Prefix']}", _error_code(e))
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
                res.aws_error(f"list versions {kw['Prefix']}", _error_code(e))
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
            res.bytes_transferred += len(json.dumps(page, default=str).encode("utf-8"))
        except Exception as e:  # noqa: BLE001
            res.aws_error("filter_log_events", _error_code(e))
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
        res.incomplete("page cap reached")
    return res


AZ_MAX_EVENTS = 20_000      # Azure CLI's own default is 50. A day of S7's preparation in the same group writes thousands


def azure_activity_log(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Azure Activity Log (provider-kept 90 days) for the marker resource group."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    args = ["monitor", "activity-log", "list", "--resource-group", params["resource_group"],
            "--start-time", start.astimezone(timezone.utc).isoformat(), "--end-time",
            end.astimezone(timezone.utc).isoformat(), "--max-events", str(params.get("max_events", AZ_MAX_EVENTS))]
    res.calls.append("Microsoft.Insights/eventtypes/values/read")
    try:
        raw_out = run(args)
        res.bytes_transferred += len(raw_out.encode("utf-8"))
        records = json.loads(raw_out)
    except CollectError as e:
        res.az_error(e)
        return res
    if len(records) >= int(params.get("max_events", AZ_MAX_EVENTS)):
        res.incomplete(f"{len(records)} records returned, the cap: older ones may be missing")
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
        raw_out = run(["monitor", "log-analytics", "query", "--workspace", params["workspace_id"],
                       "--analytics-query", kql])
        res.bytes_transferred += len(raw_out.encode("utf-8"))
        rows = json.loads(raw_out)
    except CollectError as err:
        res.az_error(err)
        return res
    for r in rows:
        ids = set(pat.findall(json.dumps(r)))
        res.found |= ids
        if ids:
            res.items.append(r)
    return res


# --- resource and store probes (task 75) ------------------------------------------------------------
# Snapshots, disks and Azure blobs carry marker ids in a tag, description or blob name set when the
# baseline created them (registered with ``collect register``). CloudTrail Lake is queried for the same
# management-event markers as Event history. The KMS probe is a context probe: it records key state for
# the trial report and is never classified as an evidence source.

def _marker_ids(pat, *texts) -> set[str]:
    out = set()
    for t in texts:
        if t:
            out |= set(pat.findall(t if isinstance(t, str) else json.dumps(t, default=str)))
    return out


def aws_ebs_snapshots(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """EBS snapshots owned by the account whose marker tag or description names a marker (S6).

    A snapshot counts only when its state is ``completed``. With ``params["ebs_client"]`` set (the EBS
    direct API client, read-only), each counted snapshot is also checked with ListSnapshotBlocks (one
    page): an access error makes the source *inaccessible*, which is how a snapshot that exists but
    cannot be read shows up."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    tag_key = params.get("tag_key", "cwmarker")
    kw = {"OwnerIds": ["self"], "Filters": [{"Name": "tag-key", "Values": [tag_key]}], "MaxResults": 500}
    ebs = params.get("ebs_client")
    for _ in range(int(params.get("max_pages", 50))):
        try:
            page = client.describe_snapshots(**kw)
        except Exception as e:  # noqa: BLE001
            res.aws_error("describe_snapshots", _error_code(e))
            return res
        for snap in page.get("Snapshots", []):
            tags = {t.get("Key"): t.get("Value") for t in snap.get("Tags", [])}
            ids = _marker_ids(pat, tags.get(tag_key), snap.get("Description"))
            if not ids:
                continue
            item = {"snapshot_id": snap.get("SnapshotId"), "state": snap.get("State"), "markers": sorted(ids)}
            if snap.get("State") != "completed":
                res.notes.append(f"{snap.get('SnapshotId')} state {snap.get('State')}: not counted")
                res.items.append(item)
                continue
            if ebs is not None:
                try:
                    blocks = ebs.list_snapshot_blocks(SnapshotId=snap["SnapshotId"], MaxResults=100)
                    item["blocks_listed"] = len(blocks.get("Blocks", []))
                except Exception as e:  # noqa: BLE001
                    code = _error_code(e)
                    item["blocks_error"] = code
                    res.aws_error(f"list_snapshot_blocks {snap['SnapshotId']}", code)
                    res.items.append(item)
                    continue
            res.found |= ids
            res.items.append(item)
        if not page.get("NextToken"):
            break
        kw["NextToken"] = page["NextToken"]
    else:
        res.incomplete("page cap reached")
    return res


def aws_ebs_recycle_bin(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Recovery method for deleted EBS snapshots: snapshots held in the Recycle Bin (S6 arm B).

    ListSnapshotsInRecycleBin returns no tags, so the marker id must be in the snapshot's description
    (set when the baseline created it). Restoring is a write that only the owner may do, so a marker
    found here means *recoverable by the owner until RecycleBinExitTime*, never read by the reader."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    kw = {"MaxResults": 1000}
    for _ in range(int(params.get("max_pages", 50))):
        try:
            page = client.list_snapshots_in_recycle_bin(**kw)
        except Exception as e:  # noqa: BLE001
            res.aws_error("list_snapshots_in_recycle_bin", _error_code(e))
            return res
        for snap in page.get("Snapshots", []):
            ids = _marker_ids(pat, snap.get("Description"))
            if ids:
                res.found |= ids
                res.items.append({"snapshot_id": snap.get("SnapshotId"), "markers": sorted(ids),
                                  "enter": snap.get("RecycleBinEnterTime"), "exit": snap.get("RecycleBinExitTime")})
        if not page.get("NextToken"):
            break
        kw["NextToken"] = page["NextToken"]
    else:
        res.incomplete("page cap reached")
    if res.found:
        res.notes.append("owner-only recovery: restoring from the Recycle Bin is a write")
    return res


_LAKE_ID = re.compile(r"^(?:arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:\d{12}:eventdatastore/)?([A-Za-z0-9-]{1,128})$")


def aws_lake(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """A CloudTrail Lake event data store (V1-V3, V6): store state, then a read-only SQL query for markers.

    GetEventDataStore is recorded every time (status, retention, federation, termination protection).
    A store that is gone gives no markers; one PENDING_DELETION is *inaccessible* (RestoreEventDataStore
    is a write). The query selects the marker workload's event name in the time window and the markers
    are matched in the returned rows. StartQuery is billed by bytes scanned; ``max_polls`` caps waiting."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    m = _LAKE_ID.match(str(params.get("event_data_store", "")))
    if not m:
        raise CollectError(f"bad event data store id {params.get('event_data_store')!r}")
    eds, store_id = params["event_data_store"], m.group(1)
    event_name = params.get("event_name", "PutBucketTagging")
    if not re.fullmatch(r"[A-Za-z]+", event_name):
        raise CollectError(f"bad event name {event_name!r}")
    try:
        meta = client.get_event_data_store(EventDataStore=eds)
    except Exception as e:  # noqa: BLE001
        res.aws_error("get_event_data_store", _error_code(e))
        return res
    keep = ("Status", "RetentionPeriod", "TerminationProtectionEnabled", "FederationStatus", "UpdatedTimestamp")
    res.items.append({"store": {k: meta.get(k) for k in keep}})
    status = meta.get("Status")
    if status == "PENDING_DELETION":
        res.inaccessible = True
        res.notes.append("store PENDING_DELETION: data kept but not queryable by the reader (restore is a write)")
        return res
    s, e = (t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") for t in (start, end))
    sql = (f"SELECT eventID, requestParameters FROM {store_id} WHERE eventName = '{event_name}' "
           f"AND eventTime >= '{s}' AND eventTime <= '{e}'")
    try:
        qid = client.start_query(QueryStatement=sql)["QueryId"]
    except Exception as e2:  # noqa: BLE001
        res.aws_error("start_query", _error_code(e2))
        return res
    sleep = params.get("sleep") or __import__("time").sleep
    kw = {"EventDataStore": eds, "QueryId": qid}
    for _ in range(int(params.get("max_polls", 120))):
        page = client.get_query_results(**kw)
        st = page.get("QueryStatus")
        if st in ("QUEUED", "RUNNING"):
            sleep(float(params.get("poll_s", 5)))
            continue
        if st != "FINISHED":
            res.incomplete(f"query {qid} {st}: {page.get('ErrorMessage', '')}")
            return res
        for row in page.get("QueryResultRows", []):
            ids = _marker_ids(pat, row)
            if ids:
                res.found |= ids
                res.items.append({"row": row})
        if not page.get("NextToken"):
            return res
        kw["NextToken"] = page["NextToken"]
    res.incomplete(f"query {qid}: poll cap reached, results incomplete")
    return res


def aws_kms_key(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Context probe (V4): state of the trail's KMS key, for the trial report. Never yields markers.

    DescribeKey's KeyState and DeletionDate say whether files encrypted under the key are readable
    (Enabled), unreadable but recoverable by the owner (Disabled, PendingDeletion: CancelKeyDeletion is
    a write) or gone (NotFoundException after deletion). The trail-file probes record the effect on
    the markers themselves."""
    res = ProbeResult(set())
    try:
        md = client.describe_key(KeyId=params["key_id"])["KeyMetadata"]
    except Exception as e:  # noqa: BLE001
        code = _error_code(e)
        res.notes.append(f"describe_key: {code}")
        res.items.append({"key_state": "NotFound" if code in ("NotFoundException", "KMS.NotFoundException") else None})
        return res
    res.items.append({k: md.get(k) for k in ("KeyId", "KeyState", "Enabled", "DeletionDate",
                                             "PendingDeletionWindowInDays", "AWSAccountId")})
    if md.get("KeyState") != "Enabled":
        res.inaccessible = True
        res.notes.append(f"key {md.get('KeyState')}: files encrypted under it are not readable by the reader")
    return res


def azure_resource_changes(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Azure Resource Graph change analysis for the marker resource group (kept 14 days by the provider).

    Azure records the old and new value of each changed property of a resource container without any
    diagnostic setting, so a tag marker stays readable here when the Activity Log export is gone (S3).
    Needs the Azure CLI's resource-graph extension; sees tag markers only (marker_kind tag or both)."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    s, e = (t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") for t in (start, end))
    kql = (f"resourcecontainerchanges | extend t=todatetime(properties.changeAttributes.timestamp) "
           f"| where t between (datetime({s}) .. datetime({e})) and tostring(properties) contains 'cw-{trial}-' "
           f"| project t, properties")
    res.calls.append("Microsoft.ResourceGraph/resources/read")
    skip = None
    for _ in range(params.get("max_pages", 20)):
        try:
            raw_out = run(["graph", "query", "--graph-query", kql, "--first", "1000",
                           *(["--skip-token", skip] if skip else [])])
        except CollectError as err:
            res.az_error(err)
            return res
        res.bytes_transferred += len(raw_out.encode("utf-8"))
        page = json.loads(raw_out)
        for r in page.get("data", []):
            # only the value a change wrote counts: previousValue would credit a marker whose own change is missing
            ids = {m for c in (r.get("properties", {}).get("changes") or {}).values()
                   for m in pat.findall(str((c or {}).get("newValue") or ""))}
            if ids:
                res.found |= ids
                res.items.append(r)
        skip = page.get("skip_token")
        if not skip:
            return res
    res.incomplete("page cap reached")
    return res


def compute_holds(state) -> bool | None:
    """Does a listed snapshot or disk still hold its data? Azure goes on listing a resource while it deletes it.
    None: the state says neither (being created, failed), so the listing is no reading of this resource."""
    return {"succeeded": True, "updating": True, "deleting": False}.get(str(state or "").lower())


def azure_compute(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Azure managed snapshots or disks in a resource group whose marker tag names a marker (S7).

    ``params["kind"]`` is ``snapshot`` or ``disk``. One that is being deleted does not count; one whose state says
    neither makes the reading incomplete (:func:`compute_holds`). Reading its blocks needs a SAS from beginGetAccess,
    which this probe does not request; the runbook records that separately when an arm needs it."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    kind = params.get("kind", "snapshot")
    if kind not in ("snapshot", "disk"):
        raise CollectError(f"azure_compute kind must be snapshot or disk, not {kind!r}")
    tag_key = params.get("tag_key", "cwmarker")
    res.calls.append(f"Microsoft.Compute/{kind}s/read")
    try:
        items = json.loads(run([kind, "list", "--resource-group", params["resource_group"]]))
    except CollectError as e:
        res.az_error(e)
        return res
    for it in items:
        ids = _marker_ids(pat, (it.get("tags") or {}).get(tag_key))
        if not ids:
            continue
        state = it.get("provisioningState")
        res.items.append({"id": it.get("id"), "state": state, "markers": sorted(ids)})
        holds = compute_holds(state)
        if holds:
            res.found |= ids
        elif holds is None:
            res.incomplete(f"{it.get('name')} state {state}: neither whole nor being deleted")
        else:
            res.notes.append(f"{it.get('name')} state {state}: not counted")
    return res


def azure_blobs(run, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """Azure blobs under a prefix (S5 arm C): current blobs, or, with ``mode`` ``versions``, previous
    versions as a recovery method. Blob contents are downloaded read-only and matched for markers.

    ``"hourly": true`` is for what a diagnostic setting writes (one file an hour under ``y=/m=/d=/h=/``): only the
    window's days are listed and only its hours are read. Without it every pass would read the whole export again.

    Soft-deleted blobs are listed and counted in the notes but not read: their content is readable only
    after undelete, a write that only the owner may do."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    mode = params.get("mode", "current")
    if mode not in ("current", "versions"):
        raise CollectError(f"azure_blobs mode must be current or versions, not {mode!r}")
    base = ["--account-name", params["account"], "--container-name", params["container"], "--auth-mode", "login"]
    res.calls.append("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read")
    start, end = (t.astimezone(timezone.utc) for t in (start, end))        # Azure names the folders by UTC hour
    first, prefix, prefixes, blobs = start.replace(minute=0, second=0, microsecond=0), params.get("prefix", ""), [""], []
    if params.get("hourly"):
        prefixes = [f"{first + timedelta(days=i):y=%Y/m=%m/d=%d/}" for i in range((end.date() - first.date()).days + 1)]
        hours = {f"{first + timedelta(hours=i):y=%Y/m=%m/d=%d/h=%H/}" for i in range(int((end - first).total_seconds() // 3600) + 1)}
    try:
        for x in prefixes:
            page = json.loads(run(["storage", "blob", "list", *base, "--prefix", prefix + x,
                                   "--include", "vd", "--num-results", str(params.get("max_blobs", 5000))]))
            if len(page) >= int(params.get("max_blobs", 5000)):
                res.incomplete(f"{len(page)} blobs listed, the cap: others may be missing")
            blobs += page
    except CollectError as e:
        res.az_error(e)
        return res
    if params.get("hourly"):
        blobs = [b for b in blobs if any(b["name"].startswith(prefix + h) for h in hours)]
    soft = [b for b in blobs if b.get("deleted")]
    if soft:
        res.notes.append(f"{len(soft)} soft-deleted blob(s): owner-only recovery (undelete is a write), not read")
    want = [b for b in blobs if not b.get("deleted")
            and (bool(b.get("isCurrentVersion", True)) == (mode == "current"))]
    reader = params.get("download") or _az_download
    for i, b in enumerate(want):
        if i >= int(params.get("max_objects", 2000)):
            res.incomplete("object cap reached")
            break
        try:
            body = reader(run, base, b["name"], None if mode == "current" else b.get("versionId"))
            res.bytes_transferred += len(body)
        except CollectError as e:
            res.az_error(f"download {b['name']}: {e}")
            continue
        ids = set(pat.findall(_text(body)))
        res.found |= ids
        res.items.append({"name": b["name"], "version": b.get("versionId"),
                          "sha256": hashlib.sha256(body).hexdigest(), "markers": sorted(ids)})
    return res


def _az_download(run, base, name, version) -> bytes:
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "blob"
        args = ["storage", "blob", "download", *base, "--name", name, "--file", str(out), "--no-progress"]
        if version:
            args += ["--version-id", version]
        run(args)
        return out.read_bytes()


def aws_backup_recovery_points(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """AWS Backup recovery points in a backup vault whose ARN, metadata or tags carry a marker (V8)."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    vault = params["backup_vault"]
    kw = {"BackupVaultName": vault, "MaxResults": 100}
    for _ in range(int(params.get("max_pages", 50))):
        try:
            page = client.list_recovery_points_by_backup_vault(**kw)
            res.bytes_transferred += len(json.dumps(page, default=str).encode("utf-8"))
        except Exception as e:  # noqa: BLE001
            res.aws_error("list_recovery_points_by_backup_vault", _error_code(e))
            return res
        for rp in page.get("RecoveryPoints", []):
            arn = rp.get("RecoveryPointArn", "")
            status = rp.get("Status")
            tags = {}
            if arn:
                try:
                    tresp = client.list_tags(ResourceArn=arn)
                    res.bytes_transferred += len(json.dumps(tresp, default=str).encode("utf-8"))
                    tags = tresp.get("Tags", {})
                except Exception as e:  # noqa: BLE001
                    res.aws_error(f"list_tags {arn}", _error_code(e))
            ids = _marker_ids(pat, arn, rp.get("ResourceArn"), tags)
            if not ids:
                continue
            item = {"arn": arn, "status": status, "lifecycle": rp.get("Lifecycle"), "markers": sorted(ids)}
            if status in ("COMPLETED", "EXPIRED"):
                res.found |= ids
            else:
                res.notes.append(f"{arn} status {status}: not counted")
            res.items.append(item)
        if not page.get("NextToken"):
            break
        kw["NextToken"] = page["NextToken"]
    else:
        res.incomplete("page cap reached")
    return res


def aws_config_history(client, trial: str, start: datetime, end: datetime, params: dict) -> ProbeResult:
    """AWS Config historical configuration items for a tracked resource (V10)."""
    pat, res = marker_pattern(trial), ProbeResult(set())
    kw = {"resourceType": params["resource_type"], "resourceId": params["resource_id"],
          "earlierTime": start, "laterTime": end, "limit": 100}
    for _ in range(int(params.get("max_pages", 50))):
        try:
            page = client.get_resource_config_history(**kw)
            res.bytes_transferred += len(json.dumps(page, default=str).encode("utf-8"))
        except Exception as e:  # noqa: BLE001
            res.aws_error("get_resource_config_history", _error_code(e))
            return res
        for ci in page.get("configurationItems", []):
            ids = _marker_ids(pat, ci.get("configuration"), ci.get("tags"), ci.get("supplementaryConfiguration"))
            if ids:
                res.found |= ids
                res.items.append({"capture_time": ci.get("configurationItemCaptureTime"), "status": ci.get("configurationItemStatus"),
                                  "markers": sorted(ids)})
        if not page.get("nextToken"):
            break
        kw["nextToken"] = page["nextToken"]
    else:
        res.incomplete("page cap reached")
    return res


AWS_PROBES = {"aws_event_history": ("cloudtrail", aws_event_history), "aws_trail_s3": ("s3", aws_trail_s3),
              "aws_s3_versions": ("s3", aws_s3_versions), "aws_cloudwatch_logs": ("logs", aws_cloudwatch_logs),
              "aws_ebs_snapshots": ("ec2", aws_ebs_snapshots), "aws_ebs_recycle_bin": ("ec2", aws_ebs_recycle_bin),
              "aws_lake": ("cloudtrail", aws_lake), "aws_kms_key": ("kms", aws_kms_key),
              "aws_backup_recovery_points": ("backup", aws_backup_recovery_points),
              "aws_config_history": ("config", aws_config_history)}
AZURE_PROBES = {"azure_activity_log": azure_activity_log, "azure_log_analytics": azure_log_analytics,
                "azure_compute": azure_compute, "azure_blobs": azure_blobs,
                "azure_resource_changes": azure_resource_changes}
CONTEXT_PROBES = frozenset({"aws_kms_key"})   # recorded with the trial, never classified as evidence


def _safely(fn, *args) -> ProbeResult:
    """Run one probe. An unexpected error (a network fault, a malformed answer) is a failed reading of this source,
    recorded with the pass; it must not stop the other sources from being read at their timing point. A
    :class:`CollectError` is a mistake in the session file and is raised."""
    try:
        return fn(*args)
    except CollectError:
        raise
    except Exception as e:  # noqa: BLE001
        res = ProbeResult(set())
        res.incomplete(f"probe failed: {type(e).__name__}: {e}"[:300])
        return res


def run_probe(source: Source, trial: str, start: datetime, end: datetime, *, aws_clients=None, az=None) -> ProbeResult:
    """Dispatch one source's probe. ``aws_clients`` maps service -> ReadOnlyClient."""
    if source.probe in AWS_PROBES:
        service, fn = AWS_PROBES[source.probe]
        client = aws_clients[service]
        params = dict(source.params)
        if source.probe == "aws_ebs_snapshots" and params.pop("check_blocks", False):
            params["ebs_client"] = aws_clients["ebs"]
        before = len(client.calls)
        ebs_before = len(aws_clients["ebs"].calls) if "ebs_client" in params else 0
        res = _safely(fn, client, trial, start, end, params)
        if "ebs_client" in params:
            res.calls = aws_clients["ebs"].calls[ebs_before:] + res.calls
        res.calls = client.calls[before:] + res.calls
        if res.bytes_transferred == 0:
            res.bytes_transferred = len(res.raw())
        return res
    if source.probe in AZURE_PROBES:
        res = _safely(AZURE_PROBES[source.probe], az, trial, start, end, source.params)
        if res.bytes_transferred == 0:
            res.bytes_transferred = len(res.raw())
        return res
    raise CollectError(f"unknown probe {source.probe}")
