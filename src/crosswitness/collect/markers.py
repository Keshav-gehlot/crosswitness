"""Marker workload (PROTOCOL P2): ground-truth actions whose every record carries a unique id.

Markers run every 60 s from t0 - 10 min to t0 + 60 min, then every 15 min to the horizon. Because t0
is the provider time of an operation the operator runs by hand, the workload is planned against the
*planned* operation time and each marker's real write time is recorded; classification uses the
recorded times and the t0 found in the provider's record.

Writers act as the operator identity and touch only the dedicated marker bucket or marker resource
group named in the session; the marker bucket and resource group are never the target of an operation.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from .session import CollectError, Session, check_aws_account, check_azure_subscription


@dataclass(frozen=True)
class MarkerRecord:
    id: str
    kind: str            # "aws_management" | "aws_data" | "azure"
    written_at: str      # ISO UTC time the write call returned
    ok: bool
    detail: str = ""


def marker_id(trial: str, n: int) -> str:
    return f"cw-{trial}-{n}"


def marker_times(session: Session, planned_t0: datetime) -> list[datetime]:
    """Planned write times relative to the planned operation time (P2)."""
    m = session.markers
    out, t = [], planned_t0 - timedelta(seconds=m["seed_from_s"])
    while m["seed_from_s"] > m["before_s"] and t < planned_t0 - timedelta(seconds=m["before_s"]):
        out.append(t)                      # old records for the retention arms (S4, S5, V7), far apart
        t += timedelta(seconds=m["seed_every_s"])
    t = planned_t0 - timedelta(seconds=m["before_s"])
    dense_end = planned_t0 + timedelta(seconds=m["dense_until_s"])
    while t <= dense_end:
        out.append(t)
        t += timedelta(seconds=m["every_s"])
    end = planned_t0 + session.horizon
    t = dense_end + timedelta(seconds=m["sparse_every_s"])
    while t <= end:
        out.append(t)
        t += timedelta(seconds=m["sparse_every_s"])
    return out


def marker_kinds(session: Session) -> list[str]:
    kinds = []
    if session.aws:
        kinds.append("aws_management")
        if session.aws.get("data_markers"):
            kinds.append("aws_data")
    if session.azure:
        kinds.append("azure")
        if session.azure.get("marker_storage_account"):
            kinds.append("azure_blob")
    return kinds


class AwsMarkerWriter:
    """Operator-side AWS markers on the dedicated marker bucket only."""

    def __init__(self, session: Session, s3_client, sts_client):
        self.bucket = session.aws["marker_bucket"]
        self.s3 = s3_client
        check_aws_account(sts_client, session.aws["account_ids"])

    def management(self, mid: str) -> None:
        # PutBucketTagging replaces the bucket's tag set: the marker bucket is dedicated (P2), so this is safe.
        self.s3.put_bucket_tagging(Bucket=self.bucket, Tagging={"TagSet": [{"Key": "cwmarker", "Value": mid}]})

    def data(self, mid: str) -> None:
        self.s3.put_object(Bucket=self.bucket, Key=f"markers/{mid}", Body=b"")


class AzureMarkerWriter:
    """Operator-side Azure markers on the dedicated marker resource group only.

    'deployment' (default) creates an empty group deployment named after the marker, so the id is in the
    record's resource id. 'tag' is a tag write: on 25 Dec 2026 none of its Activity Log records carried the
    tag value (docs/data/azure-baseline.json), so by itself it cannot be matched there; Azure Resource
    Graph's change records do carry it. 'both' writes the two with one id, one witness each.
    """

    def __init__(self, session: Session, run):
        z = session.azure
        self.rid, self.kind, self.run = z["marker_resource_id"], z.get("marker_kind", "deployment"), run
        self.storage_account = z.get("marker_storage_account")
        check_azure_subscription(lambda a: run(a, allow_write=False), z["subscription_ids"])

    def blob(self, mid: str) -> None:
        """Second Azure stream (task 73): a marker blob whose StorageWrite log lands in StorageBlobLogs,
        a table that inherits the workspace's default retention (infra/azure/markers.tf)."""
        acct = self.storage_account
        if not acct:
            raise CollectError("azure.marker_storage_account is not set")
        self.run(["storage", "blob", "upload", "--account-name", acct, "--container-name", "cwmarkers",
                  "--name", mid, "--data", mid, "--overwrite", "--auth-mode", "login"], allow_write=True)

    def write(self, mid: str) -> None:
        if self.kind in ("tag", "both"):
            self.run(["tag", "update", "--resource-id", self.rid, "--operation", "Merge", "--tags",
                      f"cwmarker={mid}"], allow_write=True)
        if self.kind in ("deployment", "both"):
            rg = self.rid.rstrip("/").split("/")[-1]
            empty = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
                     "contentVersion": "1.0.0.0", "resources": []}
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump(empty, f)
            try:
                self.run(["deployment", "group", "create", "--resource-group", rg, "--name", mid,
                          "--template-file", f.name], allow_write=True)
            finally:
                os.unlink(f.name)


def write_marker(mid: str, kind: str, aws: AwsMarkerWriter | None, azure: AzureMarkerWriter | None,
                 now=lambda: datetime.now(timezone.utc)) -> MarkerRecord:
    """One marker write; a failure is recorded, never retried silently (P8.4 counts failures)."""
    try:
        if kind == "aws_management":
            aws.management(mid)
        elif kind == "aws_data":
            aws.data(mid)
        elif kind == "azure":
            azure.write(mid)
        elif kind == "azure_blob":
            azure.blob(mid)
        else:
            raise CollectError(f"unknown marker kind {kind}")
        return MarkerRecord(mid, kind, now().isoformat(), True)
    except Exception as e:  # noqa: BLE001 - every failure is recorded with its message
        return MarkerRecord(mid, kind, now().isoformat(), False, f"{type(e).__name__}: {e}"[:300])


def records_to_jsonl(records) -> str:
    return "".join(json.dumps(asdict(r), sort_keys=True) + "\n" for r in records)
