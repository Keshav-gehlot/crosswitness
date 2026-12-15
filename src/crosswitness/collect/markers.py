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
    kind: str            # "aws_management" | "aws_data" | "azure" | "azure_blob"
    written_at: str      # ISO UTC time the write call returned
    ok: bool
    detail: str = ""


def marker_id(trial: str, n: int) -> str:
    return f"cw-{trial}-{n}"


def marker_times(session: Session, planned_t0: datetime) -> list[datetime]:
    """Planned write times relative to the planned operation time (P2)."""
    m = session.markers
    out, t = [], planned_t0 - timedelta(seconds=m["before_s"])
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

    'tag' is P2's tag write. Whether the Activity Log record carries the tag value is checked in the
    timing pilot; if it does not, 'deployment' creates an empty group deployment named after the marker,
    so the id is in the record's resource id.
    """

    def __init__(self, session: Session, run):
        z = session.azure
        self.rid, self.kind, self.run = z["marker_resource_id"], z.get("marker_kind", "tag"), run
        self.marker_account = z.get("marker_storage_account")
        self.marker_container = z.get("marker_container", "markers")
        check_azure_subscription(lambda a: run(a, allow_write=False), z["subscription_ids"])

    def blob(self, mid: str) -> None:
        """P2's resource-log marker (S5 arm A): a blob write to the dedicated marker account, whose StorageWrite
        record reaches StorageBlobLogs, a table that inherits the workspace default retention (task 73)."""
        account = self.marker_account
        if not account:
            raise CollectError("azure.marker_storage_account is not set in the session")
        self.run(["storage", "blob", "upload", "--auth-mode", "login", "--account-name", account, "--container-name",
                  self.marker_container, "--name", mid, "--data", mid, "--overwrite", "false"], allow_write=True)

    def write(self, mid: str) -> None:
        if self.kind == "tag":
            self.run(["tag", "update", "--resource-id", self.rid, "--operation", "Merge", "--tags",
                      f"cwmarker={mid}"], allow_write=True)
        else:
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
