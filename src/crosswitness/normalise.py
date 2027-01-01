"""Raw provider records -> CloudEvent.

Two inputs: an AWS CloudTrail record (one element of a log file's
``Records`` array, or a CloudTrail Lake / EventBridge ``detail`` object) and an
Azure Activity Log event, either as the REST API returns it
(``operationName`` and ``status`` are ``{"value", "localizedValue"}`` objects,
time in ``eventTimestamp``) or as diagnostic-setting export writes it
(``operationName`` a string, time in ``time``, result in ``resultType``).

The raw record is never copied into the event: ``raw_ref`` is
``"sha256:" + hex digest`` of the record's canonical JSON (keys sorted, no
whitespace, UTF-8), so the preserved original can be matched later without
the event carrying its content.

Azure's two shapes were checked on 25 Dec 2026 against 246 REST and 638 exported
records of our own subscription (logging intact). CloudTrail's shape was checked
against public records (docs/data/public-control-plane-logs.md). The fixtures in
the tests are synthetic.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from datetime import datetime

from crosswitness.schema import CloudEvent, SchemaError

_AZURE_OUTCOME = {"succeeded": "success", "failed": "failure"}
# The exported copies use short status words where the REST API says Started, Succeeded, ... (seen in our own
# storage-account and workspace exports, 25 Dec 2026; "Failure" is documented but not yet seen in our data).
_AZURE_STATUS = {"start": "Started", "success": "Succeeded", "accept": "Accepted", "failure": "Failed"}


def canonical_json(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def raw_ref(record: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(record)).hexdigest()


def _time(value) -> datetime:
    if not isinstance(value, str) or not value:
        raise SchemaError("record has no event time")
    try:
        # Azure writes 7 fractional digits; fromisoformat before 3.11 takes at most 6.
        v = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
        ts = datetime.fromisoformat(v)
    except ValueError as e:
        raise SchemaError(f"unparseable event time {value!r}") from e
    if ts.tzinfo is None:
        raise SchemaError(f"event time {value!r} has no timezone")
    return ts


def _request_flags(params) -> dict:
    """Booleans that pinned baseline rules test, derived from requestParameters without copying them."""
    if not isinstance(params, dict):
        return {}
    text = json.dumps(params, sort_keys=True).replace(" ", "").lower()
    flags = {}
    if '"includemanagementevents":false' in text:
        flags["excludesManagementEvents"] = True       # Elastic ELA-04's test
    if "expiration" in text:
        flags["lifecycleHasExpiration"] = True         # Elastic ELA-08's test
    return flags


def from_cloudtrail(rec: dict) -> CloudEvent:
    source, name = rec.get("eventSource"), rec.get("eventName")
    if not source or not name:
        raise SchemaError("CloudTrail record needs eventSource and eventName")
    ident = rec.get("userIdentity") or {}
    resources = rec.get("resources") or []
    error = rec.get("errorCode")
    return CloudEvent(
        provider="aws",
        operation=f"{source}:{name}",
        timestamp=_time(rec.get("eventTime")),
        actor=ident.get("arn") or ident.get("principalId") or "",
        resource=(resources[0].get("ARN") or "") if resources else "",
        outcome="failure" if error else "success",
        account=rec.get("recipientAccountId") or ident.get("accountId") or "",
        region=rec.get("awsRegion") or "",
        raw_ref=raw_ref(rec),
        attributes={
            **{k: rec[k] for k in ("eventID", "errorCode", "readOnly", "userAgent", "sourceIPAddress") if k in rec},
            **({"userIdentityType": ident["type"]} if ident.get("type") else {}),
            # Derived flags that pinned detection rules test; the request parameters themselves are not copied.
            **_request_flags(rec.get("requestParameters")),
        },
    )


def azure_operations(records: list[dict]) -> list[list[dict]]:
    """Activity Log records grouped into operations, each oldest first, in order of their first record.

    One call leaves several records (Started, Accepted, Succeeded or Failed). They share ``correlationId``,
    not ``operationId``: in our own subscription the final record of all 17 asynchronous Compute operations
    read on 26 Dec 2026 had another ``operationId`` than the first two. The resource and the operation name are
    part of the key, because one deployment's correlation id covers many operations."""
    groups: dict[tuple, list[dict]] = {}
    for r in records:
        k = (str(r.get("correlationId") or r.get("operationId") or r.get("eventDataId") or id(r)).lower(),
             str(_value(r.get("operationName")) or "").lower(), str(r.get("resourceId") or "").lower())
        groups.setdefault(k, []).append(r)
    when = lambda r: _time(r.get("eventTimestamp") or r.get("time"))
    return sorted((sorted(g, key=when) for g in groups.values()), key=lambda g: when(g[0]))


def from_azure_operation(records: list[dict]) -> CloudEvent:
    """One CloudEvent for all Activity Log records of one operation: the first record's time (t0, PROTOCOL P5),
    the final outcome, and every status seen (``attributes["statuses"]``), because the pinned Azure rules test
    different ones. Keeping only the first record would leave the outcome unknown, and no rule could fire."""
    if not records:
        raise SchemaError("an operation needs at least one record")
    evs = sorted((from_azure_activity(r) for r in records), key=lambda e: e.timestamp)
    seen = list(dict.fromkeys(str(e.attributes["status"]) for e in evs if e.attributes.get("status")))
    outcomes = {e.outcome for e in evs}
    outcome = "failure" if "failure" in outcomes else "success" if "success" in outcomes else "unknown"
    return replace(evs[0], outcome=outcome,
                   attributes={**evs[-1].attributes, **evs[0].attributes, "status": seen[-1] if seen else "", "statuses": seen})


def _value(v):
    return v.get("value") if isinstance(v, dict) else v


def _subscription(resource_id: str) -> str:
    parts = resource_id.split("/")
    for i, p in enumerate(parts[:-1]):
        if p.lower() == "subscriptions":
            return parts[i + 1]
    return ""


def _resource_group(resource_id: str) -> str:
    parts = resource_id.split("/")
    for i, p in enumerate(parts[:-1]):
        if p.lower() == "resourcegroups":
            return parts[i + 1]
    return ""


def from_azure_activity(rec: dict) -> CloudEvent:
    op = _value(rec.get("operationName"))
    if not op:
        raise SchemaError("Azure Activity Log event needs operationName")
    status = _value(rec.get("status")) or rec.get("resultType") or ""
    status = _AZURE_STATUS.get(str(status).lower(), status)
    resource = rec.get("resourceId") or ""
    caller = rec.get("caller") or (rec.get("identity") or {}).get("claims", {}).get(
        "http://schemas.microsoft.com/identity/claims/objectidentifier", "")
    return CloudEvent(
        provider="azure",
        operation=op,
        timestamp=_time(rec.get("eventTimestamp") or rec.get("time")),
        actor=caller or "",
        resource=resource,
        # Started/Accepted are intermediate states, not results.
        outcome=_AZURE_OUTCOME.get(str(status).lower(), "unknown"),
        account=(rec.get("subscriptionId") or _subscription(resource)).lower(),   # exports write ids in upper case
        region=rec.get("location") or "",
        raw_ref=raw_ref(rec),
        attributes={"status": status, **{k: rec[k] for k in ("correlationId", "eventDataId") if k in rec},
                    **({"resourceGroup": _resource_group(resource)} if _resource_group(resource) else {}),
                    **({"initiatedByUser": True} if rec.get("caller") and "@" in str(rec.get("caller")) else {})},
    )
