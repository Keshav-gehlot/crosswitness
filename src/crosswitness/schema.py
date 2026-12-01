"""Normalised control-plane event schema shared by AWS CloudTrail and Azure Activity Log.

Every detector (TEDD), scheduler (VEPA) and metric (ECAL) consumes ``CloudEvent``
objects, never raw provider records, so the two clouds are handled uniformly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

PROVIDERS = ("aws", "azure")
OUTCOMES = ("success", "failure", "unknown")


class SchemaError(ValueError):
    """Raised when an event does not satisfy the normalised schema."""


@dataclass(frozen=True)
class CloudEvent:
    provider: str          # "aws" | "azure"
    operation: str         # AWS "<eventSource>:<eventName>", Azure operationName
    timestamp: datetime    # timezone-aware event time from the provider record
    actor: str             # principal ARN / Entra object id; "" if absent
    resource: str          # target ARN / Azure resource id; "" if absent
    outcome: str = "unknown"
    account: str = ""      # AWS account id / Azure subscription id
    region: str = ""
    raw_ref: str = ""      # pointer to the preserved raw record (hash or path), never the record itself
    attributes: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate(self)


def validate(ev: CloudEvent) -> None:
    if ev.provider not in PROVIDERS:
        raise SchemaError(f"provider must be one of {PROVIDERS}, got {ev.provider!r}")
    if not isinstance(ev.operation, str) or not ev.operation.strip():
        raise SchemaError("operation must be a non-empty string")
    if ev.provider == "aws" and ":" not in ev.operation:
        raise SchemaError("AWS operation must be '<eventSource>:<eventName>'")
    if ev.provider == "azure" and "/" not in ev.operation:
        raise SchemaError("Azure operation must be a resource-provider operation name")
    if not isinstance(ev.timestamp, datetime) or ev.timestamp.tzinfo is None:
        raise SchemaError("timestamp must be a timezone-aware datetime")
    if ev.outcome not in OUTCOMES:
        raise SchemaError(f"outcome must be one of {OUTCOMES}")
    if not isinstance(ev.attributes, dict):
        raise SchemaError("attributes must be a dict")


def operation_key(provider: str, operation: str) -> str:
    """Case-insensitive lookup key (Azure operation names are case-insensitive)."""
    return f"{provider}|{operation.lower()}"
