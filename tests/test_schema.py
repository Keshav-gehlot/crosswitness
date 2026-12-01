from datetime import datetime, timezone

import pytest

from crosswitness.schema import CloudEvent, SchemaError, operation_key

T = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_valid_aws_and_azure_events():
    CloudEvent("aws", "cloudtrail.amazonaws.com:StopLogging", T, "arn:aws:iam::111:user/a", "arn:aws:cloudtrail:::trail/t", "success")
    CloudEvent("azure", "Microsoft.Insights/diagnosticSettings/delete", T, "oid", "/subscriptions/x", "success")


@pytest.mark.parametrize("kwargs, msg", [
    (dict(provider="gcp"), "provider"),
    (dict(operation=""), "operation"),
    (dict(operation="StopLogging"), "eventSource"),
    (dict(timestamp=datetime(2026, 12, 1)), "timezone-aware"),
    (dict(outcome="ok"), "outcome"),
    (dict(attributes=[]), "attributes"),
])
def test_invalid_events_rejected(kwargs, msg):
    base = dict(provider="aws", operation="cloudtrail.amazonaws.com:StopLogging", timestamp=T, actor="", resource="")
    base.update(kwargs)
    with pytest.raises(SchemaError, match=msg):
        CloudEvent(**base)


def test_azure_operation_needs_resource_provider_form():
    with pytest.raises(SchemaError):
        CloudEvent("azure", "deleteDiagnostics", T, "", "")


def test_operation_key_is_case_insensitive():
    assert operation_key("azure", "Microsoft.Compute/Snapshots/DELETE") == operation_key("azure", "microsoft.compute/snapshots/delete")
