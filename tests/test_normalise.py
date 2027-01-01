"""Normalisers: every catalogue operation, both Azure record shapes, raw_ref integrity."""
import copy

import pytest

from crosswitness import catalogue
from crosswitness.normalise import from_azure_activity, from_cloudtrail, raw_ref
from crosswitness.schema import SchemaError, operation_key

SUB = "00000000-0000-0000-0000-000000000001"


def cloudtrail_fixture(op: str, error: str | None = None) -> dict:
    source, name = op.split(":", 1)
    rec = {
        "eventVersion": "1.09", "eventTime": "2026-12-01T10:00:00Z",
        "eventSource": source, "eventName": name, "awsRegion": "ap-south-1",
        "userIdentity": {"type": "IAMUser", "principalId": "AIDAEXAMPLE",
                         "arn": "arn:aws:iam::111122223333:user/lab-operator", "accountId": "111122223333"},
        "eventID": "11111111-2222-3333-4444-555555555555", "readOnly": False,
        "recipientAccountId": "111122223333",
        "resources": [{"ARN": "arn:aws:cloudtrail:ap-south-1:111122223333:trail/lab", "accountId": "111122223333"}],
    }
    if error:
        rec["errorCode"] = error
    return rec


def azure_rest_fixture(op: str, status: str = "Succeeded") -> dict:
    rid = f"/subscriptions/{SUB}/resourceGroups/lab-rg/providers/" + "/".join(op.split("/")[:2]) + "/lab"
    return {"operationName": {"value": op, "localizedValue": op}, "status": {"value": status},
            "eventTimestamp": "2026-12-01T10:00:00.1234567Z", "caller": "lab-operator@example.test",
            "resourceId": rid, "subscriptionId": SUB, "correlationId": "c-1", "eventDataId": "e-1"}


def azure_export_fixture(op: str, result: str = "Succeeded") -> dict:
    rid = f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/LAB-RG/PROVIDERS/" + "/".join(op.split("/")[:2]).upper() + "/LAB"
    return {"operationName": op.upper(), "resultType": result, "time": "2026-12-01T10:00:00.0000000Z",
            "resourceId": rid, "identity": {"claims": {
                "http://schemas.microsoft.com/identity/claims/objectidentifier": "oid-123"}}}


CAT = catalogue.load()
AWS_OPS = sorted({o for s in CAT.values() if s.provider == "aws" for o in s.operations})
AZ_OPS = sorted({o for s in CAT.values() if s.provider == "azure" for o in s.operations})


def test_catalogue_has_operations_for_both_clouds():
    assert AWS_OPS and AZ_OPS


@pytest.mark.parametrize("op", AWS_OPS)
def test_every_aws_catalogue_operation_normalises_and_matches(op):
    ev = from_cloudtrail(cloudtrail_fixture(op))
    assert ev.provider == "aws" and ev.operation == op and ev.outcome == "success"
    assert ev.actor.endswith(":user/lab-operator") and ev.account == "111122223333" and ev.region == "ap-south-1"
    assert ev.resource.startswith("arn:aws:")
    assert catalogue.scenarios_for("aws", ev.operation, CAT)


@pytest.mark.parametrize("op", AZ_OPS)
@pytest.mark.parametrize("shape", [azure_rest_fixture, azure_export_fixture])
def test_every_azure_catalogue_operation_normalises_in_both_shapes(op, shape):
    ev = from_azure_activity(shape(op))
    assert ev.provider == "azure" and operation_key("azure", ev.operation) == operation_key("azure", op)
    assert ev.outcome == "success" and ev.account.lower() == SUB
    assert ev.actor in ("lab-operator@example.test", "oid-123")
    assert catalogue.scenarios_for("azure", ev.operation, CAT)


def test_cloudtrail_error_is_failure():
    ev = from_cloudtrail(cloudtrail_fixture(AWS_OPS[0], error="AccessDenied"))
    assert ev.outcome == "failure" and ev.attributes["errorCode"] == "AccessDenied"


@pytest.mark.parametrize("status,outcome", [("Succeeded", "success"), ("Failed", "failure"),
                                            ("Started", "unknown"), ("Accepted", "unknown")])
def test_azure_status_mapping(status, outcome):
    assert from_azure_activity(azure_rest_fixture(AZ_OPS[0], status)).outcome == outcome
    assert from_azure_activity(azure_export_fixture(AZ_OPS[0], status)).outcome == outcome


def test_raw_ref_is_order_independent_and_detects_any_change():
    rec = cloudtrail_fixture(AWS_OPS[0])
    reordered = dict(reversed(list(rec.items())))
    assert raw_ref(rec) == raw_ref(reordered) == from_cloudtrail(rec).raw_ref
    changed = copy.deepcopy(rec)
    changed["userIdentity"]["arn"] += "x"
    assert raw_ref(changed) != raw_ref(rec)
    assert from_cloudtrail(rec).raw_ref.startswith("sha256:") and len(raw_ref(rec)) == 7 + 64


def test_event_does_not_carry_raw_payload():
    rec = cloudtrail_fixture(AWS_OPS[0])
    rec["requestParameters"] = {"secretish": "do-not-copy"}
    assert "do-not-copy" not in repr(from_cloudtrail(rec))


def test_rule_flags_and_context_fields():
    rec = cloudtrail_fixture("cloudtrail.amazonaws.com:PutEventSelectors")
    rec.update(userAgent="APN/1.0 HashiCorp/1.0 Terraform/1.9.0", sourceIPAddress="203.0.113.5",
               requestParameters={"trailName": "t", "eventSelectors": [{"includeManagementEvents": False}]})
    rec.setdefault("userIdentity", {})["type"] = "AssumedRole"
    a = from_cloudtrail(rec).attributes
    assert a["excludesManagementEvents"] is True and "Terraform" in a["userAgent"]
    assert a["sourceIPAddress"] == "203.0.113.5" and a["userIdentityType"] == "AssumedRole"
    assert "requestParameters" not in a and "trailName" not in repr(a)
    rec["requestParameters"] = {"lifecycleConfiguration": {"rules": [{"expiration": {"days": 1}}]}}
    assert from_cloudtrail(rec).attributes["lifecycleHasExpiration"] is True


@pytest.mark.parametrize("bad", [
    {"eventName": "X", "eventTime": "2026-12-01T10:00:00Z"},
    {"eventSource": "s3.amazonaws.com", "eventName": "X"},
    {"eventSource": "s3.amazonaws.com", "eventName": "X", "eventTime": "2026-12-01T10:00:00"},
    {"eventSource": "s3.amazonaws.com", "eventName": "X", "eventTime": "yesterday"},
])
def test_bad_cloudtrail_records_rejected(bad):
    with pytest.raises(SchemaError):
        from_cloudtrail(bad)


def test_bad_azure_records_rejected():
    with pytest.raises(SchemaError):
        from_azure_activity({"time": "2026-12-01T10:00:00Z"})
    with pytest.raises(SchemaError):
        from_azure_activity({"operationName": {"value": "Microsoft.Compute/disks/delete"}})


def test_azure_seven_digit_fraction_parses():
    rec = azure_rest_fixture("Microsoft.Compute/disks/delete")
    rec["eventTimestamp"] = "2026-12-01T10:00:00.1234567Z"
    assert from_azure_activity(rec).timestamp.microsecond == 123456


@pytest.mark.parametrize("word,status,outcome", [("Start", "Started", "unknown"), ("Accept", "Accepted", "unknown"),
                                                 ("Success", "Succeeded", "success"), ("Failure", "Failed", "failure")])
def test_azure_export_status_words_match_the_rest_api(word, status, outcome):
    """Real exports say Success and Start where the REST API says Succeeded and Started (own data, 25 Dec 2026).
    Before this, every record of an exported copy had an unknown outcome and no Azure rule could fire on it."""
    from crosswitness.baseline_engine import _azure_accepted
    rec = azure_export_fixture("Microsoft.Insights/diagnosticSettings/delete", word)
    rec["resourceId"] = rec["resourceId"].upper()
    ev = from_azure_activity(rec)
    assert ev.outcome == outcome and ev.attributes["status"] == status
    assert ev.account == ev.account.lower() != ""
    assert _azure_accepted(ev) == (word in ("Accept", "Success"))
