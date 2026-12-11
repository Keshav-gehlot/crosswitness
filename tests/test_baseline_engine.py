from datetime import datetime, timedelta, timezone

import pytest

from crosswitness.baseline_engine import APPROXIMATIONS, BaselineEngine
from crosswitness.schema import CloudEvent

T = datetime(2026, 12, 11, 6, 30, tzinfo=timezone.utc)
ENG = BaselineEngine()


def aws(name, src="cloudtrail", outcome="success", t=T, **attrs):
    return CloudEvent(provider="aws", operation=f"{src}.amazonaws.com:{name}", timestamp=t, actor="arn:x",
                      resource="arn:r", outcome=outcome, attributes=attrs)


def az(op, status="Succeeded", t=T, resource="/subscriptions/s/resourceGroups/rg1/providers/Microsoft.Compute/snapshots/a",
       actor="user@example.org", **attrs):
    return CloudEvent(provider="azure", operation=op, timestamp=t, actor=actor, resource=resource,
                      outcome="success" if status == "Succeeded" else "unknown",
                      attributes={"status": status, "resourceGroup": "rg1", "initiatedByUser": True, **attrs})


def fired(events):
    return {a.rule for a in ENG.run(events)}


def test_every_pinned_rule_is_implemented_and_approximations_named():
    assert set(ENG.keys) == set(ENG.rules) | {"ANY", "ANY-SUCCESS"}
    assert set(APPROXIMATIONS) <= set(ENG.rules)


def test_stoplogging():
    assert fired([aws("StopLogging")]) == {"ELA-01", "SIG-01", "SEN-01", "GD-01", "ANY", "ANY-SUCCESS"}
    # failed call: only Sigma (no outcome filter) and ANY
    assert fired([aws("StopLogging", outcome="failure", errorCode="AccessDenied")]) == {"SIG-01", "ANY"}


def test_iac_exclusions():
    tf = "APN/1.0 HashiCorp/1.0 Terraform/1.9.0"
    assert "ELA-03" in fired([aws("UpdateTrail")])
    assert "ELA-03" not in fired([aws("UpdateTrail", userAgent=tf)])
    assert "ELA-06" not in fired([aws("DisableKey", "kms", userAgent=tf)])
    assert "ELA-06" in fired([aws("ScheduleKeyDeletion", "kms", userAgent="aws-cli/2")])
    assert "ELA-07" not in fired([aws("PutKeyPolicy", "kms", userIdentityType="AWSService")])


def test_put_event_selectors_needs_management_exclusion():
    assert "ELA-04" not in fired([aws("PutEventSelectors")])
    assert "ELA-04" in fired([aws("PutEventSelectors", excludesManagementEvents=True)])


def test_delete_log_group_needs_source_ip():
    assert "ELA-05" not in fired([aws("DeleteLogGroup", "logs")])
    assert "ELA-05" in fired([aws("DeleteLogGroup", "logs", sourceIPAddress="203.0.113.5")])
    assert "ELA-05" not in fired([aws("DeleteLogGroup", "logs", sourceIPAddress="x", userAgent="AWS Internal")])


def test_guardduty_delete_bucket_only_for_trail_bucket():
    assert "GD-01" not in fired([aws("DeleteBucket", "s3")])
    assert "GD-01" in fired([aws("DeleteBucket", "s3", isTrailLogBucket=True)])


def test_schedules_delay_alerts():
    al = {a.rule: a.time for a in ENG.run([aws("StopLogging")])}
    assert al["SEN-01"] == datetime(2026, 12, 12, tzinfo=timezone.utc)
    assert al["ELA-01"] == T
    diag = az("Microsoft.Insights/diagnosticSettings/delete",
              resource="/subscriptions/s/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1"
                       "/providers/Microsoft.Insights/diagnosticSettings/ds")
    al = {a.rule: a.time for a in ENG.run([diag])}
    assert al["SEN-02"] == datetime(2026, 12, 11, 7, 0, tzinfo=timezone.utc)


def test_sentinel_suppressed_when_resource_deleted():
    vm = "/subscriptions/s/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1"
    diag = az("Microsoft.Insights/diagnosticSettings/delete", resource=vm + "/providers/Microsoft.Insights/diagnosticSettings/ds")
    gone = az("Microsoft.Compute/virtualMachines/delete", resource=vm, t=T + timedelta(minutes=5))
    assert "SEN-02" not in fired([diag, gone])


def test_new_terms_fire_once_per_week():
    d = "Microsoft.Insights/diagnosticSettings/delete"
    al = ENG.run([az(d), az(d, t=T + timedelta(days=1)), az(d, t=T + timedelta(days=9))])
    assert sum(a.rule == "ELZ-01" for a in al) == 2


def test_snapshot_threshold_and_new_terms():
    sd = "Microsoft.Compute/snapshots/delete"
    evs = [az(sd, status="Accepted", t=T + timedelta(minutes=i),
              resource=f"/subscriptions/s/resourceGroups/rg1/providers/Microsoft.Compute/snapshots/s{i}") for i in range(3)]
    al = ENG.run(evs)
    assert sum(a.rule == "ELZ-03" for a in al) == 1          # third distinct snapshot
    assert sum(a.rule == "ELZ-02" for a in al) == 1          # new (user, rg) once
    assert "ELZ-02" not in fired([az(sd, status="Accepted", initiatedByUser=False)])


def test_non_catalogue_operation_ignored():
    assert fired([aws("RunInstances", "ec2")]) == set()
