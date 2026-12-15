"""Cross-check every AWS operation in the catalogue against botocore's published service models.

CloudTrail records management events under the API operation name, so a typo here would make
a detector silently miss the event. Azure names are not covered (no offline source); see AUTOPILOT.md.
"""

import pytest

from crosswitness.catalogue import load, provider_of

botocore_session = pytest.importorskip("botocore.session")

SERVICE = {"cloudtrail": "cloudtrail", "logs": "logs", "s3": "s3", "ec2": "ec2", "kms": "kms",
           "backup": "backup", "config": "config", "rbin": "rbin"}


def test_aws_operations_exist_in_botocore():
    session = botocore_session.get_session()
    models: dict = {}
    missing = []
    for sc in load().values():
        for op in sc.operations:
            if provider_of(op) != "aws":
                continue
            source, name = op.split(":", 1)
            svc = SERVICE[source.split(".")[0]]
            if svc not in models:
                models[svc] = set(session.get_service_model(svc).operation_names)
            if name not in models[svc]:
                missing.append(op)
    assert not missing, f"not found in botocore models: {missing}"
