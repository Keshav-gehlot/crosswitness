"""SYNTHETIC inputs for testing the pipeline before any measurement exists.

Everything this module produces is invented: loss probabilities, recovery windows, copy costs and the
scenario runs. It exists so the graph, TEDD, VEPA, ECAL, the baselines and the evaluation harness can
be exercised end to end. Every object it returns is marked synthetic (graph provenance "synthetic",
run ``synthetic=True``), and the evaluation harness stamps "SYNTHETIC – not a measured result" on every
output made from it. Never cite a number from here as a result.

The evidence sources per operation follow the catalogue's evidence-at-risk hypotheses, simplified to
one source each; the witness pairs are the ones the paper names (an organisation trail for a member
trail, S3 server-access logs for data events, the Activity Log for Azure resource logs).
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .catalogue import Scenario, load
from .graph import EvidenceGraph, Trial, WitnessArc, from_trials
from .schema import CloudEvent

SYNTHETIC_STAMP = "SYNTHETIC – not a measured result"
CONFIG = "default"


def _generated_at(value: datetime | None = None) -> datetime:
    value = value or datetime.now(timezone.utc)
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

# operation suffix -> (evidence source, typical p_loss, typical window in seconds)
_SOURCE = {
    "PutEventSelectors": ("aws:cloudtrail:trail", 0.95, 0),
    "StopLogging": ("aws:cloudtrail:trail", 0.97, 0),
    "DeleteTrail": ("aws:cloudtrail:trail", 0.97, 0),
    "UpdateTrail": ("aws:cloudtrail:trail", 0.6, 0),
    "diagnosticSettings/delete": ("azure:log-analytics:resource-logs", 0.95, 0),
    "PutRetentionPolicy": ("aws:cloudwatch-logs:log-group", 0.7, 6 * 3600),
    "DeleteLogGroup": ("aws:cloudwatch-logs:log-group", 0.99, 0),
    "PutBucketLifecycle": ("aws:s3:trail-bucket", 0.6, 24 * 3600),
    "PutBucketLifecycleConfiguration": ("aws:s3:trail-bucket", 0.6, 24 * 3600),
    "workspaces/write": ("azure:log-analytics:workspace", 0.6, 12 * 3600),
    "tables/write": ("azure:log-analytics:workspace", 0.6, 12 * 3600),
    "managementPolicies/write": ("azure:storage:log-blobs", 0.6, 24 * 3600),
    "DeleteSnapshot": ("aws:ebs:snapshot", 0.9, 0),
    "snapshots/delete": ("azure:compute:snapshot", 0.9, 0),
    "disks/delete": ("azure:compute:disk", 0.9, 0),
    "TerminateInstances": ("aws:ec2:volatile", 0.99, 0),
    "StopInstances": ("aws:ec2:volatile", 0.95, 0),
    "deallocate/action": ("azure:vm:volatile", 0.95, 0),
    "virtualMachines/delete": ("azure:vm:volatile", 0.99, 0),
    "StopEventDataStoreIngestion": ("aws:cloudtrail-lake:event-data-store", 0.9, 0),
    "DisableFederation": ("aws:cloudtrail-lake:federation", 0.5, 0),
    "UpdateEventDataStore": ("aws:cloudtrail-lake:event-data-store", 0.6, 0),
    "DeleteEventDataStore": ("aws:cloudtrail-lake:event-data-store", 0.95, 7 * 86400),
    "PutKeyPolicy": ("aws:s3:trail-bucket", 0.7, 0),
    "DisableKey": ("aws:s3:trail-bucket", 0.9, 0),
    "ScheduleKeyDeletion": ("aws:s3:trail-bucket", 0.95, 7 * 86400),
    "DeleteObject": ("aws:s3:trail-bucket", 0.9, 0),
    "DeleteObjects": ("aws:s3:trail-bucket", 0.9, 0),
    "DeleteBucket": ("aws:s3:trail-bucket", 0.95, 0),
    "PutObject": ("aws:s3:trail-bucket", 0.7, 0),
    "DeleteResourcePolicy": ("aws:cloudtrail-lake:channel", 0.6, 0),
    "PutAccountPolicy": ("aws:cloudwatch-logs:log-group", 0.7, 24 * 3600),
    "DeleteAccountPolicy": ("aws:cloudwatch-logs:log-group", 0.5, 24 * 3600),
    "PutResourcePolicy": ("aws:cloudtrail-lake:channel", 0.5, 0),
    "UpdateRecoveryPointLifecycle": ("aws:backup:recovery-point", 0.7, 4 * 3600),
    "workspaces/purge/action": ("azure:log-analytics:workspace", 0.7, 6 * 3600),
    "PutRetentionConfiguration": ("aws:config:history", 0.6, 12 * 3600),
    "UnlockRule": ("aws:ebs:snapshot", 0.7, 7 * 24 * 3600),
    "DeleteRule": ("aws:ebs:snapshot", 0.5, 7 * 24 * 3600),
    "UpdateRule": ("aws:ebs:snapshot", 0.5, 7 * 24 * 3600),
}
_WITNESS = [("aws:cloudtrail:trail", "aws:cloudtrail:org-trail"),
            ("aws:s3:trail-bucket", "aws:cloudtrail:org-trail"),
            ("aws:cloudwatch-logs:log-group", "aws:s3:trail-bucket"),
            ("azure:log-analytics:resource-logs", "azure:activity-log"),
            ("azure:log-analytics:workspace", "azure:activity-log")]


def source_for(operation: str) -> tuple[str, float, int]:
    for suffix, v in _SOURCE.items():
        if operation.endswith(suffix):
            return v
    raise KeyError(f"no synthetic source for {operation}")


def synthetic_graph(trials_per_cell: int = 43, seed: int = 1, catalogue: dict[str, Scenario] | None = None,
                    generated_at: datetime | None = None) -> EvidenceGraph:
    cat = catalogue or load()
    date = _generated_at(generated_at).date().isoformat()
    rng = random.Random(seed)
    ops = sorted({o for s in cat.values() if s.kind == "attack" for o in s.operations})
    trials = []
    for op in ops:
        src, p, w = source_for(op)
        for _ in range(trials_per_cell):
            lost = rng.random() < p
            win = max(0.0, rng.gauss(w, w * 0.2)) if (lost and w) else (0.0 if lost else None)
            trials.append(Trial(op, CONFIG, src, lost, win, date))
    return from_trials(trials, provenance="synthetic",
                       witness_arcs=[WitnessArc(a, b, date) for a, b in _WITNESS],
                       note=f"{SYNTHETIC_STAMP}: invented trials (seed {seed}) for testing only.")


@dataclass(frozen=True)
class Run:
    """One SYNTHETIC scenario run: the event, its context, the label and the ground-truth markers."""
    scenario: str
    label: str                     # "attack" | "benign"
    event: CloudEvent
    config: str
    signals: tuple[str, ...]
    markers: dict                  # source -> tuple of marker ids that the event puts at risk
    user_agent: str
    synthetic: bool = True


_SIGNALS_FOR_BENIGN = {
    "B1": ["selector_superset", "iac_role_with_change_record"], "B2": ["matching_replacement_sink"],
    "B3": ["retention_not_reduced"], "B4": ["backup_service_newer_snapshot"],
    "B5": ["autoscaling_matching_policy"], "B6": ["matching_replacement_sink", "iac_role_with_change_record"],
    "B7": ["matching_replacement_sink", "iac_role_with_change_record"],
    "B8": ["selector_superset", "retention_not_reduced"], "B9": ["key_change_keeps_access"],
    "B10": ["matching_replacement_sink", "iac_role_with_change_record"],
    "B11": ["policy_not_on_channel", "iac_role_with_change_record"],
    "B12": ["retention_not_reduced", "iac_role_with_change_record"],
    "B16": ["retention_not_reduced", "iac_role_with_change_record"],
    "B17": ["matching_replacement_sink", "iac_role_with_change_record"],
    "B18": ["retention_not_reduced", "iac_role_with_change_record"],
    "B19": ["retention_not_reduced", "iac_role_with_change_record"],
    # held-out benign runs (task 72): signals appear only by chance, as they would in practice
    "B13": [], "B14": [], "B15": ["retention_not_reduced"],
}


def _provider(op: str) -> str:
    return "aws" if ".amazonaws.com:" in op else "azure"


def synthetic_runs(runs_per_scenario: int = 10, markers_per_source: int = 5, seed: int = 2,
                   catalogue: dict[str, Scenario] | None = None,
                   generated_at: datetime | None = None) -> list[Run]:
    """Runs for every attack and benign scenario. Benign runs show their look-alike's signals most of
    the time; attack runs occasionally show the weak IaC signal (an attacker using the pipeline role)
    and sometimes come from an IaC user agent, as the baselines' exclusions assume they never do."""
    cat = catalogue or load()
    rng = random.Random(seed)
    t = _generated_at(generated_at)
    out = []
    for sid, sc in sorted(cat.items()):
        for i in range(runs_per_scenario):
            op = rng.choice(sorted(sc.operations))
            src = source_for(op)[0]
            t += timedelta(minutes=7)
            iac = rng.random() < (0.7 if sc.kind == "benign" else 0.2)
            ua = "APN/1.0 HashiCorp/1.0 Terraform/1.9.0" if iac else "aws-cli/2.17.0"
            if sc.kind == "benign":
                sig = [s for s in _SIGNALS_FOR_BENIGN[sid] if rng.random() < 0.85]
            else:
                sig = ["iac_role_with_change_record"] if (iac and rng.random() < 0.5) else []
            ev = CloudEvent(provider=_provider(op), operation=op, timestamp=t,
                            actor=f"synthetic-actor-{sid}", resource=f"synthetic-resource-{sid}-{i}",
                            outcome="success", attributes={"userAgent": ua, "synthetic": True})
            markers = {src: tuple(f"{sid}-{i}-{src}-m{k}" for k in range(markers_per_source))}
            out.append(Run(sid, sc.kind, ev, CONFIG, tuple(sig), markers, ua))
    return out
