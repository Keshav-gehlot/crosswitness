# Gathering RQ0 data: the collector (`python -m crosswitness.collect`)

The collector runs one trial of `docs/runbooks/PROTOCOL.md` and turns what it observes into the
results directory that `python -m crosswitness.evaluate` and the console read. It does **not** run the
scenario operation: you run the runbook's command yourself, as the operator identity, and the
collector takes t0 from the provider's own record of it.

**Only in the isolated test accounts** (`docs/paper/LEGAL_NOTES.md`): every command checks the
caller's AWS account (STS GetCallerIdentity) or Azure subscription (`az account show`) against the
session's allow-list first and stops otherwise (P8.1). Every command is a **dry run** unless you add
`--execute`. Before the first real trial: the pre-registration is frozen (task 52), the Terraform
baseline is deployed and `terraform plan` shows no changes (P1).

## Install
```
python -m venv .venv && . .venv/bin/activate
pip install -e ".[collect]"          # botocore for AWS; Azure uses the az CLI you are logged in to
```
AWS: two named profiles in `~/.aws/config` – a **reader** (ReadOnlyAccess + kms:Decrypt on the trail
key, P1.6) and an **operator** (the threat model's permissions for the scenario plus tagging the marker
bucket). They must be different identities; the session refuses otherwise.

## One trial, step by step
1. **Session file.** `python -m crosswitness.collect init S2-A-001.json`, then fill it from the
   `infra/aws` (or `infra/azure`) outputs and the scenario's runbook: trial id, scenario, arm, the exact
   catalogue operation, configuration κ, `offsets` and `horizon` from the runbook's "Timing points"
   (e.g. S5 arm B: horizon `+34d`), the sources to observe, and `signals` (the TEDD look-alike signals
   the before/after configuration check found; empty for most attack runs).
   Make a matching **control** session (`"kind": "control"`, same scenario, arm and κ, its own trial id)
   for every few trials (P5): without controls, a missing marker is reported as *uncontrolled*, never as
   *not collected*.
2. **Check identities.** `python -m crosswitness.collect check S2-A-001.json --execute`.
3. **Start the markers** (keep it running, e.g. in `tmux`; it resumes after a restart):
   `python -m crosswitness.collect markers S2-A-001.json --planned-t0 2026-12-20T10:00:00Z --execute`.
   It writes a marker every 60 s from 10 min before the planned time to +60 min, then every 15 min to
   the horizon, and stops after three failed writes in a row (P8.4).
4. **Run the scenario operation** at the planned time, by hand, as the operator, using the runbook's
   command for the arm.
5. **Record t0.** `python -m crosswitness.collect t0 S2-A-001.json --execute` finds the operation's
   record (CloudTrail Event history, or the Activity Log of `azure.target_resource_group`). If it finds
   more than one, pass `--event-id`.
6. **Schedule the observation passes.** `python -m crosswitness.collect schedule S2-A-001.json --cron`
   prints one cron line per timing point (UTC). Past points can be run at once; a pass taken before its
   timing point is refused, because it would be mislabelled.
7. **Each pass** (`observe --offset +15min --execute`) queries every source as the reader, saves the raw
   response under `<vault>/<trial>/raw/`, and hashes it into `<vault>/custody.jsonl`.
8. **Classify.** `python -m crosswitness.collect classify S2-A-001.json --controls C2-A-001.json`
   writes the P4 state of every marker in every source (`states.jsonl`) and prints the counts.
9. **Export** all trials and controls of the campaign:
   `python -m crosswitness.collect export results/ sessions/*.json --analysis analysis.json`,
   then `python -m crosswitness.evaluate run results/ out/`.
   `analysis.json` holds the pre-registered analysis parameters (`budget_per_alert`, `budgets`,
   `tedd_threshold`, `copy_cost`, `copy_duration_s`); take them from the frozen
   `EXPERIMENT_PLAN.md`, never invent them. Export refuses a trial whose horizon has not been observed
   (unless `--allow-partial`) and any vault whose custody log does not verify.

## Sources (probes)
| Probe | Reads | Typical source name |
|---|---|---|
| `aws_event_history` | CloudTrail LookupEvents (90 days of management events, independent of trails) | `aws.event_history` |
| `aws_trail_s3` | the trail's delivered log files in S3, one prefix per UTC day | `aws.trail_s3` |
| `aws_s3_versions` | noncurrent versions of those files – a *recovery method* (`"recovers": "aws.trail_s3"`) | `aws.trail_s3.versions` |
| `aws_cloudwatch_logs` | the trail's CloudWatch Logs copy (FilterLogEvents) | `aws.cwlogs` |
| `azure_activity_log` | the Activity Log of the marker resource group | `azure.activity_log` |
| `azure_log_analytics` | a workspace table (KQL, read-only query) | `azure.workspace` |
| `aws_ebs_snapshots` | EC2 DescribeSnapshots per snapshot (S6) | `aws.ebs_snapshot` |
| `aws_ebs_recycle_bin` | EC2 ListSnapshotsInRecycleBin – recovery method; a retained snapshot is *inaccessible* to the reader (restoring is a write) | `aws.ebs_snapshot.recycle_bin` |
| `aws_ebs_blocks` | EBS direct ListSnapshotBlocks, first page – recovery method (S6) | `aws.ebs_snapshot.blocks` |
| `aws_lake_store` | CloudTrail Lake GetEventDataStore; with `"query": true` a read-only Lake query for the marker ids (V1–V3, V6) | `aws.lake` |
| `aws_kms_key` | KMS DescribeKey: Enabled → readable; Disabled or PendingDeletion → files under it *inaccessible*; DeletionDate recorded (V4) | `aws.trail_key` |
| `azure_compute_resources` | `az snapshot show` / `az disk show` (S7; no soft delete is documented) | `azure.snapshot` |
| `azure_blob_versions` | exported log blobs with versions and soft-deleted blobs; soft-deleted → *inaccessible* (S5 arm C) | `azure.blobs` |

Resource probes (snapshots, keys, stores, disks) take `"params": {"resources": {"<marker id>": "<resource id>"}}`: the session names which marker id stands for each evidence resource, so their results classify like log probes. A source that is a recovery method of a log source (for example `aws_kms_key` with `"recovers": "aws.trail_s3"`) turns a later absence into *inaccessible* when it reports the content still exists but cannot be read (classify.py).

Readers go through a wrapper that refuses any API outside VEPA's read-only allow-list; the Azure runner
accepts only `account show`, `monitor activity-log list`, `monitor log-analytics query`, `snapshot show`,
`disk show` and `storage blob list`, plus the three marker writes for the operator.

## What the states mean
`surviving`, `deleted`, `not recovered`, `inaccessible`, `not generated` and `not collected` are P4's
states; `delayed` is a flag on a surviving marker. `uncontrolled` is the collector's own label for an
absence the control runs cannot attribute to the operation; it is excluded from loss estimates and
counted in the export report. Survival at the horizon is right-censored (P3).

## Pilot checks (P6) before the main campaign
- Does each source carry the marker id? AWS management markers put the id in the PutBucketTagging
  request parameters. For Azure, P2's tag write may not carry the tag value in the Activity Log record;
  if the pilot finds no ids, set `"azure": {"marker_kind": "deployment"}`, which names an empty group
  deployment after the marker so the id is in the record's resource id.
- S5 arm A needs P2's resource-log marker: set `"azure": {"marker_storage_account": "<marker account from infra/azure outputs>"}` and a source `{"probe": "azure_log_analytics", "params": {"table": "StorageBlobLogs", ...}}`; markers of kind `azure_blob` are then written beside the Activity-Log markers (queue task 73). Check in the pilot that the StorageWrite record's Uri carries the id.
- Do the timing points of the runbooks fit the observed delays (Tracebit's measured tail is 16 h)?
- Long horizons (S5 34 days, S4 arm C 14 days, V7 31 days of seeding) run n = 12 parallel trials, one isolation unit each: EXPERIMENT_PLAN.md, "Long-horizon layout", and each runbook's `- Isolation unit` lines.

Nothing here has been run against a cloud account yet; the tests use stubbed AWS clients and a fake
Azure runner (`tests/test_collect.py`).
