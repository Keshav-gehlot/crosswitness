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
1. **Session file.** `python -m crosswitness.collect init S2-A-001.json` (keep session files in `sessions/`: they hold
   account ids, and git ignores that folder), then fill it from the
   `infra/aws` (or `infra/azure`) outputs and the scenario's runbook: trial id, scenario, arm, the exact
   catalogue operation, configuration κ, `offsets` and `horizon` from the runbook's "Timing points"
   (e.g. S5 arm B: horizon `+34d`), the sources to observe, and `signals` (the TEDD look-alike signals
   the before/after configuration check found; empty for most attack runs).
   For Azure, `target_resource_id` names what the operation changes, and a workspace is named by its **GUID**
   (`terraform output workspace_guid`, or `az monitor log-analytics workspace show -g cw-msobb-rg -n cw-msobb-law
   --query customerId`), never by its name or resource id. S3's session files are ready in `docs/runbooks/S3.md`.
   Make a matching **control** session (`"kind": "control"`, same scenario, arm and κ, its own trial id)
   for every few trials (P5): without controls, a missing marker is reported as *uncontrolled*, never as
   *not collected*.
2. **Check identities.** `python -m crosswitness.collect check S2-A-001.json --execute`.
3. **Start the markers** (keep it running, e.g. in `tmux`; it resumes after a restart):
   `python -m crosswitness.collect markers S2-A-001.json --planned-t0 2026-12-20T10:00:00Z --execute`.
   It writes a marker every 60 s from 10 min before the planned time to +60 min, then every 15 min to
   the horizon, and stops after three failed writes in a row (P8.4). The retention arms (S4, S5, V7) need old
   records too: `"markers": {"seed_from_s": 259200, "seed_every_s": 3600}` starts three days earlier with one
   marker an hour, and every pass then reads back that far.
4. **Run the scenario operation** at the planned time, by hand, as the operator, using the runbook's
   command for the arm.
5. **Record t0.** `python -m crosswitness.collect t0 S2-A-001.json --execute` finds the operation's record within an
   hour of the planned time (`--within` hours widens that): in CloudTrail Event history, or in the subscription's
   Activity Log, where it takes only calls on `azure.target_resource_id` (or, if that is not given, in
   `azure.target_resource_group` or outside any group). Azure's several
   records of one call are joined by their correlation id, t0 is the first of them, and refused calls are
   skipped. A new record can take some minutes to be listed: if it finds none, try again. If it finds more than one
   call, pass `--event-id` (an event, operation or correlation id).
6. **Schedule the observation passes.** `python -m crosswitness.collect schedule S2-A-001.json --cron`
   prints one cron line per timing point (UTC). Take the points before the
   operation (`--offset -5min`) **before** you run it: they are timed from the planned t0 and refused once t0 is
   recorded. A pass taken before its timing point, or after the next one is due, is refused, because it would be
   mislabelled; record it as missed.
7. **Each pass** (`observe --offset +15min --execute`) queries every source as the reader, saves the raw
   response under `<vault>/<trial>/raw/`, and hashes it into `<vault>/custody.jsonl`. If it says **NOT READ**
   (expired sign-in, throttling, timeout, a result cut at its cap), run the same pass again before the next one
   is due. Such a reading is kept but never counts as lost evidence. Each reading is timed (H2 compares that with the
   copy times VEPA plans with). If the operation changes a trail or a diagnostic setting (S1–S3, B1, B2 and others), the
   same pass also reads what is configured to be recorded, read-only, and keeps it as `configuration/<offset>.json` in the
   trial's folder, hashed into the custody log. Take at least one pass before the operation: TEDD's loss is computed from
   the last configuration before it and the last one after it (RQ1), and export names every trial that lacks one.
8. **Classify.** `python -m crosswitness.collect classify S2-A-001.json --controls C2-A-001.json`
   writes the P4 state of every marker in every source (`states.jsonl`) and prints the counts.
9. **Export** all trials and controls of the campaign:
   `python -m crosswitness.collect export results/ sessions/*.json --analysis analysis.json`,
   then `python -m crosswitness.evaluate run results/ out/`.
   `analysis.json` holds the pre-registered analysis parameters (`budget_per_alert`, `budgets`, `shared_budget`, `shared_window_s`,
   `tedd_threshold`, `copy_cost`, `copy_duration_s`); take them from the frozen
   `EXPERIMENT_PLAN.md`, never invent them. Export refuses a trial whose horizon has not been observed
   by every source with a reading that worked (unless `--allow-partial`), and any vault whose custody log does not verify. It writes the per-session
   head hashes to a separate anchor file outside the results directory (by default
   `results.custody-anchor.json` beside `results/`).
10. **Open in the app.** Package the exported directory with
    `python -m crosswitness.collect bundle results/`, keep the anchor file separate from the ZIP, and
    upload both the ZIP and the anchor JSON for measured results. The bundle carries P4 state rows and
    per-session custody logs; the app verifies those chains against the separately supplied anchor
    before accepting measured results.

## Sources (probes)
| Probe | Reads | Typical source name |
|---|---|---|
| `aws_event_history` | CloudTrail LookupEvents (90 days of management events, independent of trails) | `aws.event_history` |
| `aws_trail_s3` | the trail's delivered log files in S3, one prefix per UTC day | `aws.trail_s3` |
| `aws_s3_versions` | noncurrent versions of those files – a *recovery method* (`"recovers": "aws.trail_s3"`) | `aws.trail_s3.versions` |
| `aws_cloudwatch_logs` | the trail's CloudWatch Logs copy (FilterLogEvents) | `aws.cwlogs` |
| `azure_activity_log` | the Activity Log of the marker resource group | `azure.activity_log` |
| `azure_log_analytics` | a workspace table (KQL, read-only query); `"workspace_id"` is the workspace's GUID | `azure.workspace` |
| `aws_ebs_snapshots` | EBS snapshots owned by the account whose `cwmarker` tag or description names a marker; only `completed` ones count. `"check_blocks": true` also lists one page of blocks with the EBS direct API (ListSnapshotBlocks): a refusal makes the source *inaccessible* (S6) | `aws.ebs` |
| `aws_ebs_recycle_bin` | snapshots in the Recycle Bin – a *recovery method* for `aws.ebs`; ListSnapshotsInRecycleBin returns no tags, so the marker must be in the snapshot's **description**. Restoring is a write: a marker here is owner-recoverable, never read (S6 arm B) | `aws.ebs.recycle_bin` |
| `aws_lake` | a CloudTrail Lake event data store: GetEventDataStore (status, retention, federation, termination protection) every time, then a read-only SQL query (StartQuery / GetQueryResults) for the marker event name in the window. PENDING_DELETION → *inaccessible*, not queried. Queries are billed by bytes scanned (V1–V3, V6) | `aws.lake` |
| `aws_kms_key` | **context probe**: DescribeKey state and DeletionDate of the trail key, kept with the trial; never classified as an evidence source (V4) | `aws.kms_key` |
| `azure_compute` | managed snapshots (`"kind": "snapshot"`) or disks (`"kind": "disk"`) in a resource group whose `cwmarker` tag names a marker. `Succeeded` and `Updating` ones count, `Deleting` ones do not, and any other state makes the reading incomplete (S7). Reading blocks would need beginGetAccess, which the probe does not request | `azure.snapshots` |
| `azure_resource_changes` | Azure Resource Graph change records of resource containers (`az graph query`, kept 14 days by Azure, needs the CLI's `resource-graph` extension). Counts only the value a change *wrote*, never its previous value. Sees tag markers, so use `"marker_kind": "both"` or `"tag"` | `azure.resource_graph` |
| `azure_blobs` | blobs under a prefix, downloaded read-only and matched for markers; `"mode": "versions"` reads previous versions as a *recovery method*. Soft-deleted blobs are counted in the notes but not read (undelete is a write) (S5 arm C). `"hourly": true` is for what a diagnostic setting writes, one file an hour: only the trial's hours are listed and read (S3 arm A) | `azure.blobs`, `azure.blobs.versions`, `azure.storage_copy` |
| `aws_backup_recovery_points` | AWS Backup recovery points in a backup vault whose ARN, resource ARN or tags carry a marker (V8) | `aws.backup` |
| `aws_config_history` | AWS Config historical configuration items (`GetResourceConfigHistory`) for a tracked resource (V10) | `aws.config` |

Readers go through a wrapper that refuses any API outside VEPA's read-only allow-list; the Azure runner
accepts only `account show`, `monitor activity-log list`, `monitor log-analytics query`, `monitor log-analytics workspace
list`, `monitor diagnostic-settings list`, `monitor diagnostic-settings subscription list`, `group list`, `snapshot list`, `disk list`,
`snapshot grant-access` and `disk grant-access` with the access level Read (the copier's read links), `storage blob list` and
`storage blob download`, plus the two marker writes for the operator.

**Resource markers (snapshots, disks, blobs).** These sources hold resources, not log lines, so the
baseline creates each one with a marker id. `python -m crosswitness.collect register SESSION` prints the
next id (`cw-<trial>-100000`, `…-100001`, …; timed markers count from 0, data-event markers from 200000 and blob
markers from 300000, so no id names two things); tag the resource
`cwmarker=<id>` (EBS snapshots: put the id in the description too), then record it with
`register SESSION --execute --resource-id <id> --created-at <provider creation time>`.

## What the states mean
`surviving`, `deleted`, `not recovered`, `inaccessible`, `not generated` and `not collected` are P4's
states; `delayed` is a flag on a surviving marker. `uncontrolled` is the collector's own label for an
absence the control runs cannot attribute to the operation, and `unobserved` its label for a source that was
not read, or not completely, at the horizon. `in flight` marks a marker written in the last 20 minutes before the
classifying pass, and `missed` one that no pass looked for within 2 hours of its writing and that never appeared
(PROTOCOL P5). All four are excluded from loss estimates and counted in the export
report and in `meta.json`, which also names trials left without any classifiable marker. Survival at the horizon is right-censored (P3).

## Pilot checks (P6) before the main campaign
- Does each source carry the marker id? AWS management markers put the id in the PutBucketTagging
  request parameters (not yet checked live). For Azure this was checked on 25 Dec 2026 with 40 markers: no
  Activity Log record of a tag write held the tag's value, and every deployment marker was named in its
  records. `"azure": {"marker_kind": "deployment"}` is therefore the default; `"both"` also writes the tag,
  which `azure_resource_changes` reads.
- Do the timing points of the runbooks fit the observed delays (Tracebit's measured tail is 16 h)?
- Long horizons (S5 34 days, S4 arm C 14 days) need parallel trials: queue task 74.

The collector itself has not been run against a cloud account yet; the Azure baseline of 25 Dec 2026 used
small scripts of its own (`scripts/azure_baseline.py` lists the files). The tests use stubbed AWS clients and a fake
Azure runner (`tests/test_collect.py`).
