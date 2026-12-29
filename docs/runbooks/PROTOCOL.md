# RQ0 measurement protocol (task 6)

How every RQ0 trial is run, observed, classified and recorded. The per-scenario runbooks in this folder
(`S1.md` … `S8.md`, `V1.md` … `V11.md`, `B1.md` … `B19.md`) give the operation-specific steps and refer
back to the sections here as **P1–P10**. Nothing here has been run yet; the campaign is queue task 9.
Commands are written for AWS CLI v2 and Azure CLI 2.x; check every flag against `--help` on the
first pilot run and record the CLI versions.

## P1. Preconditions (every session)
1. The accounts are the isolated test accounts named in `allowed_account_ids` /
   `allowed_subscription_ids`; `terraform plan` in `infra/aws` or `infra/azure` passes its isolation
   guard. **If the guard fails, stop.**
2. The experiment plan is frozen (`docs/paper/EXPERIMENT_PLAN.md`, task 52) and its commit is recorded
   in the session log.
3. The baseline is deployed and unchanged: `terraform plan` shows no changes.
4. The measurement host's clock is NTP-synchronised; record `chronyc tracking` (or `w32tm /query
   /status`) at the start and end of the session (assumption A2).
5. A new custody log is opened for the session (`crosswitness.custody.CustodyLog`), and its head hash
   from the previous session is copied into the vault (anchor).
6. Three identities are configured and named in the session log: the **operator** (runs the scenario
   operation, holds exactly the threat model's §2 permissions for it), the **reader** (the defender's
   read-only role) and the **vault writer**. Observation commands run only as the reader. One exception
   (decided 26 Dec 2026): S7 arms A to C are read as the Owner login, which is the conservative side for a
   loss: what the owner cannot read, a read-only defender cannot read either.

## P2. Marker workload
Every trial uses ground-truth markers: actions whose every record carries a unique id
`cw-<trial>-<n>`.
- **AWS management marker** (logged by default): `aws s3api put-bucket-tagging --bucket <marker-bucket>
  --tagging 'TagSet=[{Key=cwmarker,Value=<id>}]'`.
- **AWS data marker** (logged only where data events are enabled): `aws s3api put-object --bucket
  <marker-bucket> --key markers/<id> --body /dev/null`.
- **Azure marker** (Activity Log): an empty group deployment named after the marker, `az deployment group
  create --resource-group <marker-rg> --name <id> --template-file <empty template>`, so the id is in the
  record's resource id. The earlier choice, a tag write (`az tag update ... --tags cwmarker=<id>`), was
  dropped as the default on 25 Dec 2026: the Activity Log records the tag write but not the tag's value, so
  the marker cannot be matched there (`docs/paper/AZURE_DATA_REPORT.md`). Azure Resource Graph's change
  records do hold the value, for 14 days and without any diagnostic setting; `"marker_kind": "both"` writes
  the tag and the deployment with one id where that source is a witness (S3).
- **Azure blob marker** (StorageBlobLogs, a workspace table that inherits the workspace default
  retention; task 73): `az storage blob upload --account-name <marker-storage-account> --container-name
  cwmarkers --name <id> --data <id> --overwrite --auth-mode login`. Its StorageWrite resource log reaches
  the workspace through the diagnostic setting in `infra/azure/markers.tf`; the collector writes it when
  the session sets `azure.marker_storage_account` (marker kind `azure_blob`). Used where a scenario
  changes the workspace default (S5 arm A); the AzureActivity markers stay as its survivor check.

Markers run every 60 s from t0 − 10 min to t0 + 60 min, then every 15 min to the horizon. Markers
before t0 test what the operation removes from the past; markers after t0 test what stops being
collected. The marker bucket and marker resource group are part of the baseline and are never the
target of an operation.

## P3. Timing points
t0 is the provider event time of the scenario operation (from the record the reader finds, not the
operator's clock). Each evidence source is queried at offsets

    −5 min, +0, +5 min, +15 min, +30 min, +1 h, +2 h, +6 h, +24 h

and, where a runbook says so, at its extra offsets (retention expiry, KMS and Lake waiting periods).
The **horizon** is the last offset. CloudTrail delivers log files typically within minutes but without
a guarantee, so the +5 and +15 min points separate *delayed* from *not collected*.

**Documented waits (task 67).** Where a provider documents how long after an operation evidence is
removed, the scenario's catalogue entry records it per arm (`documented_wait` in
`src/crosswitness/data/scenarios.json`: kind, hours, quote, source, date read) and the runbook states
that arm's horizon on a line `- Horizon, arm X: +N d|h|min`. The horizon must reach:
- a **fixed** wait W (a definite period: Log Analytics' 30 days, Lake's 7 days, KMS's scheduled
  period plus up to 24 h, a Recycle Bin retention): W + max(24 h, 10 % of W), with offsets just
  before and after W;
- a **typical** bound B given without a guarantee ("typically up to 72 hours"): 2B;
- an **unbounded** wait (no completion time, as for S3 Lifecycle): twice any partial bound the
  provider gives, otherwise a horizon the runbook chooses and justifies.
For typical and unbounded waits the runbook line says the arm is **right-censored**: a marker still
retrievable at the horizon is recorded as surviving with the cell marked censored in the session log,
and the paper reports such cells as censored at the horizon, never as evidence that the data
survives. `tests/test_runbooks.py` checks every recorded wait against its runbook horizon.

## P4. Evidence states
For each (marker, source, offset) the reader records one state:

| State | Rule |
|---|---|
| not generated | no source has a record of the marker, and either the control runs do not show that one should be there (P5), or an independent source that records such markers in every control run lacks it too |
| not collected | never appears in this source by the horizon, although every control run records such markers there within the control's maximum delay. The record exists in another source, or no independent source records this kind of marker (blob writes reach one table, S3 arm B; data events reach one trail, S1 arm D; 27 Dec 2026) |
| delayed | not retrievable at this offset, retrievable at a later one |
| deleted | retrievable here at an earlier offset, not retrievable now |
| inaccessible | the source shows it exists (listing, metadata) but the reader cannot retrieve its content (e.g. KMS decrypt refused) |
| not recovered | lost, and no listed recovery method (runbook "Observations") retrieved it by the horizon |
| surviving | retrievable here, or (for the survivor set) in another source |

The **observed recovery window** w for a lost marker is the last offset at which a listed read-only
recovery method still retrieved it. Only read-only methods count; restoring configuration is clean-up,
not recovery.

## P5. Control runs and non-determinism
Each scenario's trials are interleaved with **control runs**: the same marker workload and queries,
without the operation. Following Dhooghe et al. (DSN 2026), a marker's absence in a trial counts as an
effect of the operation only if **every** control run records the marker in that source within the
same time window (the rule `collect/classify.py` implements; changed 14 Dec 2026 from "the union of the
control runs", internal review #1, so that one lucky control cannot license an absence). **Number of
controls:** one control run after every three trials of a cell, and at least three per cell per wave. **Exception for slot-limited arms** (14 Dec 2026, verification pass; Keshav to confirm at the freeze, task 52): where every isolation unit of a wave is needed for trials (S5 arm B: 4 free diagnostic-setting slots per subscription, 3 if κ_LZ's setting is there), the control observation for each trial is the same marker queried at the same offsets in a standing unit that receives the same stream and to which no operation is ever applied (for S5 arm B, the baseline diagnostic setting's workspace, whose retention is never changed). It records the same markers in the same window without the operation, which is what P5 asks of a control, and it takes no slot; the run record names the standing unit, and the per-wave minimum is met by the per-trial control series. Azure sometimes writes separate BeginRequest and EndRequest records (or only one) for an
operation; Dhooghe et al. kept the first record per `operationId`. **We join them by `correlationId`**, with the
operation name and the resource (changed 26 Dec 2026, before any trial): in our subscription the final record of all
17 asynchronous Compute operations we read had another `operationId` than the first two, so joining by it would
treat one call as two and could take a refused delete for t0. The runbooks record which records were observed per
run and keep the first for timing.

**A source that could not be read is not a loss** (26 Dec 2026). A failed query (expired sign-in, throttling,
timeout), a missed pass or a result cut at its limit gives the state *unobserved*. Such a trial is not exported until
that pass has been repeated; if the time has gone by, the trial is dropped and reported as dropped.

**"The same time window", made exact** (26 Dec 2026). A timed marker is compared with the control markers of its kind
written within 15 minutes of its own time relative to t0; every control run must have recorded all of them in that
source. Markers written in the last 20 minutes before the classifying pass are *in flight* and not judged, in trials and
controls alike. If a control run held a comparable marker and lost it by itself, the same loss in a trial is
*uncontrolled*, and so is an absence that was already there before t0. A marker that no pass showed, and that no pass
looked for within 2 hours of its writing, is *missed*: it may have been stored and removed in between, so it is excluded
and counted, not called never collected.

## P6. Design and sample size
- Cells: scenario operation × configuration κ × evidence source. Benign look-alikes run the same
  number of trials as their attack.
- Timing pilot: 3 trials per cell, used only to size the main campaign and fix the offsets.
- Main campaign: n trials per cell, fixed before data collection in the pre-registration. For a 95%
  Wilson half-width ≤ 0.15 at p = 0.5, n = 39 (`crosswitness.stats.wilson_trials_needed(0.15)`).
- Order of scenarios within a session is randomised (seeded; seed in the session log). Region, time
  and CLI and provider API versions are recorded per trial.

## P7. Custody
Every query result (raw JSON, log file, query output) is saved under `raw/<trial>/` in the vault and
appended to the custody log with the reader's identity, the command, the source and the SHA-256 of the
saved bytes. So is the logging configuration, which every pass of a trial that changes a trail or a diagnostic setting reads
along (29 Dec 2026). Raw data never goes into git.

## P8. Stop conditions (every runbook adds its own)
Stop the session, record why, and run clean-up if any of these happens:
1. An action touches a resource or account outside the isolated test account.
2. The isolation guard, the reader's read-only check, or the custody log's `verify()` fails.
3. Spend exceeds the session's budget cap (set in the session log; AWS Budgets / Azure cost alert).
4. The marker workload fails three times in a row, or the operation returns an error not listed in the
   runbook.
5. Anything resembling a provider vulnerability appears: stop, preserve the evidence, and follow
   `docs/paper/LEGAL_NOTES.md` (coordinated disclosure, task 55) before any further run.

## P9. Clean-up (every runbook adds its own)
1. Restore the configuration the operation changed, with the operator identity, using the runbook's
   commands; then `terraform plan` must show no changes.
2. Delete markers older than the session (bucket objects, tags) only after their records are in the
   vault.
3. Close the custody log, verify it, and store its head hash in the vault.

## P10. Recording results
Each trial writes, for `crosswitness.evaluate` and `crosswitness.graph.from_trials`:
- one `Trial(operation, config, source, lost, recovery_window_s, measured_on)` per (operation, κ,
  source) – `lost` true when the source's markers ended *deleted*, *not collected* or *not recovered*;
- one line of `runs.jsonl` with the event as normalised (`crosswitness.normalise`), the signals the
  look-alike checks found (`crosswitness.tedd`), and every marker's id, source, `lost`, `deadline_s`,
  witness, `witness_survives`, `integrity_verified`, `complete` and independence group.
`meta.json` carries `"provenance": "measured"`. The format is in `src/crosswitness/evaluate.py`.

The collector (`python -m crosswitness.collect`, `docs/COLLECTOR.md`) implements P1.1, P2–P5, P7 and
P10 for the AWS and Azure sources it has probes for; the scenario operation itself is always run by hand.
