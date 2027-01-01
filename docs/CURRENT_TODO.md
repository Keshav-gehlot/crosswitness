# CROSSWITNESS current status and TODO

**Status snapshot:** 29 December 2026 (after the second version of the technique and TALLY; the cloud and Azure lines are as of 16 December unless dated). This list is based on the current repository, its paper/checklist records, and the Azure setup inventory dated 15 December. Older queue notes may be stale; verify current source before changing a status. A “done” software item is not evidence that a cloud experiment or institutional approval is done.

## Done or implemented

### Application and research software

- [x] Python project supports Windows and Linux launch scripts.
- [x] Browser application is responsive/installable and can be opened from a phone; token and HTTPS guidance is in the README. The app is not a native phone app.
- [x] FastAPI app, SQLAlchemy persistence, SQLite local mode, PostgreSQL Docker mode, dataset import, evaluations, sessions/plans, and hash-chain audit views exist.
- [x] Shared AWS/Azure event schema and normalizer, scenario catalogue, evidence hypotheses, benign look-alikes, pinned detector rules, and documentation predictions exist.
- [x] RQ0 collector stages, read-only probe adapters, marker setup, classification, custody records and result-bundle export exist, with execution guarded by explicit opt-in.
- [x] Technique, second version (28 Dec 2026): copy plans with a proven worst case (`ahead.py`), a runner that checks its own premises (`copier.py`: logs, meters and listings as they are, disks, snapshots and backups block by block with `images.py`; not run against a cloud account yet), exact comparison of logging configurations (`coverage.py`), certificate of blind time (`probes.py`), premise tables for the campaign (`premises.py`).
- [x] TALLY (29 Dec 2026): what was read while the log was off, from the provider's meter (`tally.py`, readers for meter and listing in `copier.py`), tested on 315 recorded copies from an emulator and in real traffic (`docs/data/tally.md`).
- [ ] TALLY's premises on Azure's own meter: `scripts/azure_meter_kit.py`, about an hour in the isolated test subscription, on two days, nothing is deleted (AUTOPILOT 105, needs Keshav's sign-in).
- [x] The first version (TEDD score, VEPA after an alert) as the reactive baseline, with baseline engine, evidence graph, ECAL profile, statistics and evaluation/reporting code.
- [x] 29 Dec 2026: the runner transfers disks, snapshots and backups (AUTOPILOT 101), each block once, restored bit for bit in the tests. The collector keeps the logging configuration and the copy times of every trial that changes a trail or a diagnostic setting, and the evaluation compares the loss that TEDD computes from it with the measured one (AUTOPILOT 102; `table_computed_loss`, `table_premises`).
- [ ] One read-only pass of the runner over the Azure test subscription (AUTOPILOT 107, needs Keshav's sign-in).
- [x] Synthetic dataset generation is available for software/layout checks and must remain labelled synthetic.
- [x] AWS and Azure Terraform definitions and scenario runbooks are present.
- [x] RQ0 recovery-window interval endpoints flow from `collect/classify.py` through `collect/record.py` and `Trial` records into `graph.from_trials()` and `stats.turnbull()`.
- [x] Positive read-only window scenarios added (AUTOPILOT task 87): V8 (`backup:UpdateRecoveryPointLifecycle`), V9 (`Microsoft.OperationalInsights/workspaces/purge/action`), and V10 (`config:PutRetentionConfiguration`) with look-alikes B16–B18, runbooks, probes, documentation predictions, and regenerated campaign plan (82 cells, 3,438 runs, 9,449 trial-days as counted since 26 Dec 2026).
- [x] RQ3 collection and aggregation implemented for collector API calls, bytes transferred, vault storage, and configured cost weights (`table_rq3_components`).
- [x] Architecture guide and T3 Code handoff were added. Novelty language was narrowed; the current paper makes no “first” claim.
- [x] Bibliography has 26 entries, 23 of them in the condensed version (29 Dec 2026, back at Keshav's limit of about 26). GHOST and QUEST are represented from abstracts only.
- [x] OMNILOG (2023), HyperAudit (2026) and Paccagnella et al. (CCS 2020) read in full on 18 Dec 2026 and cited as adjacent prior work.

### Azure setup evidence collected

- [x] One Azure subscription is connected and its baseline resources were deployed. The collector can reach it.
- [x] A read-only inventory and recent Azure log query outputs were saved under `cw-data/observed/AZURE-SETUP-2026-12-15/`; a human-readable report is at [AZURE_DATA_REPORT.md](paper/AZURE_DATA_REPORT.md).
- [x] The inventory found 96 AzureActivity rows over the preceding seven days, which are setup/inspection activity, and zero StorageBlobLogs rows in the queried period.
- [x] The readiness record reports zero campaign marker writes and no scenario operation executed. This is setup evidence, not RQ0 data.

- [x] 25 Dec 2026: delivery delay, completeness and marker visibility measured in Azure with logging intact (40 markers, 715 Activity Log records); see the 25 December section of [AZURE_DATA_REPORT.md](paper/AZURE_DATA_REPORT.md). Still not RQ0 data.

## TODO — ordered by dependency

**Seen on Keshav's PC, 25 Dec 2026:** the Azure CLI session is refused (AADSTS530035, security defaults) and the AWS `crosswitness` profile's session has expired; both need him to sign in again. IEEE Xplore's institution list has SRM University Amaravathi but not SRMIST, so GHOST and QUEST need the campus network or SRMIST's own library portal. Springer returned HTTP 503.

### P0: establish permission and safe test environments

- [x] Guide's written confirmation: Keshav reports a yes by text message (26 Dec 2026) and keeps a dated copy with the ethics records, outside this public repository.
- [ ] Get the ethics committee’s written decision (no reply is on file). Draft forms and `LEGAL_NOTES.md` are not approval. See [LEGAL_NOTES.md](paper/LEGAL_NOTES.md), [docs/ethics](ethics/README.md), and checklist tasks 54/59.
- [ ] Confirm Azure is an isolated experiment subscription and resolve the recorded constraints before campaign writes: the readiness inventory identifies a Free Trial subscription with spending limit on, only one accessible subscription, no subscription-scope budget returned by the query, and defender roles assigned to the same user who is Owner.
- [x] Separate archive subscription for `κ_LZ`: not available, so the design was amended on 16 Dec 2026 (`κ_LZ` deferred, S2 arm D and S3 arm C not counted).
- [ ] Give the operator identity the *Storage Blob Data Contributor* role on the marker storage account: without it the collector's blob markers are refused (found 25 Dec 2026).
- [ ] Azure credit ends about 14 Jan 2027: ₹18,535 was left on 25 Dec 2026. The S7 pilot takes about 25 h and its main round about 27 h; one arm of S3 takes about two working days and one more night. They wait for the frozen plan and a working `az login`. S8 needs a virtual machine and is a fixed-outcome control.
- [x] Azure Terraform drift (`log_analytics_destination_type`): resolved on 16 Dec 2026, `terraform plan` returned no changes ([AZURE_DATA_REPORT.md](paper/AZURE_DATA_REPORT.md)). Run the plan again before the first trial (P1.3).
- [ ] Run the first backup of the raw records and the Terraform state to another disk (README, “Back up the raw evidence”): both exist once, on drive E. S3 needs the state to put the deleted setting back.
- [ ] Delete the four resources of the rehearsal (`cws7-*-RH1-*`) by hand, not during a trial.
- [ ] AWS route without a payment card: "Sign up for AWS (new)"; set `multi_region_trail = false` there (22 Dec 2026).
- [ ] Establish an isolated AWS test account, budget/spend approval, credentials and allowlisted operator/reader roles. The 15 Dec readiness record says `aws_test_account_configured: false`.
- [ ] Verify both provider environments against the runbook and threat model. A successful identity check alone does not prove isolation or authorization.
- [ ] Resolve host time synchronization before timed measurements if the collection protocol requires it. The Azure readiness record says `w32tm /query /status` failed because the Windows Time service was not started; use provider-recorded event time for (t_0), as the protocol requires.

### P1: finish and freeze the study design

- [ ] Complete the author-owned fields in [EXPERIMENT_PLAN.md](paper/EXPERIMENT_PLAN.md) and confirm what its 26 and 27 Dec sections mark as proposed (the counting rule, `prediction_cells.json`, S7's surviving copy, the order of the S3 runs, one AWS Region or two); then record the freeze date, commit and spend cap before the first trial. (The stop-condition thresholds were decided on 26 Dec 2026; H1, H1c, H1t, H2, the confirmatory test on the premises and the end of the deadline half of the stop condition on 29 Dec 2026, see the plan's last section.)
- [ ] Run the timing pilot only after permissions and isolation are established. Record any design/sample-size amendment with date and commit; regenerate the final sample-size table after the pilot. The current sample-size output is a plan, not the final table.

### P2: run and validate the actual campaign

- [ ] Run the preregistered AWS and Azure trials, controls and observation offsets in the isolated accounts, following each runbook manually for the scenario operation.
- [ ] Keep per-trial raw observations, provider event time, marker/source state, API details, custody chain and independently anchored custody-head hashes.
- [ ] Validate the complete results directory and custody chains; redact it for sharing. The readiness/report records currently show no campaign result set.
- [ ] Run the evaluator on only validated campaign data. Generate RQ0 lost sets, interval recovery estimates and 95% intervals, survivors and zero-window operations; RQ1 computed against measured loss, certificate and counts (H1, H1c, H1t); RQ2 verdict on the premises (H2) and the plan with measured floors; the reactive baseline and the pinned rules, descriptive; RQ3 component costs.
- [ ] Replace every TBM in paper and supplement only from generated, validated results. Never substitute synthetic results, setup inventory, identity checks, predictions or planned sample sizes.
- [ ] Regenerate the empirical figures, paper tables/macros, supplement tables, repo LOC/test-count snapshot and final sample-size table from the final source/data snapshot.

### P3: complete prior work and submission gates

- [ ] Obtain and read full texts of GHOST and QUEST (AUTOPILOT 66), and Aboalenen et al. 2025 and Sanda et al. 2026 (AUTOPILOT 21); update closest-work comparison and novelty assessment. (16 Dec 2026: all four confirmed paywalled/`oa_status: closed` with 0 OpenAlex citations; direct DOI/IEEE/Springer links verified.)
- [x] Obtain the Thakur 2026 manuscript if it will be cited (AUTOPILOT 65); otherwise remove any claim that depends on its unavailable full text. (Decided 16 Dec 2026: excluded from `references.bib` and `crosswitness.tex` unless a manuscript becomes available; public repo read in task 23 shows post-collection tampering only.)
- [x] Revisit the novelty search after the 16 Dec abstract checks (`docs/NOVELTY.md` updated 16 Dec 2026 via OpenAlex/Crossref APIs + OA checks; kill criterion not met; final novelty claim stays withdrawn pending the four full-text reads in tasks 21 and 66 plus Scopus/WoS/venue searches).
- [ ] Complete remaining independent/in-project manuscript reviews after measured results; obtain and record supervisor review.
- [ ] Agree the author list and order; finish author-owned disclosure/ethics/legal and coordinated-disclosure items if applicable.
- [x] Refresh full, condensed and supplement page counts after edits: 11, 8 and 6 on 27 Dec 2026, also with the AI-use, funding and conflict-of-interest statements that drafts hide.
- [x] Results that need no cloud account (`scripts/desk_results.py`), internal review #3, guide note (25 Dec 2026).
- [ ] Run similarity checking on the final PDF through SRMIST access.
- [ ] Create the tagged reproducibility release and Zenodo DOI after the campaign; archive redacted results, anchored custody heads, pinned dependency versions and one-command regeneration instructions. The DOI does not exist yet.
- [ ] Recheck the final paper, supplement, generated tables and artifact together before submission.

### P4: release and maintain the application project

- [x] Uncommitted changes: all current work is on the branch of pull request #4 (27 Dec 2026). The branches `autopilot/2026-12-15` and `paper/method-gaps-2026-12-15` hold superseded versions and should not be merged.
- [x] Full test suite and application smoke check, 27 Dec 2026: 758 tests pass (Python 3.10 to 3.13 on Linux, 3.10 and 3.12 on Windows), the smoke check passes, also in the container with PostgreSQL, and ten pages open at phone and desktop size without errors. Repeat after every change.
- [ ] Confirm the app’s current phone/remote setup with a unique token and HTTPS/private network before exposing it beyond the local machine. Keep credentials out of the repo.
- [ ] Keep README, architecture, this list, paper status and generated counts aligned whenever code or campaign status changes.

## Current blockers in one sentence

The application and analysis pipeline are substantially implemented (including the Turnbull interval path, task-87 positive-window scenarios, and RQ3 resource aggregation), and Azure has a deployed baseline plus read-only setup evidence; the project is **not yet campaign-ready or paper-complete** because authorization/isolation, AWS readiness, design freeze, pilot and real trials, and measured results remain outstanding.

## Evidence files

- [Azure inventory report](paper/AZURE_DATA_REPORT.md) and [raw inventory manifest](../cw-data/observed/AZURE-SETUP-2026-12-15/manifest.json)
- [Paper TBM register](paper/FILLING_RESULTS.md)
- [Submission checklist](paper/SUBMISSION_CHECKLIST.md)
- [Experiment plan](paper/EXPERIMENT_PLAN.md)
- [Architecture guide](ARCHITECTURE.md)
- [Task queue](../AUTOPILOT.md)

