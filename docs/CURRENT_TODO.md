# CROSSWITNESS current status and TODO

**Status snapshot:** 25 December 2026 (paper, desk results and page counts; the cloud and Azure lines are as of 16 December unless dated). This list is based on the current repository, its paper/checklist records, and the Azure setup inventory dated 15 December. Older queue notes may be stale; verify current source before changing a status. A “done” software item is not evidence that a cloud experiment or institutional approval is done.

## Done or implemented

### Application and research software

- [x] Python project supports Windows and Linux launch scripts.
- [x] Browser application is responsive/installable and can be opened from a phone; token and HTTPS guidance is in the README. The app is not a native phone app.
- [x] FastAPI app, SQLAlchemy persistence, SQLite local mode, PostgreSQL Docker mode, dataset import, evaluations, sessions/plans, and hash-chain audit views exist.
- [x] Shared AWS/Azure event schema and normalizer, scenario catalogue, evidence hypotheses, benign look-alikes, pinned detector rules, and documentation predictions exist.
- [x] RQ0 collector stages, read-only probe adapters, marker setup, classification, custody records and result-bundle export exist, with execution guarded by explicit opt-in.
- [x] TEDD, baseline engine, evidence graph, VEPA planning/simulation, ECAL, statistical utilities and evaluation/reporting code exist.
- [x] Synthetic dataset generation is available for software/layout checks and must remain labelled synthetic.
- [x] AWS and Azure Terraform definitions and scenario runbooks are present.
- [x] RQ0 recovery-window interval endpoints flow from `collect/classify.py` through `collect/record.py` and `Trial` records into `graph.from_trials()` and `stats.turnbull()`.
- [x] Positive read-only window scenarios added (AUTOPILOT task 87): V8 (`backup:UpdateRecoveryPointLifecycle`), V9 (`Microsoft.OperationalInsights/workspaces/purge/action`), and V10 (`config:PutRetentionConfiguration`) with look-alikes B16–B18, runbooks, probes, documentation predictions, and regenerated campaign plan (80 cells, 3,442 runs, 9,517 trial-days).
- [x] RQ3 collection and aggregation implemented for collector API calls, bytes transferred, vault storage, and configured cost weights (`table_rq3_components`).
- [x] Architecture guide and T3 Code handoff were added. Novelty language was narrowed; the current paper makes no “first” claim.
- [x] Bibliography has 31 entries. GHOST, QUEST, Aboalenen et al. 2025 and Sanda et al. 2026 are represented from abstracts only.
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

- [ ] Get written authorization/legal confirmation for the described study and the ethics committee’s written decision. Draft forms and `LEGAL_NOTES.md` are not approval. See [LEGAL_NOTES.md](paper/LEGAL_NOTES.md), [docs/ethics](ethics/README.md), and checklist tasks 54/59.
- [ ] Confirm Azure is an isolated experiment subscription and resolve the recorded constraints before campaign writes: the readiness inventory identifies a Free Trial subscription with spending limit on, only one accessible subscription, no subscription-scope budget returned by the query, and defender roles assigned to the same user who is Owner.
- [ ] Decide and provision the separate archive subscription required by the planned `κ_LZ` configuration, or formally amend the design and analysis if it will not be available.
- [ ] Give the operator identity the *Storage Blob Data Contributor* role on `cwmke7a982a7`: without it the collector's blob markers are refused (found 25 Dec 2026).
- [ ] Azure credit ends about 14 Jan 2027: ₹18,535 was left on 25 Dec 2026. The S3, S7 and S8 trials that fit in it wait for the guide's written yes and the frozen plan.
- [ ] Resolve Azure Terraform drift before proceeding: the recorded plan had one in-place change for `log_analytics_destination_type = Dedicated`, while a later GET returned null. Re-read current configuration/state and determine whether this is still present; do not blindly apply.
- [ ] AWS route without a payment card: "Sign up for AWS (new)"; set `multi_region_trail = false` there (22 Dec 2026).
- [ ] Establish an isolated AWS test account, budget/spend approval, credentials and allowlisted operator/reader roles. The 15 Dec readiness record says `aws_test_account_configured: false`.
- [ ] Verify both provider environments against the runbook and threat model. A successful identity check alone does not prove isolation or authorization.
- [ ] Resolve host time synchronization before timed measurements if the collection protocol requires it. The Azure readiness record says `w32tm /query /status` failed because the Windows Time service was not started; use provider-recorded event time for (t_0), as the protocol requires.

### P1: finish and freeze the study design

- [ ] Complete the author-owned fields in [EXPERIMENT_PLAN.md](paper/EXPERIMENT_PLAN.md); choose the numeric stop-condition thresholds and preregistration decision; record the frozen commit/date before main-campaign trials.
- [ ] Run the timing pilot only after permissions and isolation are established. Record any design/sample-size amendment with date and commit; regenerate the final sample-size table after the pilot. The current sample-size output is a plan, not the final table.

### P2: run and validate the actual campaign

- [ ] Run the preregistered AWS and Azure trials, controls and observation offsets in the isolated accounts, following each runbook manually for the scenario operation.
- [ ] Keep per-trial raw observations, provider event time, marker/source state, API details, custody chain and independently anchored custody-head hashes.
- [ ] Validate the complete results directory and custody chains; redact it for sharing. The readiness/report records currently show no campaign result set.
- [ ] Run the evaluator on only validated campaign data. Generate RQ0 lost sets, interval recovery estimates and 95% intervals, survivors and zero-window operations; RQ1 alert/ranking results; RQ2 coverage, budget and confirmatory comparison; RQ3 component costs.
- [ ] Replace every TBM in paper and supplement only from generated, validated results. Never substitute synthetic results, setup inventory, identity checks, predictions or planned sample sizes.
- [ ] Regenerate the empirical figures, paper tables/macros, supplement tables, repo LOC/test-count snapshot and final sample-size table from the final source/data snapshot.

### P3: complete prior work and submission gates

- [ ] Obtain and read full texts of GHOST and QUEST (AUTOPILOT 66), and Aboalenen et al. 2025 and Sanda et al. 2026 (AUTOPILOT 21); update closest-work comparison and novelty assessment. (16 Dec 2026: all four confirmed paywalled/`oa_status: closed` with 0 OpenAlex citations; direct DOI/IEEE/Springer links verified.)
- [x] Obtain the Thakur 2026 manuscript if it will be cited (AUTOPILOT 65); otherwise remove any claim that depends on its unavailable full text. (Decided 16 Dec 2026: excluded from `references.bib` and `crosswitness.tex` unless a manuscript becomes available; public repo read in task 23 shows post-collection tampering only.)
- [x] Revisit the novelty search after the 16 Dec abstract checks (`docs/NOVELTY.md` updated 16 Dec 2026 via OpenAlex/Crossref APIs + OA checks; kill criterion not met; final novelty claim stays withdrawn pending the four full-text reads in tasks 21 and 66 plus Scopus/WoS/venue searches).
- [ ] Complete remaining independent/in-project manuscript reviews after measured results; obtain and record supervisor review.
- [ ] Agree the author list and order; finish author-owned disclosure/ethics/legal and coordinated-disclosure items if applicable.
- [x] Refresh full, condensed and supplement page counts after edits: 11, 8 and 6 on 25 Dec 2026.
- [x] Results that need no cloud account (`scripts/desk_results.py`), internal review #3, guide note (25 Dec 2026).
- [ ] Run similarity checking on the final PDF through SRMIST access.
- [ ] Create the tagged reproducibility release and Zenodo DOI after the campaign; archive redacted results, anchored custody heads, pinned dependency versions and one-command regeneration instructions. The DOI does not exist yet.
- [ ] Recheck the final paper, supplement, generated tables and artifact together before submission.

### P4: release and maintain the application project

- [ ] Review the current uncommitted working-tree changes before committing. The repository has many modified and untracked application, paper, script and data files; preserve intended user changes and do not stage unrelated files automatically.
- [ ] Run the full project test suite and application smoke check against the final working tree before treating the app build as verified.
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

