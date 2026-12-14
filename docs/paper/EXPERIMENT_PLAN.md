# Experiment plan (pre-registration) — CROSSWITNESS

**Status: DRAFT, NOT YET PRE-REGISTERED.** Written 3 Dec 2026 from the paper's own evaluation section by the drafting session (Claude). It becomes a pre-registration only when Keshav freezes it: record the date and the commit hash under "Freeze" below, before any test data, real backup, real capture or cloud measurement is analysed. After the freeze, every change goes into the deviations log with date and reason; nothing is edited silently. Fields marked [Keshav: …] are decisions for the author.

## Freeze
- Frozen on: [Keshav: date] · commit: [Keshav: hash] · ethics/legal prerequisites met: [Keshav: record reference]

## Questions and hypotheses
- RQ0 (measurement, no direction): for each operation × configuration κ × evidence source in the catalogue, the proportion of trials in each of the seven evidence states (docs/runbooks/PROTOCOL.md P4), the observed recovery window w, and the survivor set. Primary outcome: p̂ of loss per cell with its 95 % Wilson interval, and w (shortest and median over lost trials). H0doc (added 14 Dec 2026, before the pilot; task 68): for every cell, RQ0 also reports agreement with the frozen documentation prediction (`docs/DOC_PREDICTIONS.md`, `src/crosswitness/data/doc_predictions.json`): measured lost set and window versus predicted, per class (a) fully documented, (b) vaguely documented, (c) undocumented. The narrowed novelty claim (NOVELTY.md, 13 Dec review) is supported only by cells in class (c) or cells whose measurement disagrees with the prediction.
- H1 (detection): over attack runs (S1–S8 and V1–V7) and benign look-alike runs (B1–B12), TEDD-v1.0.0 at threshold τ has a lower benign alert rate than the any-catalogue-operation rule at an attack alert rate no more than 0.05 below it, and ranks attack runs above look-alike runs better than each pinned rule (src/crosswitness/data/baselines.json). V1–V3, V6, B6–B8 and B11 are included only if the test account has CloudTrail Lake (queue task 62); otherwise they are excluded and the exclusion is reported. H1h (added 14 Dec 2026, before any measurement; task 72): H1 is also tested, and reported in its own rows, on the held-out benign runs B13–B15, which were written from practice and not from TEDD's signals (`held_out` in scenarios.json; no TEDD signal may name them, which `tedd.parse_rules` enforces). If TEDD's benign alert rate on B13–B15 is not lower than the any-operation rule's, the paper says that TEDD's advantage is shown only on look-alikes derived from its own signals.
- H2 (preservation): at each budget, TEDD+VEPA keeps at least the ECAL coverage of every pinned rule+VEPA, and spends less copy cost on benign runs than the any-operation rule+VEPA; under a budget shared by all alerts in a window, TEDD+VEPA keeps more coverage than the any-operation rule+VEPA. VEPA's optimality gap is reported against the exact optimum from `vepa.dp` (a dynamic program in EDF order, exact at any size and checked equal to exhaustive search on random small instances; task 71), together with the fraction of attack-run instances in which a deadline binds (`vepa.deadline_binds`: the deadline-free optimum preserves more than the deadline-constrained one). H2b (added 14 Dec 2026, before any measurement): if that fraction is 0 at every budget, the paper reports VEPA as a budgeted knapsack and drops the claim that its deadline scheduling matters.
- RQ3: latency per event, API calls, bytes and storage per component; reported, no hypothesis.

## Design
- Accounts: isolated AWS and Azure test accounts owned by the project only, deployed from infra/aws and infra/azure (the plans refuse any account not on the allow-list); Azure resources tagged MSOBB; no flooding or denial of service; provider vulnerabilities handled by docs/paper/DISCLOSURE_PLAN.md before any publication. BLOCKED until Keshav provides accounts and budget.
- Pilot: 3 trials per cell, used only to fix the offsets; not analysed for hypotheses.
- Main campaign: n = 39 trials per cell (95 % Wilson half-width ≤ 0.15 at p = 0.5, `crosswitness.stats.wilson_trials_needed(0.15)`), benign look-alikes with the same n as their attack; control runs interleaved (PROTOCOL.md P5).
- Randomise scenario order within a session with a recorded seed; record region, time, CLI and API versions per trial.
- Results written in the results-directory format of src/crosswitness/evaluate.py with provenance "measured".

## Analysis
- One command: `python -m crosswitness.evaluate run RESULTS_DIR OUT_DIR` (all tables and figures).
- Proportions: Wilson 95 % intervals; differences of proportions: Newcombe hybrid interval.
- Coverage and times: seeded percentile bootstrap (10 000 resamples in the final run; seed in the output). Comparisons between defences (changed 14 Dec 2026, task 79, before any measurement): paired by run, averaged within each scenario, bootstrap over scenarios with equal weight per scenario (`stats.cluster_bootstrap_ci`); Cliff's δ with Romano et al. labels kept as a descriptive effect size.
- Tests: two-sided paired sign-flip test over scenarios of the per-scenario mean coverage difference (`stats.signflip_pvalue`, exact for ≤ 16 scenarios); Holm correction across the pinned baselines. RQ1 is analysed with the scenario as the unit (`table_detection_by_scenario`), because every run of a scripted arm gets the same TEDD verdict; run-level Wilson intervals are reported as descriptive only. RQ0's per-cell intervals are descriptive.
- TEDD's value(e) = 1 for all sources in the primary analysis; any other weighting is secondary and reported as such.
- τ: decided by Keshav on 14 Dec 2026 to be fixed from the 3-trial timing pilot, before the main campaign; 0.5 until then. [Keshav: final τ after the pilot]
- Budgets: per-alert budgets {0, 1, 2, 3, 5, 8} copy units; shared budget per window and copy-cost weights: decided by Keshav on 14 Dec 2026 to be fixed from the pilot, before the main campaign. [Keshav: size, window and weights after the pilot]

## What Keshav must fill before the freeze
1. Freeze date and commit hash (above).
2. Ethics and legal record reference (LEGAL_NOTES.md §3, docs/ethics/).
3. Threshold τ and the shared-budget size and window.
4. Copy-cost weights (API call, GB read, GB egress) for the test accounts.
5. ~~Whether Lake scenarios are in scope (task 62)~~ – out: no AWS account existed on 14 Dec 2026, and new accounts cannot use CloudTrail Lake after 31 May 2026, so V1–V3, V6, B6–B8 and B11 are excluded and the exclusion is reported.
6. The session budget cap and the stop rule for spend.
7. n and the subscriptions or Regions for the long-horizon arms (14 Dec additions, task 74); S4 arm C's isolation unit.
8. ~~Whether κ_LZ is in the frozen design~~ – **in scope** (Keshav, 14 Dec 2026): every attack and look-alike arm runs under κ_0 and κ_LZ. Needs an AWS Organization whose management account is the test account plus a separate log-archive account, and a second Azure subscription as archive (task 69a); the Azure Policy enforcement is task 76.

## Rules common to every analysis
- At least 3 independent runs per cell (39 in the main campaign); 95 % intervals; effect sizes with their intervals; all runs reported, including failed and inconclusive ones.
- No benchmarking crimes (van der Kouwe et al., EuroS&P 2019): same inputs, same hardware class and versions for every system compared; versions and configurations recorded.
- Multiple comparisons: Holm correction across the primary hypotheses of this plan.
- Negative and null results are reported in the paper.

## Deviations log
| Date | Change | Reason | Effect on results |
|---|---|---|---|

## Additions, 11 Dec 2026 (before any measurement; from an external review of the draft)
- Recovery windows: markers still retrievable at the last offset are right-censored; report minimum, median and empirical distribution per cell with the number of trials and of censored trials. The minimum observed window is a conservative deadline, not a guaranteed lower bound.
- n = 39 applies to every cell separately; intervals are per cell; Holm correction across defences as above.
- TEDD sensitivity: report the RQ1 ranking with all discounts set to one and with each discount halved and doubled (descriptive, not a hypothesis test).
- Configurations (task 69a, fixed 14 Dec 2026 before any measurement): every attack and look-alike runbook runs under the single-account baseline κ_0 (`infra/aws`, `infra/azure` with `landing_zone_enabled = false`) and under the landing-zone configuration κ_LZ (`landing_zone_enabled = true`: an AWS organisation trail delivering to a bucket in a separate log-archive account, the Azure Activity Log also exported into a workspace in a separate archive subscription). Survivor sets are reported per configuration; a cell lost under κ_0 and surviving under κ_LZ is reported as such, not pooled. Whether κ_LZ is in the frozen design is Keshav's decision at the freeze (task 52), because it needs an AWS Organization and a second subscription.
- Continuous replication, no detector (task 69b): copies of every at-risk stream at fixed intervals (300 s and 3600 s, and the interval whose campaign cost equals TEDD+VEPA's spend), compared by coverage and `coverage_per_cost` with TEDD+VEPA and with the best pinned rule+VEPA (`crosswitness.evaluate`). Only the first replication copy after each event is credited, because the results format has no marker write times; this favours the detectors and is reported with the rows. If no cost-matched interval exists (TEDD+VEPA spends less than two replication rounds), that is reported instead of a matched row.
- Configuration κ records, per trial: whether an EBS Recycle Bin retention rule matches (S6), other snapshots of the same volume (S6), Azure resource-log categories and Activity Log export destinations (S3), and S3 server access logging on the bucket (S4).

## Additions, 13 Dec 2026 (before any measurement; task 67, horizons against documented waits)
- Every arm's horizon covers the provider's documented wait before removal, recorded per arm in the catalogue (`documented_wait`) and checked by tests/test_runbooks.py: a fixed wait W needs W + max(24 h, 10 % of W); a typical bound B needs 2B; an unbounded wait needs twice any partial bound (docs/runbooks/PROTOCOL.md P3). Horizons that changed: S4 arm A +7 d and arm C +14 d; S5 arms A and B +34 d and arm C +7 d; S6 arm B +48 h; V2 arm A +8 d; V3 arm B +7 d; V4 arm B +9 d.
- Cells whose documented wait is typical or unbounded (S4 A and C, S5 C, V3 B) are right-censored by design: markers still retrievable at the horizon are reported as censored at the horizon, never as surviving the operation.
- S5 hypothesis corrected (catalogue and Table 1): workspace data is expected to be removed only after Azure Monitor Logs' 30-day wait (stated for a shortened table retention; implied for a shortened workspace default), and markers in AzureActivity are expected to survive arm A because that table keeps at least 90 days by default. A removal before the wait contradicts the documentation and is reported as a finding.
- Arms whose horizon is weeks long (S5 A and B, S4 C, V2 A, V4 B) cannot run their trials one after another; how many run in parallel, and therefore n for these cells, is fixed in the pre-registration (queue task 74) before the freeze (task 52).
- VEPA gap: computed against the exact optimum of the same generated instances, across budgets, deadlines and copy durations.

## Additions, 14 Dec 2026 (before any measurement; task 74, parallel layout of long-horizon arms)
Arms whose horizon exceeds 7 days cannot run n = 39 trials one after another (P6). Each runbook now names a per-trial **isolation unit** (`- Isolation unit, arm X:` under "Timing points"; `tests/test_runbooks.py` fails without it). What limits how many run at once, from provider pages read on 14 Dec 2026 (passages quoted in `docs/paper/literature/reading-notes-2026-12-14.md`):

| Arm | Isolation unit | Binding documented limit | Calendar at n = 39 |
|---|---|---|---|
| S5 A | workspace + marker storage account | none documented (workspaces unlimited outside the legacy Free tier) | one wave: 32 d seeding + 34 d |
| S5 B | workspace + its own subscription-level Activity Log diagnostic setting | 5 diagnostic settings per resource, not increasable (applied to the subscription: our reading); 3 free with the baseline and κ_LZ settings | 13 waves × 34 d = 442 d in one subscription; ≈ 102 d across 5 subscriptions |
| S4 C | bucket per trial, fed by its own trail or by seeded copies of log files | 5 trails per Region, not increasable (if a trail per trial) | 13 Region-waves × 14 d, or one wave without trails |
| V2 A | event data store per trial | 10 event data stores per Region in any lifecycle stage, not increasable | 5 waves × 8 d in one Region, or one wave across 5 Regions (needs Lake: task 62) |
| V4 B | trail + KMS key per trial | 5 trails per Region (keys: 100,000, adjustable) | 13 Region-waves × 9 d, or one wave across 13 Regions |
| V7 A, B (+ B12) | log group prefix + account-level policy per trial | 20 account-level retention policies per Region | 4 Region-waves × 8 d, after a 31-day seeding lead |

Look-alikes (B3 arm D, B12) take slots from the attack they resemble. Costs per arm were **not** estimated on 14 Dec 2026 (pricing pages not read). For a smaller n, the 95 % Wilson half-width at p = 0.5 is 0.150 (n = 39), 0.201 (n = 20), 0.246 (n = 12), 0.285 (n = 8), and the upper bound when no trial loses the marker is 0.090, 0.161, 0.242, 0.324 (`crosswitness.stats.wilson`).

- n for S5 arm B, and the number of test subscriptions: **n = 12, one Azure test subscription** (Keshav, 14 Dec 2026). With κ_LZ in scope (below), S5 arm B runs 12 trials under κ_0 and 12 under κ_LZ, all taking the 3 free diagnostic-setting slots: 8 waves × 34 d ≈ 272 days, plus the 32-day seeding lead. Wilson half-width at p = 0.5 ≈ ±0.25; the zero-loss upper bound is 0.24.
- n for the other arms above: **n = 12 per arm and configuration** (Keshav, 14 Dec 2026), run across two AWS Regions, **ap-south-1 (Mumbai) and ap-south-2 (Hyderabad)** (Keshav, 14 Dec 2026). With 5 trails per Region, V4 B (12 trials + 4 controls, a trail each) needs 2 waves × 9 d across the two Regions; S4 C, if fed by its own trails, likewise 2 waves × 14 d (or one wave with seeded copies); V7 A and B (20 account-level policies per Region) fit in one wave after the 31-day seeding lead.
- S4 arm C: trail per trial or seeded log-file copies: [Keshav: choice]

## Additions, 14 Dec 2026 (internal review #1; before any measurement)
- **No circular scoring (task 78).** TEDD and VEPA are evaluated with a leave-one-trial-out graph: `crosswitness.collect export` writes `trials.jsonl` with trial ids, and `crosswitness.evaluate` rebuilds the graph for every run from all other trials. A measured evaluation without trial ids is refused unless `meta.json` declares a graph built from a separate, pre-specified set of trials (`graph_independent_of_runs`).
- **Controls and censoring (task 80).** A missing marker is an effect only if every control run records it (PROTOCOL P5; the code's rule, the documents now match). One control run after every three trials, at least three per cell per wave. A trial's window is known only between two offsets, so windows are reported as intervals (last offset still recovered, first offset lost] and their distribution per cell is estimated with Turnbull's NPMLE (`stats.turnbull`); VEPA's deadline w is the lower end of the lowest interval with positive mass, never a point minimum over trials. Cells whose documentation prediction is class (a) and whose three pilot trials all agree with it run n = 12 confirmation trials instead of 39; every other cell keeps its n.

## Additions, 14 Dec 2026 (before any measurement; internal review #1, tasks 77, 83–85)
- **Campaign size (task 85).** `python3 scripts/campaign_size.py` counts it from the runbooks' horizon lines with the rules above (n = 39 for horizons ≤ 7 d, n = 12 longer, S8 and its look-alike B5 n = 3; one control per three trials, at least 3; S5 arm B under κ_0 and κ_LZ; Lake arms V1–V3, V6 and their look-alikes B6–B8, B11 excluded): **71 arm–configuration cells, 2,974 runs including controls, about 7,180 trial-days** (trials × horizon; not calendar time), nearly a third in S5 arms A, B and E. The S5 seeding lead (32 d) is not included. Cost is **not** estimated: it needs the pricing pages and the pilot's measured API, storage and egress use. `tests/test_campaign_size.py` keeps the count in step with the runbooks.
- **Stop condition (task 85; NOVELTY.md, 13 Dec review, seat C).** Pre-registered: if, after the first wave, every class-(a) cell's measured window agrees with the documentation and a deadline binds in few VEPA plans (`deadline_binds_fraction`), RQ2 is reported as guidance on which streams to copy continuously, and deadline-aware scheduling is not claimed as a benefit. [Keshav: freeze not yet (14 Dec 2026, asked: 'Not yet'); the numeric thresholds for "agrees" and "few" – proposed: agreement within the offset grid in ≥ 90 % of class-(a) cells; deadline binds in < 10 % of plans – before the freeze (task 52)]
- **S7 arm D (task 77).** Snapshot deleted while the reader holds an active read SAS: measures whether VEPA's preserving read blocks the delete or only races it. Class c in the documentation-prediction table (row added before the pilot; the table now has 48 arms: a 24, b 14, c 10).
- **S8 (task 83).** `c5d.large` (one 50 GB NVMe instance store) replaces `t3.micro`, which has none; S8 is reported as a fixed-outcome control (n = 3 per arm), not as a finding.
- **S4 arm C (task 83).** The attacker's lifecycle rule also expires noncurrent versions; without it the versioned log bucket keeps old versions and the loss would be zero by construction.
- **Infrastructure (task 83).** The marker bucket named in PROTOCOL P2 and S3 server access logs for the log bucket (separate bucket) are now in `infra/aws`.
- **Scope (task 84).** Not catalogued and not claimed: Azure diagnostic-setting narrowing or redirection, Entra ID diagnostic settings, workspace/table purge or deletion, DCR transformations, deleting the logs storage account; AWS UpdateTrail with multi-Region or global service events off, DeleteSubscriptionFilter, PutDataProtectionPolicy, suspending log-bucket versioning, Config StopConfigurationRecorder. Listed in THREAT_MODEL.md §5 and the paper.
