# Experiment plan (pre-registration) — CROSSWITNESS

**Status: DRAFT, NOT YET PRE-REGISTERED.** Written 3 Dec 2026 from the paper's own evaluation section by the drafting session (Claude). It becomes a pre-registration only when Keshav freezes it: record the date and the commit hash under "Freeze" below, before any test data, real backup, real capture or cloud measurement is analysed. After the freeze, every change goes into the deviations log with date and reason; nothing is edited silently. Fields marked [Keshav: …] are decisions for the author.

## Freeze
- Frozen on: [Keshav: date] · commit: [Keshav: hash] · ethics/legal prerequisites met: [Keshav: record reference]

## Questions and hypotheses
- RQ0 (measurement, no direction): for each operation × configuration κ × evidence source in the catalogue, the proportion of trials in each of the seven evidence states (docs/runbooks/PROTOCOL.md P4), the observed recovery window w, and the survivor set. Primary outcome: p̂ of loss per cell with its 95 % Wilson interval, and w (shortest and median over lost trials).
- H0-doc (agreement with the documentation, task 68): for every cell (arm, evidence source) RQ0 reports whether the measured state and recovery window agree with the frozen prediction in docs/DOC_PREDICTIONS.md (src/crosswitness/data/doc_predictions.json). A window agrees if the documented window lies inside the measured window's 95 % interval (for censored cells: the measured lower bound does not exceed the documented bound). Reported per class (a stated, b vague or implied, c undocumented); the prediction table is frozen together with this plan and never edited after the pilot starts.
- H1 (detection): over attack runs (S1–S8 and V1–V7) and benign look-alike runs (B1–B12), TEDD-v1.1.0 at threshold τ has a lower benign alert rate than the any-catalogue-operation rule at an attack alert rate no more than 0.05 below it, and ranks attack runs above look-alike runs better than each pinned rule (src/crosswitness/data/baselines.json). V1–V3, V6, B6–B8 and B11 are included only if the test account has CloudTrail Lake (queue task 62); otherwise they are excluded and the exclusion is reported. Look-alike runs are analysed in two groups, fixed now and before any measurement: B1–B12, whose distinguishing features TEDD's signals were written from, and the held-out H1–H3 (src/crosswitness/data/scenarios.json, `held_out_for`), which no signal may name (the rule loader refuses it). H1 is tested on B1–B12 and reported, without a hypothesis, on H1–H3; H3 is reported with and without the organisation minimum given to TEDD.
- H2 (preservation): at each budget, TEDD+VEPA keeps at least the ECAL coverage of every pinned rule+VEPA, and spends less copy cost on benign runs than the any-operation rule+VEPA; under a budget shared by all alerts in a window, TEDD+VEPA keeps more coverage than the any-operation rule+VEPA. VEPA's optimality gap against exhaustive search is reported on instances of ≤ 20 copies. Continuous replication without a detector (every at-risk stream copied on a fixed schedule; intervals 15 min, 1 h, 6 h, 24 h) is reported beside TEDD+VEPA on coverage and copy cost per day; the comparison is coverage per unit cost, with no direction hypothesised (task 69).
- RQ3: latency per event, API calls, bytes and storage per component; reported, no hypothesis.

## Design
- Configurations κ: the single-account baseline (infra/aws, infra/azure) and the landing-zone configuration κ_LZ (infra/aws-lz: organisation trail into a separate log-archive account; infra/azure-lz: Activity Log routing enforced by built-in policy into a workspace in a separate archive subscription), in scope per Keshav (14 Dec 2026). Every scenario runs under both; survivor sets are reported per configuration.
- Accounts: isolated AWS and Azure test accounts owned by the project only, deployed from infra/aws and infra/azure (the plans refuse any account not on the allow-list); Azure resources tagged MSOBB; no flooding or denial of service; provider vulnerabilities handled by docs/paper/DISCLOSURE_PLAN.md before any publication. BLOCKED until Keshav provides accounts and budget.
- Pilot: 3 trials per cell, used only to fix the offsets; not analysed for hypotheses.
- Main campaign: n = 39 trials per cell (95 % Wilson half-width ≤ 0.15 at p = 0.5, `crosswitness.stats.wilson_trials_needed(0.15)`), benign look-alikes with the same n as their attack; control runs interleaved (PROTOCOL.md P5). Exception: arms whose horizon exceeds 7 days run n = 12 trials in parallel (Keshav, 14 Dec 2026; layout below).
- Randomise scenario order within a session with a recorded seed; record region, time, CLI and API versions per trial.
- Results written in the results-directory format of src/crosswitness/evaluate.py with provenance "measured".

## Long-horizon layout (queue task 74)

Arms whose horizon exceeds 7 days cannot run as 39 sequential trials. Decision (Keshav, 14 Dec 2026): **n = 12** for these cells, run in parallel, with one Azure test subscription and the AWS arms in ap-south-1 and ap-south-2. At n = 12 the 95 % Wilson interval is 0.25–0.75 when 6 of 12 trials lose a marker (half-width 0.25, against 0.15 at n = 39), 0–0.24 when none does and 0.76–1 when all do (`crosswitness.stats.wilson(k, 12)`): enough to tell "never", "always" and "sometimes" apart, not to estimate a rate in between. The short-horizon cells of the same arms (for example the +24 h observations of every V4 arm-B trial) keep their own counts.

Each trial needs its own copy of whatever the operation changes (the isolation unit), and the provider's limits on that unit decide how many trials run at once. Limits below are from the provider pages read on 15 Dec 2026 (search excerpts of the official pages, quoted): CloudTrail "Trails per Region | 5 ... This quota cannot be increased" and "Event data stores | 10 ... This includes event data stores in any lifecycle stage" (AWS CloudTrail User Guide, Quotas); "up to 10,000 general purpose buckets per AWS account" (S3 User Guide); 100,000 customer managed KMS keys per Region (KMS Developer Guide, Resource quotas); 1,000,000 log groups per Region (CloudWatch Logs quotas); "up to 20 account-level retention policies in each Region" (PutAccountPolicy, botocore 1.45.0); "Maximum number of diagnostic settings per resource | 5" and no workspace limit outside the legacy Free tier (Azure Monitor service limits); 250 storage accounts per region per subscription by default (Azure subscription and service limits).

| Arm | Horizon | Seeding before t0 | Isolation unit per trial | Binding limit | Trials at once | Calendar for n = 12 |
|---|---|---|---|---|---|---|
| S5 A | +34 d | 32 d | a workspace (default 90 d, lowered to 30 d) and a marker storage account whose blob logs go to it through its own diagnostic setting | storage accounts, 250 per region | 12 | 66 d |
| S5 B | +34 d | 5 d | as S5 A, with StorageBlobLogs given an explicit total retention of 90 d that the arm cuts to 4 d | as S5 A | 12 | 39 d |
| S5 B-AA | +34 d | 5 d | a workspace receiving the subscription Activity Log through a subscription diagnostic setting; the arm cuts AzureActivity | 5 diagnostic settings on the subscription, one held by the baseline | 4 (one wave) | 39 d |
| S4 C | +14 d | 2 d | a bucket holding a copy of the trail's seeded log files, with its own lifecycle configuration (PutBucketLifecycleConfiguration replaces a bucket's whole configuration, so trials cannot share one) | 10,000 buckets | 12 | 16 d |
| V7 A, B, C | +8 d | 31 d | a log group under its own prefix `/cw/v7/<trial>/` and its own account-level retention policy | 20 retention policies per Region; 2 Regions give 40 for 36 trials | 18 per Region | 39 d |
| V4 B | +9 d | 1 h | a KMS key and a trail encrypting with it into a trial prefix; the trail is deleted after the +24 h delivery observations (DeleteTrail keeps the log files), the key stays pending deletion | 5 trails per Region, not increasable, one held by the baseline: 4 per Region, 8 in 2 Regions | 8, then 4 the next day | 11 d |
| V2 A | +8 d | 1 h | an event data store | 10 per Region including stores pending deletion; only if the account has Lake (task 62) | 6 per Region | 9 d |

Notes. (1) S5 arm B moves to StorageBlobLogs because routing the Activity Log into twelve workspaces would need twelve diagnostic settings on one subscription, which allows five; the AzureActivity version (B-AA) runs once with four trials and is reported separately, with its wider interval (0–0.49 for 0 of 4). S3 arm A, which deletes a subscription diagnostic setting, does not run while B-AA holds the subscription's settings. (2) V2 arm A and V4 arm B previously ran the long horizon on one designated trial per session; with isolation units all 12 trials run to the horizon. (3) Cost is counted per arm in resource-days (workspaces, storage accounts, keys, stores, buckets held) and priced from the pilot with the cost weights Keshav fixes there; no price is taken from memory. (4) Calendar: the campaign's longest arm (S5 A, 32 days of seeding and a 34-day horizon) takes 66 days from its first seeding, so measured results for S5 A, S5 B and V7 cannot exist before about nine weeks after the campaign starts; this bears on the January target.

## Analysis
- One command: `python -m crosswitness.evaluate run RESULTS_DIR OUT_DIR` (all tables and figures).
- Proportions: Wilson 95 % intervals; differences of proportions: Newcombe hybrid interval.
- Coverage and times: seeded percentile bootstrap (10 000 resamples in the final run; seed in the output), difference intervals per baseline, Cliff's δ with Romano et al. magnitude labels.
- Tests: two-sided permutation test of the coverage difference per baseline; Holm correction across the pinned baselines.
- TEDD's value(e) = 1 for all sources in the primary analysis; any other weighting is secondary and reported as such.
- τ: [Keshav: threshold τ, chosen before the campaign]; the evaluation default is 0.5.
- Budgets: per-alert budgets {0, 1, 2, 3, 5, 8} copy units; shared budget per window: [Keshav: size and window].

## What Keshav must fill before the freeze
1. Freeze date and commit hash (above).
2. Ethics and legal record reference (LEGAL_NOTES.md §3, docs/ethics/).
3. Threshold τ and the shared-budget size and window.
4. Copy-cost weights (API call, GB read, GB egress) for the test accounts.
5. Whether Lake scenarios are in scope (task 62).
6. The session budget cap and the stop rule for spend.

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
- Configuration κ records, per trial: whether an EBS Recycle Bin retention rule matches (S6), other snapshots of the same volume (S6), Azure resource-log categories and Activity Log export destinations (S3), and S3 server access logging on the bucket (S4).

## Additions, 13 Dec 2026 (before any measurement; task 67, horizons against documented waits)
- Every arm's horizon covers the provider's documented wait before removal, recorded per arm in the catalogue (`documented_wait`) and checked by tests/test_runbooks.py: a fixed wait W needs W + max(24 h, 10 % of W); a typical bound B needs 2B; an unbounded wait needs twice any partial bound (docs/runbooks/PROTOCOL.md P3). Horizons that changed: S4 arm A +7 d and arm C +14 d; S5 arms A and B +34 d and arm C +7 d; S6 arm B +48 h; V2 arm A +8 d; V3 arm B +7 d; V4 arm B +9 d.
- Cells whose documented wait is typical or unbounded (S4 A and C, S5 C, V3 B) are right-censored by design: markers still retrievable at the horizon are reported as censored at the horizon, never as surviving the operation.
- S5 hypothesis corrected (catalogue and Table 1): workspace data is expected to be removed only after Azure Monitor Logs' 30-day wait (stated for a shortened table retention; implied for a shortened workspace default), and markers in AzureActivity are expected to survive arm A because that table keeps at least 90 days by default. A removal before the wait contradicts the documentation and is reported as a finding.
- Arms whose horizon is weeks long (S5 A and B, S4 C, V2 A, V4 B) cannot run their trials one after another; how many run in parallel, and therefore n for these cells, is fixed in the pre-registration (queue task 74) before the freeze (task 52).
- VEPA gap: computed against the exact optimum of the same generated instances, across budgets, deadlines and copy durations.
