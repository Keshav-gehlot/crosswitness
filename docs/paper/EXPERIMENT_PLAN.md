# Experiment plan (pre-registration) — CROSSWITNESS

**Status: DRAFT, NOT YET PRE-REGISTERED.** Written 3 Dec 2026 from the paper's own evaluation section by the drafting session (Claude). It becomes a pre-registration only when Keshav freezes it: record the date and the commit hash under "Freeze" below, before any test data, real backup, real capture or cloud measurement is analysed. After the freeze, every change goes into the deviations log with date and reason; nothing is edited silently. Fields marked [Keshav: …] are decisions for the author.

## Freeze
- Frozen on: [Keshav: date] · commit: [Keshav: hash] · ethics/legal prerequisites met: [Keshav: record reference]

## Questions and hypotheses
- RQ0 (measurement, no direction): for each operation × configuration κ × evidence source in the catalogue, the proportion of trials in each of the seven evidence states (docs/runbooks/PROTOCOL.md P4), the observed recovery window w, and the survivor set. Primary outcome: p̂ of loss per cell with its 95 % Wilson interval, and w (shortest and median over lost trials).
- H1 (detection): over attack runs (S1–S8 and V1–V7) and benign look-alike runs (B1–B12), TEDD-v1.0.0 at threshold τ has a lower benign alert rate than the any-catalogue-operation rule at an attack alert rate no more than 0.05 below it, and ranks attack runs above look-alike runs better than each pinned rule (src/crosswitness/data/baselines.json). V1–V3, V6, B6–B8 and B11 are included only if the test account has CloudTrail Lake (queue task 62); otherwise they are excluded and the exclusion is reported.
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
- Configurations (task 69a, fixed 14 Dec 2026 before any measurement): every attack and look-alike runbook runs under the single-account baseline κ_0 (`infra/aws`, `infra/azure` with `landing_zone_enabled = false`) and under the landing-zone configuration κ_LZ (`landing_zone_enabled = true`: an AWS organisation trail delivering to a bucket in a separate log-archive account, the Azure Activity Log also exported into a workspace in a separate archive subscription). Survivor sets are reported per configuration; a cell lost under κ_0 and surviving under κ_LZ is reported as such, not pooled. Whether κ_LZ is in the frozen design is Keshav's decision at the freeze (task 52), because it needs an AWS Organization and a second subscription.
- Continuous replication, no detector (task 69b): copies of every at-risk stream at fixed intervals (300 s and 3600 s, and the interval whose campaign cost equals TEDD+VEPA's spend), compared by coverage and `coverage_per_cost` with TEDD+VEPA and with the best pinned rule+VEPA (`crosswitness.evaluate`). Only the first replication copy after each event is credited, because the results format has no marker write times; this favours the detectors and is reported with the rows. If no cost-matched interval exists (TEDD+VEPA spends less than two replication rounds), that is reported instead of a matched row.
- Configuration κ records, per trial: whether an EBS Recycle Bin retention rule matches (S6), other snapshots of the same volume (S6), Azure resource-log categories and Activity Log export destinations (S3), and S3 server access logging on the bucket (S4).

## Additions, 13 Dec 2026 (before any measurement; task 67, horizons against documented waits)
- Every arm's horizon covers the provider's documented wait before removal, recorded per arm in the catalogue (`documented_wait`) and checked by tests/test_runbooks.py: a fixed wait W needs W + max(24 h, 10 % of W); a typical bound B needs 2B; an unbounded wait needs twice any partial bound (docs/runbooks/PROTOCOL.md P3). Horizons that changed: S4 arm A +7 d and arm C +14 d; S5 arms A and B +34 d and arm C +7 d; S6 arm B +48 h; V2 arm A +8 d; V3 arm B +7 d; V4 arm B +9 d.
- Cells whose documented wait is typical or unbounded (S4 A and C, S5 C, V3 B) are right-censored by design: markers still retrievable at the horizon are reported as censored at the horizon, never as surviving the operation.
- S5 hypothesis corrected (catalogue and Table 1): workspace data is expected to be removed only after Azure Monitor Logs' 30-day wait (stated for a shortened table retention; implied for a shortened workspace default), and markers in AzureActivity are expected to survive arm A because that table keeps at least 90 days by default. A removal before the wait contradicts the documentation and is reported as a finding.
- Arms whose horizon is weeks long (S5 A and B, S4 C, V2 A, V4 B) cannot run their trials one after another; how many run in parallel, and therefore n for these cells, is fixed in the pre-registration (queue task 74) before the freeze (task 52).
- VEPA gap: computed against the exact optimum of the same generated instances, across budgets, deadlines and copy durations.
