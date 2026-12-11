# Experiment plan (pre-registration) — CROSSWITNESS

**Status: DRAFT, NOT YET PRE-REGISTERED.** Written 3 Dec 2026 from the paper's own evaluation section by the drafting session (Claude). It becomes a pre-registration only when Keshav freezes it: record the date and the commit hash under "Freeze" below, before any test data, real backup, real capture or cloud measurement is analysed. After the freeze, every change goes into the deviations log with date and reason; nothing is edited silently. Fields marked [Keshav: …] are decisions for the author.

## Freeze
- Frozen on: [Keshav: date] · commit: [Keshav: hash] · ethics/legal prerequisites met: [Keshav: record reference]

## Questions and hypotheses
- RQ0 (measurement, no direction): for each operation × configuration κ × evidence source in the catalogue, the proportion of trials in each of the seven evidence states (docs/runbooks/PROTOCOL.md P4), the observed recovery window w, and the survivor set. Primary outcome: p̂ of loss per cell with its 95 % Wilson interval, and w (shortest and median over lost trials).
- H1 (detection): over attack runs (S1–S8 and V1–V6) and benign look-alike runs (B1–B11), TEDD-v1.0.0 at threshold τ has a lower benign alert rate than the any-catalogue-operation rule at an attack alert rate no more than 0.05 below it, and ranks attack runs above look-alike runs better than each pinned rule (src/crosswitness/data/baselines.json). V1–V3, V6, B6–B8 and B11 are included only if the test account has CloudTrail Lake (queue task 62); otherwise they are excluded and the exclusion is reported.
- H2 (preservation): at each budget, TEDD+VEPA keeps at least the ECAL coverage of every pinned rule+VEPA, and spends less copy cost on benign runs than the any-operation rule+VEPA; under a budget shared by all alerts in a window, TEDD+VEPA keeps more coverage than the any-operation rule+VEPA. VEPA's optimality gap against exhaustive search is reported on instances of ≤ 20 copies.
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
- Configuration κ records, per trial: whether an EBS Recycle Bin retention rule matches (S6), other snapshots of the same volume (S6), Azure resource-log categories and Activity Log export destinations (S3), and S3 server access logging on the bucket (S4).
- VEPA gap: computed against the exact optimum of the same generated instances, across budgets, deadlines and copy durations.
