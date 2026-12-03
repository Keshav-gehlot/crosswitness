# Experiment plan (pre-registration) — CROSSWITNESS

**Status: DRAFT, NOT YET PRE-REGISTERED.** Written 3 Dec 2026 from the paper's own evaluation section by the drafting session (Claude). It becomes a pre-registration only when Keshav freezes it: record the date and the commit hash under "Freeze" below, before any test data, real backup, real capture or cloud measurement is analysed. After the freeze, every change goes into the deviations log with date and reason; nothing is edited silently. Fields marked [Keshav: …] are decisions for the author.

## Freeze
- Frozen on: [Keshav: date] · commit: [Keshav: hash] · ethics/legal prerequisites met: [Keshav: record reference]

## Questions and hypotheses
- RQ0 (measurement, no direction): for each operation in the catalogue, which evidence sources it destroys or degrades, the time to loss, and what survives (seven-state evidence table in the paper). Primary outcome: per operation × source, the proportion of trials in each state, with the observed recovery window.
- H1: TEDD separates attack scenarios S1–S8 from benign look-alikes B1–B5 with a higher evidence-weighted score than the shipped-rule baselines (Sigma, Elastic, Sentinel, GuardDuty, any-matching-operation rule), measured by ECAL.
- H2: under each fixed acquisition budget, VEPA preserves more evidence (ECAL coverage and completeness) than the baselines' default response; its optimality gap against an ILP solver is reported.
- RQ3: cost (latency, API calls, storage) of each component; reported, no hypothesis.

## Design
- Accounts: isolated AWS and Azure test accounts owned by the project only; "MSOBB" in Azure tenant names; no flooding or denial of service; provider vulnerabilities reported to the provider first (LEGAL_NOTES.md). BLOCKED until Keshav provides accounts and budget.
- Trials per cell: about 43 per operation × source cell (Wilson 95 % half-width ≤ 0.15 at p = 0.5), as in the paper's sample-size rule.
- Randomise the order of operations within a session; record region, time and service versions.

## Analysis
- Wilson intervals for proportions, bootstrap over trials for times; effect sizes for TEDD and VEPA against each baseline; Holm correction across baselines.

## Rules common to every analysis
- At least 3 independent runs per cell; 95 % intervals; effect sizes with their intervals; all runs reported, including failed and inconclusive ones.
- No benchmarking crimes (van der Kouwe et al., EuroS&P 2019): same inputs, same hardware class and versions for every system compared; versions and configurations recorded.
- Multiple comparisons: Holm correction across the primary hypotheses of this plan.
- Negative and null results are reported in the paper.

## Deviations log
| Date | Change | Reason | Effect on results |
|---|---|---|---|
