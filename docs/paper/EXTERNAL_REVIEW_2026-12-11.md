# External AI review of the draft (11 Dec 2026) and responses

Keshav pasted an AI-generated review of the 8-page draft (overall 6.2/10, "major revision"). It is an AI reading, not a human or journal review. Each point was checked against provider documentation before acting.

| # | Point | Checked | Response |
|---|---|---|---|
| A | Empirical claims ahead of the evidence | Valid | Abstract rewritten: "framework … evaluation design; the campaign has not yet been run, so no measured results are reported". Results stay TBM until task 9. |
| B | Azure Activity Log is kept natively; deleting a diagnostic setting affects the export | Confirmed (Microsoft Learn: entries cannot be changed or deleted, kept 90 days; resource logs exist only through a diagnostic setting) | S3 hypothesis split into "resource logs not collected" and "exported Activity Log copy stops; native log remains a witness"; catalogue, table and a new "Provider recovery features" paragraph. |
| C | EBS Recycle Bin and incremental snapshots | Confirmed (EBS User Guide: only exclusively referenced blocks are removed; matching retention rule keeps the snapshot restorable) | S6 hypothesis rewritten; restorable-by-owner-only snapshots are recorded as *inaccessible* for the read-only defender; κ records Recycle Bin rules and sibling snapshots. |
| D | Lake eligibility and account provenance | Valid | Limitations: the artifact records the account's Lake eligibility, region and available APIs (task 62 still Keshav's). |
| E | Literal selector comparison causes false positives | Valid | B1 runs measure those false positives; semantic comparison on a common corpus named as future work. |
| F | Minimum observed window is not a guaranteed bound; censoring | Valid | Wording changed; right-censoring at the horizon and minimum/median/distribution reporting added (paper and EXPERIMENT_PLAN.md). |
| — | VEPA needs a formal model; gap against the exact optimum of the same instances | Valid | Optimisation problem added as an equation; gap stated as against the exact optimum of the same instances across budgets, deadlines and durations. |
| — | TEDD discounts look arbitrary | Partly valid (they are fixed in advance on purpose) | Sensitivity analysis added (all ones; each halved and doubled). |
| — | MITRE T1562.008 → T1685.002 | Confirmed (attack.mitre.org: T1685.002, ATT&CK v20.1, created 14 Apr 2026) | Introduction and bib entry updated; old ID mentioned. |
| — | S3 Lifecycle expirations not in CloudTrail; server access logs best effort | Confirmed (Amazon S3 User Guide) | Added to the provider-recovery paragraph for S4; κ records server access logging. |
| — | CloudTrail digests: integrity, not availability | Valid | ECAL integrity definition now says so. |
| — | n = 39 per cell? multiplicity? | Valid | Stated per cell; Holm across defences. |
| — | Okoye 2026 is mobile, not cloud | Already handled | The draft already says "on mobile platforms … RQ0 asks whether". |
| — | Date 12 Dec | Intentional | The draft goes to the guide on 12 Dec. |
| — | Biography claims | Keshav's | Left for Keshav (task 53). |
| — | Figure 1 hard to read | Already vector (TikZ) | No change; the review probably saw an older PDF. |
| — | Run the RQ0 campaign; validate TEDD/VEPA on real data | Valid, blocked | Task 9 (needs cloud accounts and spend). |
