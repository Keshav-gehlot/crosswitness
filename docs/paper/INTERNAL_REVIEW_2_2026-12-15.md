# Internal review #2, 15 Dec 2026 (task 51)

One adversarial end-to-end read of the full build (10 pages) after review #1's fixes, the 14 Dec
verification pass and Keshav's 15 Dec decisions. Run in the drafting session itself, not by an outside
reader: it can catch drift between paper and code, not judgement errors the drafting session shares.
Every finding below was checked against the code, data or sources before it was fixed.

## Findings

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | **Major** | The paper promised RQ1 results "when all discounts are set to one and when each is halved or doubled", but the evaluation harness, which "regenerates every table", produced no such table. | `evaluate._discount_sensitivity` and `table_tedd_sensitivity` (alert rates at τ and attack-over-benign AUC for 18 variants); test added. On synthetic data, removing all discounts raises the benign alert rate from 0.24 to 0.98 and drops the AUC from 0.88 to 0.54: TEDD's separation rests on its look-alike signals, which is what RQ1's held-out set must test. |
| 2 | **Major** | "Written in Python using only the standard library at run time" was no longer true of the repository (collector: botocore and the Azure CLI; web application: FastAPI, SQLAlchemy). | Scoped to the core (graph, TEDD, VEPA, ECAL, statistics, evaluation) and the other parts' dependencies named (long build); short build says "its core". |
| 3 | Moderate | Stop condition: the paper said "every class-(a) cell" while the plan proposes "≥ 90 %", and "few" was undefined. | Paper: "nearly every … few …, its two thresholds set in the pre-registration"; the numbers stay Keshav's decision at the freeze. |
| 4 | Moderate | The control rule as stated ("at least three per cell") omitted the slot-limited exception that S5 arm B depends on (it appeared only in a long-build calendar sentence). | Protocol sentence in both builds now states the exception. |
| 5 | Minor | "Before the pilot we froze" the documentation predictions, while the pre-registration is deliberately not frozen. | "Before any trial we fixed, in a dated commit, …". |
| 6 | Minor | Running header: stale date (12 Dec) and the withdrawn title. | Date 15 Dec; short title "CROSSWITNESS: Measuring and Preserving Evidence Lost to Cloud Log Impairment". |
| 7 | Minor | An internal note ("Sole author (Keshav, 14 Dec 2026).") printed in the author line. | Removed. |
| 8 | Minor | Metrics paragraph did not name the sensitivity analysis or define "rank". | Rank defined as the probability that an attack run outscores a benign run; sensitivity named (long build). |

Checked and found sound: the threat model and assumptions; RQ0 states and censoring; the graph's
leave-one-trial-out construction; TEDD's signals and discounts against `tedd_rules.json`; VEPA's
formulation (EDF feasibility on one worker is exact; without the budget the problem is 1||ΣwⱼUⱼ, Lawler
& Moore); ECAL's definitions; RQ2's descriptive comparisons, confirmatory contrast and p floors; the
baseline counts and coverage statement; related work and the novelty boundary against the 14 Dec searches;
all 26 references (verified 15 Dec); the ethics section (its open items are Keshav's).

## Outcome

Two major findings, both now fixed. The automation's stopping rule ("two reviews with no new major
issue") is **not** met: review #3 (task 88) should run after these fixes, ideally by a reader outside the
drafting session (task 59, supervisor).

Builds after the fixes: full 10 pages, condensed 8, supplement 3; no undefined references.
