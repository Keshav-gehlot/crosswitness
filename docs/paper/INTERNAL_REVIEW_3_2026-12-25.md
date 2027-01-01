# Internal review #3, 25 Dec 2026 (task 88)

End-to-end read of both builds, the supplement and the code they describe, in one Claude session at Keshav's request. The
same session made the fixes. **Not an outside review.**

## Findings
| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | **Major** | The paper reported nothing: every result was "not measured", and the abstract said so. A TDSC reviewer could reject it for that alone. | New section "Results Without a Cloud Campaign": documentation windows per arm, rule reach, public-record replay, planner benchmark. Exploratory, kept apart from RQ0–RQ3. |
| 2 | **Major** | The abstract said 18 attack scenarios and 15 look-alikes; the catalogue and the body have 19 and 16. | Corrected; `tests/test_desk_results.py` now ties the abstract to the catalogue. |
| 3 | **Major** | The condensed version had grown to 9 pages (limit 8). | Back to 8; full stays at 11. |
| 4 | Moderate | B19 missing from the retention signal's look-alikes in the text and from the construct-validity caveat, though `tedd_rules.json` has it. | Added. |
| 5 | Moderate | Documentation predictions described as fixed on one date; V8–V11 were added on 16 Dec. | Both dates stated in the paper, the JSON and DOC_PREDICTIONS.md. |
| 6 | Moderate | $2^{1-k}$ was given as the smallest attainable p next to a one-sided test, whose floor is $2^{-k}$. | Both floors stated. |
| 7 | Moderate | S7 ignored a disk-age condition that Microsoft moderators describe. | Paper, runbook and plan updated; the split is Keshav's decision. |
| 8 | Moderate | VEPA has no executor for its copies; this was buried in a long paragraph of the full version. | "What is not built" paragraph in both versions. |
| 9 | Minor | The same limits of the literature search were repeated in four places; Related Work paragraphs ran together. | Stated once; paragraphs separated. |
| 10 | Minor | An all-"not measured" headline table; one table 45 pt too wide. | Table appears only once results exist; the supplement's too-wide table fixed as well. |

## Weaknesses that remain
- **No measured evidence loss.** The desk results narrow the question; they do not answer it. TDSC may still judge the paper incomplete without the campaign.
- The arm classes were assigned once, by one reader (AI-assisted). A second rater, ideally the guide, should re-code a sample.
- The replay corpus was largely recorded to exercise detection rules, so 30 of 37 says little about the field.
- GHOST, QUEST, Sanda 2026 and Aboalenen 2025 are still read only as abstracts, and two December 2026 preprints (NOVELTY.md, 25 Dec) are unread in full.

## Outcome
New major findings, so the automation's stopping rule (two consecutive reviews without one) is **not** met. The next review should be the guide's (task 59).
