# Filling the paper's [TBM] placeholders

Every red **[TBM]** in `crosswitness.tex` and `supplement.tex` is filled by generated files. Nothing is typed in by hand.

| Placeholder | Filled by | When |
|---|---|---|
| Lines of code, test count (Implementation) | `python scripts/paper_stats.py` → `generated/repo_stats.tex` | now; rerun at submission |
| Planned trials per cell (supplement §5) | `python scripts/campaign_size.py` → `generated/campaign_plan.tex` | now; a test fails if the file is stale |
| RQ0 results paragraph, zero-window operations, Table 3 (headline), shared-budget size, conclusion, RQ3 cost, supplement result tables | `python -m crosswitness.evaluate run RESULTS_DIR docs/paper/results` → `results/paper_macros.tex` and `results/table_*.tex` | after the campaign (task 9) |
| Final per-cell table, confirmed after the pilot | keep the planned table; remove the remaining `\TBM` only if the pilot changed nothing, or after a dated amendment | after the pilot |
| Artifact DOI | Zenodo release (Keshav) | at release |

Without `results/paper_macros.tex`, every result prints as a red **TBM**. The paper only reports numbers when this file exists.

A `paper_macros.tex` built from synthetic data sets `\CWsynthetictrue`. Every filled result then carries a red **[SYNTHETIC: not a result]** stamp. That build is for checking the layout only. A test (`test_no_synthetic_results_committed_to_the_paper`) fails if a synthetic macros file is committed.

Checking the layout with synthetic data (do this in a copy, never in `docs/paper`):

    cp -r docs/paper /tmp/pp
    python -m crosswitness.evaluate synth /tmp/synres
    python -m crosswitness.evaluate run /tmp/synres /tmp/pp/results
    cd /tmp/pp && latexmk -pdf crosswitness.tex
