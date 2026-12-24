# Paper values: sources, generation and remaining TBMs

**Status snapshot:** 18 December 2026. The campaign plan below is the current pre-pilot plan; it is not a final sample-size table.

This register tracks every paper value that is generated or still marked to be measured (TBM). A value may be inserted only from the source named below. Planned values, code snapshots and identity checks are not campaign measurements.

| Value / paper destination | Source and generation path | Status on 18 December 2026 |
|---|---|---|
| Core, app and test LOC; collected test count — Implementation section | `.venv/Scripts/python.exe scripts/paper_stats.py` on Windows or `python scripts/paper_stats.py` in the project environment writes `generated/repo_stats.tex`; `results_defaults.tex` loads it | Generated for this repository snapshot: 4,282 core LOC, 2,102 app LOC, 3,153 test LOC, 553 collected tests. Rerun at submission. The count is test discovery, not a test run. |
| Planned sample size, runs and trial-days — Supplement, “Planned trials per cell” | `python scripts/campaign_size.py` reads `docs/runbooks/` and writes `generated/campaign_plan.tex` | Regenerated from current runbooks on 18 Dec 2026: 84 cells, 3,542 planned runs including controls, 9,553 trial-days, including V11/B19. This is a pre-pilot plan, not the final sample-size table. |
| Final sample sizes and horizons — Supplement, “Planned trials per cell” | Conduct timing pilot; if needed, record a dated amendment to `EXPERIMENT_PLAN.md`; rerun `campaign_size.py` and rebuild the supplement | Pending the pilot. Do not describe the current plan as final. |
| RQ0 lost sets, recovery windows and 95% intervals, survivor sets, zero-window operations — Results, Discussion, Conclusion and Supplement | Run the isolated AWS/Azure campaign with controls and custody; export the collector bundle; run `python -m crosswitness.evaluate run RESULTS_DIR docs/paper/results`. This writes `results/paper_macros.tex` and `results/table_*.tex` | No campaign results are present. All associated paper values remain TBM. The collector/export/graph pipeline now carries interval endpoints into `stats.turnbull()`; empirical values await the isolated campaign. |
| Table 3 headline results — Evaluation Design | Same campaign evaluation; macro values in `results/paper_macros.tex` | Pending campaign data. Attack/benign alerts, ECAL coverage and benign-copy cost must come from measured runs. |
| RQ1 attack/benign separation, held-out results and TEDD sensitivity — Results, Conclusion and Supplement | Same campaign evaluation; `table_detection*` and `table_tedd_sensitivity` | Pending campaign data. |
| RQ2 coverage, shared-budget outcomes, confirmatory contrast and VEPA optimality gap — Table 3, Conclusion and Supplement | Same campaign evaluation; `table_ecal`, `table_shared_budget`, `table_confirmatory` and `table_vepa_gap` | Outcomes pending. The shared-budget design itself is fixed at 8 copy units per 24-hour window in `EXPERIMENT_PLAN.md` and already stated in the paper’s Defences subsection; it is not a measured result. |
| RQ3 compute cost per event and resource aggregation — Conclusion and Supplement | Same evaluation; `table_rq3_cost` and `table_rq3_components` | Host-local TEDD/VEPA compute timings and collector API-call, byte-transfer, vault-storage and cost-weight aggregation are implemented in `collect` and `evaluate`. Empirical campaign values await isolated-account trials. |
| Legal authorisation and ethics decision — Ethical Considerations | Obtain written authorisation/confirmation from the SRMIST legal cell or guide and the ethics committee’s written decision; cite the records in the paper | Pending. `LEGAL_NOTES.md` is a research note, not institutional approval. `docs/ethics/README.md` says the exemption request and Form A are drafts and nothing has been submitted. Do not cite either draft as approval. |
| Artifact DOI and archive contents — Data and code availability | Tag and archive the redacted results, custody logs with separately anchored head hashes, pinned dependencies and reproduction command on Zenodo; use the DOI returned by Zenodo | Pending the completed campaign and archived release. Do not invent or reserve a DOI in the paper. |

## How paper generation works

`results_defaults.tex` supplies red TBM macros when `results/paper_macros.tex` is absent. The main paper reads the generated repository statistics and result macros; the supplement reads the generated campaign plan and includes result tables from `results/table_*.tex`. After the campaign, run the evaluator against its real results directory and rebuild both TeX documents. Synthetic evaluation output is for layout checks only and is stamped **[SYNTHETIC: not a result]**; it must not enter the paper or artifact.

The sample-size script describes the planned design before the pilot. A pilot-driven change requires a dated preregistration amendment and regeneration. The shared-budget size is already fixed as a design constant; only observed coverage, starvation and cost under that budget await data.

## Campaign and approval gate

The campaign requires verified isolated test accounts/subscriptions, completed runbooks, required written authorisation and ethics decisions, and a separately anchored custody head. The app’s read-only identity check verifies an allowlist match only; it does not establish isolation or approval. No scenario operation or campaign data should be represented as complete until actual collector records exist and pass the result validation path.
