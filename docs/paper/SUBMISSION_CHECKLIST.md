# Submission checklist — IEEE Transactions on Dependable and Secure Computing (TDSC)

Venue changed 4 Dec 2026 (Keshav: all papers go to IEEE). Items that referred to the DFRWS template or deadline need re-checking against the TDSC author guidelines.

✅ done · ❌ not done (task) · ⏳ waiting on real experiments. Task numbers refer to the AUTOPILOT.md queue as re-planned on 9 Dec 2026.

| Item | Status |
|---|---|
| Ethics: every rule in ETHICS_AND_INTEGRITY.md §1 met; *Ethical considerations* section in the paper (authorisation, data, disclosure, residual risk) | ✅ section written (task 41); legal confirmation ❌ task 54 (Keshav) |
| Author list and order agreed in writing (ICMJE); COI statement; AI-use statement naming every tool | ❌ task 53 (Keshav: author list); ✅ COI and AI-use statement (task 46) |
| Coordinated disclosure done for any vulnerability or blind spot found (dates recorded), or N/A stated | ❌ task 55 (Keshav, after task 9) |
| Pre-registered hypotheses and analysis plan before experiments; ≥3 independent runs; 95 % CIs and effect sizes; no benchmarking crimes | ✅ plan and analysis written (task 35); ❌ freeze task 52 (Keshav) |
| Similarity check (Turnitin/iThenticate via SRMIST) run on the final PDF | ❌ task 58 (Keshav) |
| Internal constructive + adversarial reading (labelled in-project) done and fixes re-read; human reader (supervisor) before submission | ⏳ internal reviews #1–#3 done (tasks 50, 51, 88), #3 still found major issues, now fixed; ❌ supervisor task 59 |
| Legal points in LEGAL_NOTES.md confirmed in writing by SRMIST legal cell or guide | ❌ Keshav – task 54 |
| Supervisor review reply recorded in SUPERVISOR_REVIEW.md (decision + must-fix list) | ❌ Keshav – task 59 |
| Artifact: tagged release, pinned deps, one-command reproduction, figure/table → script map, DOI archive downloaded and checked | ✅ harness and statement (tasks 36, 37); ❌ release + DOI task 57 (Keshav) |
| Length: full version ≤11 pages and condensed version 7–8 pages both build from one source (`\longonly`/`\shortonly`); page counts recorded here – see PAPER_LENGTH_PLAN.md | ✅ 25 Dec 2026: full 11, condensed 8, supplement 5 (see below) |
| Template and page limit confirmed (TDSC: CS journal template; 12 pages incl. refs + bios, ≤18 with US$220/page charges) | ✅ docs/paper/IEEE_AUTHOR_GUIDELINES.md – apply in task 16 |
| Abstract 100–200 words, no maths or references | ✅ 137 words, tested (task 45) |
| AI-generated content disclosed in Acknowledgments (system, sections, how used) | ✅ task 46 (Keshav to confirm wording) |
| Anonymisation | ✅ not required – TDSC offers no double-anonymous review |
| Novelty claim vs closest prior work | ❌ No novelty/priority claim is made in the revised paper; the experiment has not run. The search and claim limits are documented in `docs/NOVELTY.md`. GHOST, QUEST, Aboalenen et al. 2025, and Sanda et al. 2026 remain unread in full because IEEE/Springer endpoints did not provide the PDFs; tasks 21 and 66 remain blocked pending library access or supplied files. Park 2026 and Dhooghe 2026 were read in full; tasks 64 and 19 are complete. Task 22 search record and `tests/test_search_record.py` are complete. The 13 Dec internal review was AI-assisted, not independent peer review. Related-work scope and wording were revised on 15–16 Dec; novelty readiness remains draft.
| Related work complete, references verified | ⏳ Partial. The active bibliography has 28 BibTeX entries. The current draft cites Dhooghe, Khan, GHOST, QUEST, CUSTOS, Aboalenen et al. 2025, and Sanda et al. 2026. Task 86 checked the prior 26 records by DOI or title; the two added Springer records were checked against publisher metadata on 16 Dec. `tests/test_paper_citations.py` checks citation-key integrity, not source-content accuracy. Four closest-work full texts remain outstanding (tasks 21 and 66); complete a final citation-to-source/content audit after those reads. The previous “exactly 15 references” count is obsolete.
| Threat model and assumptions | ✅ tasks 26, 28 |
| Reproducible methodology (runbooks, Terraform) | ✅ tasks 6, 27, 29, 7, 8 |
| Baselines | ✅ implemented and described (tasks 14, 34; task 18 done 11 Dec: 16 shipped rules pinned with IDs and versions in docs/BASELINES.md; not yet implemented or compared) |
| Statistics: 95% CIs, effect sizes, repeated runs | ✅ design and code (tasks 15, 35); results ⏳ task 9 |
| Measured results from real isolated accounts | ⏳ task 9 (Keshav), then task 56 |
| Threats to validity and limitations | ✅ task 42 |
| Ethics and legal statement (authorised test accounts only) | ✅ task 41 |
| Data and code availability, reproducibility artifact | ✅ statement (task 37); DOI ❌ task 57 |
| Publication-quality figures | ⏳ pipeline figure added 11 Dec; data figures wait on task 9 (task 47) |
| Title uses "Mitigating"; abstract within limit | ✅ |

## Page counts (latest first)
- 25 Dec 2026, live session: full 11, condensed 8, supplement 5 (pdfinfo; local pdflatex + bibtex); no undefined references, no overfull boxes. The hidden AI-use and funding block must still fit when it is restored: the full version has room, the condensed one has little.
- 13 Dec 2026, live session at Keshav's request (references cut from 53 cited works to 15: CELF, Shin & Moon, Okoye SoK, Nitro, BiSHM, Morić, Lowetz, AFTID, Gulec, Sanda 2022, PQ-ABL, FA-SEAL, BCFL from his shared PDFs, plus Dhooghe 2026 and Khan 2026; Malik 2024 dropped as the least load-bearing shared paper; 8 dated URL footnotes replace 12 documentation, rule and practitioner entries and the Springer chapter cited only for CloudTrail delivery delay, now Tracebit's measurement; sentences resting on dropped references rewritten or removed; Badiujjaman row removed from the closest-work table): full 8, condensed 7, supplement 2 (pdfinfo; local pdflatex + bibtex, TeX Live 2023 with texlive-publishers, CI commands); 15 \bibitem in each .bbl; no undefined references, no overfull boxes. The same toolchain gave 9, 8 and 2 before the change.
- 13 Dec 2026, 05:07 IST paper run (task 67: Table 1's S5 hypothesis now 'Blob data expires earlier; workspace data after a 30-day wait'; the Protocol paragraph's offsets sentence now says horizons pass each documented wait (34 days for Log Analytics) and undocumented completion times are censored; supplement timing table updated and its TEDD table's last column narrowed from 8.2 to 7.8 cm): full 9, condensed 8, supplement 2 (pdfinfo; local pdflatex + bibtex, TeX Live 2023 with texlive-publishers, CI commands). The same toolchain gives 9, 8 and 2 for the tree before this change. Condensed pages 7 and 8: 78 and 77 non-empty lines before, 80 and 77 after (pdftotext -layout, counting every non-blank line, so not comparable with the 78/80 recorded at 03:07). No undefined references, no overfull boxes. Within limits (full ≤11, condensed ≤8); the condensed version has no spare line left on page 7, so the next addition to both versions needs an equal cut.
- 13 Dec 2026, 03:07 IST paper run (task 25: Introduction's "no published work" sentence narrowed to operations that deliberately impair logging, with Khan 2026 cited; the SoK 197-studies parenthetical moved to \longonly to pay for it; Discussion credits Dhooghe's control-run design; Novelty-boundary dates 2–13 Dec and 'first page of each result list' stated, 'peer-reviewed or not' removed): full 9, condensed 8, supplement 2 (pdfinfo; local pdflatex + bibtex, TeX Live 2023 with texlive-publishers, CI commands). The same toolchain gives 9, 8 and 2 for the tree before this change; condensed last page 78 text lines before and after (page 7: 80 → 79; pdftotext -layout). No undefined references, no overfull boxes. Within limits (full ≤11, condensed ≤8).
- 12 Dec 2026, 05:07 IST paper run (task 24: Novelty-boundary sentence narrowed and Khan 2026 cited in both versions; a \longonly HunterAgent sentence; CIAF entry corrected): full 9, condensed 8, supplement 2 (pdfinfo; local pdflatex + bibtex, TeX Live 2023 with texlive-publishers, CI commands). The same toolchain gives 9, 8 and 2 for the tree before this change; the condensed version's last page went from 75 to 78 text lines (pdftotext -layout; page 7 has 80). No undefined references, no overfull boxes. Within limits (full ≤11, condensed ≤8), with almost no room left in the condensed version.
- 11 Dec 2026 late evening, after the external-review fixes (Acknowledgments hidden): full 9, condensed 8, supplement 2; no overfull boxes or undefined references. Within limits.
- 11 Dec 2026 evening, after the pipeline figure and the related-work rewording: full 8, condensed 8, supplement 2 (local pdflatex, TeX Live 2023 + texlive-publishers; no undefined references, no overfull boxes in the main paper). Within limits (full ≤11, condensed 7–8).
- 11 Dec 2026, main after the sections were aligned with the implementation (tasks 28–46): full 8, condensed 7, supplement 2 (pdfinfo in the CI `paper` job, Ubuntu texlive-publishers; no undefined references). Limits: full ≤11, condensed ≤8 – both within, so no cut was needed. The PDFs are the job's `paper-pdfs` artifact; the PDFs committed in docs/paper/ are older.
- 11 Dec 2026, PR #1 branch commit 162fa8a (task 19): full 7, condensed 7 (pdfinfo; pdflatex + bibtex, TeX Live 2023 with IEEEtran from texlive-publishers). The same toolchain gives 6 and 6 for the branch before this change (bdb376a), so the Dhooghe paragraph and the \longonly comparison table add one page to each build. Limits: full ≤11, condensed ≤8 – both within.
- 3 Dec 2026, main: full 5, condensed 5 (compsoc journal template applied).

## Recorded 3 Dec 2026
- Abstract 167 words (TDSC 100–200), no maths or citations.
- Pre-registration: EXPERIMENT_PLAN.md drafted 3 Dec 2026; not frozen (Keshav fills the [Keshav: …] fields, then records date + commit).
