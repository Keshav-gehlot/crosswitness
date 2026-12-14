# Verification pass, 14 Dec 2026

Requested by Keshav: verify everything, leave no open loops, confirm the novelty still holds and that every
claim in the paper is justified. Commits `69fe98b`, `9c4c8f1` on `claude/coding-tasks-2026-12-14`.

## 1. Paper claims checked against code, data and sources

| Claim in the paper | Checked against | Result |
|---|---|---|
| 8 attacks, 7 variants, 12 look-alikes, 3 held-out | `catalogue.load()` | Holds; abstract, RQ0 and RQ1 now name the held-out B13–B15 (were missing) |
| 16 pinned rules (8 Elastic AWS, 3 Elastic Azure, 2 Sigma, 2 Sentinel, GuardDuty) | `baselines.json`, engine keys | Holds |
| No pinned rule matches V1–V3, V6, S5, S6, S8 | `matched_operations` per rule | Incomplete – V7 also unmatched; added |
| Only V5's S3 object calls are data events | `catalogue.logged_by_default` | Incomplete – B10 too; fixed |
| Markers every 60 s from t0 − 10 min | `collect/markers.py`, PROTOCOL P2 | Incomplete – 60 s to t0 + 1 h, then 15 min; fixed |
| Defender: ReadOnlyAccess + trail-key decrypt; Reader roles | `infra/aws/main.tf`, `infra/azure/main.tf` | Out of date – also Lake queries, EBS direct reads, evidence-key decrypt via EBS, Azure snapshot read link (SAS); fixed, and the SAS disclosed as the one state-changing action (S7 arm D measures it) |
| TEDD-v1.0.0: eight signals, discounts, floor 0.05 | `tedd_rules.json` | Holds, except the retention signal also covers B12; fixed |
| n = 39 → ±0.15; n = 12 → ±0.25 | `stats.wilson` | ±0.150 and ±0.246; holds |
| Greedy by value density, EDF tie-break; DP equals exhaustive search | `vepa.py`, `test_vepa.py` | Holds |
| 48 documentation-prediction arms (24/14/10); supplement Doc column | `doc_predictions.json` | Holds; 15/15 scenarios match |
| 71 cells, 2,974 runs, ≈ 7,200 trial-days | `scripts/campaign_size.py` | Holds |
| V7: 24 h pending, expiry typically within 72 h | botocore 1.44.23 CloudWatch Logs model | Holds (quoted text checked) |
| MITRE ATT&CK v20.1 T1685.002, Defense Impairment | attack.mitre.org (live) | Holds |
| Dhooghe 35 attacks, 10 + 10 runs, 45–48 % / 65–88 % | reading notes (read in full 11 Dec) | Holds |
| Okoye 2 of 197 cloud, 3 % cross-platform; Zhao 31–98 % | reading notes | Holds |
| Operation names checked against botocore and RBAC lists | `test_aws_operation_names.py`, `test_azure_operation_names.py` | Enforced by tests |
| 15 references | OpenAlex by DOI (reference-lookup tool) | 15/15 verified; no undefined citations or references |

## 2. Contradiction found and fixed

PROTOCOL P5 required "at least three control runs per cell per wave". S5 arm B has three free
diagnostic-setting slots per wave in its one test subscription, so the rule left no slot for trials, and
the plan's "8 waves ≈ 272 days" ignored controls (with controls in their own slots: 11 waves ≈ 374 days).
The S5 runbook still quoted the superseded n = 39. Fix: a slot-limited exception in P5 – each trial's
control is the same markers, at the same offsets, in the baseline setting's workspace, which receives the
same stream and is never changed. That workspace takes no slot. The S5 runbook, EXPERIMENT_PLAN and the
paper now state about ten months of calendar time for S5 arm B. **Keshav confirms the exception at the freeze.**

## 3. Novelty

New searches on 14 Dec (web, extended mode; research index of arXiv and biomedical papers; 40 titles, five
abstracts) found no work that measures what log-impairing or evidence-destroying control-plane
operations destroy or how fast. **Kill criterion not met; the narrowed claim of 13 Dec stands.** One
boundary is now recorded under "Not novel": ordering capture ahead of an event that destroys evidence is
prior work (CUSTOS 2026, Khan 2026); VEPA claims only budgeted, deadline-checked, read-only copying driven
by measured windows of adversarial operations. Its deadline benefit also depends on the pre-registered
stop condition. Still unread in full, behind SRM sign-in: GHOST, QUEST, CAPE (task 66), Aboalenen 2025,
Sanda 2026 (task 21).

## 4. Open loops that remain, and why

None is a defect; each needs data that does not exist yet or a decision that belongs to Keshav.

- **Needs the campaign (task 9):** every `\TBM` in the paper (results, sample-size table, zero-window
  operations, disclosure dates, conclusion figures), tasks 47, 55, 56.
- **Needs Keshav's decision:** freeze and stop-condition thresholds (52); the slot-limited control
  exception (52); the RQ2 design choice – a pooled pre-specified contrast or more savable-loss scenarios
  (EXPERIMENT_PLAN); S4 arm C trail-per-trial or seeded copies; title and reference cap (86, which also
  decides whether GHOST and CUSTOS are cited).
- **Needs a person or an account:** legal confirmation (54), Zenodo dataset release (20), library papers
  (21, 65, 66), artifact DOI (57), Turnitin (58), supervisor review (59), SRM e-mail, biography, AI-use and
  COI block before submission, ethics forms.
- **Software review:** internal review #2 (task 51) has not been run.

## 5. Checks run

514 tests pass (cloud workspace and Keshav's PC); `terraform fmt` and `validate` pass for AWS and Azure on
the PC; full PDF 9 pages, condensed 8, supplement 2, no undefined references.
