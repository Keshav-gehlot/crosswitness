# CROSSWITNESS — project brief

## In one line
Measure what control-plane anti-forensics destroys in AWS and Azure, and copy the evidence before it can be destroyed.

## Problem
An attacker with cloud control-plane access can destroy forensic evidence without touching a workload: narrowing CloudTrail event selectors, deleting Azure diagnostic settings, shortening retention or lifecycle rules, deleting snapshots, or deallocating workloads. Current detection alerts on the operation but does not reason about which evidence it destroys, how fast, or what survives.

## Pipeline
1. **RQ0 measurement study** — what each cloud operation destroys, how fast, and what survives.
2. **Measured evidence dependency graph** built from RQ0.
3. **VEPA** — read-only copies made *ahead* of an attack into a separate vault, at intervals that give the smallest worst-case loss for a budget. The worst case is known beforehand.
4. **TEDD** — an exact comparison of the logging configuration before and after a change: what is no longer recorded, and who still records it.
5. **ECAL** — what survives, and a certificate for how long the log can have been blind.
6. **TALLY** — what was read while the log was off, worked out from the provider's usage meter and a listing: records missing, upper bounds for any reader, and the files of a copy.

(Second version, 28 Dec 2026; TALLY added 29 Dec. The first one reacted to alerts and stays as the baseline; see ARCHITECTURE.md.)

## What to build
- Terraform/scripts for isolated test accounts (AWS and Azure).
- Runbooks for scenarios S1–S8: CloudTrail selector changes, Azure diagnostic-setting deletion, retention/lifecycle changes, snapshot deletion, workload deallocation — plus benign look-alikes.
- Measurement harness with hash/custody records.
- The evidence dependency graph.
- TEDD, VEPA and ECAL, tested on synthetic events.
- Baselines.
- Stats script with 95% CIs.
- Paper in LaTeX (IEEE Computer Society journal template; not anonymised, because TDSC offers no double-anonymous review), and a title that promises no more than the paper shows (since 15 Dec 2026 without "Mitigating").

## Target venue and dates
- Length (Keshav, 4 Dec 2026): full paper ≤11 pages, with a condensed 7–8-page version built from the same source – see PAPER_LENGTH_PLAN.md in the paper folder.
- IEEE Transactions on Dependable and Secure Computing (TDSC); alternative IEEE Transactions on Cloud Computing. (Changed 4 Dec 2026 from DFRWS DFC Americas 2027: Keshav decided all papers go to IEEE.)
- No deadline: TDSC takes submissions at any time. (The 11 Jan 2027 deadline belonged to DFRWS and fell away with it.)

## Status (2 Dec 2026)
- Repo bootstrapped: normalised CloudEvent schema, scenario catalogue (S1–S8 attacks, B1–B5 benign look-alikes; evidence-at-risk entries are hypotheses until measured), CI, AUTOPILOT.md queue and docs/paper/SUBMISSION_CHECKLIST.md.
- Readiness: draft. No paper text and no measured results yet.

## Blocked on Keshav
- Running the RQ0 measurements in real, isolated AWS and Azure test accounts (credentials and spend).
- Confirming the CFP details if the official page can't be reached by the agent.

## Rules
- Authorised lab use only; never touch production; VEPA is read-only.

## Publication standard
Written to the standard of a Q1/Q2 venue reviewer. Acceptance can never be guaranteed; the aim is that nothing a careful reviewer could reject it for is left unfixed.
- Keep a submission checklist for the target venue: template and page limit; anonymisation if double-blind; novelty against the closest prior work; complete related work; threat model and assumptions; reproducible methodology; baselines; statistics (95% CIs, effect sizes, repeated runs); threats to validity and limitations; ethics and legal statement; data and code availability; publication-quality figures; verified references.
- Never invent or embellish results, numbers, citations or novelty. Unmeasured results stay as marked placeholders; unverified citations become [CITATION NEEDED].
- A paper is not "submission-ready" while any placeholder, unverified citation, unrun experiment or synthetic-only result presented as final remains.
- Never commit secrets, credentials or raw/private datasets.

## Source of this brief
Compiled on 2 Dec 2026 (IST) from the project briefs Keshav gave the nightly build agents and from the repository state checked that night. Update this file when the plan changes.

## References, base paper and gap
See [REFERENCES.md](REFERENCES.md): checked references, the base paper(s), and the research gap this work targets.
