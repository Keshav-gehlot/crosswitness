# AUTOPILOT — CROSSWITNESS
## Queue
Target venue: IEEE Transactions on Dependable and Secure Computing (TDSC, Q1, rolling; Computer Society journal template; 12 pages incl. references and bios, up to 18 with overlength charges of US$220/page; abstract 100–200 words, no maths or references; NO double-anonymous option, so no anonymisation; max 2 submissions per author per month) – rules in docs/paper/IEEE_AUTHOR_GUIDELINES.md (read 4 Dec 2026); alternative IEEE Transactions on Cloud Computing (also no double-anonymous option). Length: full ≤11 pages + condensed 7–8-page version (PAPER_LENGTH_PLAN.md).
Readiness: draft
- [x] 1. Repo skeleton, CI, normalised CloudEvent schema, and validated RQ0 scenario catalogue (S1–S8 attacks + B1–B5 benign look-alikes); AWS operation names cross-checked against botocore.
- [x] 2. TDSC author guidelines read (4 Dec 2026) and recorded in docs/paper/IEEE_AUTHOR_GUIDELINES.md; SUBMISSION_CHECKLIST.md updated (no anonymisation, 12/18-page limit, 100–200-word abstract).
- [ ] 3. Verify the 9 Azure operation names in src/crosswitness/data/scenarios.json against Microsoft's resource-provider operations list; add a test that pins the verified list. If the docs are unreachable: BLOCKED: needs Keshav – confirm the names.
- [ ] 4. Raw-record normalisers: CloudTrail JSON and Azure Activity Log JSON → CloudEvent, with synthetic fixtures for every catalogue operation; raw_ref = SHA-256 of the canonical raw record.
- [ ] 5. Custody log: append-only JSONL with a SHA-256 hash chain (who/when/what/source hash), verify() that detects tampering or gaps; tests.
- [ ] 6. RQ0 measurement protocol + runbooks for S1–S8 and B1–B5 (docs/runbooks/): exact steps, what to observe, timing points, stop conditions, clean-up.
- [ ] 7. Terraform for an isolated AWS test account baseline (trail, log groups, bucket, EBS volume) — `terraform validate` only, no apply.
- [ ] 8. Terraform for an isolated Azure test subscription baseline (Log Analytics workspace, diagnostic settings, VM + disk) — `terraform validate` only.
- [ ] 9. BLOCKED: needs Keshav – run the RQ0 measurement campaign in real isolated AWS and Azure test accounts (needs cloud credentials and spend) — measured evidence-survival data for the paper.
- [ ] 10. Evidence dependency graph data model and loader (nodes: evidence sources; edges: "operation destroys/degrades source within Δt"), populated from RQ0 output; synthetic until real data exists.
- [ ] 11. TEDD v1: deterministic evidence-impact rules separating S1–S8 from B1–B5 using distinguishing features; tests on synthetic events.
- [ ] 12. VEPA v1: read-only acquisition scheduler under a budget (simulation only, never touches production); tests.
- [ ] 13. ECAL: evidence-survival metric definition + implementation + tests.
- [ ] 14. Baselines: alert-on-any-matching-operation and a Sigma-style rule set; comparison harness.
- [ ] 15. Stats script: bootstrap 95% CIs and effect sizes for TEDD/VEPA vs baselines.
- [ ] 16. Paper LaTeX skeleton in the venue template (IEEE Computer Society journal template, not anonymised – TDSC has no double-anonymous review; title uses "Mitigating"; AI-use statement in Acknowledgments); related work with verified references only ([CITATION NEEDED] otherwise).
- [ ] 17. Novelty (docs/NOVELTY.md): add the evasive variants (CloudTrail Lake event-data-store update/delete, federation changes) as scenarios next to S1–S8, cross-checked against botocore.
- [ ] 18. Novelty: baseline = shipped Elastic/Sentinel/Sigma rules + GuardDuty; compare in evidence-survived terms (ECAL), not alert counts. Read Park et al. 2026 and Sanda et al. 2022 in full and refresh the prior-art search; apply the kill criterion.
## Run log
- 2026-12-02 (IST) · research · Created repo from empty: Python package with normalised CloudEvent schema, RQ0 scenario catalogue (S1–S8 + B1–B5, evidence-at-risk entries marked as hypotheses), loader with integrity checks (every attack has a confusable benign look-alike), CI, this queue and the submission checklist. botocore cross-check caught a non-existent operation name (PutAdvancedEventSelectors) and it was removed · see git log on main · tests: pass (21) · skills: engineering:testing-strategy · next: task 2 (CFP details) · blockers: task 9 needs Keshav (real cloud accounts)
