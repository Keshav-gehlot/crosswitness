# Literature access and wording audit, 15 December 2026

## Scope

This check follows the open novelty and related-work items in `docs/paper/SUBMISSION_CHECKLIST.md` and `AUTOPILOT.md`. It does not claim to be a systematic review or an independent peer review.

## Full-text access checks

| Work | Relevant known relation | Access checked | Status |
|---|---|---|---|
| Clintford, Saravanan & Elappila (2026), GHOST, DOI 10.1109/ICONICA70605.2026.11736814 | Detects missing CloudTrail/CloudWatch evidence for AWS Lambda; closest overlap with missing-evidence detection | IEEE Xplore abstract and metadata; direct PDF endpoint returned HTML, not a PDF | Full text unavailable here; task 66 remains open |
| Agnick & Alharthi (2026), QUEST, DOI 10.1109/IC2E69790.2026.00037 | Scores forensic readiness under benign CloudTrail configurations | IEEE Xplore abstract and metadata; direct PDF endpoint did not return a PDF | Full text unavailable here; task 66 remains open |
| Aslan, Abdel Halim & Aboalenen (2025), DOI 10.1007/978-3-032-09562-6_3 | Cloud incident-response evidence collection challenges and workflow | Publisher PDF endpoint returned a client-challenge HTML page; public abstract/metadata only | Full text unavailable here; task 21 remains open |
| Sanda, Pawar, Vedala & Shrivas (2026), DOI 10.1007/978-3-032-09802-3_9 | Cloud-forensics workflow that includes an anti-forensics module; Keshav Shrivas is a coauthor | Springer chapter page and preview checked; full chapter endpoint returned a client-challenge HTML page | Full text unavailable here; task 21 remains open; inspect for self-citation and contribution overlap when obtained |
| Park et al. (2026), DOI 10.1016/j.fsidi.2026.302146 | DaaS evidence fragmentation and attribution across Azure/AWS | Published article was read in full per `reading-notes-2026-12-11.md` §10 | Complete; not a study of control-plane log impairment |
| Dhooghe et al. (2026), DOI 10.1109/DSN69566.2026.00036 | Controlled repeated attacks in AWS, Azure and GCP with logs assumed intact | Full paper read per `reading-notes-2026-12-11.md` §5 | Complete; closest controlled multi-provider measurement precedent |
| Khan (2026), DOI 10.1109/ACCESS.2026.3722848 | Kubernetes evidence horizons and collection before retention loss | Full paper read per `reading-notes-2026-12-12.md` §8 | Complete; its evidence-horizon concept is credited |

The local search covered the repository, Downloads and Codex attachment directories for matching PDFs. The IEEE endpoints returned HTML (GHOST) or a gateway error (QUEST); the Springer chapter endpoints returned a client-challenge page. These responses establish an access barrier only, not the papers' full contents.

## Paper changes made

- Removed the broad sentence implying no published work measures the quantities.
- Recast the contribution as a question and planned evaluation, not an established novelty or “first” claim.
- Named GHOST and QUEST among the closest related work, with their distinct known scopes.
- Corrected the comparison-table row: the isolated accounts are planned, and the sample-size plan is pre-pilot while the preregistration remains unfrozen.
- Rewrote the search-limit paragraph to say explicitly that the search was bounded and cannot establish absence of prior work.

## Still required

1. Obtain full text for the four unavailable works through SRM library access or author-supplied PDFs.
2. Read them and update the per-work comparison and kill-criterion assessment, especially GHOST, the closest work on missing cloud evidence.
3. Re-run the broader venue and database search and log the actual results and limits.
4. Revisit the novelty language only after those steps and after measured campaign results exist. Independent human scholarly review remains necessary before submission.
5. Once the full Sanda et al. (2026) text is available, check contribution overlap and disclose the coauthorship accurately; do not infer that Keshav Shrivas and Keshav Gehlot are the same person.
## Additional full-text read: CUSTOS v3

Srinivasan and Paramadilok, “CUSTOS: Toward Forensic-Ready Zero Trust at the Capture-Containment Boundary,” arXiv:2608.17068v3 (1 Sep 2026), read from the full arXiv HTML on 15 Dec 2026. The paper proposes a Forensic Management Point that sequences tiered, rate-limited workload capture before defender-routed destructive containment. It reports a controlled real-container race: concurrent capture and direct SIGKILL lost the planted artifact in 1,000 trials; the sequencing barrier captured before releasing the same kill in all 1,000. Its matched comparison reports 200/200 transient-artifact recovery for sequencing and no transient-artifact recovery for the periodic snapshot-chain baseline at either cadence; it also reports containment delay, storage, and workload suspension costs. The authors state that in-kernel enforcement and adversarial self-destruction can bypass the barrier, and that some production integrations remain outside the evaluation.

Relation to CROSSWITNESS: CUSTOS is close prior art for measuring evidence-loss races and for comparing event-triggered capture with periodic preservation. Its evidence is volatile workload memory/session state, and its destructive event is defender-routed containment (with adversarial self-destruction treated as a bypass), not a cloud-provider control-plane operation that impairs audit logging or deletes provider records. It does not establish or rule out novelty for tenant-side, cross-source measurement of AWS/Azure audit and resource logs. This narrows the proposed distinction; it does not establish novelty. Source: https://arxiv.org/html/2608.17068 (sections II-B, III-C, V-B-3, VI-C, VI-D, VI-G and VI-H).

## Additional provider documentation: AWS Recycle Bin lock/unlock (V11)

- https://docs.aws.amazon.com/ebs/latest/userguide/recycle-bin-lock.html – read-directly (PR #2 integration, 15 Dec 2026): "Recycle Bin lets you lock Region-level retention rules at any time." "A locked retention rule can't be modified or deleted, even by users who have the required IAM permissions." "When you lock a retention rule, you must specify an unlock delay period. ... You cannot modify or delete the retention rule during the unlock delay period." "The unlock delay period must be 7 to 30 days." "You can't lock tag-level retention rules, or Region-level retention rules that have exclusion tags."
- https://docs.aws.amazon.com/ebs/latest/userguide/recycle-bin-unlock.html – read-directly: "After you have unlocked the retention rule, you must wait for the unlock delay period to expire before you can modify or delete it." "You can't bypass the unlock delay period."
- https://docs.aws.amazon.com/ebs/latest/userguide/recycle-bin-delete-rule.html – read-directly: "When you delete a retention rule, it no longer retains new resources in the Recycle Bin after they have been deleted. Resources that were sent to the Recycle Bin before the retention rule was deleted continue to be retained in the Recycle Bin according to the retention period defined in the retention rule."
- `botocore` `rbin` service model (`UnlockRule`, `DeleteRule`, `UpdateRule`, `GetRule`, `ListRules`, `LockRule`): verified by `tests/test_aws_operation_names.py`. Catalogued as `V11` and look-alike `B19` (renumbered from PR #2's `V8`/`B16` because `claude/coding-tasks-2026-12-14` already assigned `V8`–`V10` / `B16`–`B18`).
