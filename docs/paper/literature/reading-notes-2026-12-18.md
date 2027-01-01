# Prior-art update — 18 December 2026

## Scope and search limits

This was a bounded public-web screen, not a systematic review or a complete venue search. Queries targeted timed measurement of evidence loss after cloud audit-log impairment, Azure diagnostic-setting deletion, and USENIX Security system-auditing papers. Follow-up venue-targeted queries also surfaced a closely related CCS 2020 system-auditing paper. The full texts of OMNILOG, HyperAudit, and the CCS 2020 paper were reviewed. It did not complete Scopus, Web of Science, ScienceDirect, or venue-by-venue searches across USENIX Security, IEEE S&P, CCS, and NDSS. A previous SciSpace search attempt returned a temporary service-unavailable error.

The scoped question for the novelty kill criterion remains: does a paper report timed, controlled observations of when AWS or Azure evidence stopped being retrievable after an operation that impairs collection, retention, or an evidence store? A result on system-level log integrity or availability is relevant prior work, but it only meets this criterion if it measures that provider-side operation and recovery outcome.

## OMNILOG — full paper read

Varun Gandhi, Sarbartha Banerjee, Aniket Agrawal, Adil Ahmad, Sangho Lee, and Marcus Peinado, “Rethinking System Audit Architectures for High Event Coverage and Synchronous Log Availability,” 32nd USENIX Security Symposium (2023), pp. 391–408. [Official USENIX paper page](https://www.usenix.org/conference/usenixsecurity23/presentation/gandhi); [full PDF](https://www.usenix.org/system/files/usenixsecurity23-gandhi.pdf).

The paper studies machine-level system-call auditing under operating-system/kernel compromise. It analyzes event coverage for 164 kernel-exploit proof-of-concept cases under existing audit policies and designs OMNILOG to protect generated entries synchronously in protected memory before eventual persistence. It prototypes the system on Arm and x86 and evaluates its overhead and logging performance. The relevant prior art is secure system-log availability and the race between event generation and protection.

**Boundary:** OMNILOG does not measure AWS CloudTrail, Azure Activity Log, or provider resource-log evidence after a tenant-privileged cloud control-plane operation changes collection or deletes stored evidence. Its event-coverage and synchronous-availability results concern local system-call auditing under OS compromise, so they do not meet the provider-operation kill criterion. They do preclude treating synchronous protection or the general risk of a log-protection race as a new idea.

## HyperAudit — full paper read

Renpeng Zhang, Kai Shen, Peng Jiang, Ding Li, Shujiang Wu, and Lei Wang, “HyperAudit: Towards User Transparent and Highly Efficient System Auditing for Cloud Platforms,” 35th USENIX Security Symposium (2026), pp. 593–612. [Official USENIX paper page and PDF](https://www.usenix.org/conference/usenixsecurity26/presentation/zhang-renpeng). The official USENIX record supplies the bibliographic metadata and abstract; no DOI is listed there.

HyperAudit isolates a guest-kernel-independent log collector using a hypervisor-assisted design and a dedicated Secure VM. Its threat model includes guest-kernel compromise and attempts to tamper with uncommitted pre-compromise traces through race and flooding attacks; the paper reports implementations for x86 and Arm. This is direct adjacent work on protecting machine-level system audit records under compromise.

**Boundary:** the study concerns the guest operating system's system-call logs and collector. It does not evaluate provider-managed audit/resource logs or measure how their retrievability changes after a cloud control-plane operation. It therefore does not meet the operation-specific provider-log kill criterion. It does establish hypervisor-isolated collection and pre-compromise log protection as prior art.

## Logging to the Danger Zone - full paper read

Riccardo Paccagnella, Kevin Liao, Dave Tian, and Adam Bates, "Logging to the Danger Zone: Race Condition Attacks and Defenses on System Audit Frameworks," ACM CCS 2020, DOI `10.1145/3372297.3417862`. The author-hosted full text is available at [Paccagnella et al.'s PDF](https://adambates.org/documents/Paccagnella_Ccs20.pdf); proceedings metadata is also recorded by the [University of Illinois publication page](https://experts.illinois.edu/en/publications/logging-to-the-danger-zone-race-condition-attacks-and-defenses-on/).

The paper measures Linux Audit's event-to-auditd-ingestion latency over 200 repetitions under syscall-burst loads. Median latency rises from 25 ms when idle to 111 ms after a burst of 100 calls and 230 ms after a burst of 250. In 100-run attack evaluations, a local attack with a 100-call burst concealed the entire trace, while the remote attack concealed 99% with no extra burst and 100% with a 50-call burst. The authors also demonstrate selective removal of intrusion-related events from the kernel buffer before commitment, then introduce KennyLoggings, which commits tamper-evidence synchronously in the kernel. Its application benchmarks report 8-11% overhead for the I/O-intensive workloads.

**Boundary:** this is direct prior art for a measured, attacker-exploitable window in which already-generated system-call records remain vulnerable before log commitment. The tested records are local operating-system audit events under host compromise, not provider-managed AWS/Azure audit or resource logs affected by a tenant control-plane operation. CROSSWITNESS must not claim the general event-to-commit race window or synchronous log protection as new; its proposed measurement remains specific to provider-side evidence retrieval across sources after specified cloud operations.

## Four closest full texts still unread

- **GHOST** (Clintford et al., IEEE ICONICA 2026; DOI `10.1109/ICONICA70605.2026.11736814`): the project has an abstract-level assessment only. A direct IEEE Xplore open attempt returned an internal tool error. A targeted exact-title/PDF web query did not surface an accessible manuscript in the returned results. This does not prove that no author copy exists.
- **QUEST** (Agnick and Alharthi, IEEE IC2E 2026; DOI `10.1109/IC2E69790.2026.00037`): abstract-level assessment only. The direct IEEE Xplore open attempt returned an internal tool error; targeted exact-title/PDF search did not surface an accessible manuscript in those results.
- **Aboalenen et al. (2025)**, “Enhancing Cloud Incident Response: Addressing Evidence Data Collection Challenges in Cloud Environments,” DOI `10.1007/978-3-032-09562-6_3`: the [Springer page](https://link.springer.com/chapter/10.1007/978-3-032-09562-6_3) exposes the abstract and marks the chapter as subscription content, with institutional login or purchase access. Full text remains unread.
- **Sanda et al. (2026)**, “A Comprehensive Workflow for Cloud Forensics,” DOI `10.1007/978-3-032-09802-3_9`: the [Springer page](https://link.springer.com/chapter/10.1007/978-3-032-09802-3_9) exposes the abstract and a subscription preview, with institutional login or purchase access. Full text remains unread.

The web searches were bounded and cannot establish that no author manuscript exists. Scopus and Web of Science were unavailable; their searches remain open. No access barrier was bypassed.

## Campaign-data status checked

`docs/paper/results/` does not exist. The workspace scan found synthetic result bundles explicitly marked `provenance: synthetic`, with accompanying metadata saying they are not measured results. The setup snapshot under `cw-data/observed/AZURE-SETUP-2026-12-15/` records zero campaign marker writes and no scenario operation executed. There are no real-cloud RQ0–RQ3 trial results in this record. Do not fill `[TBM]` macros, figures, or supplement result tables from the synthetic bundles, setup inventory, or plan outputs.

## Effect on the paper

OMNILOG, HyperAudit, and Paccagnella et al.'s CCS 2020 work are now cited as adjacent system-auditing prior art, including the measured local event-to-auditd-ingestion race. The manuscript continues to make no novelty or priority claim. The remaining gate is unchanged: read GHOST, QUEST, Aboalenen et al. 2025, and Sanda et al. 2026 in full; complete Scopus, Web of Science, and comprehensive venue searches where access is available; and run the authorized, preregistered real-cloud campaign before asserting empirical findings.
