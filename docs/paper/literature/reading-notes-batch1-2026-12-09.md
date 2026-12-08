# CROSSWITNESS: reading notes, batch 1 (9 Dec 2026)

Eight papers read in full from the PDFs Keshav uploaded. Twelve files arrived, but four were exact duplicates (Sanda ×3, BCFL ×2, Slack ×2).

## The gap these eight papers leave open

Every preservation paper here (BCFL, FA-SEAL, PQ-ABL) assumes a log record has already been written and protects it from then on. None of them models an attacker who has control-plane rights and stops the record being written in the first place (for example StopLogging, deleting a trail, or removing an Azure diagnostic setting).

The only paper here that measures evidence loss (Lowetz 2024) measures it on guest-VM disks, not on provider control-plane telemetry, and only on AWS.

Nothing in this batch measures how much AWS and Azure control-plane evidence survives a privileged anti-forensic action, or how quickly it disappears. RQ0 stays open as far as this batch goes.

## Paper by paper

### Lowetz, Shepard, Coffman 2024: "Anti-forensics Under Scrutiny" (IEEE ISDFS), 10.1109/ISDFS60797.2024.10526470
- **What they did:** built 20 dd images of EC2 Ubuntu instances and applied Harris's four anti-forensic categories: hide (rm, steghide), destroy (shred, wipe), eliminate sources (disabling rsyslog, the systemd journal and Bash history) and counterfeit (touch, chown). They imaged each instance immediately afterwards and analysed the images blind in Autopsy and FTK Imager.
- **What they found:** most of the techniques defeated recovery. Disabling logs left no trace of the activity, and even a single overwrite made the data unrecoverable.
- **Dataset:** 10.7281/T1/FFU0LR
- **Scope:** guest OS (data plane) only, AWS only. No CloudTrail, no Azure, no measurement over time, a single region and t2.micro instances.
- **Novelty risk:** low. This is the closest empirical precedent, so cite it and draw the contrast explicitly: they measured the guest disk, we measure provider control-plane telemetry. Reusing Harris's taxonomy would let us line the two up.
- **Rating:** ★★★, keep as a key citation.

### Mohiddin, Hussain, Chakkaravarthy 2025: "AFTID" (IEEE InCACCT), 10.1109/InCACCT65424.2025.11011338
- **What they claim:** a hybrid ML detector (Isolation Forest, autoencoder and Random Forest) plus Merkle or blockchain hashing to catch tampering with cloud logs: 96.5% accuracy and a false-positive rate of 1–5%.
- **The problem:** the only dataset they cite ([20]) is NSL-KDD, a network-intrusion benchmark. The paper evaluates no cloud provider logs and no tampering events.
- **Novelty risk:** none.
- **How to use it:** at most, cite it as prior "cloud-log anti-forensics" detection work that was never evaluated on provider telemetry. Word it neutrally.
- **Rating:** downgrade to ★.

### Gulec, Guvensan 2025: "Novel LLM-Based Detection of Cloud Attacks" (ICoABCD), 10.1109/ICOABCD67551.2025.11470869
- **What they did:** scored ATT&CK techniques by how often they appear in threat reports to pick a top ten, wrote attack and recovery scripts for AWS, and generated 316,518 log records, about 42,000 of them labelled. An LLM detector driven by prompt rules reached 93% accuracy and 98% precision.
- **Coverage:** the top ten includes Indicator Removal, Inhibit System Recovery and Data Destruction, each mapped to the CloudTrail, S3 access, VPC Flow or ELB logs that record it. Impair Defenses (disabling cloud logs) is not in the top ten.
- **How to use it:** cite it in the detection section. It is also evidence that datasets built by ranking techniques on prevalence leave out log impairment. AWS only, and no Azure.
- **Rating:** ★★

### Sanda, Pawar, Radha 2022: "An insight into cloud forensic readiness by leading CSPs" (Computing 104:2005–2030), 10.1007/s00607-022-01077-2
- **What it covers:** a survey of AWS, Azure and GCP forensic workflows (log, disk and memory acquisition), which hash and encryption algorithms each uses, legal hold and object hold, and comparison tables.
- **Warning:** the retention figures are from 2021 and have no date attached. They give AWS as 1 day–10 years custom with "indefinite" by default, Azure as 7 days free and 30–730 days paid, and GCP as 400 days for security logs. They also do not separate CloudTrail Event History (90 days) from trails. Do not quote these numbers. Take current values from the provider documentation.
- **Rating:** ★★ for background and CSP readiness.

### Fugkeaw et al. 2026: "PQ-ABL" (IEEE TCC 14(2)), 10.1109/TCC.2026.3681599
- **What it is:** lattice-based CP-ABE for access control, AES-GCM for log payloads, and one Merkle root per epoch anchored on a blockchain. Verification costs O(N) per epoch and O(log N) per record. They report verification latency 31.8% lower and computation cost 38.6% lower than earlier schemes.
- **Threat model:** an insider tampering at the hypervisor or storage layer, plus quantum attacks.
- **Gap:** it protects records after they are written and does not address an attacker who suppresses records at the source.
- **Rating:** ★★, contrast in related work.

### Chaulagain, Lee 2024: "FA-SEAL" (ACSAC), 10.1109/ACSAC63791.2024.00065
- **What it is:** searchable symmetric encryption for Linux Audit logs stored in the cloud, with modes 0–2 (mode 2 uses dynamic SSE). The cloud provider and the investigator are both treated as honest-but-curious.
- **Their own limitation:** if the device is compromised, the current cluster of logs is exposed.
- **Scope:** host-level audit logs, not provider control-plane logs.
- **Rating:** ★ to ★★, contrast only.

### Awuson-David et al. 2021: "BCFL logging" (FGCS 122:1–13), 10.1016/j.future.2021.03.001
- **What it is:** a design-science (DSRM) Hyperledger Fabric framework that uses smart contracts for log integrity and chain of custody and addresses GDPR.
- **Evaluation:** a single case study on a local VMware Ubuntu VM, not on a real provider.
- **Rating:** ★★, as the blockchain-preservation baseline.

### Kim, We, Choi, Park 2026: "API-based cloud forensics framework for collaboration tools: Slack" (FSI: Digital Investigation 58, 302195)
- **What it is:** acquisition from Slack through two routes: the Internal API, reverse-engineered by MITM, and the Open API with OAuth. It collects messages, thread replies and files and verifies their integrity.
- **Scope:** SaaS evidence acquired with authorised privileges. The threat model explicitly excludes privilege abuse.
- **Rating:** ★, as a recent FSI precedent for API-based acquisition.
- **To check:** the corresponding author is Myungseo Park. Confirm whether this is the "Park 2026" on the forward-citation list.

## Next steps
- Sanda 2022, Kim 2026 and Gulec 2025 have been added to literature-2021-2026.md, and AFTID has been downgraded there.
- The ★★★ items that are still unread: Badiujjaman 2026 (Zenodo), the Thakur 2026 artifact, and Gupta 2026 (MethodsX).
