# CROSSWITNESS: study notes on the related-work papers (7 Dec 2026)

**How each paper was read**
- **Full text:** the 7 uploaded PDFs (CELF was uploaded twice).
- **Abstract and metadata only:** the IEEE and ScienceDirect links, which are paywalled.
- **Not reached:** the two Springer chapters, which blocked automated access.

Each entry gives what the paper does, what it shows, its limits, and what it means for CROSSWITNESS. "Gap" means the specific thing the paper does not do that CROSSWITNESS does.

---

## A. Closest to the novelty claim

### 1. Gupta, Bagga, Abraham, "Cloud Evidence Lifecycle Framework (CELF)", *MethodsX* 17 (2026) 104075 (full text)
- **What it does:** a six-stage, log-centric forensic method for multi-tenant AWS. The stages are tenant context, evidence surface, log-centric preservation, structured collection, cross-service examination, and attribution and isolation. It maps them onto CloudTrail, S3 Object Lock (Compliance Mode), MFA delete, AWS Config, VPC Flow Logs, CloudWatch and Athena, and aligns them with **NIST SP 800-201**.
- **Validation:** two tenants in eu-north-1, with a simulated breach of cross-tenant S3 access, a security-group change and exfiltration attempts.
  - CloudTrail captured 100% of the executed API actions.
  - Attempts to delete or overwrite *archived* logs were blocked by Object Lock, and the log-file-validation hashes matched.
  - Timelines across services aligned to within ±1 s.
- **Weaknesses:**
  - The five "forensic robustness" scores (0–100, baseline vs CELF) come with no stated scoring method.
  - There is a single run and no repetitions.
  - There is no data release, and the paper says "no data was used".
- **Gap:** CELF **assumes the logging configuration stays intact**. Its threat is post-hoc deletion of archived logs. It never exercises operations that stop or narrow *collection*: StopLogging, PutEventSelectors, deleting diagnostic settings, or shortening retention. Its stated limits are AWS only, IaaS only, no container visibility, and lost ephemeral workloads.
- **Use in the paper:** the strongest "preservation by configuration" baseline. CROSSWITNESS measures what happens when an adversary with control-plane rights changes that configuration. Also cite NIST SP 800-201, which CELF follows.

### 2. Lowetz, Shepard, Coffman, "Anti-forensics Under Scrutiny", IEEE ISDFS 2024 (abstract)
- **What it does:** a **dataset of VM images** provisioned in a popular cloud and populated with user activity. Anti-forensic techniques were then applied *inside the VMs* to destroy, disrupt and obfuscate that activity. The images were acquired in a common forensic format and analysed for what could still be reconstructed.
- **Finding:** many techniques make recovery highly unlikely or impossible.
- **Gap:** this is **in-guest, disk-image anti-forensics**. It does not cover control-plane logging, provider audit streams, or how recoverability changes over time.
- **Correction:** our earlier draft described it too broadly, as general "obfuscation in the cloud". It is now worded precisely.

### 3. Mohiddin, Hussain, Chakkaravarthy, "AFTID", IEEE InCACCT 2025 (abstract)
- **What it does:** hybrid machine learning (Isolation Forest and autoencoders for anomalies, Random Forest for classification) that detects **tampering with log content**: obfuscation, timestamp alteration and deletion. It adds Merkle-tree or blockchain hashing and takes backups when it raises an alert.
- **Evaluation:** detection accuracy, response time, integrity-verification reliability and false-positive rate. The abstract gives no numbers.
- **Gap:** it targets *edits to records*, not *legitimate reconfiguration of what gets recorded*. It does not measure loss per operation or recovery windows, and it is not specific to AWS or Azure.
- **Use in the paper:** closest to TEDD in aim. TEDD differs by ranking control-plane operations by their measured evidence impact.

### 4. Badiujjaman & Alfa (2026), Zenodo preprint
- Only the title was found. **Still unread, and the main remaining novelty risk.**

---

## B. Evidence that disappears over time (supports RQ0's premise)

### 5. Shin & Moon, "Cloud Database Forensics in Practice: Azure SQL Database", *IEEE Access* 13 (2025) 204168–204178 (full text)
- **What it does:** repeats three on-premises SQL Server recovery techniques (transaction log via fn_dblog, buffer pool, data page via DBCC) in Azure SQL Database (PaaS) after a controlled DELETE of 5 of 10 rows.
- **Findings:**
  - The transaction log was readable at first, but **its contents disappeared automatically after some time, and the authors found no deterministic rule for how long**. They rate it "medium recoverability, short-term validity".
  - The buffer-pool view could be queried but was useless without the page ID from the log.
  - DBCC PAGE is blocked, so page carving is impossible.
- **Limits:** Azure SQL only; one table and one deletion event; access granted by the owner. There appear to be no repeated trials or timing measurements.
- **Use in the paper:** direct motivation. A PaaS evidence source has a real but **unmeasured** recovery window. CROSSWITNESS measures such windows with repeated trials and confidence intervals, for control-plane operations.

### 6. Okoye, Karim, Onik, Baggili, "SoK: Anti-Forensics Evolution, Platform Coverage, and Mobile Residual Evidence", DFRWS USA 2026 (full text)
- **What it does:** a systematic review of 197 anti-forensics studies from 2005–2024.
- **Findings:**
  - Data fabrication now dominates, and AI-driven anti-forensics appears only in multimedia.
  - **Only 2 of the 197 studies are cloud-domain.**
  - **Cross-platform validation is rare (3.0%).**
  - Mobile anti-forensics tends to **displace rather than erase evidence**, with 93 residual observations across 18 studies.
- **Use in the paper:**
  - Cloud anti-forensics is under-studied, which supports the need for RQ0.
  - Cross-provider validation is rare, which supports AWS plus Azure.
  - "Displaces rather than erases" mirrors the **survivor set** idea.

---

## C. Tamper-evident and secure logging (protects records, not configuration)

### 7. Zhao, Shoaib, Hoang, Hassan, "Nitro", ACM CCS 2025 (full text)
- **What it does:** a tamper-evident Linux audit logger built on eBPF, with no kernel recompilation, a new security definition, parallel MAC signing and a two-level cache.
- **Threat model:** an adversary who eventually gains root. Logs written before root is gained stay tamper-evident.
- **Findings:**
  - Prior tamper-evident loggers (KennyLoggings, QuickLog2) **lose 31–98% of logs under load**. Nitro loses close to none.
  - The authors separate this **overload loss from tampering**.
- **Note:** KennyLoggings is the defence from Paccagnella et al.'s CCS 2020 "Logging to the Danger Zone" paper, and it uses forward-secure MACs, not a TEE. This confirms the earlier correction to our [19].
- **Use in the paper:** host-level record integrity. The distinction between loss and tampering parallels our evidence states "not collected" vs "deleted".

### 8. Fugkeaw et al., "PQ-ABL", *IEEE TCC* 14(2) (2026) 1098–1114 (abstract)
- **What it does:** lattice-based CP-ABE for access control, AES-GCM for payloads, and a Merkle root per epoch anchored on a blockchain. Verification latency is 31.8% lower than prior schemes.
- **Notable point:** the paper argues that **periodic anchoring leaves temporal windows that insiders can exploit**. That is a time-window argument like ours, but about integrity verification.
- **Gap:** it protects records an insider might alter or delete. It does not address an identity that stops collection.

### 9. Chaulagain & Lee, "FA-SEAL", ACSAC 2024 (abstract)
- **What it does:** forensic analysis over encrypted, cloud-stored audit logs with selective disclosure. It segments and clusters logs for ingestion at scale.
- **Evaluation:** the AIT dataset plus 8 attack scenarios. Its causal graphs match those from fully decrypted logs.
- **Gap:** confidentiality of outsourced logs, not log impairment.

### 10. Awuson-David et al., "BCFL logging", *FGCS* 122 (2021) 1–13 (abstract)
- **What it does:** permissioned blockchain and smart contracts for log integrity, chain of custody and GDPR compliance. Initial tests suggest it improves acquisition.
- **Gap:** it preserves logs that are collected. It does not cover collection that has been stopped.

---

## D. Acquisition, preservation and investigation frameworks

### 11. Purnaye & Kulkarni, "BiSHM", *Open Computer Science* 12 (2022) 154–170 (full text)
- **What it does:** an AI agent at the **hypervisor** (KVM and OpenNebula, Libvirt) classifies VM activity as evidence or not, triggers memory dumps, and stores them in a simple blockchain.
- **Findings:**
  - Random forest reaches about 0.99 F1 on its own synthetic dataset.
  - Only about 21% of memory-dump volume is kept as evidence.
  - Small inconsistency: the text says 79 files and 17.3 GB, but Table 10 says 78 files and 60 GB.
- **Limits:** needs **hypervisor access**, so it suits a provider or private cloud, not a tenant. It covers memory evidence only.
- **Use in the paper:** contrast with VEPA, which is tenant-side, read-only, triggered by control-plane operations, and scheduled against measured recovery windows.

### 12. Morić et al., "Forensic Investigation Capabilities of Microsoft Azure", *Electronics* 13 (2024) 4546 (full text, skimmed)
- **What it does:** a descriptive analysis of Azure forensic tooling (Monitor, Log Analytics, Sentinel, Data Explorer and KQL, Unified Audit Log) plus a ransomware case study using Activity Logs, sign-in logs and Sentinel.
- **Gap:** it treats log integrity as handled by immutable storage and assumes the logs are available. It never considers an adversary who removes diagnostic settings or shortens retention.

### 13. Malik et al., "Cloud Digital Forensics: Beyond Tools, Techniques, and Challenges", *Sensors* 24 (2024) 433 (full text, skimmed)
- **What it does:** a broad survey covering breaches, market growth (about 16.5% CAGR), a tool list that includes CloudTrail, and challenges by forensic phase. It stresses timely capture and retention to avoid gaps in the evidence trail.
- **Coverage:** no treatment of anti-forensics or log impairment.
- **Use in the paper:** background citation only.

### 14. Sanda, Pawar, Radha, "Cloud forensic readiness by leading CSPs: a survey", *Computing* 104(9) (2022) 2005–2030 (abstract)
- **What it does:** documents the forensic workflows of the leading providers and compares the forensic services they provide.
- **Use in the paper:** provider-readiness background. It is already cited.
- **Related:** Sanda's PhD thesis (University of Hyderabad) is titled "Cloud Virtual Machine Forensics – An Anti-forensic Perspective".

### 15. Gulec & Guvensan, "LLM-based detection of cloud attacks", IEEE ICoABCD 2025 (abstract)
- **What it does:** a scoring method that ranks cloud attack techniques, a dataset framework (316,518 logs, about 42k labelled), and LLM-based anomaly detection with 93% accuracy and 98% precision.
- **Use in the paper:** detection on cloud logs. Not about impairment.

### 16. Your last link is a different paper from the one I expected
- `S2666281726001526` is **"An API-based cloud forensics framework for collaboration tools: A case study of Slack"**, *FSI: Digital Investigation* 58 (2026) 302195. It is **not** Park et al. 2026 (302146), which the paper cites.
- It is about SaaS acquisition through APIs. It's useful only if you want to cite API-based acquisition, so I have not added it.

### 17–18. Not reached: Sanda et al. 2026 (IFIP) and Aboalenen et al. 2025 (ISBCom)
- Springer blocked automated access, so I found no abstract for either.
- Keep the existing citations generic, or read both through the SRM library before submission.

---

## What the paper should change (applied in the .tex)
1. **Lowetz 2024:** describe it as in-guest VM-image anti-forensics, not control-plane logging.
2. **AFTID:** describe it as detecting tampering with log content. TEDD's difference is ranking legitimate reconfiguration by measured impact.
3. **CELF:**
   - Add that its validation tests deletion of *archived* logs, which Object Lock blocks.
   - Add that it does not exercise operations that stop or narrow collection.
   - Cite NIST SP 800-201.
4. **Shin & Moon:** add that the log disappeared after an interval the authors could not predict, observed in a single trial. This motivates repeated, timed measurement.
5. **SoK (Okoye 2026):** add it to the intro and related work, using the 2-of-197 cloud studies figure, the 3.0% cross-platform validation figure, and "displaces rather than erases".
6. **BiSHM:** hypervisor-level and memory-only, so it contrasts with VEPA.
7. **PQ-ABL:** add its point about the temporal window in periodic anchoring.
8. **Nitro:** add its distinction between overload loss and tampering.
9. **Metadata fixes:** volume and pages for PQ-ABL, BCFL, Sanda 2022, CELF and BiSHM.
