# CROSSWITNESS — related papers, 2021–2026

Searched 7 Dec 2026 in OpenAlex, the Firecrawl research index (arXiv and PubMed Central) and the web.
Titles, authors, years, venues and DOIs are checked against indexes or official venue/publisher records. **Read in full so far (9 Dec 2026):** Lowetz 2024, AFTID 2025, FA-SEAL 2024, PQ-ABL 2026, BCFL 2021, plus Sanda 2022, Gulec 2025 and Kim 2026 (added below), Badiujjaman 2026 and Gupta 2026 (CELF). Dhooghe et al. DSN 2026 (added below) was read in part on 9 Dec and in full on 11 Dec 2026 (reading-notes-2026-12-11.md §5). 12 Dec 2026 (task 24): Khan 2026 read in full and HunterAgent read except its method derivations; the ★★ papers the draft cites (Nitro, BiSHM, Morić, CIAF) checked against the citing sentences, plus Advocate's abstract (reading-notes-2026-12-12.md §8–10). 13 Dec 2026 (task 25): the CONIT 2026 PaaS-readiness abstract added below; practitioner and provider sources of the adversarial review in reading-notes-2026-12-13.md. 18 Dec 2026: OMNILOG and HyperAudit read in full as adjacent system-auditing work; the closely related 2020 CCS paper by Paccagnella et al. is documented in reading-notes-2026-12-18.md because it falls outside this index's 2021–2026 range. Papers without a read-status annotation are still unread. Read each paper before citing it, and check venue indexing in Scopus or the Master Journal List when access allows.

Relevance key: ★★★ = must read (close to the RQ0 claim), ★★ = cite in related work, ★ = background only.

## 1. Novelty risks: read these first

| ★ | Year | Paper | Venue | ID | Why it matters |
|---|---|---|---|---|---|
| ★★★ | 2026 | M. G. Dhooghe, M. Park, J. Rhee, Y. R. Choe, C. H. Kim, "Measuring Attack Observability in Cloud Telemetry Logs: A Cross-Platform Analysis" (read in full 11 Dec 2026: does not meet the kill criterion; the closest work) | IEEE/IFIP DSN | 10.1109/DSN69566.2026.00036 | Measures which of 35 attacks AWS, Azure and GCP logs record, 10 runs each, but assumes logs stay intact and runs no log-impairment attack. Cite and contrast. Data: 10.5281/zenodo.19228517. |
| ★★ (read in full 18 Dec 2026; secure machine-level log availability, distinct threat model) | 2026 | R. Zhang, K. Shen, P. Jiang, D. Li, S. Wu, L. Wang, "HyperAudit: Towards User Transparent and Highly Efficient System Auditing for Cloud Platforms" | 35th USENIX Security Symposium | [USENIX paper page](https://www.usenix.org/conference/usenixsecurity26/presentation/zhang-renpeng) | Hypervisor-isolated guest audit collector protects pre-compromise system logs against guest-kernel race and flooding attacks; does not measure provider-side logs after cloud control-plane changes. |
| ★★ (read in full 18 Dec 2026; secure system auditing, distinct threat model) | 2023 | V. Gandhi, S. Banerjee, A. Agrawal, A. Ahmad, S. Lee, M. Peinado, "Rethinking System Audit Architectures for High Event Coverage and Synchronous Log Availability" | 32nd USENIX Security Symposium | [USENIX paper page](https://www.usenix.org/conference/usenixsecurity23/presentation/gandhi) | Offline analysis of 164 kernel exploit PoCs plus Arm/x86 prototypes; studies event coverage and synchronous availability of local system-call logs, not provider-side cloud evidence loss after control-plane operations. |
| ★★ (read 9 Dec: local lab, object-level data; does not meet the kill criterion) | 2026 | B. M. Badiujjaman, Y. M. Alfa, "A Residual-Artifact-Based Assessment of Forensic Reconstruction Capability After Anti-Forensic Cloud Manipulation" | Zenodo (preprint, not peer reviewed) | 10.5281/zenodo.23366604 | Title suggests it measures what survives after anti-forensic cloud manipulation, which is close to RQ0. Read it and apply the kill criterion in NOVELTY.md. |
| ★★★ | 2026 | D. Thakur, code and results for "Tamper-Evident and Privacy-Preserving Protection of Cloud Audit Logs: An Evaluation on AWS, Azure and GCP Telemetry" (files restricted; description read 9 Dec; **task 65 decision 16 Dec 2026:** keep out of manuscript citations unless manuscript is obtained) | Zenodo (artifact) | 10.5281/zenodo.24116603 | Public repo `github.com/deep1789/cloud-forensic-provenance` read (task 23): post-collection tampering only, no source-side log impairment. No manuscript PDF found in OpenAlex/Crossref/web search (16 Dec 2026). |
| ★★★ (read: AWS only; never tests stopping or narrowing collection) | 2026 | D. Gupta, D. Bagga, P. Abraham, "Cloud evidence lifecycle framework: a six-stage log-centric method for multi-tenant AWS forensic investigations" | MethodsX | 10.1016/j.mex.2026.104075 | Log-centric AWS forensic method. Check whether it treats log impairment or loss. |
| ★ (read: evaluated on NSL-KDD only, no cloud logs) | 2025 | S. K. Mohiddin, M. A. Hussain, D. M. Chakkaravarthy, "AFTID: Anti-Forensic Threat Identification and Detection Mechanism for Cloud Logs" | IEEE InCACCT | 10.1109/incacct65424.2025.11011338 | Anti-forensic detection on cloud logs, the same space as TEDD. |
| ★★★ | 2024 | C. Lowetz, G. Shepard, J. Coffman, "Anti-forensics Under Scrutiny: Assessing the Effectiveness of Digital Obfuscation in the Cloud" | IEEE ISDFS | 10.1109/isdfs60797.2024.10526470 | An empirical assessment of anti-forensics in the cloud, so the closest measurement-style prior work. |
| ★★ (abstract only, 12 Dec 2026: detects deleted Lambda logs from missing records, 10 trials, one platform; no loss window – full text needed, task 66) | 2026 | P. S. Clintford, K. Saravanan, M. Elappila, "Gap-based Heuristic Observation for Serverless Threats" (GHOST) | ICONICA 2026 (IEEE), pp. 1–6 | 10.1109/ICONICA70605.2026.11736814 | Closest hit of the 12 Dec database search: anti-forensic deletion of CloudTrail/CloudWatch artifacts detected by absence-based reasoning. Notes: reading-notes-2026-12-12.md §1 |
| ★★ (abstract only, 12 Dec 2026: readiness of benign logging configurations on a CloudTrail corpus; no attacker, no timing – full text needed, task 66) | 2026 | A. Agnick, D. Alharthi, "Poster Paper: QUEST: Measuring Cloud Forensic Readiness as a Telemetry-Design Decision" | IEEE IC2E 2026, pp. 213–214 | 10.1109/IC2E69790.2026.00037 | Measures what an investigator can answer under each logging configuration (35.7% default vs 67.9% extended). Notes: reading-notes-2026-12-12.md §2 |

## 2. Cloud forensics: surveys, frameworks and provider capability

| ★ | Year | Paper | Venue | ID |
|---|---|---|---|---|
| ★★ | 2026 | Y. Park, M. Kim, T. Kim, J. Lee, D. Jeong, "A forensic investigation framework for desktop-as-a-service in cloud environments" (read in full 11 Dec 2026 from the published PDF: five-layer evidence model, DaaS attribution; no anti-forensic attacker; kill criterion not met; reading-notes-2026-12-11.md §10) | FSI: Digital Investigation 58; preprint SSRN 10.2139/ssrn.6249338 | 10.1016/j.fsidi.2026.302146 |
| ★★ | 2026 | N. Padghan, T. Kalariya, P. Mahadik, S. Abhale, "TraceForge: Evidence-Driven Incident Reconstruction and Forensic Gap Detection" (abstract read 11 Dec; endpoint artifacts, hash-chained custody record, expected-vs-observed evidence gaps, no results; does not meet the kill criterion) | Zenodo preprint | 10.5281/zenodo.24977817 |
| ★ | 2026 | B. Nadeem, Noor ul ain, "AWS Cloud Security Detection: A Comparative Evaluation of Rule-Based and Machine Learning Methods" (abstract read 11 Dec; synthetic-data caution, no log impairment) | Zenodo preprint | 10.5281/zenodo.22237447 |
| ★★ | 2026 | P. Sanda, D. Pawar, R. Vedala, K. Shrivas, "A Comprehensive Workflow for Cloud Forensics" | IFIP AICT (Springer) | 10.1007/978-3-032-09802-3_9 |
| ★★ (abstract only, 12 Dec 2026: the draft's sentence is supported; no anti-forensic attacker; reading-notes-2026-12-12.md §10) | 2024 | Z. Morić, V. Dakić, A. Kapulica, D. Regvart, "Forensic Investigation Capabilities of Microsoft Azure" | Electronics (MDPI) | 10.3390/electronics13224546 |
| ★★ | 2024 | A. W. Malik et al., "Cloud Digital Forensics: Beyond Tools, Techniques, and Challenges" | Sensors (MDPI) | 10.3390/s24020433 |
| ★★ | 2024 | G. R. S. Weir, A. Aßmuth, "Strategies for Intrusion Monitoring in Cloud Services" | arXiv | 2405.02070 |
| ★★ | 2024 | G. R. S. Weir, A. Aßmuth, N. Jäger, "Managing Forensic Recovery in the Cloud" | arXiv | 2405.06455 |
| ★ | 2023 | S. S. Akter, M. S. Rahman, "Cloud Forensic: Issues, Challenges and Solution Models" | arXiv | 2303.06313 |
| ★ | 2023 | A. M. Alenezi, "Digital and Cloud Forensic Challenges" | arXiv | 2305.03059 |
| ★★ | 2022 | P. Sanda, D. Pawar, V. Radha, "An insight into cloud forensic readiness by leading cloud service providers: a survey" (read; retention figures are out of date) | Computing (Springer) | 10.1007/s00607-022-01077-2 |
| ★ | 2026 | H. Kim, D. We, J. Choi, M. Park, "An API-based cloud forensics framework for collaboration tools: A case study of slack" (read) | FSI: Digital Investigation 58 | 302195 |
| ★ | 2022 | A. Kumar, M. Chauhan, A. K. Jain, P. Johri, "Analysis on Digital Forensics Challenges and Anti-forensics Techniques in Cloud Computing" | IEEE SMART | 10.1109/smart55829.2022.10047629 |
| ★ | 2021 | J.-P. A. Yaacoub, H. N. Noura, O. Salman, A. Chehab, "Digital Forensics vs. Anti-Digital Forensics: Techniques, Limitations and Recommendations" | arXiv | 2103.17028 |

## 3. Evidence preservation and secure or tamper-evident logging

| ★ | Year | Paper | Venue | ID |
|---|---|---|---|---|
| ★★ | 2026 | S. Fugkeaw et al., "Optimized Post-Quantum Attribute-Based Logging for Real-Time and Tamper-Evident Cloud Forensics" | IEEE Trans. Cloud Computing | 10.1109/tcc.2026.3681599 |
| ★★ (abstract, §1 and §6.2 read 12 Dec 2026: the cited 31–98 % overload loss is in §1 and Table 1; reading-notes-2026-12-12.md §10) | 2025 | R. Zhao, M. Shoaib, V. T. Hoang, W. U. Hassan, "Rethinking Tamper-Evident Logging: A High-Performance, Co-Designed Auditing System" | ACM CCS | 10.1145/3719027.3765024 |
| ★★ | 2024 | B. Chaulagain, K. H. Lee, "FA-SEAL: Forensically Analyzable Symmetric Encryption for Audit Logs" | ACSAC | 10.1109/acsac63791.2024.00065 |
| ★★ (abstract only, 12 Dec 2026: tamper-resistant evidence trails for cloud-native apps; no attacker who stops collection; not cited; §10) | 2024 | S. Werner et al., "Advocate: Trustworthy Evidence in Cloud Systems" | arXiv | 2410.13477 |
| ★★ (abstract, §4 and §7 read 12 Dec 2026: hypervisor classifier triggers VM memory dumps on a private OpenNebula cloud; draft sentence supported; §10) | 2022 | P. Purnaye, V. Y. Kulkarni, "BiSHM: Evidence detection and preservation model for cloud forensics" | Open Computer Science | 10.1515/comp-2022-0241 |
| ★★ | 2021 | K. Awuson-David et al., "BCFL logging: An approach to acquire and preserve admissible digital forensics evidence in cloud ecosystem" | Future Generation Computer Systems | 10.1016/j.future.2021.03.001 |
| ★ | 2021 | M. S. Das, A. Govardhan, V. L. Doddapaneni, "A Model of Cloud Forensic Application With Assurance of Cloud Log" | Int. J. Digital Crime and Forensics | 10.4018/ijdcf.20210901.oa7 |
| ★ | 2026 | A. Srinivasan, J. Paramadilok, "CUSTOS: Toward Forensic-Ready Zero Trust at the Capture-Containment Boundary" | arXiv | 2608.17068 (full v3 read 15 Dec 2026; preservation and capture--containment comparison prior art) |

Note: the 2026 zero-trust "CUSTOS" is a different system from Paccagnella et al.'s 2020 Custos, which the paper already cites. Don't mix them up.

## 4. Detection and automated investigation on cloud logs

| ★ | Year | Paper | Venue | ID |
|---|---|---|---|---|
| ★★ (read 12 Dec 2026 except the method's derivations: endpoint trace reconstruction after simulated log wiping, assumes a surviving orthogonal source; kill criterion not met; §9) | 2026 | G. Zhao et al., "HunterAgent: Neuro-Symbolic Attack Trace Reconstruction under Anti-Forensics" | arXiv | 2605.29269 |
| ★★ (abstract only, 12 Dec 2026: draft sentence supported; the bib's ICDF2C venue was wrong – the ICDF2C 2025 paper is a different, combined title, doi:10.1007/978-3-032-22545-0_23; §10) | 2025 | D. Alharthi, I. R. K. Garcia, "Cloud Investigation Automation Framework (CIAF): An AI-Driven Approach to Cloud Forensics" (Azure case study) | arXiv | 2510.00452 |
| ★ | 2026 | D. Alharthi, I. R. K. Garcia, "Automating Cloud Security and Forensics Through a Secure-by-Design Generative AI Framework" | arXiv | 2604.03912 |
| ★ | 2026 | M. Nandan, TJ Jaymes, M. Brautbar, E. Raff, "Towards Improved Anomaly Detection for Cloud Cybersecurity via Graph Neural Networks" | arXiv | 2606.28923 |
| ★★ | 2025 | H. Gulec, M. A. Guvensan, "Novel LLM-Based Detection of Cloud Attacks: Ranking Attack Techniques and Building a Log Dataset Framework" (read; AWS only; Impair Defenses not in its top 10) | ICoABCD (IEEE) | 10.1109/ICOABCD67551.2025.11470869 |
| ★ | 2026 | H. Shah, "LogJack: Indirect Prompt Injection Through Cloud Logs Against LLM Debugging Agents" | arXiv | 2604.15368 |
| ★ | 2023 | M. Guri, "CLOUDOSCOPE: Detecting Anti-Forensic Malware using Public Cloud Environments" | EICC (ACM) | 10.1145/3590777.3590793 |
| ★ | 2023 | S. Sharmila, A. Chaparala, "Tracing footprints of anti-forensics and assuring secured data transmission in the cloud using an effective ECCDH and Kalman Filter" | J. Network and Computer Applications | 10.1016/j.jnca.2023.103762 |

## 5. Evidence retention in container platforms (useful analogy for the recovery window)

| ★ | Year | Paper | Venue | ID |
|---|---|---|---|---|
| ★★ (read in full 12 Dec 2026; published in IEEE Access: windows after which benign Kubernetes retention destroys evidence, preservation before them; no adversary, operator-caused loss excluded; kill criterion not met, but the loss-window concept is not ours; §8) | 2026 | S. Khan, "Operational Memory Architecture for Kubernetes: Evidence Horizon Taxonomy and Extended Causal Pattern Preservation" | IEEE Access 14:126393–126405 (preprint arXiv 2607.02528) | 10.1109/ACCESS.2026.3722848 |
| ★ | 2025 | M. Franzil et al., "Sharpening Kubernetes Audit Logs with Context Awareness" | arXiv | 2506.16328 |
| ★ (abstract only, 13 Dec 2026: proactive preservation ahead of provider-managed log rotation in PaaS databases; no adversary, no measured window; kill criterion not met on the abstract; authors not yet recorded) | 2026 | "Forensic Readiness Framework for Evidence Recovery in PaaS Cloud Databases" | CONIT 2026 (IEEE) | 10.1109/CONIT69683.2026.11620751 |

## 6. Low priority: weak venues

These match the topic, but the venues are weak or unclear. Don't rely on them for a TDSC submission unless nothing better covers the point.
- A. O. Ojo, M. Benmubarak, "Investigating Advanced Persistent Threat Tactics in Cloud Environments: A Forensic Study of AWS CloudTrail Log Data", IJISRT 10(7), 2025.
- K. Venkatesh et al., "Web-Based Simulator for Forensic Analysis of Cloud Security Incidents Using Audit Logs", IEEE SSITCON 2025, 10.1109/ssitcon66133.2025.11342000.
- Vijeth M et al., "Efficient and Secure Cloud Log Secrecy Scheme for Cloud Forensics", IJCSE 2025.

## Not yet covered by this search
- IEEE Xplore and the ACM DL directly. Your IEEE Xplore key only works from your PC.
- DFRWS and FSI: Digital Investigation 2021–2026 issues, browsed issue by issue.
- Google Scholar forward citations of Sanda 2022 and Park 2026.
