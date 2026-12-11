# Reading notes – 12 Dec 2026 (03:07 IST paper run, task 22)

In-project AI reading by the drafting session, not an outside review. Access labels follow the research-integrity rules: read-directly, abstract-only, search-summary, repository, reasoning. Every database below was reached through Firecrawl (page scrape or its Alexandria IEEE Xplore provider); the build environment's shell cannot reach IEEE Xplore, the ACM DL, OpenAlex, Crossref or Semantic Scholar (proxy refused all four hosts, 12 Dec 2026 03:10 IST).

Kill criterion (docs/NOVELTY.md): a paper that measures what log-impairing or evidence-destroying operations destroy and how fast. **Not met by anything opened tonight** – all at abstract level except the cloud passages of §5. Abstract-level verdicts are provisional; §1 and §2 need full text (new BLOCKED task 66).

## 1. Clintford, Saravanan, Elappila 2026 – GHOST (new, closest hit tonight)
"Gap-based Heuristic Observation for Serverless Threats", 2026 International Conference on Next-Gen Intelligent Computing and Applications (ICONICA), Bengaluru, pp. 1–6, doi:10.1109/ICONICA70605.2026.11736814. Record checked 12 Dec 2026: IEEE Xplore article 11736814 and OpenAlex agree on title, three authors (CHRIST University), year, pages and DOI. Access: **abstract-only** (IEEE Xplore, paywalled).
- Abstract: attackers "dynamically delete distributed logs" and "suppress artifacts selectively in the CloudTrail and CloudWatch services"; GHOST detects this from the *absence* of evidence, correlating tamper-evident CloudTrail records in S3 with mutable Lambda execution logs, with state machines of expected evidence; "orphaned" invocations count as tampering. Evaluation: AWS Lambda, ap-south-1, "ten controlled trials", "80% detection rate with no false positives"; "a proof of concept limited to orphaned invocations on a single platform"; latency "bounded by CloudTrail's log delivery interval".
- Relation to CROSSWITNESS (reasoning): detection of evidence deletion after the fact, on one serverless platform. The abstract reports no loss window, no measurement of what a log-impairing control-plane operation stops collecting, no Azure, no preservation. Nearest to TEDD's "expected evidence" signals and to V5/S4 (deleting or expiring log data). Kill criterion: not met on the abstract.

## 2. Agnick & Alharthi 2026 – QUEST (new)
"Poster Paper: QUEST: Measuring Cloud Forensic Readiness as a Telemetry-Design Decision", 2026 IEEE International Conference on Cloud Engineering (IC2E), Santa Clara, pp. 213–214, doi:10.1109/IC2E69790.2026.00037. Record checked 12 Dec 2026 in IEEE Xplore (article 11811568) and OpenAlex. Access: **abstract-only** (2-page poster, paywalled). Same last author as CIAF (alharthi2025ciaf, already cited).
- Abstract: forensic readiness "as a measurable property of the telemetry architecture"; six-step evidence-to-question method grounded in ATT&CK, the Capital One kill chain and ISO/IEC 27001; on "a public AWS CloudTrail corpus" the default management-event configuration scores 35.7%, rising to 67.9% with S3 data events, S3 server access logs and VPC Flow Logs; cost-aware view; weight-sensitivity analysis.
- Relation (reasoning): measures what *benign* logging configurations let an investigator answer; no attacker who changes the configuration, no timing, no Azure. It supports our framing that the questions answerable after an incident are fixed by which records are emitted and kept. Kill criterion: not met on the abstract.

## 3. Tan et al. 2026 – CAPE (new)
"CAPE: Early Warning for Cloud Control-Plane Attacks with Windowed API Combinations and Context-Aware Re-ranking", 2026 IEEE SMC, pp. 3850–3856, doi:10.1109/SMC63593.2026.11788457 (IEEE Xplore record only). Access: abstract-only. Detection of risky CloudTrail API co-occurrence windows under a fixed analyst-review budget, on synthetic CloudTrail logs with injected attacks (F1 93.90%). Detection only; the budget is analyst attention, not preservation. Kill criterion: not met. Possible Related Work sentence near TEDD (budgeted triage).

## 4. Dhital, Kadobayashi, Taenaka 2026 – ephemeral VMs (new)
"Forensic Blind Spots in Ephemeral Cloud VMs: Evaluating Amazon Inspector and Detective with Memory Forensics", APIT '26 (ACM), pp. 93–100, doi:10.1145/3796130.3796144. Record checked in OpenAlex and the ACM DL page. Access: abstract-only (the ACM DL now serves full text openly; not read tonight).
- Abstract: short-lived EC2 instances vanish before Inspector and Detective finish; four controlled attack scenarios (Aug–Sep 2025, ap-northeast-2) compared with AVML/LiME memory acquisition on "forensic timeliness, evidence completeness, and operational cost"; argues for "selective, risk-based acquisition".
- Relation (reasoning): evidence lost to benign ephemerality, guest memory, AWS only; no log-impairing operation. Close in spirit to VEPA (acquire before loss, under cost). Kill criterion: not met.

## 5. Schneider et al. 2026 – anti-forensics SoK (new; cloud passages read directly)
arXiv:2604.05770v2 (8 Apr 2026), "SoK: Understanding Anti-Forensics Concepts and Research Practices Across Forensic Subdomains", J. Schneider, F. Ramming, M. Eichhorn, G. Pugliese, C. Hargreaves, J. Gruber, J. Schilling, J. Geus, K. Mayer, L. Uhlenbrock, L. Voigt, F. Breitinger. Published version (different title): "Digital Anti-Forensics Research: The Next 10 Years", Digital Threats: Research and Practice, 2026, doi:10.1145/3846198 (abstract read on the ACM DL; OpenAlex W7152105663). Access: the arXiv HTML was fetched in full and every paragraph containing "cloud" was **read-directly**; the rest of the paper was not read.
- Corpus of 123 papers (also in the DTRAP abstract). Subdomain counts: data storage 62, multimedia 16, overview 11, mobile 6, memory 6, malware 4, network 4, "cloud forensics (3)".
- "Important but currently underrepresented areas are cloud, IoT, GPU, drones and AI." (Key Finding box.)
- Lowetz et al. 2024 is the cloud paper they describe in the tools-and-datasets section (20 forensic images of Ubuntu VMs, released).
- Their distinction: a provider deleting old data for economic reasons is a forensic *challenge*; a tool that deletes log files is *anti-forensics*. Useful for our threat-model wording (benign look-alikes vs attacks).
- Relation (reasoning): supports the Introduction's gap statement (cloud anti-forensics is thinly studied); measures nothing. Before citing the published DTRAP version for the "three cloud papers" figure, check it there (only the arXiv text was read).

## 6. Other abstracts opened
- Kumar, Chauhan, Jain, Johri 2022, "Analysis on Digital Forensics Challenges and Anti-forensics Techniques in Cloud Computing", SMART 2022, pp. 699–702, doi:10.1109/SMART55829.2022.10047629 (IEEE Xplore record). Abstract-only: a general discussion of anti-forensic strategies; no measurement. Not met.

## 7. Search records (12 Dec 2026)

```
Query: IEEE Xplore search UI, years 2021–2026: "CloudTrail logging" (27 results); "cloud anti-forensics" (11); "cloud audit log forensic evidence loss" (0); ("Azure" AND "diagnostic settings") OR "Azure Activity Log" (0); "cloud forensic readiness" OR ("defense evasion" AND cloud AND logging) (2)   Date: 2026-12-12
Opened: every result title on each page (all results fit on one page); abstracts of QUEST, CAPE, GHOST, Kumar 2022 through the Alexandria IEEE Xplore provider
Blocked: full texts (paywalled); the shell cannot reach ieeexplore.ieee.org
Stopped: no (all result pages read), but only five queries were run
Conclusion: none of the opened abstracts measures what log-impairing operations destroy or how fast; GHOST (detects deleted serverless logs) and QUEST (readiness of benign configurations) are the nearest.
```

```
Query: ACM DL search UI, E-Publication 2021–2026: CloudTrail (33 results); "cloud" AND "anti-forensics" (29); "cloud logging" AND (forensic OR "defense evasion") (2); "Azure" AND ("diagnostic settings" OR "activity log") AND forensic (26)   Date: 2026-12-12
Opened: result titles of the first page of each query as parsed from the page (about half of the 29 and 26 hits parsed as titles; the rest were proceedings-volume entries or did not parse); abstracts of Dhital 2026 and Schneider 2026 (DTRAP)
Blocked: none; ACM DL served the Basic Edition (filters are a premium feature, so the year limits came from the URL)
Stopped: yes – titles that did not parse from the page were not read
Conclusion: no measurement of log-impairment loss windows among the titles and abstracts read.
```

```
Query: OpenAlex, source = Forensic Science International: Digital Investigation (S4210178067; publishes the DFRWS proceedings), from 2021-01-01: search "cloud log" (111 hits); search "cloud anti-forensics OR "audit log" OR CloudTrail OR Azure" (61 hits)   Date: 2026-12-12
Opened: titles of the first 50 of each list
Blocked: ScienceDirect full texts (not tried); dfrws.org site search "cloud logging" returned only two programme pages (EU 2025, APAC 2021) and no paper list
Stopped: yes – 72 of the 172 hits not read (61 beyond the first 50 of the first list, 11 of the second)
Conclusion: no FSI:DI title in the lists read concerns cloud log impairment or loss windows; nearest are Park 2026 (already read in full), FOREST (cloud REST-API knowledge base), container snapshot chains, CAFE (Windows cross-artifact verification under anti-forensics) and a 2026 anti-forensics SoK (mobile focus).
```

```
Query: forward citations of Sanda 2022 (doi:10.1007/s00607-022-01077-2), Lowetz 2024 (doi:10.1109/ISDFS60797.2024.10526470), Dhooghe 2026 (doi:10.1109/DSN69566.2026.00036)   Date: 2026-12-12
Opened: Google Scholar "Cited by" lists – Sanda 2022: 20 results (all 20 titles read); Lowetz 2024: 3 results (all read: Dowrick et al. 2026 Android anti-forensics review, Schneider et al. 2026 DTRAP and its arXiv SoK); Dhooghe 2026: no "Cited by" link (no citing work). OpenAlex cites: filter over all three (13 works, all titles read; Dhooghe 0). IEEE Xplore citations of Lowetz 2024 (1 non-IEEE: Schneider 2026 DTRAP) and Dhooghe 2026 (article 11593371, 0)
Blocked: none
Stopped: no
Conclusion: no citing work measures log-impairment loss windows; the Sanda 2022 list adds Sanda et al. 2025 "A Comprehensive Workflow for Cloud Forensics" (IFIP, = the Springer chapter of BLOCKED task 21) and cloud-forensics surveys and theses only.
```

---

# Part 2 – 12 Dec 2026 (05:07 IST paper run, task 24)

In-project AI reading by the drafting session, not an outside review. Access labels as above. All sources reached through Firecrawl (arXiv HTML, IEEE Xplore open-access PDF, publisher pages, the OpenAlex and Crossref APIs); the shell was not used for any of them.

Kill criterion (docs/NOVELTY.md): a paper that measures what log-impairing or evidence-destroying operations destroy and how fast. **Not met by anything read tonight.** One finding changes the paper's wording: Khan 2026 is now a peer-reviewed IEEE Access article that characterises, in part experimentally, windows after which Kubernetes evidence is gone ("evidence horizons"), so the Novelty-boundary sentence "no measurement of loss windows, peer-reviewed or not" was too broad and is narrowed to loss windows opened by log-impairing operations (§8).

## 8. Khan 2026 – evidence horizons in Kubernetes (read in full; published version found)
S. Khan, "Operational Memory Architecture for Kubernetes: Evidence Horizon Taxonomy and Extended Causal Pattern Preservation", *IEEE Access*, vol. 14, pp. 126393–126405, 2026, doi:10.1109/ACCESS.2026.3722848 (received 28 Jun, accepted 25 Jul, published 14 Aug 2026; CC BY 4.0). Preprint arXiv:2607.02528 (v1 22 May 2026). Record checked 12 Dec 2026: Crossref (title, single author Shamsher Khan, IEEE Access 14, pages, year) and OpenAlex (W7203503960, which merges the arXiv DOI into the IEEE Access record) agree. Access: **read-directly** – the arXiv HTML in full (Sections I–IX) and the IEEE Access PDF in the parts that differ (new §III-E on event exporters, Falco and kube-state-metrics; a paragraph in §VII-A separating repeated measurements from deterministic scenario validations; reworded §VIII-A limitations).
- What it does: five "evidence horizons", each "a deterministic boundary, imposed by the Kubernetes platform architecture, after which a specific category of diagnostic context becomes permanently unrecoverable from the Kubernetes API without prior preservation" (§IV-A). Properties: Determinism ("independent of operator action"), Irrecoverability, Specificity. "This definition intentionally excludes data loss due to operator error, cluster misconfiguration, or storage failure." H1 LastTerminationState rotation (~90 s), H2 scheduler event pruning (1 h / 1,000 events, the documented `--event-ttl` default), H3 ephemeral-container exit (immediate, from the API specification), H4 kubelet reconciliation gap (15–60 s, theoretical, not captured), H5 Prometheus scrape-interval blind spot (15 s default).
- How the windows are known: H1 "is derived experimentally … during 30 independent runs on Minikube and confirmed on AKS 1.32.10" (first restart 15–30 s, overwritten by the second); the 30-run statistics themselves are of causal-edge construction latency, carried forward from the author's earlier preprint (arXiv:2605.18755 / Zenodo 10.5281/zenodo.19685351). H2, H3 and H5 are "deterministic scenario validation experiments … rather than estimate statistical performance" (IEEE Access §VII-A); for H2 the event TTL was shortened to 2 min to make pruning observable. H4 is theoretical.
- Preservation: OMA, a Go collector of Kubernetes watch API events into SQLite, captures state "before rotation" (design principle "evidence preservation before rotation", §V-A) and builds causal edges (e.g., FailedScheduling → Scheduled → OOMKill, confidence 0.8). No budget or scheduling problem; it captures every event in the watched namespace.
- Adversary: none. No attacker, no anti-forensics, no cloud-provider audit log (the Kubernetes audit log appears only in related work as "not designed for causal query patterns"); loss caused by an operator is excluded by definition.
- Relation to CROSSWITNESS (reasoning): the *idea* of a bounded window after which evidence is unrecoverable, and of preserving inside it, is published (peer-reviewed) for benign Kubernetes retention. CROSSWITNESS cannot claim the concept of a loss window or of preservation before it. What stays distinct: the windows are opened by a deliberate control-plane operation (the case Khan excludes), they are measured per operation and provider in repeated timed trials with censoring, the target is AWS/Azure audit and log stores rather than in-cluster API state, survival in other sources is measured, and VEPA schedules read-only copies under a budget. **Kill criterion: not met.** Paper: cite in the Novelty-boundary paragraph; NOVELTY.md: add to "Not novel".
- Minor: arXiv v1 and IEEE Access state the same horizon values; the IEEE Access version adds that the H5 empty Prometheus result "was confirmed via a direct API query", whereas arXiv §VIII-A says "a full empirical comparison with a Prometheus installation was not performed".

## 9. Zhao, Zhang, Gai, Liu, Wei, Wang 2026 – HunterAgent (read except the method's derivations)
"HunterAgent: Neuro-Symbolic Attack Trace Reconstruction under Anti-Forensics", arXiv:2605.29269 (v1 28 May 2026), doi:10.48550/arXiv.2605.29269. OpenAlex W7162759909 agrees on title, six authors (Harbin Institute of Technology; CNCERT/CC) and year; listed only as an arXiv submitted version (not peer reviewed as far as OpenAlex shows). Access: **read-directly** for §I, §II, §IV-A (threat model, datasets, baselines), §IV-B1/B2, §IV-F, §IV-G, §IV-J, §V (with limitations) and Appendix A; §III (cost function, calibration, search algorithm, properties), the main results table and Appendices B–M were not read beyond their headings.
- Setting: endpoint provenance (Windows/Linux/FreeBSD hosts; SysMon, ETW, CamFlow, NetFlow, hypervisor VMI). Threat model: the adversary may "wipe entire log channels (wevtutil cl, auditctl -D)", spoof PPIDs and timestamps, run filelessly, and (adaptive) inject events into one channel; trusted base: "at least one orthogonal telemetry channel survives at the relevant OS layer". Datasets: DARPA TC E3, DARPA OpTC, ATLAS with anti-forensics added by deterministic post-hoc deletion of events (EvadeKit: PPID-spoofing, file-I/O suppression, Security-channel wipe, timestomping; default suppression rate 30 %), plus an in-house 40-campaign testbed (D4) with native evasion.
- Result relevant here: under synthetic suppression of 10–70 % of raw events, precision stays ≥ 84 % while recall falls to 27.3 % at 70 %; the search halts with INSUFFICIENT_EVIDENCE in 95.7 % of cases at 70 % (Table V).
- Relation to CROSSWITNESS (reasoning): reconstruction *after* evidence loss, assuming a surviving orthogonal source; no cloud control plane, no measurement of what an operation removes or when (loss is simulated by deleting a fixed fraction of events). The assumption that an orthogonal source survives is what RQ0's question (iii) measures for AWS and Azure. **Kill criterion: not met.** Paper: one \longonly sentence in the Anti-forensics paragraph.
- Internal inconsistencies noted (not relied on): abstract "+26.7 F1 / +17.1 F1, precision ≥ 84 %" vs. §I and §V "+28.4 / +19.0, precision ≥ 85 %"; §IV-B2 labels APT29 "process hollowing" and FIN7 "fileless" while EvadeKit maps APT29 to PPID spoofing and FIN7 to file-I/O suppression.

## 10. ★★ papers the draft cites, checked against the sentence that cites them
- **Zhao, Shoaib, Hoang, Hassan 2025 – Nitro (CCS 2025), doi:10.1145/3719027.3765024** (key zhao2025nitro). Access: **read-directly** for the abstract, §1 (challenge C6 and "Evaluation Results") and §6.2 (RQ2: data loss, Table 1), from the ACM DL PDF; the rest not read. Draft sentence: "Zhao et al. separate log loss under overload, which reaches 31–98% in earlier tamper-evident loggers, from tampering." Supported: C6 "Severe Data Loss … stems from overload rather than tampering"; §1 "other logging systems … experienced 31%–98% data loss under identical conditions"; Table 1 (30 runs, Fieller intervals): QuickLog2 30.92–98.03 %, eAudit-SEC (the authors' own XLog-in-eAudit integration) 9.75–52.11 %. Kept unchanged.
- **Purnaye & Kulkarni 2022 – BiSHM (Open Computer Science 12:154–170), doi:10.1515/comp-2022-0241** (key purnaye2022bishm). Access: **read-directly** for the abstract, §4 (system; §4.4.1 evidence acquisition) and §7, from the De Gruyter Brill HTML; the dataset and classifier-comparison sections were not read. Draft sentence: a classifier at the hypervisor "that triggers VM memory capture, which requires provider-level access". Supported: "The evidence detection agent of the proposed system triggers the evidence acquisition module. The memory acquisition module uses a kernel-level API to acquire and dump the memory data associated with the VM" (§4.4.1); "limited to the acquisition of memory evidence" (§7); deployed on a private OpenNebula cloud through Libvirt. "Requires provider-level access" is our inference from hypervisor-level Libvirt access (reasoning). Kept unchanged.
- **Morić, Dakić, Kapulica, Regvart 2024 (Electronics 13(22):4546), doi:10.3390/electronics13224546** (key moric2024azure). Access: **abstract-only** (MDPI page). Draft: "analyse the forensic capabilities of Microsoft Azure, including log collection and VM analysis". Supported by the abstract ("Data collection, logging, and virtual machine analysis are covered"; Unified Audit Logs with Azure Data Explorer and KQL). No anti-forensic attacker in the abstract. Kept unchanged.
- **Alharthi & Garcia 2025 – CIAF, arXiv:2510.00452** (key alharthi2025ciaf). Access: **abstract-only** (arXiv page). Draft: "CIAF applies an ontology-driven LLM pipeline to Azure logs to detect ransomware" – supported by the abstract. **Bibliography error found:** references.bib gave this arXiv title a booktitle "ICDF2C" with no DOI. The ICDF2C 2025 paper by the same authors is a different, combined paper: "Automating Cloud Security and Forensics Through a Secure-by-Design GenAI Framework" (PromptShield + CIAF; AWS and Azure data), ICDF2C 2025, LNICST 686, pp. 384–402, Springer 2026, doi:10.1007/978-3-032-22545-0_23 (University of Arizona research portal, read 12 Dec 2026; not checked in Crossref). The arXiv page carries no journal reference. Fixed: the entry is now the arXiv preprint (doi:10.48550/arXiv.2510.00452; OpenAlex W4414807475 agrees on title, both authors and 2025). Whether to cite the ICDF2C chapter instead is left to task 40, after reading it.
- **Werner, Masoudi, Castillo, Piper, Heiss 2024 – Advocate, arXiv:2410.13477** (not cited by the draft). Access: **abstract-only** (Firecrawl research index). An agent-based system that captures, authenticates and stores evidence trails of cloud-native applications (Kubernetes, distributed tracing) "in a tamper-resistant manner" for audits and policy verification. Protects evidence after it is produced; no adversary that stops collection, no measurement of loss. Kill criterion: not met. Optional background for task 40.

## 11. Search records (12 Dec 2026, 05:07 IST)
```
Query: OpenAlex filter=doi:10.48550/arxiv.2607.02528|10.48550/arxiv.2605.29269|10.48550/arxiv.2510.00452   Date: 2026-12-12
Opened: all 3 records (Khan resolves to the IEEE Access record W7203503960; HunterAgent W7162759909; CIAF W4414807475)
Blocked: none
Stopped: no
Conclusion: Khan 2026 is published in IEEE Access; the other two are arXiv-only in OpenAlex.
```
```
Query: Crossref works/10.1109/ACCESS.2026.3722848   Date: 2026-12-12
Opened: the record (IEEE Access 14, 126393–126405, 2026; 24 references)
Blocked: none
Stopped: no
Conclusion: bibliographic record for khan2026horizons confirmed.
```
```
Query: OpenAlex search "evidence loss window cloud logging disabled", from_publication_date 2025-06-01   Date: 2026-12-12
Opened: titles of the first 25 of 3,305 results
Blocked: none
Stopped: yes (first page only)
Conclusion: no title concerns measuring evidence lost after cloud logging is impaired; nearest title "CAFE: A claim-level cross-artifact verification framework … Windows forensic evidence under anti-forensic manipulation" (FSI: DI 2026, doi:10.1016/j.fsidi.2026.302192; Windows, title only).
```
```
Query: OpenAlex search "\"evidence horizon\"", from_publication_date 2021-01-01   Date: 2026-12-12
Opened: titles of the first 25 of 176 results
Blocked: none
Stopped: yes (first page only)
Conclusion: the only security/systems uses are Khan's own papers (Zenodo 10.5281/zenodo.19685351, arXiv:2605.18755, IEEE Access, Zenodo 10.5281/zenodo.19798926); the rest are unrelated fields.
```
```
Query: Crossref query.bibliographic "cloud audit log impairment evidence loss window measurement", from-pub-date 2025-06-01   Date: 2026-12-12
Opened: titles of the first 20 of 376,590 results
Blocked: none
Stopped: yes (first page only)
Conclusion: only known items (CELF in MethodsX and its SSRN preprint) and "LLM-Powered Automated Cloud Forensics: From Log Analysis to Investigation" (IEEE CLOUD 2025, doi:10.1109/cloud67622.2025.00012; log analysis, title only); nothing on loss windows.
```
```
Query: web search "\"Cloud Investigation Automation Framework\" CIAF Alharthi Garcia ICDF2C 2025 Springer" (Firecrawl)   Date: 2026-12-12
Opened: arxiv.org/abs/2510.00452; experts.arizona.edu record of the ICDF2C 2025 chapter
Blocked: none
Stopped: no
Conclusion: the ICDF2C paper is a different title (see §10); the arXiv CIAF paper has no journal reference.
```
```
Query: doi.org/10.1515/comp-2022-0241   Date: 2026-12-12
Opened: none at doi.org (all Firecrawl engines failed); the same article opened at degruyterbrill.com
Blocked: doi.org resolver page
Stopped: no
Conclusion: BiSHM read from the publisher page instead.
```
