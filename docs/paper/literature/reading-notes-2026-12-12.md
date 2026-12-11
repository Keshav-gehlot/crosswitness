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
