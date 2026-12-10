# Reading notes – 11 Dec 2026 (03:07 IST paper run, task 18)

In-project AI reading by the drafting session, not an outside review. Access labels follow the research-integrity rules: read-directly, abstract-only, search-summary, repository, reasoning.

## 1. Baseline detection content (pinned in docs/BASELINES.md and src/crosswitness/data/baselines.json)
Rule texts read directly from detection.fyi copies of the vendor repositories (Elastic detection-rules TOML, SigmaHQ YAML), GitHub (Azure-Sentinel YAML), analyticsrules.exchange (Sentinel metadata) and the AWS GuardDuty User Guide; Elastic version numbers from the elastic.co prebuilt-rule reference pages. Full list, IDs, versions, conditions and the search record are in docs/BASELINES.md. Points worth keeping for the paper:
- Elastic "AWS CloudTrail Management Events Disabled via PutEventSelectors" (rule_id 20b79388-3225-4a98-b19f-17de8feaa39c, version 2, created 13 Jul 2026) is new since the 4 Dec novelty note; it matches only legacy selectors with includeManagementEvents false (read-directly). Its description says the technique "leaves the trail appearing active and healthy in the console while silently blinding defenders" – detection of S1's strongest form now ships.
- Five Elastic AWS rules exclude Terraform and Pulumi user agents (read-directly); the user agent is client-set (reasoning), so the exclusion is attacker-controllable.
- Sentinel's CloudTrail tampering content was split: "Successful Tampering with AWS CloudTrail Logs" (633a91df-…, 1.0.6, High) and "Failed Attempts to Change AWS CloudTrail Logs" (610d3850-…, 1.0.6, Low), both matching UpdateTrail, DeleteTrail, StopLogging, DeleteFlowLogs, DeleteEventBus, DeleteLogGroup by EventName (read-directly). The old id 33b5d770-… (version 1.0.1) is a migration stub.
- Sentinel "Azure Diagnostic settings removed from a resource" (6e95aef3-…, 1.0.3) drops a deletion when the monitored resource was itself deleted (leftanti join; read-directly on analyticsrules.exchange, the original YAML was not opened).
- GuardDuty Stealth:IAMUser/CloudTrailLoggingDisabled: "can be triggered by a successful deletion or update of a trail" or "a successful deletion of an S3 bucket that stores the logs from a trail that is associated with GuardDuty" (read-directly); which API calls that means is our reading. Impact:S3/AnomalousBehavior.Delete is an ML finding over S3 data events (read-directly).
- No rule found for any CloudTrail Lake API (V1–V3, V6) in the listings searched (scope in docs/BASELINES.md).

## 2. Park, Kim, Kim, Lee, Jeong 2026 – SSRN preprint version
"A Forensic Investigation Framework for Desktop-as-a-Service in Cloud", SSRN, doi:10.2139/ssrn.6249338, online 16 Feb 2026 (the published version is FSI: Digital Investigation 58, 302146, doi:10.1016/j.fsidi.2026.302146). OpenAlex lists the SSRN copy as the green open-access location (submitted version).
- **Read:** abstract only (SSRN landing page, 11 Dec 2026). The "Open PDF in Browser" link (Delivery.cfm) served the landing page again, not the PDF, so the full text is still unread. The 9 Dec note read the journal abstract.
- The preprint abstract describes a *four-plane* evidence model (Control, Data, Endpoint, Identity and Access planes); the 9 Dec note records a *five-layer* model from the journal abstract. The versions differ; cite the journal version and check which model it uses when the PDF is read.
- No anti-forensic attacker and no log-impairment operation in either abstract; case studies on Azure and AWS DaaS. **Kill criterion: not met on the abstracts.** Full text needed (BLOCKED task 64).

## 3. Nadeem & Noor ul ain 2026 – rule-based vs machine-learning detection on AWS (new)
"AWS Cloud Security Detection: A Comparative Evaluation of Rule-Based and Machine Learning Methods", Zenodo preprint, doi:10.5281/zenodo.22237447 (concept DOI 10.5281/zenodo.22237446), published 1 Sep 2026, not peer reviewed; code github.com/Bisma-Nadeemm/aws-cloud-security-detection.
- **Read:** abstract only (Zenodo record page, 11 Dec 2026).
- Compares rule-based baselines with Random Forest (IAM misconfiguration, API misuse) and Isolation Forest (CloudTrail anomalies) on mostly synthetic data; on 19 real AWS-managed IAM policies the ML model fell to 42.1% accuracy against 84.2% for the rule-based method; API-misuse recall fell from 100% to 3.0% under low-and-slow sessions.
- No log impairment, no evidence-loss measurement. **Kill criterion: not met (abstract).** Possible use: a cited caution that synthetic-only evaluation hides failures, which supports our rule that synthetic results are never presented as final (★, background).

## 4. Padghan, Kalariya, Mahadik, Abhale 2026 – TraceForge (new)
"TraceForge: Evidence-Driven Incident Reconstruction and Forensic Gap Detection", Zenodo preprint, doi:10.5281/zenodo.24977817 (concept DOI 10.5281/zenodo.24977816), published 8 Dec 2026, file name says ISDFS; not peer reviewed.
- **Read:** abstract only (Zenodo record page, 11 Dec 2026).
- Endpoint and network artifacts (event logs, file-system metadata, registry, browser history, network telemetry); detects "forensic gaps by comparing the evidence observed for each inferred technique with the evidence that technique is expected to leave behind"; "A hash-chained custody record protects evidence integrity." Methodology and verification plan only: "implementation and experimental evaluation are future work, and no experimental results are reported."
- Overlap: the expected-versus-observed evidence idea is close to the evidence dependency graph's "what an operation should leave behind", and the hash-chained custody record is close to task 5's custody log. Neither is a CROSSWITNESS novelty claim. No cloud control plane, no log-impairment attacker, no measurement. **Kill criterion: not met (abstract).** ★★ – cite when the custody log (task 5) and the evidence graph (task 33) are written; read the PDF before citing.
