# CROSSWITNESS – novelty position (4 Dec 2026, updated 9 Dec 2026)

Status: **candidate claim, not a proven novelty.** A search can show that something *was* done; it can never show that nothing was. This claim has to survive full-text reading of the closest work and an adversarial internal review before it goes into the paper. Written 4 Dec 2026 after targeted searches (OpenAlex title search + web); not a systematic review.

## Not novel (cite, don't claim)
- **Detecting the operations themselves.** StopLogging, DeleteTrail, PutEventSelectors and Azure diagnostic-setting deletion already have shipped detection rules:
  - Elastic prebuilt rules, Microsoft Sentinel analytics, Sigma rules;
  - GuardDuty's *Stealth:IAMUser/CloudTrailLoggingDisabled*;
  - MITRE ATT&CK T1562.008.
- **Evasive variants.** Industry research (Abstract Security, 2026 blog) chains less-watched APIs to get the same effect: UpdateEventDataStore, DeleteEventDataStore, DisableFederation. (9 Dec 2026: the blog itself is still unread; a summary page crediting it, dated 31 Mar 2026, did not load, so its exact API list is search-summary only. The AWS API reference, read via botocore 1.44.21, adds StopEventDataStoreIngestion as the Lake counterpart of StopLogging and fixes the order: DeleteEventDataStore is refused until federation is disabled and termination protection is off. Catalogued as V1–V3.)
- **Other logging-impairment techniques (industry, detection only).** Unit 42, "Blinding the Watchmen: Abusing Cloud Logging Services for Defense Evasion and Visibility" (Y. Festinger, 9 Jun 2026; read via fetch; AWS and Google Cloud, no Azure): stopping logging, deleting the log bucket or the trail, swapping the trail's KMS key for an attacker key and then revoking CloudTrail's access to it, overwriting log files, creating or redirecting a trail. No measurement of what is lost or how fast. The KMS-key and log-bucket techniques are not yet in the catalogue (task 61).
- **Prior academic work:** tamper-evident cloud logging (SecLaaS, Custos), IaaS acquisition (Dykstra & Sherman, FROST), general anti-forensics taxonomies.
- **Measuring which attacks cloud telemetry records, across AWS, Azure and GCP, with repeated runs** (Dhooghe et al., IEEE/IFIP DSN 2026). RQ0 must not claim cross-provider telemetry measurement in general; its claim is the loss caused by log-impairment operations, which that paper rules out by assumption.
- **Labelling evidence as fully, partly or not reconstructable** (Badiujjaman & Alfa 2026 preprint).

## Candidate novelty: measured evidence loss, and preservation driven by it
Every detection rule above answers *"did someone touch logging?"*. None of them answers what a forensic investigator needs to know:
1. **What evidence does this operation actually destroy or stop collecting?**
2. **How long after the operation is the loss irreversible** (the measured evidence-loss window)?
3. **What still survives elsewhere?** For example: organisation trails, the Azure Activity Log, S3 server-access logs, CloudTrail Lake.

**Claim.** CROSSWITNESS is the first to *measure* these three quantities for AWS and Azure control-plane log-impairment operations, including the evasive variants above. The measurements become an evidence dependency graph that drives two things: detection ranked by evidence impact rather than by event name (TEDD), and preservation that copies, read-only and under a budget, what is about to be lost inside its measured window (VEPA). ECAL scores the result as evidence that survived.

**Scope caveat (9 Dec 2026).** CloudTrail Lake closed to new customers on 31 May 2026, and AWS recommends migrating Lake data to CloudWatch (AWS CloudTrail User Guide, "CloudTrail Lake availability change", read 9 Dec 2026). If Keshav's test account or organisation has no Lake access, the Lake variants V1–V3 cannot be measured (task 62). The claim then covers them only as catalogued, unmeasured scenarios, and the paper must say so. The threat itself stays relevant to existing Lake customers, and the AWS-recommended migrations make the benign look-alike B7 (planned store retirement) more frequent.

**Why this is more than integration:**
- The measured loss windows are new empirical data.
- The contribution is judged by evidence preserved, not by alerts raised. That is a different objective from every existing detection rule.

## Must address before claiming
- ~~Add the evasive variants (CloudTrail Lake / event-data-store deletion, federation changes) to the scenario catalogue next to S1–S8.~~ Done 9 Dec 2026 (task 17): V1 StopEventDataStoreIngestion (variant of S2); V2 DisableFederation → UpdateEventDataStore (termination protection off) → DeleteEventDataStore (variant of S2); V3 UpdateEventDataStore narrowing selectors or shortening retention (variant of S1, S4). Each has a benign look-alike (B6–B8) and all names are cross-checked against botocore 1.44.21. tests/test_catalogue.py fails if an API named in the "Evasive variants" bullet above is missing from a V scenario. Still open: Azure counterparts (operation names cannot be verified while task 3 is blocked) and the Unit 42 techniques (task 61).
- Baseline: the shipped Elastic/Sentinel/Sigma rules plus GuardDuty. Show what they miss in *evidence* terms, not just in alert terms.
- Read Park et al. 2026 and Sanda et al. 2022 in full. (9 Dec 2026: Sanda 2022 read in full; Park 2026 abstract only, full text paywalled.)
- Read Dhooghe et al. DSN 2026 in full and contrast RQ0 with it in Related Work and in the comparison table.

## Closest work found so far (9 Dec 2026)
In-project AI readings, not an independent audit. None of these validates the claim; each only failed to meet the kill criterion on the parts read.
- **Dhooghe et al., "Measuring Attack Observability in Cloud Telemetry Logs: A Cross-Platform Analysis", IEEE/IFIP DSN 2026, doi:10.1109/DSN69566.2026.00036.** Read: abstract, threat model, attack table, method. 35 MITRE ATT&CK attacks on AWS, Azure and GCP; default vs additional logging; control vs attack runs, 10 repetitions; differential analysis of affected log fields. Its threat model assumes the attacker cannot edit logs and that logs stay intact; no attack disables or narrows logging. Overlap: I.5 Disk Wipe and I.7 Inhibit System Recovery touch CROSSWITNESS's snapshot/disk scenarios. **Kill criterion: not met** (it measures whether attacks are recorded, not what log impairment destroys or how fast). Closest work in method and venue.
- **Badiujjaman & Alfa 2026 (Zenodo preprint).** Read in full. Local lab, object-level manipulations, one case per condition; log suppression and retention changes listed as future work. **Not met.**
- **Lowetz et al. 2024 (ISDFS).** Read in full. Guest-disk anti-forensics on AWS, imaged immediately. **Not met.**
- **Gupta et al. 2026 (CELF, MethodsX).** Read in full. Tests deletion of archived logs under Object Lock; never stops or narrows collection. **Not met.**
- Still to read: Aboalenen et al. 2025 and Sanda et al. 2026 (Springer blocked); the Thakur 2026 manuscript (not found; artifact files restricted).

## Searches (7–9 Dec 2026)
- **7 Dec:** OpenAlex, the Firecrawl research index (arXiv, PubMed Central) and web search for 2021–2026 work on cloud anti-forensics, audit-log tampering and evidence preservation (results in docs/paper/literature/literature-2021-2026.md).
- **9 Dec:** traced the data behind the Thakur 2026 Zenodo artifact to Zenodo 10.5281/zenodo.19228517 and from there to Dhooghe et al. DSN 2026. Web search: "Harnessing Cloud Telemetry Logs attack analysis detection AWS Azure GCP 35 attacks". GitHub repository searches: "cloud-forensic-provenance", "FA-SEAL", "BCFL logging", "AFTID anti-forensic", "PQ-ABL", "cloud attack log dataset mitre aws llm", "slack forensics api", "desktop-as-a-service forensics", "Measuring Attack Observability in Cloud Telemetry". Springer chapters still blocked.
- **9 Dec (05:07 IST paper run, task 17; provider and industry sources, not a prior-art search of the literature):** botocore 1.44.21 CloudTrail service model (operation list and documentation for UpdateEventDataStore, DeleteEventDataStore, StopEventDataStoreIngestion, DisableFederation, EnableFederation, RestoreEventDataStore, CreateEventDataStore). Web search (standard): "CloudTrail Lake availability change May 31 2026 new customers"; "Abstract Security CloudTrail Lake DeleteEventDataStore DisableFederation evasion". Opened: docs.aws.amazon.com …/cloudtrail-lake-service-availability-change.html; unit42.paloaltonetworks.com/cloud-logging-defense-evasion/. Blocked: nhimg.org/articles/cloudtrail-blinding-without-stoplogging-shows-a-logging-governance-gap/ (client error); the original Abstract Security post was not located. Conclusion: no measurement of loss windows in what was opened; this was not a literature search and shows nothing about novelty. Notes: docs/paper/literature/reading-notes-2026-12-09.md.
- **Not yet searched directly:** IEEE Xplore, ACM Digital Library, DFRWS archives.

## Searches (4 Dec 2026)
- **OpenAlex:** cloud logging anti-forensics CloudTrail detection evidence.
- **Web:** CloudTrail StopLogging / Azure diagnostic-setting deletion, measurement and detection.
- **Found:** industry detection content only. No peer-reviewed measurement of loss windows turned up.

## Kill criterion
If a paper already measures what these operations destroy and how fast (not just that they happen), the claim narrows to the preservation scheduler (VEPA + ECAL) alone.
