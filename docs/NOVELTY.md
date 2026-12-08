# CROSSWITNESS – novelty position (4 Dec 2026, updated 9 Dec 2026)

Status: **candidate claim, not a proven novelty.** A search can show that something *was* done; it can never show that nothing was. This claim has to survive full-text reading of the closest work and an adversarial internal review before it goes into the paper. Written 4 Dec 2026 after targeted searches (OpenAlex title search + web); not a systematic review.

## Not novel (cite, don't claim)
- **Detecting the operations themselves.** StopLogging, DeleteTrail, PutEventSelectors and Azure diagnostic-setting deletion already have shipped detection rules:
  - Elastic prebuilt rules, Microsoft Sentinel analytics, Sigma rules;
  - GuardDuty's *Stealth:IAMUser/CloudTrailLoggingDisabled*;
  - MITRE ATT&CK T1562.008.
- **Evasive variants.** Industry research (Abstract Security, 2026 blog) chains less-watched APIs to get the same effect: UpdateEventDataStore, DeleteEventDataStore, DisableFederation.
- **Prior academic work:** tamper-evident cloud logging (SecLaaS, Custos), IaaS acquisition (Dykstra & Sherman, FROST), general anti-forensics taxonomies.
- **Measuring which attacks cloud telemetry records, across AWS, Azure and GCP, with repeated runs** (Dhooghe et al., IEEE/IFIP DSN 2026). RQ0 must not claim cross-provider telemetry measurement in general; its claim is the loss caused by log-impairment operations, which that paper rules out by assumption.
- **Labelling evidence as fully, partly or not reconstructable** (Badiujjaman & Alfa 2026 preprint).

## Candidate novelty: measured evidence loss, and preservation driven by it
Every detection rule above answers *"did someone touch logging?"*. None of them answers what a forensic investigator needs to know:
1. **What evidence does this operation actually destroy or stop collecting?**
2. **How long after the operation is the loss irreversible** (the measured evidence-loss window)?
3. **What still survives elsewhere?** For example: organisation trails, the Azure Activity Log, S3 server-access logs, CloudTrail Lake.

**Claim.** CROSSWITNESS is the first to *measure* these three quantities for AWS and Azure control-plane log-impairment operations, including the evasive variants above. The measurements become an evidence dependency graph that drives two things: detection ranked by evidence impact rather than by event name (TEDD), and preservation that copies, read-only and under a budget, what is about to be lost inside its measured window (VEPA). ECAL scores the result as evidence that survived.

**Why this is more than integration:**
- The measured loss windows are new empirical data.
- The contribution is judged by evidence preserved, not by alerts raised. That is a different objective from every existing detection rule.

## Must address before claiming
- Add the evasive variants (CloudTrail Lake / event-data-store deletion, federation changes) to the scenario catalogue next to S1–S8.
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
- **Not yet searched directly:** IEEE Xplore, ACM Digital Library, DFRWS archives.

## Searches (4 Dec 2026)
- **OpenAlex:** cloud logging anti-forensics CloudTrail detection evidence.
- **Web:** CloudTrail StopLogging / Azure diagnostic-setting deletion, measurement and detection.
- **Found:** industry detection content only. No peer-reviewed measurement of loss windows turned up.

## Kill criterion
If a paper already measures what these operations destroy and how fast (not just that they happen), the claim narrows to the preservation scheduler (VEPA + ECAL) alone.
