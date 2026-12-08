# CROSSWITNESS: reading notes, batch 2 (9 Dec 2026)

Novelty-risk checks made while writing the gap report for the guide. These are in-project AI readings, not an independent audit.

## Dhooghe, Park, Rhee, Choe, Kim 2026, "Measuring Attack Observability in Cloud Telemetry Logs: A Cross-Platform Analysis", IEEE/IFIP DSN 2026, doi:10.1109/DSN69566.2026.00036
- **Read:** abstract, threat model (Section III), attack table (Table I) and collection method, from the authors' PDF (https://www.s3lab.io/download?uid=210), 9 Dec 2026. Not every section.
- **What it does:** 35 MITRE ATT&CK attacks on AWS, Azure and GCP; two logging configurations (default and additional); control and attack runs, each repeated 10 times; differential analysis of which log fields each attack affects. Default telemetry reflects 45–48% of the attacks, extended logging 65–88%, depending on the platform.
- **Threat model:** the attacker cannot reach the provider's systems and cannot edit logs at rest or in transit; logs are assumed accurate and intact.
- **Attack list:** no attack disables or narrows logging (no T1562.008). Overlaps with CROSSWITNESS scenarios: I.5 Disk Wipe (detach and delete a disk) and I.7 Inhibit System Recovery (disable storage versioning).
- **Data and code:** Zenodo 10.5281/zenodo.19228517 (redacted AWS, Azure and GCP logs, attack scripts, analysis scripts; CC BY 4.0); code at https://gitlab.com/s3lab-code/public/telemetry.
- **Verdict for CROSSWITNESS:** does NOT meet the kill criterion in docs/NOVELTY.md, because it rules out log impairment by assumption and measures whether attacks are recorded, not what is lost or how fast. It is now the closest work to RQ0 in method and venue. Cite it and contrast it explicitly.

## Badiujjaman Badhon & Alfa Yesmin 2026, "A Residual-Artifact-Based Assessment of Forensic Reconstruction Capability After Anti-Forensic Cloud Manipulation" (Zenodo preprint, 14 Oct 2026, not peer reviewed), https://zenodo.org/records/23366605
- **Read:** full text (PDF, open access), 9 Dec 2026.
- **What it does:** RAAF-CF. Five controlled manipulations: E1 deletion with a retained version, E2 deletion without retained content, E3 timestamp manipulation, E4 event-identifier manipulation, E5 combined. Six evidence dimensions (content, history, temporal, event identity, metadata, object state). Labels FR / PR / NR / NE and a coverage score RC = (F + 0.5P)/(F + P + N).
- **Setup:** a local "cloud-forensics laboratory" on Ubuntu 24.04; one frozen case per condition (CLOUD-CASE-002 to 006). No real cloud provider, no timing, no repeated runs.
- **Their own limits:** providers differ in retention, versioning, logging and deletion behaviour; only E1–E5 tested; no false-positive/negative rates or cost measured.
- **Their future work:** repeat across providers; test log suppression, selective metadata spoofing, multi-provider investigations and retention-policy changes.
- **Verdict for CROSSWITNESS:** does NOT meet the kill criterion. It manipulates object-level (data-plane) artifacts, not control-plane collection, and measures no loss window. Cite it as the closest reconstructability-labelling precedent and contrast ECAL (time and provider dimensions) with its RC score.

## Thakur 2026, Zenodo software record https://zenodo.org/records/24116604
- **Read:** description only (files restricted), 9 Dec 2026.
- Code and results for a manuscript in its second revision: "Tamper-Evident and Privacy-Preserving Protection of Cloud Audit Logs: An Evaluation on AWS, Azure and GCP Telemetry" (Lovely Professional University).
- Collector attestation (RSA-PSS), HMAC-SHA-256 pseudonymisation, AES-256-GCM, hash chaining, epoch commitments (RFC 9162 Merkle), independent anchor; verifier modes V1–V4; 38 attack scenarios; SecLaaS and CLASS re-implementations.
- A public repo with the same package layout, https://github.com/deep1789/cloud-forensic-provenance, is "revision code" for a manuscript titled "Forensic-Ready Cloud Evidence Protection and Verification Using Privacy-Preserving Cryptographic Provenance" and reads the Dhooghe et al. logs (Zenodo 19228517). The link to Thakur is likely but not confirmed.
- From the description it protects records once the collector has them. Unknown whether any attack scenario stops collection at the source. Find the manuscript when it appears.

## Park, Kim, Kim, Lee, Jeong 2026, "A forensic investigation framework for desktop-as-a-service in cloud environments", FSI: Digital Investigation 58, 302146, doi:10.1016/j.fsidi.2026.302146
- **Read:** abstract and highlights, 9 Dec 2026 (full text paywalled).
- Five-layer evidence model (User, Access, Resource, Control, Infrastructure) and a four-phase DaaS investigation framework; case studies on Azure Virtual Desktop and Amazon WorkSpaces with pooled VMs; pooled VM reuse breaks evidence continuity and attribution.
- No anti-forensic attacker. Shows that covering both AWS and Azure is not new in itself.

## Re-checks of earlier notes (9 Dec 2026)
- **Okoye et al. SoK** (FSI: DI 57, 302127, doi:10.1016/j.fsidi.2026.302127): Cloud (CL) domain = 2 of 197 papers confirmed. "Cross-platform" = 6 studies (3.0%), meaning studies that compare mobile and non-mobile or several OS families, not cloud providers; cite only as an analogy.
- **CELF** (MethodsX 17, 104075): confirmed AWS only; CloudTrail captured 100% of executed API actions; Object Lock blocked post-incident deletion/overwrite of archived logs; five metrics scored 0–100; no test of StopLogging, event-selector changes or diagnostic-setting deletion found in the text.
- **Sanda 2026 (IFIP) and Aboalenen 2025 (ISBCom):** Springer still blocks automated access. Read through the SRM library.

## Report
These checks feed the guide report, gap-report-for-guide-2026-12-09.pdf in this folder (live version: https://claude.ai/artifact/98k9AvAkRSHzKDV6yd2E7r).
