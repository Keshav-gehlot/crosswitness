# CROSSWITNESS – novelty position (4 Dec 2026)

Status: **candidate claim, not a proven novelty.** A search can show that something *was* done; it can never show that nothing was. This claim has to survive full-text reading of the closest work and an adversarial internal review before it goes into the paper. Written 4 Dec 2026 after targeted searches (OpenAlex title search + web); not a systematic review.

## Not novel (cite, don't claim)
- **Detecting the operations themselves.** StopLogging, DeleteTrail, PutEventSelectors and Azure diagnostic-setting deletion already have shipped detection rules:
  - Elastic prebuilt rules, Microsoft Sentinel analytics, Sigma rules;
  - GuardDuty's *Stealth:IAMUser/CloudTrailLoggingDisabled*;
  - MITRE ATT&CK T1562.008.
- **Evasive variants.** Industry research (Abstract Security, 2026 blog) chains less-watched APIs to get the same effect: UpdateEventDataStore, DeleteEventDataStore, DisableFederation.
- **Prior academic work:** tamper-evident cloud logging (SecLaaS, Custos), IaaS acquisition (Dykstra & Sherman, FROST), general anti-forensics taxonomies.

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
- Read Park et al. 2026 and Sanda et al. 2022 in full.

## Searches (4 Dec 2026)
- **OpenAlex:** cloud logging anti-forensics CloudTrail detection evidence.
- **Web:** CloudTrail StopLogging / Azure diagnostic-setting deletion, measurement and detection.
- **Found:** industry detection content only. No peer-reviewed measurement of loss windows turned up.

## Kill criterion
If a paper already measures what these operations destroy and how fast (not just that they happen), the claim narrows to the preservation scheduler (VEPA + ECAL) alone.
