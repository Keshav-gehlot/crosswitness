# CROSSWITNESS — references, base papers and research gap

## How these references were checked
Every paper below was looked up on 2 Dec 2026 in OpenAlex (by DOI or title) or arXiv, and its title, first author and year matched; DOIs were corrected where the lookup showed a different one. Standards and web pages are listed separately and were not checked that way. This list comes from targeted searches, **not a systematic literature review**: the gap statement is a working position to be confirmed, not a novelty claim. Never cite a paper in the manuscript without reading it.

## Base paper(s)
- **[dykstra2012]** Josiah Dykstra and Alan T. Sherman. "Acquiring forensic evidence from infrastructure-as-a-service cloud computing: Exploring and evaluating tools, trust, and techniques". *Digital Investigation*, 2012. https://doi.org/10.1016/j.diin.2012.05.001
  - *Why it is the base:* Acquisition of forensic evidence from IaaS clouds, and how much each layer of the cloud must be trusted. CROSSWITNESS takes the same trust-layer view but asks what the control plane itself can destroy, and how fast.
- **[zawoad2013seclaas]** Shams Zawoad et al. "SecLaaS: Secure logging-as-a-service for cloud forensics". *ASIA CCS*, 2013. https://doi.org/10.1145/2484313.2484342
  - *Why it is the base:* Secure, tamper-evident cloud logging as a service. CROSSWITNESS assumes logs can be legitimately reconfigured by an attacker holding control-plane rights, which integrity of individual log records does not cover.

## The gap we are trying to fill
Prior work either makes individual log records tamper-evident (secure logging, SecLaaS, Custos), acquires evidence from IaaS clouds (Dykstra & Sherman, FROST), or classifies anti-forensic techniques in general (Harris; Conlan et al.). In the literature checked for this file we did not find work that:
1. **measures**, for real AWS and Azure control-plane operations (event-selector changes, diagnostic-setting deletion, retention/lifecycle changes, snapshot deletion, workload deallocation), *which* evidence each one destroys, *how fast*, and *what survives* (RQ0);
2. turns those measurements into an **evidence dependency graph** and uses it for **evidence-impact-aware detection** that separates these operations from benign look-alikes (TEDD);
3. **schedules read-only preservation under a budget** before the evidence is gone (VEPA), and scores outcomes with an **evidence-survival metric** (ECAL).

That combination is the gap CROSSWITNESS targets. Cloud log forensics is surveyed by Khan et al. (2016) and CSP forensic readiness by Sanda et al. (2022); recent investigation frameworks (Park et al. 2026) use CloudTrail and Azure Activity Logs as evidence but do not measure what control-plane operations destroy. MITRE ATT&CK lists the attacker behaviour (T1562.008, *Impair Defenses: Disable or Modify Cloud Logs*) but not its measured evidence impact.

## Related work by theme

### Cloud forensics foundations and surveys
- **[ruan2011]** Keyun Ruan et al. "Cloud Forensics". *Advances in Digital Forensics VII (IFIP)*, 2011. https://doi.org/10.1007/978-3-642-24212-0_3
- **[zawoad2013meta]** Shams Zawoad and Ragib Hasan. "Cloud Forensics: A Meta-Study of Challenges, Approaches, and Open Problems". *arXiv*, 2013. https://arxiv.org/abs/1302.6312
- **[pichan2015]** Ameer Pichan et al. "Cloud forensics: Technical challenges, solutions and comparative analysis". *Digital Investigation*, 2015. https://doi.org/10.1016/j.diin.2015.03.002
- **[roussev2016]** Vassil Roussev et al. "Cloud forensics -- Tool development studies & future outlook". *Digital Investigation*, 2016. https://doi.org/10.1016/j.diin.2016.05.001
- **[manral2019]** Bharat Manral et al. "A Systematic Survey on Cloud Forensics Challenges, Solutions, and Future Directions". *ACM Computing Surveys*, 2019. https://doi.org/10.1145/3361216

### Evidence acquisition in IaaS clouds
- **[dykstra2012]** Josiah Dykstra and Alan T. Sherman. "Acquiring forensic evidence from infrastructure-as-a-service cloud computing: Exploring and evaluating tools, trust, and techniques". *Digital Investigation*, 2012. https://doi.org/10.1016/j.diin.2012.05.001
- **[dykstra2013frost]** Josiah Dykstra and Alan T. Sherman. "Design and implementation of FROST: Digital forensic tools for the OpenStack cloud computing platform". *Digital Investigation*, 2013. https://doi.org/10.1016/j.diin.2013.06.010

### Secure and tamper-evident logging
- **[schneier1998]** Bruce Schneier and John Kelsey. "Cryptographic Support for Secure Logs on Untrusted Machines". *USENIX Security Symposium*, 1998.
- **[crosby2009]** Scott A. Crosby and Dan S. Wallach. "Efficient Data Structures for Tamper-Evident Logging". *USENIX Security Symposium*, 2009.
- **[zawoad2013seclaas]** Shams Zawoad et al. "SecLaaS: Secure logging-as-a-service for cloud forensics". *ASIA CCS*, 2013. https://doi.org/10.1145/2484313.2484342
- **[paccagnella2020custos]** Riccardo Paccagnella et al. "Custos: Practical Tamper-Evident Auditing of Operating Systems Using Trusted Execution". *NDSS*, 2020. https://doi.org/10.14722/ndss.2020.24065
- **[paccagnella2020logging]** Riccardo Paccagnella et al. "Logging to the Danger Zone: Race Condition Attacks and Defenses on System Audit Frameworks". *ACM CCS*, 2020. https://doi.org/10.1145/3372297.3417862

### Anti-forensics
- **[harris2006]** Ryan Harris. "Arriving at an anti-forensics consensus: Examining how to define and control the anti-forensics problem". *Digital Investigation*, 2006. https://doi.org/10.1016/j.diin.2006.06.005
- **[conlan2016]** Kevin Conlan et al. "Anti-forensics: Furthering digital forensic science through a new extended, granular taxonomy". *Digital Investigation*, 2016. https://doi.org/10.1016/j.diin.2016.04.006

### Found on IEEE Xplore (2 Dec 2026)
- **[henriques2024]** Joao Henriques et al. "A Survey on Forensics and Compliance Auditing for Critical Infrastructure Protection". *IEEE Access*, 2024. https://doi.org/10.1109/ACCESS.2023.3348552

### Found on Google Scholar and ACM DL (2 Dec 2026)
- **[khan2016cloudlog]** Suleman Khan et al. "Cloud Log Forensics: Foundations, State of the Art, and Future Directions". *ACM Computing Surveys*, 2016. https://doi.org/10.1145/2906149
- **[sanda2022]** P. Sanda et al. "An insight into cloud forensic readiness by leading cloud service providers: a survey". *Computing*, 2022. https://doi.org/10.1007/s00607-022-01077-2
- **[raju2019snaps]** B. Raju and others. "SNAPS: Towards building snapshot based provenance system for virtual machines in the cloud environment". *Computers & Security*, 2019. https://doi.org/10.1016/j.cose.2019.05.020
- **[aboalenen2025]** M. M. Aboalenen et al. "Enhancing Cloud Incident Response: Addressing Evidence Data Collection Challenges in Cloud Environments". *Springer (conference proceedings)*, 2025. https://doi.org/10.1007/978-3-032-09562-6_3
- **[gulec2025]** H. Gulec and M. A. Guvensan. "Novel LLM-Based Detection of Cloud Attacks: Ranking Attack Techniques and Building a Log Dataset Framework". *IEEE ICoABCD*, 2025. https://doi.org/10.1109/ICoABCD67551.2025.11470869
- **[park2026daas]** Yunji Park et al. "A forensic investigation framework for desktop-as-a-service in cloud environments". *Forensic Science International: Digital Investigation*, 2026. https://doi.org/10.1016/j.fsidi.2026.302146

## Standards, datasets and web sources (not checked against OpenAlex)
- MITRE ATT&CK technique T1562.008, *Impair Defenses: Disable or Modify Cloud Logs* — https://attack.mitre.org/techniques/T1562/008/ (web page, not a paper)
- DFRWS DFC Americas 2027 call for papers — confirm template and page limit (queue task 2)

## IEEE Xplore search (2 Dec 2026)
IEEE Xplore was searched through a web search restricted to ieeexplore.ieee.org (the site and its API are not reachable directly from the build environment); every hit kept above was then confirmed in OpenAlex by its DOI.
- Query: "cloud forensics logging anti-forensics CloudTrail Azure evidence"
- Query: "cloud audit log tampering detection AWS Azure forensic readiness"
- Finding: Few IEEE Xplore results address cloud control-plane anti-forensics directly; the survey above covers log availability/integrity attacks (wiping, injection) and countermeasures.

## Google Scholar and ACM Digital Library search (2 Dec 2026)
Google Scholar result pages were read through a web scraper; ACM DL was searched with a web search restricted to dl.acm.org. Every paper kept was confirmed in OpenAlex (title, first author, year) and its DOI recorded.
- Query: [Google Scholar, since 2019] cloud anti-forensics CloudTrail logging evidence
- Query: [ACM DL] cloud forensics anti-forensics logging evidence AWS Azure
- Finding: Khan et al. (2016) is the main survey of cloud log forensics and should be cited in the background. Aboalenen et al. (2025) point out that CloudTrail delivery is typically ~5 min but not guaranteed, which RQ0's timing measurements must account for. Park et al. (2026, FSI:DI) use Azure Activity Logs and CloudTrail to investigate desktop-as-a-service but do not measure what control-plane operations destroy. None of these fills the CROSSWITNESS gap.

## Citation check of the paper's bibliography (15 Dec 2026, queue task 16)
All 15 entries of `docs/paper/references.bib` were compared with their Crossref records (api.crossref.org/works/<DOI>, fetched through Parallel web_fetch because the build environment cannot reach api.crossref.org or api.openalex.org directly): title, authors in order, year, venue, volume and pages. Fixes: page ranges added from Crossref for gulec2025 (1–7), zhao2025nitro (2624–2638), chaulagain2024faseal (716–732) and mohiddin2025aftid (703–708); gulec2025's venue spelled out (2025 International Conference on Artificial Intelligence, Blockchain, Cloud Computing, and Data Analytics); okoye2026sokaf, a bare "DFRWS USA" entry without DOI, is the DFRWS USA 2026 selected paper in *FSI: Digital Investigation* 57 (Supplement), article 302127, doi:10.1016/j.fsidi.2026.302127 (ScienceDirect record and DFRWS programme, search excerpts). gupta2026celf's volume 17 confirmed on ScienceDirect. Remaining differences accepted: Crossref prints Lowetz et al.'s title without the colon and Purnaye's co-author without the middle initial; Dhooghe et al.'s last author is split by Crossref as noted in the bib comment. No entry is older than 2021, so none needs the "% original source, kept" mark. The list stays at 15 (Keshav, 13 Dec); CAPE (Tan et al., IEEE SMC 2026), Dhital et al. 2026 (APIT) and Schneider et al. (task 40's list) were **not** added: adding any reference is Keshav's decision.

## Still to do before submission
- [ ] Run a systematic search (Digital Investigation / FSI:DI, DFRWS, USENIX Security, CCS, NDSS, IEEE S&P, 2019–2026) for *cloud control-plane anti-forensics*, *CloudTrail tampering*, *Azure diagnostic settings* and *cloud log retention attacks* before claiming novelty. (12 Dec 2026, task 22: IEEE Xplore and ACM DL search interfaces, FSI: Digital Investigation 2021–2026 via OpenAlex and forward citations searched – dated record in docs/NOVELTY.md "Searches (7–12 Dec 2026)"; USENIX Security, IEEE S&P, CCS and NDSS were reached only through what the IEEE Xplore and ACM DL interfaces return, and Scopus / Web of Science not at all, so this stays open.)
- [ ] Add provider documentation (AWS CloudTrail, Azure Monitor diagnostic settings) as web references when the paper cites specific behaviour.

BibTeX for every paper above: `docs/paper/references.bib`.
