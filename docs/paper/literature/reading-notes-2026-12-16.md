# Related-work abstract checks, 16 December 2026

The publisher pages for two pending task-21 chapters were checked directly. Their metadata and abstracts are now reflected in the active bibliography and Related Work. Neither full text was available from the publisher page; both remain required full-text checks.

## Aboalenen, Aslan & Abdel-Halim (2025)

“Enhancing Cloud Incident Response: Addressing Evidence Data Collection Challenges in Cloud Environments,” ISBCom 2025, Lecture Notes in Networks and Systems, vol. 1697, pp. 30–44, DOI 10.1007/978-3-032-09562-6_3. Springer’s abstract describes cloud incident evidence collection, log-retrieval delays, multi-tenancy, and a review of existing frameworks and technologies. It does not establish whether the chapter measures operation-specific evidence loss or recovery windows. Full text remains unread. Publisher record: https://link.springer.com/chapter/10.1007/978-3-032-09562-6_3

## Sanda, Pawar, Vedala & Shrivas (2026)

“A Comprehensive Workflow for Cloud Forensics,” Advances in Digital Forensics XXI, IFIP Advances in Information and Communication Technology, vol. 762, pp. 145–156, DOI 10.1007/978-3-032-09802-3_9. Springer’s abstract says the workflow integrates a cloud anti-forensics module. This is directly relevant to CROSSWITNESS’s scope. The abstract does not explain the module’s operations, measurements, or relationship to provider audit-log loss. Full text remains unread. One author is Keshav Shrivas; the CROSSWITNESS manuscript lists Keshav Gehlot. Do not infer they are the same person or label this as a self-citation without author-identity evidence. Publisher record: https://link.springer.com/chapter/10.1007/978-3-032-09802-3_9

## Paper update and status

Both chapters were added to `references.bib` and cited in the Cloud forensics paragraph with an explicit note that the comparison is based on abstracts. The novelty statement remains withdrawn; the four full-text blockers in tasks 21 and 66 remain open. Publisher metadata for these additions was checked against the Springer records. `tests/test_paper_citations.py` checks citation-key consistency but does not validate the papers’ full content.

## 16 Dec 2026 refresh: OA/link checks, Thakur decision (task 65), and OpenAlex/Crossref queries

- **Verified links & OA status (checked directly 16 Dec 2026 via OpenAlex API, HTTP probes, and web search):**
  - **GHOST** (Clintford, Saravanan, Elappila, ICONICA 2026, pp. 1–6): DOI `https://doi.org/10.1109/ICONICA70605.2026.11736814` → IEEE Xplore `https://ieeexplore.ieee.org/document/11736814/` (`oa_status: closed`, 0 citations in OpenAlex; no open-access PDF located).
  - **QUEST** (Agnick & Alharthi, IEEE IC2E 2026, pp. 213–214): DOI `https://doi.org/10.1109/IC2E69790.2026.00037` → IEEE Xplore `https://ieeexplore.ieee.org/document/11811568/` (`oa_status: closed`, 0 citations in OpenAlex; no open-access PDF located).
  - **Aboalenen et al. 2025** (ISBCom / LNNS vol. 1697, pp. 30–44): DOI `https://doi.org/10.1007/978-3-032-09562-6_3` → Springer `https://link.springer.com/chapter/10.1007/978-3-032-09562-6_3` (`oa_status: closed`, 0 citations; gated ResearchGate listing indexed, no open PDF located).
  - **Sanda et al. 2026** (*Advances in Digital Forensics XXI*, IFIP AICT vol. 762, pp. 145–156): DOI `https://doi.org/10.1007/978-3-032-09802-3_9` → Springer `https://link.springer.com/chapter/10.1007/978-3-032-09802-3_9` (`oa_status: closed`, 0 citations; gated ResearchGate entry indexed, no open PDF located).
  - **Thakur 2026** (*"Forensic-Ready Cloud Evidence Protection and Verification Using Privacy-Preserving Cryptographic Provenance"*): Zenodo record `https://zenodo.org/records/24116604` (HTTP 403/restricted files; DOI `10.5281/zenodo.24116603`/`24116604`), public GitHub re-implementation `https://github.com/deep1789/cloud-forensic-provenance` (HTTP 200). Exact-title queries in OpenAlex (`1,570` hits), Crossref (`166,225` hits), and web search found no published manuscript.
- **Thakur 2026 decision (AUTOPILOT task 65 resolved):** Thakur 2026 is not cited in `crosswitness.tex` or `references.bib`, and no manuscript claim depends on it. Decided: **keep Thakur 2026 excluded from `references.bib` and `crosswitness.tex` unless an author-supplied or public manuscript becomes available**; the repository inspection (`task 23`: all 35 scenarios tamper after collection, none impairs collection at source) stays recorded in `docs/NOVELTY.md`.
- **16 Dec 2026 OpenAlex & Crossref search refresh:**
  - OpenAlex (`from_publication_date:2025-06-01`, top 15 titles read each): `"cloud logging impairment evidence loss"` (8,779 hits) and `"cloud audit log deletion recovery window forensic"` (609 hits).
  - Crossref (`from-pub-date:2026-01-01`, top 10 titles read): `"cloud audit log impairment evidence loss window"`.
  - Verdict: no study opened reports timed, controlled measurements of AWS/Azure cloud audit log impairment recovery windows; **kill criterion not met**.