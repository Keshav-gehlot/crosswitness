# Related-work abstract checks, 16 December 2026

The publisher pages for two pending task-21 chapters were checked directly. Their metadata and abstracts are now reflected in the active bibliography and Related Work. Neither full text was available from the publisher page; both remain required full-text checks.

## Aboalenen, Aslan & Abdel-Halim (2025)

“Enhancing Cloud Incident Response: Addressing Evidence Data Collection Challenges in Cloud Environments,” ISBCom 2025, Lecture Notes in Networks and Systems, vol. 1697, pp. 30–44, DOI 10.1007/978-3-032-09562-6_3. Springer’s abstract describes cloud incident evidence collection, log-retrieval delays, multi-tenancy, and a review of existing frameworks and technologies. It does not establish whether the chapter measures operation-specific evidence loss or recovery windows. Full text remains unread. Publisher record: https://link.springer.com/chapter/10.1007/978-3-032-09562-6_3

## Sanda, Pawar, Vedala & Shrivas (2026)

“A Comprehensive Workflow for Cloud Forensics,” Advances in Digital Forensics XXI, IFIP Advances in Information and Communication Technology, vol. 762, pp. 145–156, DOI 10.1007/978-3-032-09802-3_9. Springer’s abstract says the workflow integrates a cloud anti-forensics module. This is directly relevant to CROSSWITNESS’s scope. The abstract does not explain the module’s operations, measurements, or relationship to provider audit-log loss. Full text remains unread. One author is Keshav Shrivas; the CROSSWITNESS manuscript lists Keshav Gehlot. Do not infer they are the same person or label this as a self-citation without author-identity evidence. Publisher record: https://link.springer.com/chapter/10.1007/978-3-032-09802-3_9

## Paper update and status

Both chapters were added to `references.bib` and cited in the Cloud forensics paragraph with an explicit note that the comparison is based on abstracts. The novelty statement remains withdrawn; the four full-text blockers in tasks 21 and 66 remain open. Publisher metadata for these additions was checked against the Springer records. `tests/test_paper_citations.py` checks citation-key consistency but does not validate the papers’ full content.