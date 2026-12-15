# Consistency self-check, 15 Dec 2026 (not an internal review)

**What this is.** Queue tasks 50 and 51 call for two full-paper internal reviews by readers who did not draft the text. On 15 Dec 2026 the independent reviewer session could not be started because the account's usage limit was reached. The drafting session therefore ran a **self-check** only. It does not count as review #1, and tasks 50 and 51 stay open.

**Checked, by counting in the repository rather than reading the text:**
- Catalogue counts: 8 core attacks, 7 evasive variants, 12 derived look-alikes (B1–B12) and 3 held-out look-alikes (H1–H3). The abstract, contributions, the RQ0 section, Table 1, Evaluation design and the supplement agree.
- Documentation predictions: 43 attack arms, 20 class a, 13 class b, 10 class c, 29 with a read-only window of 0. The paper's numbers match the JSON.
- Abstract: 163 words, no maths, no references (TDSC asks for 100–200 words).
- Builds: full 8 pages, condensed 7, supplement 3, with no undefined references; 469 tests pass.

**Fixed in this pass:**
- The Baselines paragraph did not name V7 or `PutRetentionPolicy` among the operations no pinned rule matches.
- The construct-validity item still spoke of "scheduled baseline copies"; it now names the continuous-replication defence.
- The RQ0 section did not mention the held-out look-alikes.

**Not checked; left for the independent reviews:** novelty against the closest work, the technical accuracy of every provider statement beyond the sources recorded in DOC_PREDICTIONS.md, statistical adequacy at n = 12, and clarity.
