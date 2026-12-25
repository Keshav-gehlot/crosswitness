# CROSSWITNESS: note for my guide (25 Dec 2026)

**Paper:** "CROSSWITNESS: A Framework and Evaluation Design for Measuring and Preserving Evidence Lost to Control-Plane Log Impairment in AWS and Azure". Target: IEEE Transactions on Dependable and Secure Computing (TDSC).

## What the paper asks
When an attacker with admin rights stops, narrows or deletes cloud logging, what evidence is lost, how long can it still be recovered, and what survives elsewhere?

## Where it stands
- **Written:** full version (11 pages), condensed version (8 pages) and a supplement. The software, its tests, one runbook per scenario and the Terraform for isolated test accounts exist.
- **Results that need no cloud account:**
  - By the providers' own documentation, 22 of 45 attack arms that lose evidence leave a read-only investigator nothing to copy. 12 leave some time, and 11 are undocumented.
  - The 16 vendor detection rules we pinned match 13 of the 22 arms with no time left, but only 1 of the 12 that leave time.
- **First Azure measurements (25 Dec), with logging untouched and nothing deleted:**
  - All 373 log records reached both export copies, but up to 10 minutes late. An attacker's last actions can still be on their way when logging is switched off.
  - Creating the export setting also brought in records up to 2 hours older. Our reading of the documentation says it should not. This happened once and needs repeating.
- **Not done:** the attack experiments, which switch off logging or delete disks in my own test accounts. The paper says so, and reports no measured loss.

## What I need from you
1. **Written confirmation** that I may run the experiments in my own isolated test accounts (LEGAL_NOTES.md §3). An e-mail reply is enough. My Azure trial ends by 14 Jan 2027 at the latest, so this is the urgent one.
2. Whether an ethics decision is needed (drafts are in docs/ethics/).
3. Your view on submitting. Should we wait for at least the short Azure measurements, or send the framework with the documentation results to a venue that accepts design papers?
4. Is the question new and narrow enough? The closest work is Dhooghe et al., DSN 2026, which assumes logs stay intact.
5. A second reading of a sample of the documentation classes (docs/DOC_PREDICTIONS.md), which one reader assigned.
6. Would you like to be a co-author?

## Open on my side
Freezing the experiment plan, four papers to read in full through the SRM library, the similarity check, and rewriting the introduction and conclusion in my own words. Claude (Anthropic) drafted most of the text and code from my notes; the paper will disclose this.

Code and documents: github.com/Keshav-gehlot/crosswitness
