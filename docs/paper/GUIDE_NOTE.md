# CROSSWITNESS: note for my guide (29 Dec 2026)

**Paper:** "CROSSWITNESS: A Framework and Evaluation Design for Measuring and Preserving Evidence Lost to Control-Plane Log Impairment in AWS and Azure". Target: IEEE Transactions on Dependable and Secure Computing (TDSC).

## What the paper asks
When an attacker with admin rights stops, narrows or deletes cloud logging, what evidence is lost, how long can it still be recovered, and what survives elsewhere?

## Where it stands
- **Written:** full version (11 pages), condensed version (8 pages) and a supplement with the proofs. The software, its tests, one runbook per scenario and the Terraform for isolated test accounts exist.
- **New technique (28 and 29 Dec).** Waiting for an alert is too late for most attacks: by the providers' own documentation, only 12 of 45 attack arms that lose evidence leave an investigator time to copy it. The four parts do not wait:
  - *Before an attack* (VEPA): the planner works out how young evidence can be destroyed at each source and how often to copy it. The worst loss is then known beforehand, 9.6 hours with eight copies a day in the AWS example.
  - *At a change to logging* (TEDD): it computes exactly what is no longer recorded.
  - *Was the log working?* (ECAL): probes at random times bound how long a log was off. No other timing of as many probes can do better.
  - *What was read while the log was off?* (TALLY, new): the provider counts and weighs every response for its own books, and I found no switch for that. From four such numbers and a list of file sizes, TALLY names the files that were copied. On 315 copies made with real tools from a storage emulator it named them in 273 and was never wrong. The usual way, taking the folder nearest in size, was wrong in 270.
- The bounds are proved. TALLY has not run on Azure's own meter yet.
- **First Azure measurements (25 Dec), logging untouched, nothing deleted:** all 373 log records reached both export copies, but up to 10 minutes late, so an attacker's last actions can still be on their way when logging is switched off.
- **Not done:** the attack experiments, which switch off logging or delete disks in my own test accounts. They test whether AWS and Azure behave as documented. The paper says so, and reports no measured loss.

## What I need from you
1. **Your view on the new technique** (paper, Sections 4 to 8) and on the changed hypotheses (EXPERIMENT_PLAN.md, sections of 28 and 29 Dec), before I freeze the plan. My Azure trial ends by 14 Jan 2027 at the latest, so this is the urgent one.
2. Whether an ethics decision is needed (drafts are in docs/ethics/).
3. Your view on submitting. Should we wait for at least the short Azure measurements, or send the framework with the present results to a venue that accepts design papers?
4. Is the question new and narrow enough? The closest work is Dhooghe et al. (DSN 2026), which assumes logs stay intact, and Haneef et al. (ICCT 2026), who deleted one Azure log setting twice. The first three parts of the technique build on known methods. For TALLY I found nobody who names files from a provider's meter; the closest recognise web pages from byte totals, after trial visits (2007, 2016). The search was limited, and the paper claims no "first".
5. A second reading of a sample of the documentation classes (docs/DOC_PREDICTIONS.md), which one reader assigned.
6. Would you like to be a co-author?

## Open on my side
Freezing the experiment plan, reading in full the 14 of the 26 cited papers that were only read as abstracts (two of them need the SRM library), the similarity check, and rewriting the introduction and conclusion in my own words. Claude (Anthropic) drafted most of the text and code from my notes; the paper will disclose this.

Code and documents: github.com/Keshav-gehlot/crosswitness
