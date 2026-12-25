# Coordinated disclosure plan (task 41)

RQ0 measures provider behaviour. Some results could be security-relevant to AWS or Microsoft. This
plan says what counts, whom to tell, how and when. Only Keshav, as the account owner, files reports
(queue task 55); this file prepares them.

## What counts as a blind spot (report it)
1. An operation in the catalogue whose own call is **not recorded** by any stream a tenant gets by
   default (CloudTrail management events, Event history, Azure Activity Log), in any trial.
2. Evidence that ends **deleted** or **not recovered** while the provider's documentation says it is
   retained or recoverable (for example a CloudTrail Lake store lost before its documented seven-day
   wait, a KMS key unusable before its pending window, a Recycle Bin rule that did not keep a snapshot).
3. A read-only identity able to **change** anything, or a write that succeeds without the permission
   the threat model lists for it.
4. Delivery that silently stops (no error in trail status or diagnostics) after an operation whose
   documentation implies it continues.

Not reportable on their own: documented behaviour (data events off by default, retention minimums),
detection rules that miss an operation (reported to the rule's maintainer as an issue instead, with
the pinned version), and measured windows that match documentation.

## Routes
- **AWS:** AWS Vulnerability Reporting, aws-security@amazon.com, or the AWS HackerOne programme
  where the finding is in scope there. Include: affected service and region, API calls with request
  ids, timestamps, the trial's custody entries (hashes), and the minimal reproduction from the runbook.
- **Microsoft:** Microsoft Security Response Center portal (msrc.microsoft.com/report). Include the
  same, with Activity Log `correlationId` and `operationId` values.
- **Rule maintainers (non-vulnerabilities):** Elastic `detection-rules` and SigmaHQ GitHub issues;
  Azure-Sentinel GitHub issues; AWS GuardDuty feedback through AWS Support.

## Timeline
| Day | Step |
|---|---|
| 0 | Finding confirmed in at least three trials and the control runs; evidence frozen in the vault, custody head anchored |
| ≤ 7 | Report filed; the report id and date recorded here |
| 0–90 | Embargo: no paper, preprint, talk or public repository content describing the finding; the paper keeps a TBM placeholder |
| 90 | Publish, unless the vendor asks for a short extension with a fix date; record the agreement here |
| on fix | Re-measure the affected cells and date the new arcs |

## What the paper says
The Ethical Considerations section states that findings were reported before publication, with
dates, and the paper describes each one only after its embargo ends.

## Log
| Date | Finding | Vendor | Report id | Status |
|---|---|---|---|---|
| — | none yet (no scenario trial has run) | | | |
