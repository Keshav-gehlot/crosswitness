# Reading notes, 25 Dec 2026 (in-project AI reading)

Spot check of documentation behind the window counts in the paper's "Results Without a Cloud Campaign" section.

| Page | Read | What it says | Agrees with doc_predictions.json |
|---|---|---|---|
| Azure Monitor, data-retention-configure | full page, fetched 25 Dec | Shortening a table's total retention: a 30-day wait before removal, during which the change can be reverted. `immediatePurgeDataOn30Days`: data removed after 30 days and nonrecoverable | Yes (S5 A, B, E) |
| AWS Backup, deleting-backups | stored copy of 18 Dec | Deletions are randomised within 8 hours after a recovery point expires; some points become EXPIRED and stay | Yes (V8 A). The EXPIRED exception is not in the prediction |
| KMS, deleting-keys | full page, fetched 25 Dec | A key pending deletion cannot be used in cryptographic operations; wait of 7-30 days, possibly up to 24 h longer; cancellable during it | Yes (V4 B) |
| EBS, recycle-bin-lock | full page, fetched 25 Dec | Unlock delay of 7 to 30 days; the rule can be re-locked during it | Yes (V11 A, B) |
| Microsoft Q&A 510819 (Aug 2021) and 5838712 (Mar 2026) | both answers in full, 25 Dec | A managed disk is soft-deleted, recoverable through support, if created more than 10 days before deletion and deleted less than 96 h ago; Ultra Disk excluded (2026: Premium SSD v2 too) | Not in the prediction, which noted only conflicting Q&A answers. Class (c) stands: not product documentation, and not reachable by a tenant |

Not re-read today: every other source in doc_predictions.json.
