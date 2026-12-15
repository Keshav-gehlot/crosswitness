# CROSSWITNESS – pinned baseline rule set (task 18, 11 Dec 2026)

Status: **pinned 11 Dec 2026 from the rule texts listed below; an in-project AI reading, not an outside review.** The machine-readable copy is `src/crosswitness/data/baselines.json`; `tests/test_baselines.py` fails if the two disagree, if a matched operation is not in the scenario catalogue, or if the coverage tables below stop matching what the pinned rules compute. Task 14 implements these rules; task 34 compares them with TEDD and VEPA in evidence-survived terms (ECAL), not in alert counts.

**What "matched" means.** A rule matches an operation when its query selects that operation by event source and name (AWS) or by operation name (Azure). Matching says the rule *can* fire. Whether it fires depends on the conditions in the table (outcome filters, user-agent exclusions, new-terms or threshold logic) and, for AWS data events, on whether the trail records the operation at all. Nothing in this file is a measured result.

## Pinned rules

| Key | Vendor | Rule | Rule ID | Version | Last modified | Matched catalogue operations | Conditions besides the operation |
|---|---|---|---|---|---|---|---|
| ELA-01 | Elastic | AWS CloudTrail Log Suspended | 1aa8fa52-44a7-4dae-b058-f3333b91c8d7 | 217 | 2026-09-18 | StopLogging | success |
| ELA-02 | Elastic | AWS CloudTrail Log Deleted | 7024e2a0-315d-4334-bb1a-441c593e16ab | 217 | 2026-09-18 | DeleteTrail | success |
| ELA-03 | Elastic | AWS CloudTrail Log Updated | 3e002465-876f-4f04-b016-84ef48ce7e5d | 218 | 2026-09-18 | UpdateTrail | success; excludes Terraform and Pulumi user agents |
| ELA-04 | Elastic | AWS CloudTrail Management Events Disabled via PutEventSelectors | 20b79388-3225-4a98-b19f-17de8feaa39c | 2 | 2026-09-18 | PutEventSelectors | success; request contains includeManagementEvents … false (legacy selectors only) |
| ELA-05 | Elastic | AWS CloudWatch Log Group Deletion | 68a7a5a5-a2fc-4a76-ba9f-26849de881b4 | 217 | 2026-09-18 | DeleteLogGroup | success; source.ip present; excludes "AWS Internal", Terraform and Pulumi user agents |
| ELA-06 | Elastic | AWS KMS Customer Managed Key Disabled or Scheduled for Deletion | 6951f15e-533c-4a60-8014-a3c3ab851a1b | 115 | 2026-09-18 | DisableKey, ScheduleKeyDeletion | success; excludes Terraform and Pulumi user agents |
| ELA-07 | Elastic | AWS KMS Key Policy Updated via PutKeyPolicy | f6a0b2c3-4d5e-4f7a-8b9c-0d1e2f3a4b5c | 3 | 2026-09-18 | PutKeyPolicy | success; caller not an AWS service; excludes Terraform and Pulumi user agents |
| ELA-08 | Elastic | AWS S3 Bucket Expiration Lifecycle Configuration Added | ff320c56-f8fa-11ee-8c44-f661ea17fbce | 10 | 2026-09-18 | PutBucketLifecycle | success; request contains "Expiration="; excludes Terraform and Pulumi user agents |
| ELZ-01 | Elastic | Azure Diagnostic Settings Deleted | 5370d4cd-2bb3-4d71-abf5-1e1d0ff5a2de | 110 | 2026-09-21 | Microsoft.Insights/diagnosticSettings/delete | success; fires only for a resource group not seen earlier in a 7-day window |
| ELZ-02 | Elastic | Azure Compute Snapshot Deletion by Unusual User and Resource Group | c3d4e5f6-7a8b-9c0d-1e2f-3a4b5c6d7e8f | 3 | 2026-09-18 | Microsoft.Compute/snapshots/delete | Accepted; user-initiated; new (user, resource group) pair in 7 days |
| ELZ-03 | Elastic | Azure Compute Snapshot Deletions by User | d4e5f6a7-8b9c-0d1e-2f3a-4b5c6d7e8f9a | 3 | 2026-09-18 | Microsoft.Compute/snapshots/delete | Accepted; user-initiated; ≥3 distinct snapshots by one user |
| SIG-01 | Sigma | AWS CloudTrail Important Change | 4db60cc0-36fb-42b7-9b58-a5b53019fb74 | – | 2022-10-09 | StopLogging, UpdateTrail, DeleteTrail | none (also matches failed calls) |
| SIG-02 | Sigma | AWS Bucket Deleted | 39c9f26d-6e3b-4dbb-9c7a-4154b0281112 | – | 2025-10-19 | DeleteBucket | errorCode Success or empty |
| SEN-01 | Sentinel | AWSCloudTrail - Successful Tampering with AWS CloudTrail Logs | 633a91df-d031-4b6e-a413-607a61540559 | 1.0.6 | – | UpdateTrail, DeleteTrail, StopLogging, DeleteLogGroup | no error; runs daily over one day; also DeleteFlowLogs, DeleteEventBus |
| SEN-02 | Sentinel | Azure Diagnostic settings removed from a resource | 6e95aef3-a1e0-4063-8e74-cd59aa59f245 | 1.0.3 | – | Microsoft.Insights/diagnosticSettings/delete | no outcome filter; suppressed when the monitored resource was itself deleted |
| GD-01 | GuardDuty | Stealth:IAMUser/CloudTrailLoggingDisabled | Stealth:IAMUser/CloudTrailLoggingDisabled | – | – | StopLogging, DeleteTrail, UpdateTrail, DeleteBucket | successful calls; DeleteBucket only for a log bucket of a trail associated with GuardDuty; operation mapping is our reading |

Sigma rules have no version; they are pinned by their modified date (SIG-02 has none, so its creation date is given). Sentinel rules are pinned by version; GuardDuty is a managed service with no rule version and is pinned by the date its documentation was read.

## Which rules can fire on each scenario

The table lists every pinned rule that matches at least one operation of the scenario. A benign look-alike with the same rules as its attack cannot be told apart by these rules on operation name alone.

| Scenario | Kind | Pinned rules that match |
|---|---|---|
| S1 | attack | ELA-04 |
| S2 | attack | ELA-01, ELA-02, ELA-03, GD-01, SEN-01, SIG-01 |
| S3 | attack | ELZ-01, SEN-02 |
| S4 | attack | ELA-05, ELA-08, SEN-01 |
| S5 | attack | none |
| S6 | attack | none |
| S7 | attack | ELZ-02, ELZ-03 |
| S8 | attack | none |
| V1 | attack | none |
| V2 | attack | none |
| V3 | attack | none |
| V4 | attack | ELA-03, ELA-06, ELA-07, GD-01, SEN-01, SIG-01 |
| V5 | attack | GD-01, SIG-02 |
| V6 | attack | none |
| V7 | attack | none |
| V8 | attack | none |
| V9 | attack | none |
| V10 | attack | none |
| V11 | attack | none |
| B1 | benign | ELA-04 |
| B2 | benign | ELA-02, ELA-03, ELZ-01, GD-01, SEN-01, SEN-02, SIG-01 |
| B3 | benign | none |
| B4 | benign | ELZ-02, ELZ-03 |
| B5 | benign | none |
| B6 | benign | none |
| B7 | benign | none |
| B8 | benign | none |
| B9 | benign | ELA-03, ELA-06, ELA-07, GD-01, SEN-01, SIG-01 |
| B10 | benign | GD-01, SIG-02 |
| B11 | benign | none |
| B12 | benign | none |
| B13 | benign | ELA-03, GD-01, SEN-01, SIG-01 |
| B14 | benign | ELZ-01, SEN-02 |
| B15 | benign | none |
| B16 | benign | none |
| B17 | benign | none |
| B18 | benign | none |
| B19 | benign | none |

## Catalogue operations no pinned rule matches

- Microsoft.Compute/disks/delete
- Microsoft.Compute/virtualMachines/deallocate/action
- Microsoft.Compute/virtualMachines/delete
- Microsoft.OperationalInsights/workspaces/purge/action
- Microsoft.OperationalInsights/workspaces/tables/write
- Microsoft.OperationalInsights/workspaces/write
- Microsoft.Storage/storageAccounts/managementPolicies/write
- backup.amazonaws.com:UpdateRecoveryPointLifecycle
- cloudtrail.amazonaws.com:DeleteEventDataStore
- cloudtrail.amazonaws.com:DeleteResourcePolicy
- cloudtrail.amazonaws.com:DisableFederation
- cloudtrail.amazonaws.com:PutResourcePolicy
- cloudtrail.amazonaws.com:StopEventDataStoreIngestion
- cloudtrail.amazonaws.com:UpdateEventDataStore
- config.amazonaws.com:PutRetentionConfiguration
- ec2.amazonaws.com:DeleteSnapshot
- ec2.amazonaws.com:StopInstances
- ec2.amazonaws.com:TerminateInstances
- logs.amazonaws.com:DeleteAccountPolicy
- logs.amazonaws.com:PutAccountPolicy
- logs.amazonaws.com:PutRetentionPolicy
- rbin.amazonaws.com:DeleteRule
- rbin.amazonaws.com:UnlockRule
- rbin.amazonaws.com:UpdateRule
- s3.amazonaws.com:DeleteObject
- s3.amazonaws.com:DeleteObjects
- s3.amazonaws.com:PutBucketLifecycleConfiguration
- s3.amazonaws.com:PutObject

"No pinned rule" holds only within the sources read (below). It is not a claim that no product detects these operations.

## What the pin shows (for tasks 14, 34 and the paper)

Each point is our reading of the rule texts above (access: read-directly for the rule text, reasoning for the consequence).

1. **CloudTrail Lake variants (V1–V3, V6).** No pinned rule matches StopEventDataStoreIngestion, DisableFederation, UpdateEventDataStore, DeleteEventDataStore, DeleteResourcePolicy or PutResourcePolicy. For V6 in particular, no shipped rule we read matches DeleteResourcePolicy or PutResourcePolicy on a CloudTrail Lake channel; the only Elastic rules on those API names target Amazon Bedrock resources (listing descriptions only). The Lake availability caveat (task 62) applies.
2. **Infrastructure-as-code exclusions.** ELA-03, ELA-05, ELA-06, ELA-07 and ELA-08 drop events whose user agent contains Terraform or Pulumi. The user agent is set by the client, so an attacker can send one of those strings and the rule stays silent. The same exclusion is how these rules treat B9's "change made by an IaC pipeline role" as benign, so they separate V4 from B9 by a field the attacker controls.
3. **Narrow conditions.** ELA-04 fires only when legacy event selectors turn management events off; narrowing through advanced selectors, or narrowing that keeps management events, passes. ELZ-01 fires once per resource group per 7 days; SEN-02 is suppressed when the monitored resource is deleted too, so S3 combined with S7 is silent to it; ELZ-02 and ELZ-03 ignore deletions without a user claim, and ELZ-03 needs three snapshots. ELA-08's query names PutBucketLifecycle only, although its description also names PutBucketLifecycleConfiguration.
4. **V4 without its UpdateTrail step.** The CloudTrail rules match V4 only through UpdateTrail. An attacker who impairs the trail's current key (PutKeyPolicy, DisableKey, ScheduleKeyDeletion) never calls UpdateTrail, and then only ELA-06 and ELA-07 match, both with the IaC exclusion.
5. **V5's object operations.** DeleteObject, DeleteObjects and PutObject are S3 data events that a default trail does not record, and no pinned rule matches them. GuardDuty's machine-learning findings Impact:S3/AnomalousBehavior.Delete and .Write may fire on them when S3 Protection is on; they list no operations, so they cannot be pinned as rules.
6. **No rule for S5, S6 or S8** (Azure retention or lifecycle changes, EBS snapshot deletion, workload stop, deallocation or termination) in the sources read.
7. **Look-alikes trip the same rules.** B1, B4, B9 and B10 match exactly the same pinned rules as S1, S7, V4 and V5; B2 matches every S2 rule except ELA-01 (it has no StopLogging) and every S3 rule. These rules decide by operation name plus the conditions above, which is the gap TEDD's evidence-impact features target. Whether TEDD separates them better is a hypothesis for RQ1, not a result.
8. **V7 (CloudWatch Logs account-level retention policy, added 14 Dec 2026, task 70).** No pinned rule matches PutAccountPolicy or DeleteAccountPolicy. The pinned S4 rules match DeleteLogGroup (ELA-05, SEN-01) and PutBucketLifecycle (ELA-08); none matches a CloudWatch Logs retention change, whether per log group (PutRetentionPolicy) or account-wide. This is a check against the pinned set only: shipped rule repositories were not searched for these two names on 14 Dec 2026, so "no shipped rule" is not claimed.
9. **V11 (locked Recycle Bin retention rule unlocked, then deleted or shortened, PR #2 integrated 16 Dec 2026, task 87).** No pinned rule matches UnlockRule, DeleteRule or UpdateRule; the pinned S6-adjacent rules (ELZ-02, ELZ-03) are Azure snapshot rules, and nothing pinned matches the final EBS DeleteSnapshot either (item 6). This is a check against the pinned set only: shipped rule repositories were not searched for the Recycle Bin names, so "no shipped rule" is not claimed.

## Considered and not pinned

| Vendor | Rule | Rule ID | Why not pinned |
|---|---|---|---|
| Elastic | AWS S3 Bucket Configuration Deletion (version 216) | 227dc608-e558-43d9-b521-150772250bae | Matches DeleteBucketPolicy, DeleteBucketReplication, DeleteBucketCors, DeleteBucketEncryption, DeleteBucketLifecycle; none is a catalogue operation |
| Sigma | AWS S3 Data Management Tampering | 78b3756a-7804-4ef7-8555-7b9024a02e2d | Names PutLifecycleConfiguration; the catalogue's lifecycle operations are PutBucketLifecycle and PutBucketLifecycleConfiguration |
| Sentinel | AWSCloudTrail - Failed Attempts to Change AWS CloudTrail Logs (version 1.0.6) | 610d3850-c26f-4f20-8d86-f10fdf2425f5 | Fires only on failed calls, which destroy no evidence |
| GuardDuty | Impact:S3/AnomalousBehavior.Delete, .Write | – | Machine-learning anomaly findings; no operation list to pin |
| GuardDuty | Stealth:S3/ServerAccessLoggingDisabled | – | Server-access logging is not a catalogue operation |
| Elastic | AWS EC2 Stop, Start, and User Data Modification Correlation | – | Needs a user-data change between stop and start (listing description only) |
| Elastic | AWS Bedrock resource-policy rules (three) | – | Bedrock resources, not CloudTrail Lake channels (listing descriptions only) |

## Sources and search record (11 Dec 2026)

- **Opened (rule text read in full):** detection.fyi copies of the Elastic detection-rules TOML for the eleven ELA/ELZ rules and S3 Bucket Configuration Deletion (rule_id, dates, rule type, query, exclusions); elastic.co prebuilt-rule reference pages for the same twelve rules (used for the version number only); detection.fyi copies of SigmaHQ rules aws_cloudtrail_disable_logging, aws_cloudtrail_bucket_deleted, aws_s3_data_management_tampering; GitHub Azure-Sentinel files Solutions/Amazon Web Services/Analytic Rules/AWS_LogTampering.yaml and AWS_ClearStopChangeTrailLogs.yaml (now the failed-attempts rule; the old Detections/AWSCloudTrail copy, id 33b5d770-62ed-4c12-8803-d2d82a7d0b4d version 1.0.1, is a migration stub); analyticsrules.exchange page for Sentinel rule 6e95aef3-a1e0-4063-8e74-cd59aa59f245; AWS GuardDuty User Guide "GuardDuty IAM finding types" and "GuardDuty S3 Protection finding types".
- **Opened (listings, titles and descriptions only):** detection.fyi listings of Elastic integrations/aws (265 rules) and integrations/azure (164 rules), SigmaHQ cloud/aws/cloudtrail (58 rules) and cloud/azure/activity_logs (35 rules). Rules were selected by searching titles and descriptions for the catalogue's operation names and topics; a rule whose description names none of them could have been missed.
- **Web searches (Firecrawl, standard):** "Elastic prebuilt rule AWS CloudTrail Log Suspended StopLogging rule_id"; "detection.fyi sigma aws cloudtrail disable logging StopLogging DeleteTrail UpdateTrail"; "Microsoft Sentinel analytics rule \"Changes made to AWS CloudTrail logs\" StopLogging DeleteTrail UpdateTrail id version"; "GuardDuty finding types Stealth:IAMUser/CloudTrailLoggingDisabled Stealth:IAMUser/S3ServerAccessLoggingDisabled finding type list"; "Azure-Sentinel \"Successful Tampering with AWS CloudTrail Logs\" analytic rule yaml"; "Azure-Sentinel analytic rule diagnostic settings deleted \"MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE\" AzureActivity yaml".
- **Not searched:** Sigma rules outside those two folders; Sentinel content outside the Amazon Web Services solution and the AzureActivity diagnostic-settings rule (for example Azure retention, disk or VM deletion rules); Microsoft Defender for Cloud alerts; Splunk, Datadog, Panther and other vendors' content; GuardDuty finding types other than IAM and S3. Elastic's version numbers come from the reference pages, whose rule IDs are not shown; the pairing rests on identical rule names and file paths.
- **Blocked:** none.
- **Mirror caveat.** Elastic and Sigma rule texts were read from detection.fyi, a third-party mirror of the vendor repositories, and Elastic version numbers from elastic.co. If a vendor changed a query after the mirror's copy (most Elastic copies carry updated_date 2026/09/18), the pinned query and version could disagree. Task 14 re-reads each rule from the vendor's own repository at the pinned version before implementing it and records any difference here.
