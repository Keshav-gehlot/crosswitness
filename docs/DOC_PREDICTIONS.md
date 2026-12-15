# Documentation predictions for RQ0 (queue task 68)

**Status: draft.** To be frozen with the pre-registration (queue task 52) before the pilot; after the freeze no row changes, and a measured value is never written here.

The adversarial internal review of 13 Dec 2026 (NOVELTY.md) narrowed the novelty claim to a measurement *against a pre-registered documentation prediction*, plus the cells the documentation leaves open. This table is that prediction. The data live in `src/crosswitness/data/doc_predictions.json` (lost sets, survivors, window texts, notes and dated sources per row); `crosswitness.doc_predictions` validates them, and `tests/test_doc_predictions.py` checks that every attack arm in the runbooks has exactly one row, that every source is dated and labelled, that every documented wait in the catalogue equals one of its arm's windows, and that the table below matches the JSON.

**Columns.** *Read-only window*: how long after t0 a defender who may only read can still copy the evidence (0 = nothing left to copy at t0, because collection stopped or deletion was immediate, or because reading needs a write first). *Owner window*: how long an owner who may write (restore, cancel deletion, revert a setting) can still save it. Kinds as in the catalogue's `documented_wait`: fixed, typical (a bound without a guarantee), unbounded (no completion time; hours a partial bound where one is given). *Class*: (a) the lost set and the window are stated; (b) stated vaguely ("typically", "might", no completion time) or only implied; (c) not documented in the pages read.

**Counts.** 43 attack arms: 20 class a, 13 class b, 10 class c. For a read-only defender, 29 of 43 arms have a documented or reasoned window of 0 – the review's strongest rejection argument ("for a read-only defender most windows are zero or documented constants") is therefore largely borne out by the documentation itself, and RQ0's contribution rests on the class b and c cells and on the owner windows.

**How RQ0 uses it.** For every cell (arm, evidence source), RQ0 reports whether the measured state and window agree with this prediction (EXPERIMENT_PLAN.md, H0-doc). Disagreement in a class a cell is a finding about the provider; agreement in a class c cell is new information.

## Sources (all accessed through the dates given; access labels as in the catalogue)

- `eh` – AWS CloudTrail User Guide, 'Working with CloudTrail event history', https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html – read 2026-12-13, read-directly
- `ct_stop` – botocore 1.45.0 service model, CloudTrail StopLogging documentation – read 2026-12-15, read-directly
- `ct_delete` – botocore 1.45.0 service model, CloudTrail DeleteTrail documentation – read 2026-12-15, read-directly
- `az_activity` – Microsoft Learn, 'Activity log in Azure Monitor', https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log – read 2026-12-15, read-directly
- `az_diag` – Microsoft Learn, 'Diagnostic settings in Azure Monitor', https://learn.microsoft.com/en-us/azure/azure-monitor/platform/diagnostic-settings – read 2026-12-15, read-directly
- `cw_ret` – botocore 1.45.0 service model, CloudWatch Logs PutRetentionPolicy and DeleteLogGroup documentation – read 2026-12-15, read-directly
- `cw_acct` – botocore 1.45.0 service model, CloudWatch Logs PutAccountPolicy and DeleteAccountPolicy documentation – read 2026-12-15, read-directly
- `s3_lc` – Amazon S3 User Guide, 'Setting an S3 Lifecycle configuration on a bucket', https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-to-set-lifecycle-configuration-intro.html – read 2026-12-13, read-directly
- `la_ret` – Microsoft Learn, 'Manage data retention in a Log Analytics workspace', https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure – read 2026-12-13, read-directly
- `blob_lc` – Microsoft Learn, 'Azure Blob Storage lifecycle management overview', https://learn.microsoft.com/en-us/azure/storage/blobs/lifecycle-management-overview – read 2026-12-13, read-directly
- `ebs_del` – botocore 1.45.0 service model, EC2 DeleteSnapshot documentation – read 2026-12-15, read-directly
- `ebs_rbin` – Amazon EBS User Guide, Recycle Bin pages, https://docs.aws.amazon.com/ebs/latest/userguide/recycle-bin-concepts.html – read 2026-12-13, read-directly
- `az_disk` – Microsoft Learn, 'Find and delete unattached Azure managed and unmanaged disks', https://learn.microsoft.com/en-us/azure/virtual-machines/disks-find-unattached-portal – read 2026-12-15, read-directly
- `az_gallery` – Microsoft Learn, 'Soft Delete in Azure Compute Gallery (Preview)', https://learn.microsoft.com/en-us/azure/virtual-machines/soft-delete-gallery – read 2026-12-15, search-summary
- `ec2_stop` – Amazon EC2 User Guide, 'How EC2 instance stop and start works', https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/how-ec2-instance-stop-start-works.html – read 2026-12-15, search-summary
- `ec2_term` – Amazon EC2 User Guide, 'How instance termination works', https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/how-ec2-instance-termination-works.html – read 2026-12-15, search-summary
- `az_temp` – Microsoft Learn, 'Overview of Azure Disk Storage' (temporary disk) and 'Hibernation overview' (deallocation does not persist memory), https://learn.microsoft.com/en-us/azure/virtual-machines/managed-disks-overview – read 2026-12-15, search-summary
- `az_vmdel` – Microsoft Learn, 'Delete a VM and attached resources', https://learn.microsoft.com/en-us/azure/virtual-machines/delete – read 2026-12-15, search-summary
- `lake_stop` – botocore 1.45.0 service model, CloudTrail StopEventDataStoreIngestion documentation – read 2026-12-15, read-directly
- `lake_fed` – botocore 1.45.0 service model, CloudTrail DisableFederation documentation – read 2026-12-15, read-directly
- `lake_del` – AWS CloudTrail User Guide, 'Delete an event data store with the AWS CLI', https://docs.aws.amazon.com/awscloudtrail/latest/userguide/lake-cli-delete-eds.html – read 2026-12-13, read-directly
- `lake_upd` – AWS CloudTrail User Guide, 'Update an event data store with the AWS CLI', https://docs.aws.amazon.com/awscloudtrail/latest/userguide/lake-cli-update-eds.html – read 2026-12-13, read-directly
- `kms_del` – AWS KMS Developer Guide, 'Delete an AWS KMS key', https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html – read 2026-12-13, read-directly
- `ct_kms` – AWS CloudTrail User Guide, 'How AWS CloudTrail uses AWS KMS' – read 2026-12-10, read-directly
- `s3_del` – botocore 1.45.0 service model, S3 DeleteObject documentation; botocore 1.44.22 DeleteBucket – read 2026-12-15, read-directly
- `lake_chan` – AWS CloudTrail User Guide, 'AWS CloudTrail resource-based policy examples' and 'Create a custom integration with the console' – read 2026-12-10, read-directly

## Table

| Scenario | Arm | Lost (documented) | Read-only window | Owner window | Class |
|---|---|---|---|---|---|
| S1 | A – management events off | Management events from t0 on, in the trail's delivery | 0 | 0 | a |
| S1 | B – read-only only | Write management events from t0 on, in the trail's delivery | 0 | 0 | a |
| S1 | C – advanced selectors exclude one event source | Events of the excluded source from t0 on, in the trail's delivery | 0 | 0 | a |
| S1 | D – data events dropped | Marker-bucket data events from t0 on: no other default record exists | 0 | 0 | a |
| S2 | A – logging stopped | Delivery of every event from t0 until logging restarts ('Suspends the recording ... and log file delivery') | 0 | 0 | a |
| S2 | B – trail deleted | Delivery of every event after t0 ('Deleting a multi-Region trail will stop logging') | 0 | 0 | a |
| S2 | C – trail redirected | Delivery to the original bucket after t0 | 0 | 0 | c |
| S3 | A – subscription setting deleted | Exported Activity Log copy from t0 on | 0 | 0 | a |
| S3 | B – resource setting deleted | Resource logs of the storage account from t0 on: they 'aren't collected by default' and exist only through a diagnostic setting | 0 | 0 | a |
| S4 | A – log group retention shortened to 1 day | Log events older than the new retention | typical 72 h | typical 72 h | b |
| S4 | B – log group deleted | Every event in the group | 0 | 0 | a |
| S4 | C – bucket lifecycle expires log files after 1 day | Log and digest files older than the rule; current versions get delete markers in the versioned bucket | unbounded | unbounded | b |
| S5 | A – workspace retention lowered to 30 days | Data older than 30 days in tables that inherit the workspace default (not AzureActivity, which keeps at least 90 days) | fixed 720 h | fixed 720 h | b |
| S5 | B – table retention cut to 4 days | Rows of the cut table older than the new total retention (StorageBlobLogs; AzureActivity in sub-arm B-AA) | fixed 720 h | fixed 720 h | a |
| S5 | C – storage lifecycle deletes after 1 day | Exported log blobs older than the rule | unbounded 24 h | unbounded 24 h | b |
| S6 | A – snapshot deleted | Blocks not referenced by any other snapshot of the volume ('only the data not needed for any other snapshot is removed') | 0 | 0 | a |
| S6 | B – snapshot deleted with a Recycle Bin rule | For the read-only defender: access to the snapshot (restoring is a write) | 0 | fixed 24 h | c |
| S7 | A – snapshot deleted | The snapshot's point-in-time disk state | 0 | 0 | c |
| S7 | B – managed disk deleted | The disk's contents: 'Deleting an unattached managed disk is permanent. You can't recover its data after deletion.' | 0 | 0 | a |
| S7 | C – disk and snapshot deleted | Both: the disk and its point-in-time copy | 0 | 0 | c |
| S8 | A – AWS instance stopped | RAM and instance-store data ('Resources lost: Data stored on the RAM. Data stored on the instance store volumes.') | 0 | 0 | a |
| S8 | B – AWS instance terminated | RAM, instance-store data, and EBS volumes with DeleteOnTermination true | 0 | 0 | a |
| S8 | C – Azure VM deallocated | Memory ('shuts down without persisting the memory contents') and the temporary disk ('might be lost ... when you stop the VM') | 0 | 0 | b |
| S8 | D – Azure VM deleted | Memory and temporary disk; managed disks only where their delete option is Delete | 0 | 0 | b |
| V1 | A – ingestion stopped | Live events from t0 on, in the event data store | 0 | 0 | b |
| V2 | A – federation off, termination protection off, store deleted | Every event in the store, after the PENDING_DELETION wait | 0 | fixed 168 h | b |
| V2 | B – federation only | The Athena query path; 'No CloudTrail Lake data is deleted when you disable federation' | nothing lost | nothing lost | a |
| V3 | A – store selectors narrowed | Excluded events from t0 on | 0 | 0 | c |
| V3 | B – store retention cut to 7 days | Events with an eventTime older than the new retention | unbounded | unbounded | b |
| V4 | A – trail key disabled | Read access to every file encrypted under the key while it stays disabled; delivery of new files (not stated) | 0 | nothing lost | c |
| V4 | B – trail key deletion scheduled (7 days) | Every file encrypted under the key, after deletion: 'unrecoverable' | 0 | fixed 192 h | a |
| V4 | C – trail moved to an attacker-account key | Read access to files written after t0 | 0 | 0 | c |
| V4 | D – key policy narrowed | Read access for the removed readers | 0 | nothing lost | c |
| V5 | A – objects deleted (versioned bucket) | Current versions: 'the operation inserts a delete marker' | nothing lost | nothing lost | a |
| V5 | B – versions and bucket deleted | Every log and digest file: 'To permanently delete an object in a versioned bucket, you must include the object's versionId' | 0 | 0 | a |
| V5 | C – log file overwritten in place | The current content of the overwritten file | nothing lost | nothing lost | a |
| V5 | D – arm A with data events on | As arm A | nothing lost | nothing lost | a |
| V6 | A – channel policy deleted | Events from principals other than the owner, from t0 on: without a policy 'only the channel owner can call the PutAuditEvents API' | 0 | 0 | b |
| V6 | B – policy replaced without the source | Events from the dropped principal from t0 on | 0 | 0 | b |
| V6 | C – event data store's policy deleted (B11 control) | Nothing ingested; query grants of the removed principals | nothing lost | nothing lost | c |
| V7 | A – new account retention policy (30 days) | Log events older than 30 days in the selected groups | typical 96 h | typical 24 h | b |
| V7 | B – baseline policy updated to 30 days | As arm A | typical 96 h | typical 24 h | b |
| V7 | C – baseline deleted after a masked group retention | Log events older than the group's own (masked) retention | unbounded | unbounded | c |

## Points the documentation leaves open (class c), for RQ0 to measure

- S2 arm C: what UpdateTrail to a new bucket does to delivery in the minutes around the change.
- S6 arm B: whether a read-only principal can read a snapshot in the Recycle Bin.
- S7 arms A and C: no Microsoft page read states whether a deleted managed-disk snapshot can be recovered; the Compute Gallery soft delete covers gallery images only. (The queue asked whether Azure documents soft delete for disks and snapshots: for disks it states the opposite – deletion is permanent; for snapshots nothing official was found.)
- V3 arm A, V4 arms A, C and D, V6 arm C, V7 arm C: the effect of the operation on delivery, on readers, or its effect time.
