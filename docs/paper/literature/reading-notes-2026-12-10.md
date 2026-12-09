# Reading notes – provider and industry sources for the evasive variants V4 and V5 (10 Dec 2026, 03:07 IST paper run)

An in-project AI reading made while doing task 61. It is not an outside review and not a literature search.
These are provider documentation, a vendor detection rule and industry blog posts, not peer-reviewed papers.
Pages were opened by a fetch agent that returned short quotes; each claim is labelled with how it is known
(read-directly = the quoted passage was returned from the page; repository = botocore service model; reasoning = ours).

## 1. Abstract Security, "How Attackers Disable CloudTrail Without Calling StopLogging or DeleteTrail" – read-directly (in full)
URL: https://www.abstract.security/blog/how-attackers-disable-cloudtrail-without-calling-stoplogging-or-deletetrail ·
Author: Ritaban Das, Abstract Security Threat Research Organization (ASTRO) · Published "Mar 31, 2026".
This is the source NOVELTY.md credited for the Lake variants (9 Dec: search-summary only). Now opened.
- Seven numbered techniques: PutEventSelectors (narrowing, e.g. ReadWriteType None or ReadOnly, IncludeManagementEvents
  false, advanced selectors excluding an eventSource, empty dataResources), DeleteEventDataStore, StopEventDataStoreIngestion
  (the post says the store still shows "ENABLED" in the console), PutInsightSelectors (empty list switches Insights off),
  DeleteResourcePolicy (channel or event data store), DeregisterOrganizationDelegatedAdmin, DisableFederation.
- UpdateEventDataStore appears as the enabler that turns termination protection off, in the sequence
  "UpdateEventDataStore -> DisableFederation -> DeleteEventDataStore -> PutEventSelectors". The API reference requires both
  preconditions before DeleteEventDataStore but no order between them (repository, 9 Dec notes §1), so the post's order and
  V2's order are both valid.
- No KMS or S3-bucket technique. No measurement: no timings, no loss windows; the only time figure is the documented
  seven-day PENDING_DELETION wait. Detection guidance is per-API field checks plus a same-user sequence correlation.
- The post spells the termination-protection field three different ways; quote the API reference, not the post, for field names.
- **Use:** cite as the industry source for V1–V3 (replaces the search-summary credit). PutInsightSelectors,
  DeleteResourcePolicy and DeregisterOrganizationDelegatedAdmin are not catalogued; their effect claims are the post's and
  unchecked → task 63. All three names exist in botocore 1.44.22 (repository).
- **Kill criterion:** not met (no measurement of what is lost or how fast).

## 2. AWS KMS API reference (via botocore 1.44.22 service model) – repository
- ScheduleKeyDeletion: "By default, KMS applies a waiting period of 30 days, but you can specify a waiting period of 7-30
  days." The key is PendingDeletion and "can't be used in any cryptographic operations"; after the wait "all data that was
  encrypted under the KMS key is unrecoverable" (exceptions: multi-Region replica keys, imported key material).
  CancelKeyDeletion within the wait returns the key in the Disabled state.
- DisableKey "temporarily prevents use of the KMS key for cryptographic operations"; EnableKey reverses it.
- PutKeyPolicy, DisableKey and ScheduleKeyDeletion: "Cross-account use: No."
- → V4's documented loss window for files encrypted under the key is the 7–30-day waiting period. RQ0 measures it.

## 3. CloudTrail API reference, UpdateTrail (via botocore 1.44.22) – repository
- KmsKeyId: the key "to use to encrypt the logs and digest files delivered by CloudTrail".
- EnableLogFileValidation: "The default is false." Digest files are not created for periods when validation was off,
  "The same applies whenever you stop CloudTrail logging or delete a trail."
- Errors include InsufficientEncryptionPolicyException (key policy lacks permissions) and KmsException.

## 4. S3 API reference, DeleteBucket and DeleteObjects (via botocore 1.44.22) – repository
- DeleteBucket: "All objects (including all object versions and delete markers) in the bucket must be deleted before the
  bucket itself can be deleted."
- DeleteObjects: up to 1,000 keys per request.

## 5. Amazon S3 User Guide, "Amazon S3 CloudTrail events" – read-directly (in full, stored copy retrieved 9 Dec 2026)
URL: https://docs.aws.amazon.com/en_us/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html
- "By default, CloudTrail doesn't log data events." PutObject, DeleteObject and DeleteObjects are in the AWS::S3::Object
  data-API table.
- "Amazon S3 logs all control plane operations as management events." DeleteBucket is in the bucket-level actions list.
  (That DeleteBucket is a management event is our reading of these two passages – reasoning.)
- "By default, CloudTrail logs bucket-level API calls that were made in the last 90 days, but not log requests made to
  objects." "The CloudTrail Event history doesn't record data events."
- A DeleteObjects data event record "includes both the DeleteObjects event and a DeleteObject event for each object deleted".

## 6. CloudTrail User Guide, "Logging data events" – read-directly (first ~40k of ~123k characters; rest not relied on)
URL: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html
- "By default, trails and event data stores do not log data events."
- Notes that S3 data events give near-real-time delivery of activity "previously available only through S3 Server Access Logs".
- Announces two new S3 data-event types (S3 Lifecycle and authentication failures) from 21 Dec 2026. Lifecycle expiry
  events would matter for S4; recheck when they ship.

## 7. CloudTrail User Guide, "Logging management events" – read-directly (stored copy retrieved 9 Dec 2026)
URL: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html
- "By default, trails and event data stores log management events and don't include data or Insights events."
- "Exclude AWS KMS events" filters KMS events out of a trail (API: ExcludeManagementEventSources = kms.amazonaws.com in
  PutEventSelectors, or an advanced selector eventSource NotEquals kms.amazonaws.com). "You cannot exclude AWS KMS or
  Amazon RDS Data API events from Event history."
- KMS events "are treated as management events"; write-only management logging keeps Disable/ScheduleKey-type events while
  dropping Encrypt/Decrypt/GenerateDataKey.

## 8. KMS Developer Guide, "Logging AWS KMS API calls with AWS CloudTrail" – read-directly (stored copy retrieved 7 Dec 2026)
URL: https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html
- "CloudTrail logs all AWS KMS operations, including read-only operations"; PutKeyPolicy is named among key-management
  operations. ScheduleKeyDeletion is not named on the page (covered by "all").
- The per-trail exclusion "excludes all AWS KMS events; you cannot exclude particular AWS KMS events", and CloudTrail
  "cannot recover AWS KMS events that occurred while the exclusion was effective".
- Denied cross-account KMS requests are logged only in the caller's account.

## 9. CloudTrail User Guide, KMS pages – read-directly (stored copies retrieved 6 Dec, 16 Nov and 21 Nov 2026)
URLs: …/awscloudtrail/latest/userguide/encrypting-cloudtrail-log-files-with-aws-kms.html;
…/awscloudtrail/latest/userguide/how-kms-works-with-cloudtrail.html (served for …/kms/latest/developerguide/services-cloudtrail.html);
…/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail-update-trail.html
- The key "must be created in the same AWS Region as the Amazon S3 bucket"; a trail may use "the ARN of a key from another
  account" (event data stores may not).
- On update, "CloudTrail sends a GenerateDataKey request to AWS KMS to verify that the KMS key exists and that CloudTrail has
  permission to use it for encryption." "If the KMS key that you chose is disabled or is pending deletion, you cannot save
  the trail with that KMS key."
- Reading a log file makes S3 send "a Decrypt request to AWS KMS on your behalf". (So a disabled or deleted key blocks
  reading – reasoning, not stated.)
- For event data stores (not trails): disabling or deleting the key "prevents CloudTrail from ingesting events" and
  "prevents users from querying data" encrypted with it.
- **Gap:** none of these pages says what a trail's delivery does after its key is disabled, scheduled for deletion or its
  policy revoked (stop, error, or unencrypted fallback). V4 marks it a hypothesis; RQ0 measures it.

## 10. Elastic prebuilt rule "AWS KMS Customer Managed Key Disabled or Scheduled for Deletion" – read-directly (page cut short after the query)
URL: https://www.elastic.co/guide/en/security/master/aws-kms-customer-managed-key-disabled-or-scheduled-for-deletion.html
(served as …/docs/reference/security/prebuilt-rules/rules/integrations/aws/impact_kms_cmk_disabled_or_scheduled_for_deletion)
- Version 115; matches event.action DisableKey or ScheduleKeyDeletion from kms.amazonaws.com with outcome success, excluding
  Terraform and Pulumi user agents; medium severity; ATT&CK T1485.001. Rule ID and last-updated date not shown.
- **Use:** shipped detection of V4's KMS step exists (detection is not novel). Task 18 pins it with the other baselines.
  Note the IaC exclusion: B9's "change made by an IaC pipeline role" feature is exactly what this rule suppresses.

## 11. Unit 42, "Blinding the Watchmen" – Blocked this run
The second fetch on 10 Dec 2026 was refused (fetch permission not answered). The 9 Dec reading (reading-notes-2026-12-09.md §3)
stands; nothing new was read from it.
