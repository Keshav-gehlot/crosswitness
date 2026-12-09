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

---

# Part 2 – provider sources for triaging three further Abstract Security APIs (10 Dec 2026, 05:07 IST paper run, task 63)

An in-project AI reading made while doing task 63. It is not an outside review and not a literature search.
All sources are AWS documentation. Pages were opened by a fetch agent that returned short verbatim quotes
(under 125 characters each) from stored copies; the stored-copy date is given per page. Labels as in Part 1.

## 12. PutInsightSelectors – CloudTrail Insights
- **API reference (botocore 1.44.22) – repository.** "You also use PutInsightSelectors to turn off Insights event logging, by
  passing an empty list of Insights types." Parameters: TrailName, InsightSelectors, EventDataStore, InsightsDestination – no
  event selectors, so the call cannot change which management or data events a trail records (reasoning from the parameter list).
  Same text on the web API reference page (read in full, stored copy 4 Dec 2026).
- **User Guide, "Working with CloudTrail Insights" – read-directly (in full, stored copy 9 Dec 2026).**
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-insights-events-with-cloudtrail.html
  "continuously analyzing CloudTrail management and data events"; "CloudTrail Insights analyzes your past management and data
  events to establish your normal patterns of API call rates and API error rates"; "CloudTrail then generates Insights events when
  the current API call rates or error rates deviate from the baseline"; purpose: "help AWS users identify and respond to unusual
  activity". "Additional charges apply for Insights events."
- **User Guide, "Costs for Insights events" – read-directly (in full, stored copy 5 Nov 2026).**
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/insights-events-costs.html
  The baseline uses "the past 28 days of management and data events" and "is recalculated every day".
- **User Guide, "Understanding CloudTrail events" – read-directly, cut short (first ~40k of ~134k characters).**
  "By default, trails and event data stores log management events, but not data events, network activity events, or Insights events."
- Not stated on any page read: what happens to Insights events already delivered when Insights is turned off, and whether turning
  it off and on resets the baseline. "Delivery of Insights events" was not opened.
- **Verdict (reasoning):** Insights events are derived anomaly records computed from events the trail already holds; turning them
  off loses no recorded API call, so it is detection impairment, not evidence loss in RQ0's sense. Not catalogued. The threat
  model (task 26) lists it as out of scope.

## 13. DeleteResourcePolicy (and PutResourcePolicy) – CloudTrail Lake resource policies
- **API reference (botocore 1.44.22) – repository.** "Deletes the resource-based policy attached to the CloudTrail event data store,
  dashboard, or channel." PutResourcePolicy "Attaches a resource-based permission policy to a CloudTrail event data store,
  dashboard, or channel."
- **User Guide, "AWS CloudTrail resource-based policy examples" – read-directly (in full, stored copy 17 Sep 2026).**
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/security_iam_resource-based-policy-examples.html
  Channels: "The resource-based policy for the channel defines which principal entities (accounts, users, roles, and federated
  users) can call PutAuditEvents on the channel to deliver events to the destination event data store" (quote returned slightly
  over the agent's length limit; wording as returned). Channels are "used for CloudTrail Lake integrations with event sources
  outside of AWS". "For a direction integration, CloudTrail requires the policy to contain the partner's AWS account IDs."
  "The channel owner can call the PutAuditEvents API on the channel unless the policy denies the owner access to the resource."
  Event data stores: policies "provide cross-account access to allow selected principals to query your event data store"; the
  listed actions are query actions and GetEventDataStore, not PutAuditEvents; organisation event data stores get "a default
  resource-based policy that lists the actions that the delegated administrator accounts are allowed to perform".
  Dashboards: the policy lets CloudTrail refresh a dashboard on a schedule (StartDashboardRefresh only).
- **User Guide, "Create a custom integration with the console" (stored copy 30 Oct 2026) and "Create an integration to log events
  from outside AWS with the AWS CLI" (stored copy 25 Oct 2026) – read-directly (in full).** Both: "If you do not create a resource
  policy for the channel, only the channel owner can call the PutAuditEvents API on the channel."
- **CloudFormation, "AWS::CloudTrail::ResourcePolicy" – read-directly (in full, stored copy 12 Nov 2026).** Nothing on deletion effects.
- Not stated on any page read: what deleting a policy does (refused calls, lost events, stored events unaffected).
- **Verdict (reasoning from the read-directly passages):** deleting a channel's policy, or replacing it with one that omits a
  source's principal, should stop partner and other-account integration sources from delivering events into the Lake event data
  store from that moment on. That is evidence collection stopping, so it is catalogued as V6 (variant_of S1, S2) with look-alike B11.
  On event data stores and dashboards the policy grants only query or refresh actions, so no ingestion stops (B11). The Abstract
  Security post's "breaks cross-account delivery" holds for channels only. All effects are hypotheses for RQ0; Lake availability
  (task 62) applies.

## 14. DeregisterOrganizationDelegatedAdmin – organisation delegated administrator
- **API reference (botocore 1.44.22) – repository.** "Removes CloudTrail delegated administrator permissions from a member account in
  an organization." Errors include NotOrganizationManagementAccountException.
- **User Guide, "Organization delegated administrator" – read-directly (in full, stored copy 23 Nov 2026).**
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-delegated-administrator.html
  "Removing a delegated administrator account does not delete any CloudTrail organization resources they created."
  "Organization trails and event data stores created by the delegated administrator are not deleted when you remove the delegated
  administrator". "The organization's management account remains the owner of any CloudTrail organization resources". Capability
  table: only the management account can "Add or remove delegated administrator accounts." A delegated administrator can create,
  update and delete organisation trails and event data stores and "Start and stop event ingestion on an organization event data
  store." "Adding a delegated administrator does not alter the management or operation of the organization's trails or event data
  stores" (about adding, not removing).
- **User Guide, "Remove a CloudTrail delegated administrator" – read-directly (in full, stored copy 16 Nov 2026).** Console and CLI
  steps only; nothing on effects on logging.
- **User Guide, "Creating a trail for an organization" – read-directly (in full, stored copy 8 Dec 2026).** "Organization trails log
  events for the management account and all member accounts in the organization." Member accounts cannot "delete organization
  trails, turn logging on or off, change what types of events are logged". (Removing the management account – a different case –
  turns its organisation trails into non-organisation trails.)
- Not stated: that organisation trails keep logging after a delegated administrator is removed.
- **Verdict (reasoning):** removal deletes nothing and the management account stays owner, so no evidence is destroyed or stops
  being collected; the post's "orphan organisation trails" claim is not supported by these pages. Not catalogued. The call removes
  a member account's administrative and query access, which matters for where the defender's preservation identity sits (threat
  model, task 26), not for RQ0.

## Kill criterion
None of these pages measures what any operation destroys or how fast; they are provider documentation. Not met.
