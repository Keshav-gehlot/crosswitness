# Reading notes – provider and industry sources for the evasive variants (9 Dec 2026, 05:07 IST paper run)

An in-project AI reading made while doing task 17. It is not an outside review and not a literature search.
These are provider documentation and industry articles, not peer-reviewed papers. Each claim is labelled with
how it is known (read-directly, search-summary, repository).

## 1. AWS CloudTrail API reference (via botocore 1.44.21 service model) – repository
Read: the operation documentation strings in botocore's `cloudtrail` service model for CreateEventDataStore,
UpdateEventDataStore, DeleteEventDataStore, RestoreEventDataStore, StopEventDataStoreIngestion,
EnableFederation and DisableFederation. All seven exist in the model; tests/test_aws_operation_names.py pins
every AWS operation in the catalogue against it.
- **DeleteEventDataStore:** the store "enters a PENDING_DELETION state, and is automatically deleted after a wait
  period of seven days". The call is refused while `TerminationProtectionEnabled` is True or `FederationStatus` is
  ENABLED. → This is the chain in scenario V2: DisableFederation → UpdateEventDataStore
  (TerminationProtectionEnabled=false) → DeleteEventDataStore.
- **RestoreEventDataStore:** works "only … within the seven-day wait period after deletion". → The documented loss
  window for V2 is seven days. RQ0 measures what actually happens; the documented value is not a measurement.
- **StopEventDataStoreIngestion:** "Stops the ingestion of live events". The text does not say whether stored
  events stay queryable, so the catalogue marks that as a hypothesis.
- **DisableFederation:** disables the Glue, Lake Formation and Athena integration; "No CloudTrail Lake data is
  deleted when you disable federation and you can continue to run queries in CloudTrail Lake."
- **UpdateEventDataStore:** can change AdvancedEventSelectors, RetentionPeriod (7–3653 days with extendable
  retention pricing, 7–2557 with fixed retention pricing), TerminationProtectionEnabled, KMS key and more.
- Every Lake operation's documentation begins: "CloudTrail Lake will no longer be open to new customers starting
  May 31, 2026."

## 2. AWS CloudTrail User Guide, "CloudTrail Lake availability change" – read-directly (fetched copy)
URL: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake-service-availability-change.html
- "AWS CloudTrail Lake will no longer be open to new customers starting on May 31, 2026." Trails, Insights and
  Aggregated Events are not affected.
- Organisation event data stores keep working, including for new member accounts. Account event data stores keep
  working for existing accounts, but Lake "will not support ingestion for new accounts added to your organization."
- The page does not define "existing customer" and does not say whether existing customers can create new stores.
  It gives no shutdown date; Lake "will only receive critical bug fixes and security updates."
- AWS recommends migrating Lake data to Amazon CloudWatch. "Data prior to 2023 will not be migrated."
- **Consequence for CROSSWITNESS (reasoning):** a test account opened for this project after 31 May 2026 probably
  cannot create an event data store, so V1–V3 may be unmeasurable (task 62, BLOCKED on Keshav). The
  CloudWatch destination AWS recommends may be the next evasive surface. Its operation names have not been looked
  up and are not added.

## 3. Unit 42, "Blinding the Watchmen: Abusing Cloud Logging Services for Defense Evasion and Visibility" – read-directly (fetched copy)
URL: https://unit42.paloaltonetworks.com/cloud-logging-defense-evasion/ · Author: Yahav Festinger · Published 9 June 2026.
- Scope: AWS CloudTrail and Google Cloud; no Azure.
- AWS techniques: stop logging (StopLogging); delete the log bucket (DeleteBucket, also needs s3:DeleteObject);
  delete the trail (DeleteTrail); impair logging with an attacker-controlled KMS key (UpdateTrail to change the key,
  then remove CloudTrail's access to it); log poisoning (overwrite a log file with s3:GetObject and s3:PutObject);
  create a new trail (CreateTrail); redirect the trail (UpdateTrail with a new bucket).
- Detection remarks only (EventBridge alerting on creation events); no measurement of what is lost or how fast,
  and no GuardDuty claim.
- **Use:** an industry source for the "not novel: detecting/performing log impairment" part of NOVELTY.md. The
  KMS-key and log-bucket techniques are not in the catalogue yet (task 61). [10 Dec 2026: catalogued as V4 and V5; see reading-notes-2026-12-10.md.]

## 4. Abstract Security 2026 blog (the source NOVELTY.md credits for the Lake variants) – search-summary only
- A web search returned a page at nhimg.org whose listing reads "Source: Abstract Security · Published March 31,
  2026", titled "CloudTrail blinding without StopLogging shows a logging governance gap". The page failed to load
  (client error), and the original Abstract Security post was not located.
- So the claim that this blog names UpdateEventDataStore, DeleteEventDataStore and DisableFederation is still
  unread at its source. Before the paper cites the blog, someone must open the original post and record its
  author, title, date and URL. Until then the paper should rely on the AWS API reference for the chain.
- [10 Dec 2026: the original post was found and read in full – R. Das, Abstract Security (ASTRO), 31 Mar 2026; see
  reading-notes-2026-12-10.md §1.]
