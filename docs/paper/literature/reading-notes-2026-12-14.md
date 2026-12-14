# Reading notes – 14 Dec 2026 (live session with Keshav; tasks 70 and 74)

In-project AI reading by the drafting session (Claude). Labels as in earlier notes: read-directly = the quoted passage was read on the date given; the copies were served through WebFetch (stored copies, retrieval dates given) or the botocore service model installed in the session.

## 1. botocore 1.44.23 – CloudWatch Logs PutAccountPolicy, DeleteAccountPolicy, PutLogEvents (V7; task 70)
Read-directly from the service model (documentation strings).
- PutAccountPolicy, retention policies: "An account-level retention policy overrides the retention setting of the log group." "Each account can have up to 20 account-level retention policies in each Region." "When more than one retention policy applies to a log group, the policy with the longest retention period is used." "Account-level retention policies require a minimum retention period of 30 days." "A retention policy takes effect 24 hours after you create it. If you update a policy, the new retention period takes effect 24 hours after the update, and the previous retention period stays in effect until then." "An account-level retention policy replaces the retention period set on a log group, including when the log group's own retention period is longer." "To create a retention policy, you must have the logs:PutRetentionPolicy and logs:PutAccountPolicy permissions." policyDocument: `retentionInDays` (30 … 3653 or NEVER_EXPIRE) and `enforcementMode` NEW_ONLY or RETROACTIVE. DryRunResult: totalMatchedLogGroups, increased/decreased/unchangedRetentionLogGroupCount, failedAnalysisCount, topLogGroupsImpacted.
- DeleteAccountPolicy: "If you delete a retention policy, the log groups that it applied to use their own retention setting, unless another retention policy applies to them. Deleting a retention policy does not restore log events that CloudWatch Logs has already deleted." Needs logs:DeleteRetentionPolicy and logs:DeleteAccountPolicy. No pending period is stated for deletion.
- PutLogEvents: "Events older than 14 days or preceding the log group's retention period are rejected".
- Consequence (reasoning): catalogued as V7 (variant of S4) with look-alike B12; the documented window for a read-only defender is 24 h + up to 72 h; markers old enough to be lost must be written ≥ 30 days before t0 by a stream started in advance.

## 2. Service limits for the parallel layout (task 74)
- AWS CloudTrail User Guide, "Quotas in AWS CloudTrail" (stored copy 3 Dec 2026): event data stores "10 | The maximum number of event data stores per AWS Region. This includes … event data stores in any lifecycle stage … This quota cannot be increased."; trails per Region "5 … This quota cannot be increased."
- Microsoft Learn, "Azure Monitor service limits" (stored copy 10 Dec 2026): "Maximum number of diagnostic settings per resource | 5 | Same as default."; Log Analytics workspaces per subscription: legacy Free tier 10, "All other tiers | No limit".
- Amazon S3 User Guide, bucket restrictions (stored copy 4 Dec 2026): "By default, you can create up to 10,000 general purpose buckets per AWS account." (increase through Service Quotas).
- AWS KMS Developer Guide, quotas: customer managed keys 100,000 per Region, adjustable (passage served without a retrieval date).
- Consequence (reasoning): S5 arm B is the binding arm (each trial needs a subscription-level diagnostic setting; whether the per-resource limit covers the subscription's Activity Log settings is our reading, not stated on the page). Lake stores pending deletion keep their slot. Calendars in EXPERIMENT_PLAN.md, 14 Dec additions.

## 3. Azure Policy built-in for Activity Log export (task 69a) – not settled
A web search on 14 Dec 2026 for the built-in policy that streams the Activity Log to a Log Analytics workspace returned the Azure Monitor built-in policy pages but not a definition id read directly; no id is used in infra/azure/landing_zone.tf.
