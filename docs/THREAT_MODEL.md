# CROSSWITNESS threat model (task 26)

This document is the threat model the paper's Section 2 summarises. Where they differ, fix the paper.
`tests/test_threat_model.py` checks two things against it: every catalogue operation falls within the
adversary capabilities listed in §2, and every assumption label the paper uses (A1, A2, …) is
defined in §4.

## 1. Setting

One **monitored** AWS account or Azure subscription, where the adversary acts, and one **vault**
account or subscription, where the defender keeps copies. The two are separate administrative
domains: different AWS accounts (ideally different AWS Organizations) or different Azure tenants or
subscriptions with no shared owner.

## 2. Adversary capabilities

The adversary holds valid credentials with control-plane rights in the monitored account. It cannot
compromise the provider itself, the provider's own audit pipeline before delivery, or the vault. Its
goal is to reduce the evidence of earlier or later actions while looking like routine administration.

Concretely, the adversary's identity has every permission below. These are the IAM actions and Azure
RBAC actions that authorise the catalogue's operations; an adversary missing one of them cannot run
the scenario that needs it.

| Catalogue operation | Permission the adversary holds | Scenarios |
|---|---|---|
| cloudtrail.amazonaws.com:PutEventSelectors | cloudtrail:PutEventSelectors | S1 |
| cloudtrail.amazonaws.com:StopLogging | cloudtrail:StopLogging | S2 |
| cloudtrail.amazonaws.com:DeleteTrail | cloudtrail:DeleteTrail | S2 |
| cloudtrail.amazonaws.com:UpdateTrail | cloudtrail:UpdateTrail | S2, V4 |
| cloudtrail.amazonaws.com:StopEventDataStoreIngestion | cloudtrail:StopEventDataStoreIngestion | V1 |
| cloudtrail.amazonaws.com:DisableFederation | cloudtrail:DisableFederation | V2 |
| cloudtrail.amazonaws.com:UpdateEventDataStore | cloudtrail:UpdateEventDataStore | V2, V3 |
| cloudtrail.amazonaws.com:DeleteEventDataStore | cloudtrail:DeleteEventDataStore | V2 |
| cloudtrail.amazonaws.com:DeleteResourcePolicy | cloudtrail:DeleteResourcePolicy | V6 |
| cloudtrail.amazonaws.com:PutResourcePolicy | cloudtrail:PutResourcePolicy | V6 |
| logs.amazonaws.com:PutRetentionPolicy | logs:PutRetentionPolicy | S4 |
| logs.amazonaws.com:DeleteLogGroup | logs:DeleteLogGroup | S4 |
| logs.amazonaws.com:PutAccountPolicy | logs:PutAccountPolicy (and logs:PutRetentionPolicy for a retention policy) | V7 |
| logs.amazonaws.com:DeleteAccountPolicy | logs:DeleteAccountPolicy (and logs:DeleteRetentionPolicy for a retention policy) | V7 |
| rbin.amazonaws.com:UnlockRule | rbin:UnlockRule | V8 |
| rbin.amazonaws.com:DeleteRule | rbin:DeleteRule | V8 |
| rbin.amazonaws.com:UpdateRule | rbin:UpdateRule | V8 |
| s3.amazonaws.com:PutBucketLifecycle | s3:PutLifecycleConfiguration | S4 |
| s3.amazonaws.com:PutBucketLifecycleConfiguration | s3:PutLifecycleConfiguration | S4 |
| s3.amazonaws.com:DeleteBucket | s3:DeleteBucket | V5 |
| s3.amazonaws.com:DeleteObject | s3:DeleteObject (and s3:DeleteObjectVersion to remove versions) | V5 |
| s3.amazonaws.com:DeleteObjects | s3:DeleteObject (and s3:DeleteObjectVersion to remove versions) | V5 |
| s3.amazonaws.com:PutObject | s3:PutObject | V5 |
| ec2.amazonaws.com:DeleteSnapshot | ec2:DeleteSnapshot | S6 |
| ec2.amazonaws.com:TerminateInstances | ec2:TerminateInstances | S8 |
| ec2.amazonaws.com:StopInstances | ec2:StopInstances | S8 |
| kms.amazonaws.com:PutKeyPolicy | kms:PutKeyPolicy | V4 |
| kms.amazonaws.com:DisableKey | kms:DisableKey | V4 |
| kms.amazonaws.com:ScheduleKeyDeletion | kms:ScheduleKeyDeletion | V4 |
| Microsoft.Insights/diagnosticSettings/delete | Microsoft.Insights/diagnosticSettings/delete | S3 |
| Microsoft.OperationalInsights/workspaces/write | Microsoft.OperationalInsights/workspaces/write | S5 |
| Microsoft.OperationalInsights/workspaces/tables/write | Microsoft.OperationalInsights/workspaces/tables/write | S5 |
| Microsoft.Storage/storageAccounts/managementPolicies/write | Microsoft.Storage/storageAccounts/managementPolicies/write | S5 |
| Microsoft.Compute/snapshots/delete | Microsoft.Compute/snapshots/delete | S7 |
| Microsoft.Compute/disks/delete | Microsoft.Compute/disks/delete | S7 |
| Microsoft.Compute/virtualMachines/deallocate/action | Microsoft.Compute/virtualMachines/deallocate/action | S8 |
| Microsoft.Compute/virtualMachines/delete | Microsoft.Compute/virtualMachines/delete | S8 |

Notes on the table:
- Azure Activity Log operation names are the RBAC action names (verified against Microsoft's
  permission pages on 11 Dec 2026, `tests/test_azure_operation_names.py`).
- Two S3 API names map to one IAM action: `PutBucketLifecycle` and `PutBucketLifecycleConfiguration`
  are both authorised by `s3:PutLifecycleConfiguration`, and `DeleteObjects` (the batch call) by
  `s3:DeleteObject`. Deleting object *versions* also needs `s3:DeleteObjectVersion`, which V5's
  versioned-bucket arm records.
- `DisableFederation` also touches the AWS Glue Data Catalog and Lake Formation resources that
  federation created; whether the caller needs Glue or Lake Formation permissions beyond
  `cloudtrail:DisableFederation` is recorded in the first V2 run, not assumed here.
- A single built-in role often grants all of these. In AWS, `AdministratorAccess` or any policy with
  `cloudtrail:*`, `logs:*`, `s3:*`, `ec2:*`, `kms:*`; in Azure, `Owner` or `Contributor` on the
  subscription. The adversary in RQ0 is given the least set above, so a scenario never succeeds
  through a permission the table does not name.

### What the adversary cannot do (by assumption)
- Edit or delete records already delivered to a stream it has no rights on (A1).
- Change provider timestamps (A2).
- Read, change or delete anything in the vault (A3).
- Disable the provider's own Event history (AWS, 90 days) or Activity Log retention (Azure, 90 days);
  neither can be turned off by a tenant. They count as streams under A1 where the defender reads them.

## 3. Defender

- **Identity.** A read-only identity in the monitored account: in AWS the `ReadOnlyAccess` managed
  policy plus `kms:Decrypt` on the trail's key (needed to read KMS-encrypted log files); in Azure
  `Reader`, `Log Analytics Reader` and `Storage Blob Data Reader`. It is assumed from the vault side
  (an IAM role trusted by a vault-account principal; an Entra identity in the vault tenant).
  `infra/aws` and `infra/azure` create exactly these grants.
- **Vault.** Write access exists only in the vault. VEPA copies with read APIs from the monitored
  account (allowlist in `src/crosswitness/vepa.py`) and writes into the vault; every copy is hashed
  into the custody log, whose head hash is anchored in the vault.
- **Never.** The defender never writes to, reconfigures or deletes monitored resources, and never
  restores what the adversary changed. Restoring is the owner's decision after the investigation.

### Dependence on organisation roles
In an AWS Organization, the defender may read organisation trails and event data stores through a
**delegated administrator** account. `DeregisterOrganizationDelegatedAdmin` removes that account's
role: AWS documents that the organisation trails and event data stores are **not** deleted and the
management account stays their owner (catalogue triage, task 63), so no evidence is lost, but the
defender loses its read path until the management account restores access. An adversary in the
management account can therefore blind a defender that reads through a delegated administrator. This
is an access loss, recorded in RQ0 as the evidence state *inaccessible*, not *deleted*. Deployments
should give the defender a read path that does not depend on the delegated-administrator role, for
example a role in the management account or a copy of the organisation trail's bucket.

## 4. Assumptions

- **A1 — an unblockable stream.** At least one audit stream that the adversary cannot disable reaches
  the defender, possibly with delay: for example an organisation trail controlled from a management
  account the adversary does not hold, CloudTrail Event history, or the Azure Activity Log export to a
  workspace in another subscription.
- **A2 — clocks.** Provider event times are accurate to within the delivery delay, so ordering events
  and measuring windows by provider time is sound.
- **A3 — vault outside the adversary's privileges.** No identity the adversary holds or can obtain
  has any right on the vault.

### What happens when an assumption fails
- **A1 fails:** every stream the defender sees can be disabled. CROSSWITNESS can still measure what
  was lost (from the vault's earlier copies and the provider's own Event history or Activity Log), but
  it can no longer *detect* the impairing operation in time to preserve evidence.
- **A2 fails:** windows and orderings carry an extra error of the clock skew; RQ0 records both provider
  time and the measurement host's NTP-synchronised time so skew can be estimated.
- **A3 fails:** preserved copies can be deleted too. The anchored custody head shows that they were
  deleted, not what they held.

## 5. Out of scope

- **Detection impairment that loses no evidence.** `PutInsightSelectors` with empty selectors turns
  CloudTrail Insights off. Insights events are computed from events the trail already logs, so no
  recorded API call is lost; only a detection signal goes (catalogue triage, task 63). Similar
  cases: disabling GuardDuty or Defender for Cloud, or deleting a detection rule. These matter to a
  defender, but they are not evidence loss in RQ0's sense.
- **Workload-level anti-forensics** inside a VM (log wiping, timestomping): studied by Lowetz et al.
  2024; CROSSWITNESS covers the control plane.
- **Provider compromise**, tampering with records in transit, or insider access at the provider.
- **Denial of service** against the provider or the defender.
- **Identity attacks** that change *who* actions are attributed to (federation and role changes) are
  listed in the paper as catalogue gaps, not covered.

**Impairments not in the catalogue (internal review #1, task 84; 14 Dec 2026).** These reduce or remove control-plane evidence too, but no scenario measures them, so the paper claims nothing about them: in Azure, narrowing or redirecting a diagnostic setting (`Microsoft.Insights/diagnosticSettings/write`), Entra ID diagnostic settings, purging data or deleting a Log Analytics table or workspace, data collection rule transformations that drop columns or rows, and deleting the storage account that holds exported logs; in AWS, `UpdateTrail` turning off multi-Region or global service events, `DeleteSubscriptionFilter`, `PutDataProtectionPolicy` (masking), suspending versioning on the log bucket, and AWS Config `StopConfigurationRecorder`. Candidates for a later catalogue version, each needing a look-alike before it can be added (catalogue rule).

**Task 87 triage (15 Dec 2026): which candidates give a read-only defender a documented window.** Catalogued as V8: a locked Recycle Bin retention rule unlocked and, after the 7–30-day unlock delay that cannot be bypassed, deleted or shortened (fixed, documented read-only window). Not catalogued for task 87, because no minimum time to copy is documented: Log Analytics purge ("most purge operations complete much quicker"; the only figure is a 30-day completion SLA, an upper bound); the Delete Data API (requests "typically completed within a few minutes", queued up to five days in extreme cases); disabling the customer-managed key of the storage account that holds exported logs (the docs say reads then fail with 403 but give no timing; only a Microsoft Q&A answer describes a cache of minutes to hours). These remain impairment candidates under the list above. Sources and passages: docs/paper/literature/reading-notes-2026-12-15.md.

## 6. The adaptive adversary

An adversary that knows CROSSWITNESS and the published recovery windows can:
1. **Act just after a window closes** – e.g. wait for retention expiry rather than shortening it. The
   windows bound what is recoverable; they do not protect evidence the defender never reads. Defence:
   VEPA's baseline copies on a schedule, independent of alerts.
2. **Imitate look-alike signals** – run the change from the infrastructure-as-code pipeline role with a
   change record, or create a replacement sink before removing the old one. TEDD's discounts never
   reach zero (ρ ≥ 0.05) and the weak signals (actor, change record) discount least, so imitation
   lowers rank but cannot clear an event; and a replacement sink that *really* matches in coverage,
   retention and access loses no evidence.
3. **Split one effect across operations** below each rule's threshold, or across accounts. Joint
   effects are measured as their own scenarios (V2's three-step order), not assumed from parts.
4. **Target the defender's read path** – remove the reader role, change the trail's KMS key policy so
   the reader cannot decrypt (V4), or deregister a delegated administrator (§3). These turn evidence
   *inaccessible*; RQ0 records that state separately, and the reader identity's own changes are
   themselves catalogue-relevant operations to watch.
5. **Flood benign-looking changes** so preservation budget is spent on look-alikes. The evaluation
   reports copy cost spent on benign changes per defence for this reason.

## 7. Ethics boundary

All of this runs only in isolated test accounts the project owns (`infra/*` refuses other accounts),
under AWS's penetration-testing policy and Microsoft's rules of engagement; see
`docs/paper/LEGAL_NOTES.md` and `docs/paper/ETHICS_AND_INTEGRITY.md`.
