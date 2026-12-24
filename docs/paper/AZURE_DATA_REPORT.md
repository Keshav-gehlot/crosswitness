# CROSSWITNESS Azure data report

**Collection date:** 15 December 2026 (UTC); constraints re-verified and partially resolved 16 December 2026 (UTC)

**Scope:** Azure infrastructure inventory and currently available audit data. This is not an RQ0 campaign result.

## Summary

The Azure baseline is deployed in one enabled subscription. It has a Log Analytics workspace, subscription Activity Log export, archive storage, a marker storage account and container, and the disk/snapshot resources in the Azure Terraform baseline. The collector can reach the configured subscription.

This collection found 96 `AzureActivity` rows in the workspace over the preceding seven days, with timestamps from 2026-12-15 10:14:51Z through 11:27:42Z. The rows are setup and inspection activity, not S3 trial markers or a diagnostic-setting deletion. The `StorageBlobLogs` query returned zero rows. No marker writes or scenario operation were run, so the data does not measure lost sets, recovery windows, survivor sets, alerts, evidence coverage, or cost per benign alert.

On 16 December 2026, three technical constraints from the 15 December report were resolved in code and live infrastructure, and the landing-zone design was amended for single-subscription reality:

- **Separate Owner/Reader principals (resolved):** Created Entra ID application and service principal `crosswitness-defender-reader` (app ID `306f6448-8e96-4cbf-9695-bbcc52acc648`, object ID `c86d96ba-7bc2-41d8-8661-58be0d66ab03`, no secret stored in git) and re-applied `infra/azure`. Live `az role assignment list` confirms Keshav's user principal holds only `Owner`, while `crosswitness-defender-reader` holds `Reader`, `cw-snapshot-sas-reader`, `Log Analytics Reader`, and `Storage Blob Data Reader`.
- **Terraform `Dedicated` diagnostic-setting drift (resolved):** Azure Monitor stores Storage blob logs in `StorageBlobLogs` natively and returns `logAnalyticsDestinationType: null` on GET (confirmed via `az rest`). Added `lifecycle { ignore_changes = [log_analytics_destination_type] }` in `infra/azure/markers.tf`; live `terraform plan -detailed-exitcode` now returns `No changes` (exit 0). Resource-specific ingestion of a marker blob was confirmed on 25 December 2026 (section below).
- **Native Activity Log vs workspace discrepancy (diagnosed/resolved):** `az monitor activity-log list --start-time 2026-12-08...` without `--end-time` defaults to `--offset 6h`, querying only `2026-12-08T00:00Z..06:00Z` before deployment. Querying with explicit `--start-time 2026-12-15T00:00:00Z --end-time 2026-12-16T23:59:59Z` (matching `probes.py:azure_activity_log`) returned **397** native Activity Log events; `docs/runbooks/S3.md` was also updated to require `--end-time`.
- **`κ_LZ` second archive subscription (design amended):** Because only one subscription is accessible, `docs/paper/EXPERIMENT_PLAN.md`, `scripts/campaign_size.py`, and the manuscript defer `κ_LZ` as an optional landing-zone extension until a second Azure archive subscription and AWS Organization log-archive account are provisioned; primary campaign plans run under `κ_0` (84 cells, 3,542 runs, 9,553 trial-days across S1–S8 and V4–V11 excluding Lake).
- **Remaining person/host gates:**
  1. **Isolated non–Free-Trial subscription:** Subscription `0530` remains `FreeTrial_2014-09-01` under Individual MCA billing profile `HU6E-62Z7-BG7-PGB` with `spendingLimit = On` (`az consumption budget list` = `[]`). Upgrading to Pay-As-You-Go and removing `spending_limit = On` requires billing authorization in the Azure Portal.
  2. **Windows time sync (`w32tm`):** Service `w32time` is `Running`, `w32tm /stripchart /computer:time.windows.com /samples:3 /dataonly` measured a `+0.898s..+0.903s` offset, and `w32tm /query /status` reports `Leap Indicator: 3(not synchronized)` because `w32tm /resync` requires an elevated Administrator shell (`0x80070005 Access is denied` in a non-elevated shell).
  3. **AWS test account & pre-registration freeze:** AWS account details, written legal/ethics record, and freeze commit are still pending.

## 25 December 2026: delivery with logging intact

Collected on Keshav's instruction while the free credit lasts. **No scenario operation was run and nothing was stopped, narrowed or deleted.** Exploratory, collected before the plan's freeze, and not an RQ0 result. Regenerate the numbers with `python scripts/azure_baseline.py analyse <raw folder>`; aggregates and raw-file hashes are in [`docs/data/azure-baseline.json`](../data/azure-baseline.json).

**What was written to Azure:** 40 changes of the tag `cwmarker` on `cw-msobb-rg` (removed afterwards), 40 small blobs in `cwmke7a982a7/cwmarkers` and 10 empty group deployments named `cw-BASE1225-*` (both left in place). Everything else was read.

| Question | Answer |
|---|---|
| Does the export deliver everything? | Yes in this sample: all 373 Activity Log records made after the setting existed and at least 20 minutes before the export reached both the workspace and the storage account (95% interval from 99.0%). |
| How late is the workspace? | Setup activity (n = 198): median 6.3 min, maximum 10.2 min. Marker run (n = 246): median 5.8, maximum 10.4. Microsoft documents 3 to 20 minutes. |
| How late is the provider's own log? | Median 1.9 min, maximum 3.1 min until the Activity Log API returned the event (n = 223; upper bounds, one poll about every 10 s plus the call's duration). |
| How late are blob writes (`StorageBlobLogs`)? | All 40 arrived: median 1.6 min, 95th percentile 2.3, maximum 8.2. This settles the open question whether the marker storage route works. |
| Does a new setting export older records? | **Yes, once.** The setting was created at 10:17:06Z on 15 December. Of the 320 older native records, the workspace received 63 (the oldest 2.3 minutes older than the setting) and the storage account 245 (the oldest 2.1 hours older; two of them were written ten hours after the setting was created). The frozen documentation prediction for S3 says a new setting exports only from then on. The prediction stays as frozen; S3 now tests this. |
| Can a tag marker be found in the Activity Log? | **No.** None of the 80 records of the 40 tag writes holds the tag's value, in the native log or in the workspace. All 10 deployment markers are named in both. The protocol's Azure marker is now the deployment (P2). |
| Is there another witness? | Azure Resource Graph's change records held all 40 tag values, the newest within about two minutes of the write. Microsoft keeps them for 14 days, and they need no diagnostic setting. New probe: `azure_resource_changes`. |

**A fault found with these records:** the exported copies write `Success`, `Start` and `Accept` where the REST API writes `Succeeded`, `Started` and `Accepted`. `normalise.py` did not know the short words, so every record of an exported copy had an unknown outcome and no Azure rule could have fired on it. Fixed, with a test.

**Needed before the campaign:** the operator identity has no blob data role, so `az storage blob upload --auth-mode login`, which the collector uses, would be refused; this run used the account key. Assign *Storage Blob Data Contributor* on the marker account to the operator, or the blob markers will fail.

**State at 19:55Z on 24 December (read-only inventory in the raw folder):** five resources, unchanged; `cw-activity-to-law` still exports all eight categories to both sinks; `cw-marker-bloblogs-to-law` still exports `StorageWrite`; both tables keep 90 days; no resource locks; `cw-msobb-disk` was created on 2026-12-15 at 10:15:38Z, so it is more than ten days old from 15:45 IST on 25 December (S7's disk-age condition).

Raw data: `cw-data/observed/AZURE-BASELINE-2026-12-25/` on Keshav's PC, outside git because the records hold his account name, addresses and token claims.

## Deployed Azure baseline

| Component | Observed state |
|---|---|
| Subscription | Enabled; one accessible subscription, display name “Azure subscription 1”; ID suffix `0530`; Terraform reports `FreeTrial_2014-09-01` and `spending_limit = On`. |
| Resource group | `cw-msobb-rg`, Central India. |
| Log Analytics workspace | `cw-msobb-law`, 90-day retention, `PerGB2018`; workspace ID suffix `6eb427`. |
| Activity Log export | `cw-activity-to-law`; categories enabled: Administrative, Security, Policy, Alert, ServiceHealth, Recommendation, Autoscale, ResourceHealth; destinations are the workspace and `cwlogse7a982a7`. |
| Marker storage route | `cw-marker-bloblogs-to-law`; `StorageWrite` enabled for the blob service of `cwmke7a982a7`, routed to `cw-msobb-law`. The private marker container is `cwmarkers`. |
| Workspace tables | `AzureActivity` and `StorageBlobLogs` are Analytics tables with 90-day retention. |
| Archive storage | `cwlogse7a982a7` exposes the `insights-activity-logs` container. The collector inventory did not read or export its blob contents. |
| Evidence resources | `cw-msobb-disk` (1 GB) and `cw-msobb-snap`; no VM is deployed. |
| Terraform | The baseline apply added 16 resources. A later apply changed one diagnostic setting. A subsequent plan still reports one in-place change: `log_analytics_destination_type = Dedicated`. Azure CLI's create response returned `Dedicated`, but subsequent GET responses return `null`; resource-specific log routing has not been verified by a marker event. |

The resource inventory contains five ARM resources; diagnostic settings, containers, and role assignments are child resources and are listed separately above. Terraform's isolation guard checks the subscription ID against a supplied allow-list. It does not establish that the subscription is genuinely isolated or disposable.

## Data collected from Azure

| Source | Window / result | Interpretation |
|---|---|---|
| Log Analytics `AzureActivity` | 96 rows, 2026-12-15 10:14:51Z–11:27:42Z | Setup and inspection records. 44 are `Microsoft.Storage/storageAccounts/listKeys/action` (22 Start, 22 Success); 8 are diagnostic-setting writes; 6 role-assignment writes; 6 workspace writes; remaining rows are infrastructure registration, storage and compute setup events. No trial outcome is inferred from these records. |
| Log Analytics `StorageBlobLogs` | 0 rows in the preceding 7 days | No blob-marker evidence exists in the queried window. This is consistent with the fact that the collector wrote no marker blobs. |
| Azure CLI Activity Log list | Returned an empty array for the queried interval from 8 December onward | This conflicts with the 96 rows in the workspace copy. The native Activity Log query path needs investigation before it can be used as an RQ0 source. The empty response is not treated as proof that no provider records exist. |
| S3-A pilot marker execution | 0 writes; operation not executed | Execution status, not a cloud query result. |
| Subscription-level Azure budgets | CLI query returned an empty list | This covers the subscription scope queried by the CLI, not billing-account or management-group scopes. |
| Windows time service | `w32tm /query /status` returned error `0x80070426`, “The service has not been started.” | Clock synchronization was not verified as required by protocol P1. |

The raw workspace query saved only selected audit columns (`TimeGenerated`, operation, status, resource group, resource ID, correlation ID); caller identity and claims were omitted. The local evidence bundle also contains the resource inventory, diagnostic settings, table retention, role assignments, budget response, and query summaries. SHA-256 hashes are in its manifest.

## Paper status and limits

The experiment plan (`docs/paper/EXPERIMENT_PLAN.md`) is explicitly marked **DRAFT, NOT YET PRE-REGISTERED**. It still needs the freeze date and commit, session spend cap and stop rule, final detector threshold and copy-cost weights, and a written legal/guide record. `docs/paper/LEGAL_NOTES.md` §3 asks Keshav to get written confirmation from SRMIST legal or the guide. `docs/ethics/README.md` says the exemption request and Form A are drafts and nothing has been submitted; it proposes asking for written confirmation that full review is not required.

The design has already fixed the shared preservation budget at 8 copy units per 24-hour window. That is a design parameter, not a measured Azure cost or campaign result. The amended single-subscription (`κ_0` primary) plan counts 84 arm-configuration cells and 3,542 runs including controls (`scripts/campaign_size.py`, excluding Lake V1–V3/V6 and deferring `κ_LZ` until multi-subscription archive access is provisioned); the results directory required for the paper does not exist yet.

Azure status after the 16 December 2026 remediation:

1. **`κ_LZ` second archive subscription:** `az account list --all` returned only subscription `0530`; `κ_LZ` is deferred in `EXPERIMENT_PLAN.md` and `scripts/campaign_size.py` (`TWO_CONFIGS = set()`) so single-subscription `κ_0` runs are not blocked on a second subscription. `infra/azure/landing_zone.tf` stays ready with `landing_zone_enabled = false`.
2. **Owner vs Reader principals (resolved):** Entra ID service principal `crosswitness-defender-reader` (`306f6448-8e96-4cbf-9695-bbcc52acc648`, object ID `c86d96ba-7bc2-41d8-8661-58be0d66ab03`) now holds all four defender read roles (`Reader`, `cw-snapshot-sas-reader`, `Log Analytics Reader`, `Storage Blob Data Reader`), while Keshav's user principal holds only `Owner` (`az role assignment list` verified). A dedicated operator/vault-writer separation and a runtime credential for the SP are configured only at trial start (no secret committed).
3. **Free Trial / budget cap (open billing gate):** Subscription `0530` remains `FreeTrial_2014-09-01` (`spendingLimit = On`) under Individual MCA billing profile `HU6E-62Z7-BG7-PGB` (`az consumption budget list` = `[]`). Upgrading to Pay-As-You-Go and removing `spendingLimit = On` requires Keshav's interactive billing action in the Azure Portal before P8 campaign runs.
4. **Native Activity Log & `Dedicated` drift (resolved/diagnosed):** Passing explicit `--start-time` and `--end-time` (avoiding Azure CLI's `--offset 6h` default) returned **397** native Activity Log events; `infra/azure/markers.tf` now ignores API-echoed `null` drift on `log_analytics_destination_type` (`terraform plan -detailed-exitcode` exits `0`). Dedicated `StorageBlobLogs` ingestion still awaits a P2 marker blob test write.
5. **`w32tm` & AWS account (open host/account gates):** `w32time` is running with `+0.898s..+0.903s` measured offset against `time.windows.com`, awaiting an elevated Administrator `w32tm /resync /force` (`0x80070005 Access is denied` non-elevated); AWS isolated test account setup is still pending.

No subscription diagnostic setting was deleted. The subscription setting `cw-activity-to-law` remains enabled. The project runbook requires isolated test accounts, a frozen plan, custody setup, clock verification, and the P8 spend stop condition before a trial. Results must stay labelled not measured until the campaign has produced and verified its source records.

## Local evidence bundle

The raw, locally stored Azure inventory is at:

`cw-data/observed/AZURE-SETUP-2026-12-15/`

It is excluded by the repository's `.gitignore` because `cw-data/` contains raw evidence. `manifest.json` records SHA-256 hashes for each collected file; these hashes have not been externally anchored as a custody-chain head. The bundle contains no credentials or storage keys.

## Sources

- Project protocol: `docs/runbooks/PROTOCOL.md`, especially P1–P10.
- Experiment plan: `docs/paper/EXPERIMENT_PLAN.md`.
- Azure baseline: `infra/azure/`.
- Azure CLI Log Analytics query reference: [Microsoft Learn](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics?view=azure-cli-latest).
- Azure spending-limit behavior: [Microsoft Learn](https://learn.microsoft.com/en-us/azure/billing/billing-spending-limit).
- Diagnostic-setting resource-specific mode: [Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/resource-logs?tabs=log-analytics).
- Azure Monitor diagnostic settings: [Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/diagnostic-settings).
