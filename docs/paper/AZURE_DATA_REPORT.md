# CROSSWITNESS Azure data report

**Collection date:** 15 December 2026 (UTC)  
**Scope:** Azure infrastructure inventory and currently available audit data. This is not an RQ0 campaign result.

## Summary

The Azure baseline is deployed in one enabled subscription. It has a Log Analytics workspace, subscription Activity Log export, archive storage, a marker storage account and container, and the disk/snapshot resources in the Azure Terraform baseline. The collector can reach the configured subscription.

This collection found 96 `AzureActivity` rows in the workspace over the preceding seven days, with timestamps from 2026-12-15 10:14:51Z through 11:27:42Z. The rows are setup and inspection activity, not S3 trial markers or a diagnostic-setting deletion. The `StorageBlobLogs` query returned zero rows. No marker writes or scenario operation were run, so the data does not measure lost sets, recovery windows, survivor sets, alerts, evidence coverage, or cost per benign alert.

The complete Azure setup for the paper is not ready. The active subscription is a Free Trial subscription, only one subscription is accessible, the defender roles are assigned to the same user who is Owner, there is no subscription-level budget returned by the CLI query, and the experiment plan remains a draft. The second archive subscription required for `κ_LZ` is unavailable. AWS account details are still absent. The study's planned 2,974 runs across 71 cells therefore have not been collected.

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

The design has already fixed the shared preservation budget at 8 copy units per 24-hour window. That is a design parameter, not a measured Azure cost or campaign result. The plan counts 71 arm-configuration cells and 2,974 runs including controls; the results directory required for the paper does not exist yet.

Azure is only partially provisioned for the paper's full design:

1. `κ_LZ` needs a separate allow-listed archive subscription and workspace. `az account list --all` returned only the active subscription.
2. Protocol P1 requires distinct operator, read-only reader, and vault-writer identities. Azure RBAC currently shows Owner and Reader assignments for the same user principal; the CLI reports no separate identities.
3. A session budget cap is not set. The Free Trial spending limit is on, but it is not the protocol's campaign-specific budget and stop rule. Microsoft explains that spending-limit behavior depends on the subscription offer and credit; the billing scope was not inspected.
4. The native Activity Log query and the workspace copy disagree, and dedicated-table routing has not been validated with a marker write.
5. No AWS test account is configured, so the cross-cloud RQ0/RQ1/RQ2/RQ3 results cannot be collected from the current Azure access alone.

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
