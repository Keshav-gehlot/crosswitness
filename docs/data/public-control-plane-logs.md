# Public CloudTrail records of log-impairment operations (22 Dec 2026, replayed 25 Dec 2026)

Real AWS records, usable without any account.

| Source | Commit | Licence | Records after removing duplicates |
|---|---|---|---|
| github.com/invictus-ir/aws_dataset | 4667aa9 (2023-07-12) | MIT | 2,900 |
| github.com/DataDog/stratus-red-team, `docs/detonation-logs` (identifiers altered by its authors) | 2b63bed (2026-12-14) | Apache-2.0 | 311 |
| github.com/splunk/attack_data, `aws:cloudtrail` files under `datasets/attack_techniques` | 5950536 (2026-12-18) | Apache-2.0 | 20,718 |

All 23,929 records passed `normalise.from_cloudtrail` (0 rejected). 44 are catalogue operations (37 succeeded), covering
13 operations and scenarios S1, S2, S4, S6, S8, V4 and V5.

## Rebuild
1. Clone the first two into `CLONES/aws_dataset` and `CLONES/stratus-red-team`.
2. For Splunk, take every directory under `datasets/attack_techniques` whose `.yml` names the sourcetype `aws:cloudtrail`
   (or an Azure one), drop `*.yml`, `asl_*` and `*security_lake*`, and download each remaining file's LFS content from
   `https://media.githubusercontent.com/media/splunk/attack_data/master/<path>` into `CLONES/splunk_raw/` (112 files).
3. `python scripts/public_logs.py CLONES OUT` writes the 44 events, their raw records and SHA-256 hashes of the source files.
4. `python scripts/desk_results.py replay CLONES` runs the pinned rules and writes `public-log-replay.json` (event names,
   times, outcomes, hashes and alerting rules only; no raw record is stored in this repository).

## Use
**May be used for** checking the normaliser and rules against real exports, and an exploratory, labelled replay.

**May not be used for** any RQ0 cell: nobody recorded which evidence survived afterwards, or for how long. Nor is
"30 of 37 alerted" a detection rate: much of the corpus was recorded to exercise detection rules.

**Azure:** no public record of a diagnostic-setting, workspace-purge, snapshot or disk deletion was found in
splunk/attack_data, Azure/Azure-Sentinel or OTRF/Security-Datasets (searched 22 Dec 2026; the `*_mock.json` files there
are synthetic).
