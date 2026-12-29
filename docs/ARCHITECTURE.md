# CROSSWITNESS architecture and module guide

**Purpose.** This guide explains how the current code implements the paper’s measurement and analysis pipeline. It separates what the paper is designed to measure from what the software currently executes. The scenario operation is run manually from its runbook; the web app does not execute attacks or the marker and observation campaign.

**Implementation snapshot:** 29 December 2026 (technique, second version, with TALLY). This describes the repository at this date, not a claim that the cloud campaign has run. The experiment plan remains a draft, measured RQ0 results are pending, and the connected Azure subscription has not been confirmed as an isolated experiment subscription.

## Architecture diagram

This diagram tracks the paper's **to-be-measured (TBM) items across the repository**. It shows what evidence or action closes each placeholder, which generator writes the paper value, and where it appears. “Known design” and “generated snapshot” are not campaign results.

```mermaid
flowchart TB
  subgraph READY[Prepared values · not empirical results]
    BUDGET[Methods: shared-budget design<br/>8 copy units / 24 h<br/>fixed before data]
    PLAN[Supplement: planned sample-size table<br/>generated from current runbooks<br/>campaign_size.py; pilot may amend]
    SNAPSHOT[Implementation: repository LOC and collected tests<br/>generated from current source snapshot<br/>paper_stats.py; rerun for submission]
  end

  subgraph PENDING[Evidence and decisions still required]
    PILOT[Timing pilot<br/>final sample-size table<br/>dated preregistration amendment if changed]
    CAMPAIGN[Isolated AWS and Azure campaign<br/>operations, controls, probes and recovery offsets]
    RQ0GAP[RQ0 export path<br/>interval endpoints -> Turnbull<br/>implemented; campaign pending]
    RQ3GAP[RQ3 cost aggregation<br/>API calls, bytes, storage<br/>implemented; campaign pending]
    LEGAL[Written SRMIST legal-cell or guide confirmation<br/>plus ethics committee decision]
    RELEASE[Tagged, archived artifact release<br/>redacted results, anchored custody heads,<br/>pinned dependencies and reproduction command]
  end

  subgraph GENERATE[Paper value generation]
    RESULT[Campaign result directory<br/>custody-verified, redacted inputs]
    EVAL[python -m crosswitness.evaluate run<br/>writes paper_macros.tex + result tables]
    STATS[paper_stats.py + campaign_size.py<br/>write generated TeX fragments]
    HUMAN[Author inserts verified citations<br/>and Zenodo DOI]
  end

  subgraph OUTPUT[TBM destinations]
    RQ0[Results + Discussion + Conclusion<br/>lost sets, recovery windows + 95% CI,<br/>survivor sets and zero-window operations]
    HEADLINE[Table 3 + Conclusion<br/>alert rates, coverage and benign-copy cost;<br/>RQ3 currently has host-local compute timings]
    SUPP[Supplement results<br/>per-cell states and windows,<br/>premises with the verdict on H2,<br/>per-rule and shared-budget tables]
    SAMPLE[Supplement: final sample-size table<br/>after timing pilot and any dated amendment]
    ETHICS[Legal and ethics citation<br/>paper prerequisite / limitations]
    ARTIFACT[Artifact statement<br/>DOI + contents and reproduction]
    COUNTS[Implementation: current repository counts<br/>rerun for submission]
  end

  BUDGET -->|known design; not measured coverage/cost| EVAL
  PLAN --> PILOT
  PILOT -->|final n and horizons| STATS
  CAMPAIGN --> RESULT --> EVAL
  EVAL --> RQ0
  EVAL --> HEADLINE
  EVAL --> SUPP
  RQ0GAP -. close before reporting interval estimates .-> EVAL
  RQ3GAP -. close before reporting full component costs .-> EVAL
  SNAPSHOT --> STATS --> COUNTS
  STATS --> SAMPLE
  LEGAL --> HUMAN --> ETHICS
  RELEASE --> HUMAN --> ARTIFACT
  HEADLINE -->|generated once campaign is complete| RELEASE
  RQ0 --> RELEASE
  SAMPLE --> RELEASE
  COUNTS --> RELEASE
  BUDGET -. remains a design constant .-> HEADLINE
  
  classDef ready fill:#e8f5e9,stroke:#2e7d32,color:#183a1d
  classDef pending fill:#fff3e0,stroke:#ef6c00,color:#4a2b00
  classDef output fill:#e3f2fd,stroke:#1565c0,color:#102d4a
  class BUDGET,PLAN,SNAPSHOT ready
  class PILOT,CAMPAIGN,RQ0GAP,RQ3GAP,LEGAL,RELEASE pending
  class RESULT,EVAL,STATS,HUMAN,RQ0,HEADLINE,SUPP,SAMPLE,ETHICS,ARTIFACT,COUNTS output
```

**Reading the diagram:** green is prepared work that can be regenerated or is already fixed as a design choice; orange is an external measurement, approval, or release step still outstanding; blue is the paper output or generation path. The shared budget value is known, but the shared-budget coverage, starvation, and cost results remain campaign-dependent. The sample-size script currently gives a plan, not the final post-pilot table. The artifact DOI and institutional confirmations must come from their actual records.

**Placeholder discipline:** the red `TBM` defaults in `docs/paper/results_defaults.tex` are intentional. Never replace them with synthetic output, an identity-check result, a planned sample size, or an unverified approval. The evaluator accepts campaign data and generates empirical macros/tables; the stats scripts generate repository counts and planned sample sizes; the author supplies the institutional citations and DOI after those records exist.

<!-- The detailed software architecture remains below; this TBM map is its publication-status view. -->

```mermaid
flowchart LR
  subgraph SPEC[Study specification]
    CAT[scenarios.json<br/>operations, arms, look-alikes]
    DOC[doc_predictions.json<br/>frozen evidence predictions]
    RULES[tedd_rules.json<br/>TEDD signals and discounts]
    BASE[baselines.json<br/>pinned comparison rules]
    RUNBOOKS[Runbooks and experiment plan<br/>P1–P10, timing, budgets]
  end

  subgraph CLOUD[Isolated AWS and Azure test accounts]
    OP[Researcher runs scenario operation<br/>manually from runbook]
    AWS[AWS evidence sources<br/>CloudTrail, S3, Logs, EBS, KMS]
    AZ[Azure evidence sources<br/>Activity Log, Log Analytics,<br/>compute and blob resources]
    VAULT[Separate evidence vault<br/>raw query results and custody log]
  end

  subgraph COLLECT[Collector CLI · RQ0]
    SESSION[session.py<br/>validate session and allowlists]
    GUARD[Read-only reader guards<br/>AWS API allowlist, Azure command allowlist]
    MARK[markers.py<br/>ground-truth marker workload]
    T0[Find provider-recorded t0]
    PROBE[probes.py<br/>query configured sources]
    CLASSIFY[classify.py<br/>P4 states and control comparison]
    RECORD[record.py<br/>custody, graph, export and bundle]
  end

  subgraph CORE[Research and evaluation core]
    NORM[normalise.py + schema.py<br/>CloudEvent]
    GRAPH[graph.py<br/>RQ0 loss and witness arcs]
    TEDD[tedd.py<br/>reactive baseline:<br/>evidence-risk score]
    BASELINE[baseline_engine.py<br/>pinned alert rules]
    VEPA[vepa.py<br/>reactive baseline:<br/>budget and deadline planners]
    ECAL[ecal.py<br/>surviving-evidence profile]
    EVAL[evaluate.py + stats.py<br/>RQ0–RQ3 tables and figures]
  end

  subgraph APP[Browser app · Windows/Linux host; phone through HTTPS]
    UI[static UI<br/>scenarios, campaign, results, audit]
    API[FastAPI API<br/>api.py]
    SVC[services.py<br/>validation, import, evaluation]
    DB[(SQL database<br/>datasets, runs, sessions, audit)]
    FILES[(Local artifact files<br/>raw inputs, outputs, bundles)]
  end

  CAT --> SESSION
  RUNBOOKS --> SESSION
  DOC --> RECORD
  RULES --> CLASSIFY
  RULES --> TEDD
  BASE --> BASELINE
  SESSION --> GUARD
  GUARD --> MARK
  MARK --> AWS
  MARK --> AZ
  OP --> T0
  AWS --> T0
  AZ --> T0
  T0 --> PROBE
  AWS --> PROBE
  AZ --> PROBE
  GUARD --> PROBE
  PROBE --> VAULT
  VAULT --> CLASSIFY
  CLASSIFY --> RECORD
  RECORD -->|verified results bundle| SVC
  RECORD --> GRAPH
  PROBE --> NORM
  NORM --> GRAPH
  GRAPH --> TEDD
  NORM --> BASELINE
  GRAPH --> VEPA
  TEDD --> VEPA
  BASELINE --> VEPA
  VEPA --> ECAL
  GRAPH --> ECAL
  ECAL --> EVAL
  TEDD --> EVAL
  BASELINE --> EVAL
  VEPA --> EVAL
  EVAL --> SVC
  UI --> API
  API --> SVC
  SVC --> DB
  SVC --> FILES
  SVC --> EVAL
  API -. read-only identity check only .-> GUARD
```

**Boundary to keep in mind:** the dashed app-to-collector link is only the AWS/Azure identity check. The app can create a session file, show a dry-run schedule, import and validate results, and run the analysis. The collector CLI performs marker writes and source observations when explicitly run with `--execute`. The researcher runs the scenario operation by hand. The app neither plans nor runs copies. The copy runner (`crosswitness.copier`) is a command-line tool of its own.

## The technique, second version (28 and 29 December 2026)

The first version waited for an alert: TEDD v1 ranked it, VEPA v1 planned copies against the time that was left. By documentation that time exists in only 12 of the 45 attack arms that lose evidence, and the pinned rules match one of them. The second version does not wait. The first one stays in the code as the reactive baseline.

```mermaid
flowchart LR
  subgraph BEFORE[Before an attack: VEPA]
    EFF[effects.json<br/>51 operations: what each can do,<br/>floor and dated source] --> AHEAD
    DEP[deployments.json<br/>sources, delays, copy times, costs] --> AHEAD
    POL[IAM policies or Azure roles<br/>optional: what this identity may run] --> AHEAD
    AHEAD[ahead.py<br/>floors, copy plan, worst-case loss] --> COPIER[copier.py, images.py<br/>read-only copies on time;<br/>every pass checks the premises]
    COPIER --> VAULT[(vault<br/>files, records, disk blocks,<br/>custody log)]
  end
  subgraph CHANGE[At a change to logging: TEDD]
    CONF[configuration before and after,<br/>or CloudTrail records] --> COV[coverage.py<br/>exact comparison: what is no longer<br/>recorded, an example, who still records it]
  end
  subgraph AFTER[Afterwards: ECAL]
    PR[probes.py<br/>probes at random times,<br/>bound on the blind time] --> REP[what survives,<br/>for how long the log was blind]
    VAULT --> REP
  end
  subgraph GAP[What was read meanwhile: TALLY]
    MET[provider's usage meter<br/>and listing of names and sizes,<br/>live or from the vault] --> TAL[tally.py<br/>missing records, upper bounds,<br/>files of a copy, single reads]
  end
  VAULT --> MET
  PREM[premises.py<br/>are floor, delay and copy time kept<br/>in the RQ0 trials?] --> AHEAD
```

| Module | Role |
|---|---|
| `data/effects.json` | For 51 operations (the 40 of the catalogue and 11 more) and each source: *removes* or *hides* with the youngest age it can reach (the floor), *stops*, or *volatile*; each floor with its dated source. A missing operation can make a floor above zero wrong, never a floor of zero. |
| `ahead.py` | Floors from a set of operations or from policies; the copy plan with the smallest worst case within a budget; what one common interval would give; what goes on being recorded after an attack. `python -m crosswitness.ahead aws`, `azure` or a JSON file. Calls no cloud API. |
| `copier.py` | Runs a plan with read-only calls: logs (trail files, Event history, log groups, AWS Config; Activity Log, Log Analytics tables), what TALLY needs (Azure Storage metrics, blob listings), and through `images.py` disks, snapshots and backups. Reports a record that came later than planned, a copy that ended too late, a young record that vanished, and what no read-only call returns. `--check` compares the vault with the custody log, `--restore` writes a copied disk as one file. Dry run unless `--execute`. Tested on simulated sources, with botocore's Stubber and against Microsoft's storage emulator, **not yet run against a cloud account**. |
| `images.py` | Disks, snapshots and backups block by block: every block once under its SHA-256, a record per image, all-zero blocks only noted. EBS direct APIs, with `ListChangedBlocks` against an earlier snapshot of the same volume; in Azure a read link of 15 minutes, whose address is neither printed nor stored. A partly copied snapshot goes on where it stopped. |
| `coverage.py` | Which events a changed CloudTrail, diagnostic-setting or lifecycle configuration no longer covers, decided exactly. `follow()` keeps the state of every trail from CloudTrail records. |
| `probes.py` | Times for probes from a secret seed, the bound on the blind time when all arrived, and the limits when some are missing. (`collect/probes.py` is something else: the collector's readers.) |
| `tally.py` | What was read while the log was off, from Azure Storage metrics and blob listings (or the S3 usage report): records that the log lacks, bounds that hold for any reader (Theorem 4), copies found by a fingerprint in which the unknown header weight cancels, two copies in one session, single reads, and how often random picks would look like a copy. `python -m crosswitness.tally METRICS.json LISTING.json` or `… VAULT`. **Tested on recorded copies from an emulator, not yet on Azure's meter.** |
| `premises.py` | From RQ0 trials: how often a floor, delay or copy time was not kept (H2), the computed against the measured loss (H1), the plan with measured floors, and how often the certificate held. Feeds the evaluation tables. |
| `scripts/tally_benchmark.py`, `scripts/azure_meter_kit.py` | TALLY against the usual ways to read a meter, on 315 recorded copies and in real traffic (`docs/data/tally.md`); and the check on Azure of what TALLY assumes about the meter, still to be run. |
| `scripts/technique_benchmark.py` | Old against new without a cloud account: arms, plans, simulated attacks on the theorems and on the runner, selector changes, real configuration changes. Writes `docs/data/technique-*.json` and the paper's numbers. |

## How the paper maps to the software

| Paper question | Code path | What the path produces | Current boundary |
|---|---|---|---|
| **RQ0: what is lost, when recovery stops, and what survives?** | `collect/session.py`, `markers.py`, `probes.py`, `classify.py`, `record.py`; `graph.py`; `stats.py` | Ground-truth markers; provider-timed t0; observations at the runbook offsets; P4 evidence states; lost sets, recovery windows, survivor/witness relations, Wilson intervals and a measured evidence graph | Collection is operated through the CLI and runbooks, not a web campaign runner. The paper’s campaign and results are still pending. |
| **RQ1: is the loss that TEDD computes the loss that occurs, does ECAL's certificate cover the blind time, and does TALLY recover what was read?** | `collect/logconfig.py`, `coverage.py`, `probes.py`, `tally.py`, `premises.py`, `evaluate.py`; for the baseline `tedd.py`, `baseline_engine.py`, `data/tedd_rules.json`, `data/baselines.json` | Computed against measured loss per trial; certificates against known blackouts; alert rates of the pinned rules and of the reactive baseline | The collector keeps the configuration at every pass of such a trial (`collect/logconfig.py`), and `table_computed_loss` compares the two; no trial has run yet. The reactive baseline does not infer loss where the graph has no measured arc. |
| **RQ2: do VEPA's premises hold, and what does copying ahead keep that reacting does not?** | `ahead.py`, `copier.py`, `images.py`, `premises.py`, `ecal.py`, `evaluate.py`, `stats.py`; for the baseline `vepa.py` | Floors, delays and copy times against the trials; the plan with documented and with measured floors; worst case of VEPA, of one common interval and of reacting; ECAL profile | `copier.py` runs plans for every source of the reference deployments except the memory or the disk of a running machine, which no read-only call returns; nothing has run against a provider yet. |
| **RQ3: what does each component cost?** | `evaluate.py`, `copier.py`, `vepa.py`, `tedd.py`, `collect/probes.py`, `collect/record.py` | Wall-clock per-event compute timings for TEDD and VEPA planners, plus per-component aggregation of collector API calls, bytes transferred, vault storage and configured cost weights (`table_rq3_components`). | Measured campaign costs await isolated-account trials and pilot-determined cost weights. |

The paper’s experimental design calls for isolated AWS and Azure accounts, a frozen experiment plan, interleaved controls, and a custody head anchored outside the data being measured. A successful identity check only proves that the host’s configured reader/operator identity or Azure CLI subscription matches that session’s allowlist. It does not establish that the account is isolated, that the legal and ethics prerequisites are met, or that a campaign is ready to run.

**RQ0 window-estimation path:** `classify.py` records `(L, R]` interval endpoints (and right-censored `(horizon, None]` at the horizon), `record.export()` carries them through `Trial` records, and `graph.from_trials()` estimates the recovery-window distribution with `stats.turnbull()` and sets VEPA's deadline `window_s` to the lower end of the lowest positive-mass interval. Empirical Turnbull estimates await the isolated campaign.

## Module guide

### Study definition and provider-neutral event model

| Module or file | Role in the paper pipeline |
|---|---|
| `src/crosswitness/data/scenarios.json` and `catalogue.py` | Define attack, evasive, benign look-alike, and held-out scenarios; validate provider operations, scenario arms, evidence-at-risk hypotheses, and documented waits. These definitions are hypotheses and test cases, not observed outcomes. |
| `src/crosswitness/data/doc_predictions.json` | Holds the documentation-based loss and recovery predictions frozen before measurement, for the RQ0 comparison. |
| `src/crosswitness/data/tedd_rules.json` and `tedd.py` | The reactive baseline's detector: the versioned signal set, applicability, discounts, floor, score, and explanation. A look-alike signal lowers risk; it does not declare an event benign. |
| `src/crosswitness/data/baselines.json` and `baselines.py` | Load and validate the shipped rules used as RQ1/RQ2 comparison arms. |
| `schema.py` and `normalise.py` | Convert AWS CloudTrail and Azure Activity Log records into a shared, validated `CloudEvent`. The normalized event carries a hash reference to raw input rather than embedding raw records in analysis data. |
| `catalogue.py` | Also provides provider and operation lookup helpers used by the normalizer, graph, TEDD, and evaluator so those parts use the same operation vocabulary. |

### RQ0 collector and evidence handling

| Module | Role |
|---|---|
| `collect/__main__.py` | Implements the CLI steps: `init`, `check`, `markers`, `register`, `t0`, `schedule`, `observe`, `classify`, `export`, and `bundle`. Each command is a dry run unless its documented `--execute` flag is supplied. `t0` reads the provider’s event record; it does not choose a time from the workstation clock. |
| `collect/session.py` | Loads and validates per-trial configuration, provider blocks, source definitions, offsets, and account/subscription allowlists. It checks AWS identities through named profiles and STS and Azure through the host Azure CLI. `ReadOnlyClient` blocks AWS APIs outside the read-only allowlist; `az_runner` admits only its listed read commands and explicitly permitted marker writes. |
| `collect/markers.py` | Builds the P2 marker schedule and marker IDs and implements the AWS/Azure marker writers. Marker writes are measurement scaffolding. They are separate from the runbook’s scenario operation. |
| `collect/probes.py` | Implements read-only adapters for the configured AWS/Azure evidence sources. Each returns found marker IDs, raw response data, API-call details, and inaccessible/error notes for classification and custody. |
| `collect/classify.py` | Assigns P4 states to marker/source/offset observations. It uses control runs to distinguish operation effects from uncontrolled absences and records delayed or right-censored outcomes according to the protocol. |
| `custody.py` | Hashes raw bytes and appends SHA-256-linked custody entries. Verification detects changed, reordered, inserted, or removed entries; an expected head detects truncation when that head is anchored separately. |
| `collect/logconfig.py` | In trials whose operation changes a trail or a diagnostic setting, reads at every pass what is configured to be recorded, computes from the last reading before and the last one after the operation which kinds of markers each source loses (`coverage.py`), and puts that beside the measured states. |
| `collect/record.py` | Writes the per-trial plan, markers, t0, raw observations with the time each took, configurations, and states; verifies custody; derives loss trials and witness arcs; exports `meta.json`, `graph.json`, `runs.jsonl`, `trials.jsonl`, `states.jsonl`, `computed_loss.jsonl` and `premises.jsonl`; writes custody head hashes to a separate anchor file outside the results directory; and bundles the result with custody logs. |
| `collect/__init__.py` | Documents the collector protocol and the provider/account safety boundary. It makes explicit that the attack operation is manual, source probes use the reader, and execution requires explicit opt-in. |

The collector’s workflow is: validate a session and identities, plan markers, run the researcher’s operation manually at the runbook time, find its provider-recorded t0, query each source at the specified offsets, classify states against controls, verify custody, then export. Provider records and raw query results stay in the local vault; the portable bundle contains the paper inputs and custody material needed by the analysis app.

### RQ1–RQ3 analysis

| Module | Role |
|---|---|
| `graph.py` | Aggregates RQ0 trials into per-operation/configuration/source loss arcs with estimated loss probability, Wilson interval, conservative shortest observed recovery window, median window, and measurement date. Witness arcs record sources that carry the same markers. `at_risk()` returns evidence sources and deadlines for TEDD/VEPA. |
| `baseline_engine.py` | Applies pinned baseline alert rules to normalized events for comparison with TEDD. |
| `vepa.py` | The reactive baseline's planner, and the read-only allow-list that all copies use. Checks read-only API declarations, candidate values/costs/durations/deadlines, and budget feasibility. Greedy and EDF are heuristics; `dp()` is the exact dynamic program, which the evaluation gives to every reacting defence (`evaluate.react`). `simulate()` records simulated copies and explicitly makes no cloud call. |
| `ecal.py` | Scores the evidence that remains recoverable: coverage, integrity, completeness, independent corroboration, and time to first preservation. It scores evidence, not alerts. |
| `stats.py` | Supplies Wilson and Newcombe intervals, bootstrap intervals, effect sizes, permutation/sign-flip tests, Holm correction, and Turnbull interval-censored recovery-window estimation. |
| `evaluate.py` | Loads and validates result directories; evaluates RQ0 summaries, RQ1 alert rates/ranking, RQ2 VEPA/ECAL profiles and budget contrasts, and current RQ3 compute timings; writes tables, figures, and paper macros. It also supports clearly labelled synthetic data for software checks. |
| `synthetic.py` | Generates labelled synthetic graphs and runs for application and analysis checks. Synthetic output is not a cloud measurement and must not be reported as measured evidence. |
| `console.py` | Builds a standalone HTML analyst view from an evaluation result directory. It is a separate output from the responsive web app. |

### Web application

| Module or directory | Role |
|---|---|
| `crosswitness_app/__main__.py` | Starts the FastAPI/uvicorn service. It binds to loopback by default and refuses a network listener without an API token. |
| `crosswitness_app/api.py` | Defines health, study-design, dataset upload/synthetic-data, evaluation, collector-session planning and cloud identity-check routes, plus the audit endpoints. It dispatches analysis through `services.py` and protects data routes when a token is configured. |
| `crosswitness_app/services.py` | Implements result parsing, safe archive extraction, measured-bundle custody and P4 validation, RQ0 state summaries, campaign sizing, synthetic data, and evaluation orchestration. |
| `crosswitness_app/db.py` | Defines SQLAlchemy records for datasets, runs, evaluations, trial sessions, and append-only hash-chained audit events. SQLite is the default; PostgreSQL can be selected by configuration. Result files and raw artifacts remain on disk rather than inside database rows. |
| `crosswitness_app/config.py` | Reads server data directory, database URL, API token, repository root, and upload-size limit from the environment. Cloud credentials are not stored in app settings or browser storage. |
| `crosswitness_app/static/index.html`, `app.js`, `app.css` | Deliver the responsive client UI for desktop and phone-sized screens. The browser sends requests to the same-origin API; provider identities remain on the server host. |
| `crosswitness_app/static/sw.js`, manifest and assets | Provide the installable web-app shell and local visual assets. Phone installation as an app is intended to be served over HTTPS. |

The app checks AWS named profiles with read-only STS calls and checks the host’s current Azure CLI subscription with `az account show`. The displayed “connected” state means the returned identity matched the session allowlist. The app does not receive cloud passwords, access keys, or Azure device-login codes. On a remote host, the CLI profiles and Azure sign-in must be configured on that host, not in the phone browser or a separate Cloud Shell.

### Infrastructure, runbooks, and operations

| Location | Role |
|---|---|
| `infra/aws/` and `infra/azure/` | Terraform definitions for isolated experiment baselines and marker resources. They are not the CROSSWITNESS web-server deployment. Their identity guards are part of the P1 safety boundary. |
| `docs/runbooks/` | Operation-specific procedures, configurations, observation sources, timing horizons, stop conditions, and cleanup. `PROTOCOL.md` defines common P1–P10 requirements. |
| `scripts/campaign_size.py` | Reads the runbooks and reports trial/cell counts and time requirements; the UI reads its output rather than hardcoding campaign dates or counts. |
| `scripts/start-app.ps1`, `scripts/start-app.sh` | Create/use the local Python environment and start the app on Windows or Linux. |
| `Dockerfile`, `docker-compose.yml` | Package and run the app and its optional PostgreSQL database for local/container use. These files do not deploy the experiment baselines. |

## Data flow in more detail

1. **Specify the experiment.** The catalogue, frozen predictions, pinned rules, runbooks, and experiment plan define what counts as an attack, look-alike, evidence source, timing point, control, and analysis budget.
2. **Measure one session (RQ0).** The collector validates the account allowlist, writes uniquely identified markers, lets the researcher run the scenario operation manually, obtains t0 from provider records, and queries only configured sources at the registered offsets.
3. **Preserve the record of measurement.** Raw observations and state transitions are hashed into the custody chain. Controls determine whether an absence can be attributed to the operation. Classification keeps the protocol’s distinct states; it does not collapse every missing record into “deleted.”
4. **Export a portable result.** The exporter derives per-source trial outcomes and the evidence graph, saves P4 states and custody logs, records each log’s head hash in the result manifest as an internal consistency check, and writes the same heads to a separate anchor file outside the results directory. Measured uploads are accepted only after the app checks the expected files, state rows, custody chains, and the separately supplied anchor file.
5. **Evaluate detection and preservation (RQ1–RQ3).** For each run, the evaluator uses a graph that excludes that run’s own trial data, scores TEDD and pinned rules, plans VEPA copies under the preregistered budget, evaluates the simulated recovered set with ECAL, and writes paper tables and figures.
6. **Review in the app.** The browser app stores dataset/session metadata, runs the evaluation, displays RQ0–RQ3 outputs supported by the input, and records app changes in the audit chain. Synthetic results remain visibly labelled synthetic.

## Safety and interpretation

- Use only the isolated test accounts and subscriptions listed in the session allowlist. The Azure subscription currently connected to the local app is not, by connection alone, established as an isolated experiment subscription.
- The app’s identity check is read-only. The collector’s marker workflow has provider writes and must only be run after the paper’s legal/ethics and preregistration gates, baseline checks, and runbook review.
- The researcher, not the app or collector, runs the scenario operation. Restoration and cleanup follow the scenario runbook.
- The reader identity is separate from the operator in AWS. Probes are restricted to read-only provider operations; Azure commands are allowlisted by `az_runner`.
- Keep the evidence vault outside the monitored account’s adversary privileges. Preserve a custody head outside the same writable vault to make truncation detectable.
- Do not call synthetic outputs measured results. Do not present the draft experiment plan as frozen or the uncollected RQ0 hypotheses as findings.

## Primary references in this repository

- [Paper source](paper/crosswitness.tex)
- [Experiment plan](paper/EXPERIMENT_PLAN.md)
- [Common collection protocol](runbooks/PROTOCOL.md)
- [Collector operator guide](COLLECTOR.md)
- [Threat model](THREAT_MODEL.md)
- [Data and code availability notes](paper/FILLING_RESULTS.md)
