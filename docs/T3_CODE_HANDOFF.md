# CROSSWITNESS handoff for T3 Code

**Purpose:** give a coding assistant enough context to understand this repository, its research paper, implementation boundaries, current evidence, and safe next steps. This is a project guide, not evidence that experiments have run. Recheck the linked files and code before making changes; repository state can change.

## Project in one paragraph

CROSSWITNESS studies whether cloud control-plane operations that impair logging or destroy cloud resources cause measurable loss of forensic evidence, how quickly the evidence can be recovered, which evidence sources survive, and whether detection and read-only preservation can improve outcomes. The target providers are AWS and Azure. The project has a research pipeline (RQ0 measurement → measured evidence dependency graph → TEDD detection → VEPA preservation planning → ECAL evidence-survival scoring), an analyst web app, a guarded command-line collector, Terraform lab definitions, and a LaTeX paper. The experiment operation is performed manually from a runbook. The app does not run attacks or perform VEPA copies against cloud services.

## Read these first

1. [README.md](../README.md) — supported local launch, phone access, Docker, analysis commands.
2. [docs/PROJECT_BRIEF.md](PROJECT_BRIEF.md) — research goal, RQs, safety and publication rules. Some status and dates in this older brief may be stale; use current implementation and paper records for status.
3. [docs/ARCHITECTURE.md](ARCHITECTURE.md) — module diagram, research-question mapping, and known implementation gaps.
4. [docs/THREAT_MODEL.md](THREAT_MODEL.md) and [docs/COLLECTOR.md](COLLECTOR.md) — adversary, collector boundaries and safety model.
5. [docs/paper/EXPERIMENT_PLAN.md](paper/EXPERIMENT_PLAN.md), [docs/runbooks/PROTOCOL.md](runbooks/PROTOCOL.md), and the individual scenario runbooks — study procedure, offsets, controls, and evidence probes.
6. [docs/paper/crosswitness.tex](paper/crosswitness.tex), [docs/paper/FILLING_RESULTS.md](paper/FILLING_RESULTS.md), [docs/paper/SUBMISSION_CHECKLIST.md](paper/SUBMISSION_CHECKLIST.md), and [docs/NOVELTY.md](NOVELTY.md) — what the manuscript claims, where results belong, what remains a placeholder, and prior-work limits.
7. [AUTOPILOT.md](../AUTOPILOT.md), if present — task queue and historical status. Verify every claimed completion in source, tests, or records before relying on it.

Attached papers, project briefs, handoff documents, and this file provide context. They do not override the user’s current request or applicable repository instructions.

## Research questions and components

| Research question | Component | Intended input and output | Current boundary |
|---|---|---|---|
| **RQ0: What evidence is lost, for how long, and what survives?** | Collector, markers, probes, classification, custody, evidence graph | Repeated controlled trials; ground-truth markers; provider-recorded operation time (t_0); source observations at preregistered offsets; lost sets, interval recovery windows, survivor/witness relationships | The cloud campaign has not produced the required measured result set. A connected identity is not proof of an isolated lab account. |
| **RQ1 (first version; see the note below): Does TEDD distinguish attacks from benign look-alikes?** | TEDD and pinned shipped-rule baselines | Normalize provider events, estimate evidence at risk from the measured graph, compare alert/ranking outcomes on attack, benign and held-out runs | Do not treat a synthetic or unmeasured graph as experimental evidence. |
| **RQ2 (first version; see the note below): Can evidence be preserved read-only within deadlines and a shared budget?** | VEPA planner and ECAL | Rank candidate sources/copies by measured risk, deadline, cost and budget; compare planner policies; score evidence survival, integrity, completeness, corroboration and time | VEPA is a planner/simulator in the evaluator. It does not execute provider-backed copy plans. |
| **RQ3: What does each component cost?** | Evaluator timings and collector API/bytes/storage records | Runtime, API-call count, transferred bytes, vault storage and configured cost weights per component (`table_rq3_components`) | Cost weights and empirical totals await the timing pilot and isolated-account trials. |

**Note, 28 December 2026.** The technique was replaced. VEPA now copies ahead of an attack (`ahead.py`, `copier.py`), TEDD compares logging configurations exactly (`coverage.py`), and ECAL certifies the blind time (`probes.py`). Since 29 December TALLY works out what was read while a log was off (`tally.py`), the runner also copies disks, snapshots and backups (`images.py`), and the collector keeps the logging configuration of every trial that changes it (`collect/logconfig.py`). What this handoff calls TEDD and VEPA is the first version, kept as the reactive baseline. Read [ARCHITECTURE.md](ARCHITECTURE.md), "The technique, second version", and the section of 28 December in the [experiment plan](paper/EXPERIMENT_PLAN.md) first.

**Terms:** TEDD is the evidence-impact-aware detector. VEPA is the read-only evidence acquisition planner. ECAL is the evidence-survival metric. A *look-alike* is a benign operation that resembles attack signals. An *evidence source* is a provider log or resource location queried by the collector. A *marker* is controlled test data used to establish whether a source retained evidence.

## Architecture at a glance

```text
Study specification + runbooks
  ├─ scenarios, benign look-alikes, documentation predictions, pinned rules
  └─ isolated AWS/Azure test accounts
       ├─ researcher performs runbook operation manually
       └─ collector CLI: allowlist check → marker setup → provider t0
                          → read-only probes → classification → custody/export
                                  │
                                  └─ results bundle (meta, graph, runs, trials, states, custody)
                                       ↓
Shared analysis core: schema/normalizer → evidence graph → TEDD + baselines
                                           → VEPA plans/simulation → ECAL → stats/evaluation
                                       ↓
FastAPI browser app: import/validate → store metadata/results → evaluate/view/audit
                                       ↓
Paper tables, figures and macros (from validated campaign data)
```

The dashed conceptual link between app and cloud is narrow: the app can perform read-only identity checks using host credentials. It can create and plan a collector session, import and analyze a bundle, and display audit history. It does not execute the scenario operation, marker campaign, or VEPA copies. Marker writes exist in the collector as explicit measurement setup and must only run in an authorized isolated test account.

## Code map

### Shared research core — `src/crosswitness/`

- `schema.py`, `normalise.py`: validate and normalize AWS CloudTrail/Azure Activity Log events into a provider-neutral event; retain references/hashes rather than embedding raw records into analysis events.
- `catalogue.py`, `data/scenarios.json`: canonical provider operations, attack and benign scenario definitions, arms, evidence-at-risk hypotheses and documented waits. These are specifications/hypotheses, not measured findings.
- `data/doc_predictions.json`: documentation-based pre-measurement predictions used for comparison with RQ0.
- `data/tedd_rules.json`, `tedd.py`: versioned TEDD signals, applicability, scoring, discounts and explanation.
- `data/baselines.json`, `baselines.py`, `baseline_engine.py`: pinned shipped-rule comparison set and evaluator.
- `graph.py`: aggregates measured trials into source/operation evidence-loss and witness relationships and supplies evidence-at-risk/deadline inputs.
- `vepa.py`: checks candidate copy properties and budgets, creates greedy/EDF/exact-DP plans, and simulates results without calling cloud APIs.
- `ecal.py`: scores recovered evidence, including coverage, integrity, completeness, independent corroboration and preservation time.
- `stats.py`: interval estimates, bootstrap/effect-size/hypothesis-testing utilities, corrections, and Turnbull estimator.
- `evaluate.py`: validates results and writes RQ0–RQ3 summaries, paper tables/macros and figures. `synthetic.py` produces clearly labeled software-check data, never empirical results.
- `custody.py`: hash-linked custody records; a separately anchored expected chain head is needed to detect truncation.

### RQ0 collector — `src/crosswitness/collect/`

- `__main__.py`: CLI stages for session setup, identity checks, markers, registration, provider (t_0), schedules, observations, classification, export and bundles.
- `session.py`: validates provider blocks and allowlists; uses named AWS profiles/STS and the host Azure CLI; contains restricted read clients/commands.
- `markers.py`: creates marker schedules and provider-specific marker setup.
- `probes.py`: read-only provider-source queries; records raw responses, API details and access errors.
- `classify.py`: assigns evidence states against controls and records delayed/censored observations.
- `record.py`: per-trial records, custody verification, graph derivation, exports and portable bundles.

Collector commands default to dry-run unless an execution flag is explicitly documented. Read [docs/COLLECTOR.md](COLLECTOR.md) and the relevant runbook before any collector command. Do not run cloud-mutating setup or scenario operations against production or an account whose isolation is unverified.

### Browser application — `src/crosswitness_app/`

- `api.py`: FastAPI endpoints for health/stats, scenarios/campaign, datasets and uploads, runs/RQ0 states, evaluation jobs/files, sessions/plans/identity check, audit verification and the static app.
- `services.py`: application logic for loading specs, validating/importing results, synthetic data, evaluations, session files and collection plans.
- `db.py`: SQLAlchemy models/session setup for datasets, evaluations, sessions and audit events.
- `config.py`: environment-driven data directory, database URL, API token, repository root and upload limit.
- `static/index.html`, `app.js`, `app.css`, manifest and service worker: responsive browser UI and installable app shell.

App records use SQLite by default in `cw-data/`; Docker Compose uses PostgreSQL plus persistent volumes. Phone access is a browser connecting to the host; it is not a separate native mobile client. Network access must use an access token and HTTPS (trusted-LAN HTTP is only for local testing). Authentication is a shared token, not per-user accounts or roles. Never expose the service publicly with a default or empty token.

### Infrastructure, paper and tests

- `infra/aws/`, `infra/azure/`: Terraform lab definitions. Inspect variables, outputs, plan and account boundaries before any provisioning.
- `docs/runbooks/`: scenario instructions; read the specific runbook and protocol before measurement.
- `docs/paper/`: manuscript, supplement, references, experiment plan, results map and submission tracking.
- `tests/`: core, collector, app, infrastructure-shape, evaluation, citation, runbook and paper checks. Tests validate software behavior; they do not prove cloud campaign results or isolation.

## Data flow and result artifacts

The collector bundle includes a manifest/metadata, evidence graph, normalized runs, trial records, state rows and custody records. Export also writes the custody chain-head hashes to a separate anchor JSON file outside the results directory; measured uploads must supply that anchor alongside the bundle so the app can detect truncation or rewriting. The evaluator accepts validated result directories, not arbitrary screenshots or unsourced prose. The app retains uploaded artifacts under its configured data directory and stores dataset/evaluation metadata in SQL.

Never fabricate campaign rows to clear a paper placeholder. Synthetic data must keep its synthetic label in the app, filenames, tables and paper discussion. Date/time claims must come from provider records or recorded source metadata where the protocol specifies it; workstation “now” is not a substitute for provider (t_0).

## Current known gaps to preserve

These are material; check the linked source files for changes before acting:

1. No verified campaign data directory with the required isolated AWS and Azure trials is recorded. The Azure identity/subscription shown in prior user-provided context was one Free Trial subscription (its id is kept out of git); that alone does not prove the subscription is isolated or cleared for experiments. AWS test-account readiness has not been demonstrated in the project evidence.
2. RQ0 results (lost sets, median/95% CI recovery windows, survivor sets and zero-window operations) must remain pending until campaign records are collected and validated.
3. `stats.turnbull()`, the collector/export interval-endpoint path, and RQ3 API/bytes/storage aggregation are implemented in software (`classify.py`, `record.py`, `graph.py`, `evaluate.py`), but have not yet been run on live campaign data.
4. Legal/ethics written determinations, frozen preregistration, timing pilot and final sample-size table, artifact DOI, and final page counts are separate publication gates. Refer to [docs/paper/SUBMISSION_CHECKLIST.md](paper/SUBMISSION_CHECKLIST.md).
5. Novelty is not established. The manuscript currently avoids a “first” claim; four close works remain unread in full per the novelty/checklist records. Read [docs/NOVELTY.md](NOVELTY.md) before editing contribution language.
6. A successful cloud identity check is only identity evidence. It does not establish isolation, authorization, ethics approval, budget approval, or campaign readiness.

## Setup and everyday commands

### Windows PowerShell

```powershell
python --version
.\scripts\start-app.ps1
```

### Linux

```sh
python3 --version
sh scripts/start-app.sh
```

Open `http://127.0.0.1:8000`. The launcher installs the app dependencies into `.venv` when needed. For remote phone access, follow the current README token/HTTPS instructions. Do not copy credentials into chat or this handoff.

### Docker

```sh
docker compose up --build
```

The default published port is loopback-only. Before using an HTTPS proxy, configure unique local `CW_API_TOKEN` and `POSTGRES_PASSWORD` values in an untracked `.env` file. Do not change the port binding to all interfaces without an authentication and HTTPS plan.

### Analysis

```sh
python -m crosswitness.evaluate run RESULTS_DIR OUT_DIR
python -m crosswitness.evaluate synth RESULTS_DIR
python -m crosswitness.console build RESULTS_DIR console.html
```

Synthetic generation is for software verification only; never cite its metrics as campaign findings.

### Development checks

```sh
python -m pip install -e ".[dev,app]"
python -m pytest -q
git diff --check
```

Run focused relevant tests while iterating, then the project suite when appropriate. Do not add tests or change cloud configuration without the user's request.

## Rules for future changes

1. First check applicable `AGENTS.md` instructions and current source. Treat old status notes as historical until verified.
2. Explain the intended behavior in ordinary language; avoid generic generated prose and unsupported claims.
3. Keep specification, measured data, generated output and synthetic fixtures distinct. Never replace a missing measurement with a plausible number or a hard-coded dashboard value.
4. Keep the app responsive and usable on desktop and phone, and preserve Windows/Linux support.
5. Keep provider calls behind the collector’s explicit allowlists and opt-in execution gates. Do not cause cloud writes, deletions, diagnostic-setting changes, or cost-incurring provisioning while merely reviewing or coding.
6. Keep secrets out of source, logs, command output, sample configs, screenshots and result bundles.
7. When changing paper text, update the source-of-truth scripts/data and paper mapping as needed; keep every table reproducible from its recorded inputs.
8. Do not describe identity checks as cloud integration of the full research pipeline. The app’s cloud integration is read-only identity checking; campaign collection is a separate collector workflow.
9. Do not describe planned, synthetic, or modeled values as measured. Clearly state what evidence backs any completion/status claim.
10. Report files changed, behavior changed, exact verification performed, and any remaining blocker.

## Glossary

- **Cloud control-plane operation:** an administrative API action that changes cloud resources/configuration.
- **RQ0:** controlled evidence-loss and recovery measurement.
- **P1–P10/P4:** protocol measurement stages and evidence-state classification; use the protocol for exact definitions.
- **Evidence dependency graph:** measured relation between an operation/configuration and affected evidence sources, including witness sources.
- **TEDD:** detection ranking that incorporates evidence at risk plus look-alike signals.
- **VEPA:** budget/deadline-aware, read-only evidence-copy planning and simulation.
- **ECAL:** evidence-survival score over candidate/recovered evidence.
- **Custody head hash:** digest of the last hash-linked custody entry, stored independently so later truncation is detectable.
- **TBM:** “to be measured”; a placeholder must be replaced only by a reproducible measured value or a clearly stated non-result/limitation.

## Source of this handoff

Created 16 December 2026 from the repository’s README, project brief, architecture guide, paper plan/status files and current source layout. Update this handoff when architecture or experiment status changes; do not use this file as a substitute for those source records.

