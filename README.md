# CROSSWITNESS

Evidence-aware detection and preservation against control-plane anti-forensics in AWS and Azure.
Research prototype; see `AUTOPILOT.md` for the work queue and current readiness.

Pipeline: RQ0 measurement study → measured evidence dependency graph → TEDD (evidence-impact-aware
detection) → VEPA (read-only, budgeted evidence acquisition) → ECAL (evidence-survival metric).

## Status
- `src/crosswitness/schema.py` — normalised `CloudEvent` shared by CloudTrail and Azure Activity Log.
- `src/crosswitness/data/scenarios.json` — RQ0 catalogue: core attack scenarios S1–S8, evasive
  variants V1–V8 (CloudTrail Lake, the trail's KMS key, the trail's log bucket, a Lake integration channel's
  resource policy, a CloudWatch Logs account-level retention policy, a locked Recycle Bin rule) and benign look-alikes B1–B12 and B16, plus the CloudTrail event type (management = logged by default, data = not) of every AWS
  operation. The "evidence at risk" entries are hypotheses until measured; no measured results exist yet.
- `src/crosswitness/normalise.py` — raw CloudTrail and Azure Activity Log records → `CloudEvent`.
- `src/crosswitness/custody.py` — append-only custody log, SHA-256 hash chain, `verify()` (anchor the head hash to catch truncation).
- `src/crosswitness/graph.py` — evidence dependency graph: loss arcs (o, κ, e, w, p̂, I) and witness arcs, built from RQ0 trials.
- `src/crosswitness/tedd.py` + `data/tedd_rules.json` — TEDD v1: score = Σ value(e)·p̂·ρ(o), look-alike signals discount risk but never clear it.
- `src/crosswitness/vepa.py` — VEPA v1: read-only, budgeted copy planner (greedy, EDF, exact for the optimality gap); simulation only.
- `src/crosswitness/ecal.py` — ECAL profile: coverage, integrity, completeness, corroboration, time to preservation.
- `src/crosswitness/baseline_engine.py` — runs the 16 pinned rules (Elastic, Sigma, Sentinel, GuardDuty) plus ANY / ANY-SUCCESS.
- `src/crosswitness/stats.py` — Wilson and bootstrap 95% intervals, Newcombe risk difference, Cliff's delta, permutation test, Holm.
- `src/crosswitness/evaluate.py` — regenerates every table and figure from a results directory (see below).
- `src/crosswitness/collect/` — **RQ0 data collection** for the isolated test accounts: marker workload, read-only probes (Event history, trail S3 files and versions, CloudWatch Logs, Activity Log, Log Analytics), custody-logged raw responses, P4 classification with control runs, and export to a results directory. How to run a trial: `docs/COLLECTOR.md`.
- `src/crosswitness/synthetic.py` — SYNTHETIC inputs for testing only; never cite a number made from them.
- `infra/aws`, `infra/azure` — Terraform baselines for isolated test accounts; CI runs `terraform validate` only, and a precondition refuses any account not listed.

## Web application (backend, database, frontend)
```
pip install -e ".[app]"          # FastAPI, SQLAlchemy, Uvicorn
python -m crosswitness_app       # http://127.0.0.1:8000  (API docs at /docs)
python scripts/app_smoke.py      # exercises the running app end to end
docker compose up --build        # the same app with PostgreSQL
```
- **Backend:** FastAPI (`src/crosswitness_app/api.py`) on top of the tested `crosswitness` package, so it
  gives the same numbers as the command-line tools.
- **Database:** SQLAlchemy 2; SQLite at `cw-data/crosswitness.db` by default, PostgreSQL through
  `DATABASE_URL`. It stores datasets, runs, evaluations, collector sessions and a hash-chained audit
  log of every change (`/api/audit/verify`).
- **Frontend:** a single-page web UI with no build step (`src/crosswitness_app/static`). Its views are
  the overview, datasets (generate synthetic data or upload a results zip), evaluations (RQ1–RQ3
  tables and figures), the scenario catalogue with documentation predictions, the campaign plan,
  collector planning and the audit log. It also opens the analyst console for any dataset.
- **Safety:** the app never calls a cloud API. Collector sessions are **dry runs**: marker writes and
  probes stay in the terminal with `--execute`. Set `CW_API_TOKEN` before listening beyond
  localhost; with a token set, every write needs `Authorization: Bearer <token>`.
- **Settings:** `CW_DATA_DIR` (default `./cw-data`), `DATABASE_URL`, `CW_API_TOKEN`, `CW_REPO_ROOT`
  (runbooks for the campaign plan), `CW_MAX_UPLOAD_MB` (default 200).

## Analyst console
```
python -m crosswitness.console build RESULTS_DIR console.html [--custody LOG.jsonl]
```
One self-contained HTML page (works offline, light and dark): events ranked by TEDD with the score's
working shown, each event's at-risk sources against their recovery windows, which shipped rules
alerted and when, what VEPA preserved under a budget slider that updates every view, the evaluation
charts with table views, and the custody log's verification. Synthetic data is stamped on every view.
Checked with axe-core (WCAG 2.1 AA, no violations) and at 1440, 768 and 390 px widths.

## Regenerate the paper's tables and figures
```
python -m crosswitness.evaluate run RESULTS_DIR OUT_DIR     # from measured (or synthetic) results
python -m crosswitness.evaluate synth RESULTS_DIR            # write a SYNTHETIC results directory to try it
```
The results-directory format and the output → function map are in `src/crosswitness/evaluate.py`
(`OUTPUTS`, also written to `OUT_DIR/MANIFEST.md`). Synthetic inputs stamp "SYNTHETIC – not a measured
result" on every table and figure.

## Develop
```
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

All experiments are for isolated, authorised test accounts only. VEPA must never modify production.
