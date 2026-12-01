# CROSSWITNESS

Evidence-aware detection and preservation against control-plane anti-forensics in AWS and Azure.
Research prototype; see `AUTOPILOT.md` for the work queue and current readiness.

Pipeline: RQ0 measurement study → measured evidence dependency graph → TEDD (evidence-impact-aware
detection) → VEPA (read-only, budgeted evidence acquisition) → ECAL (evidence-survival metric).

## Status
- `src/crosswitness/schema.py` — normalised `CloudEvent` shared by CloudTrail and Azure Activity Log.
- `src/crosswitness/data/scenarios.json` — RQ0 catalogue: attack scenarios S1–S8 and benign
  look-alikes B1–B5. The "evidence at risk" entries are hypotheses until measured; no measured
  results exist yet.

## Develop
```
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

All experiments are for isolated, authorised test accounts only. VEPA must never modify production.
