# CROSSWITNESS

Evidence-aware detection and preservation against control-plane anti-forensics in AWS and Azure.
Research prototype; see `AUTOPILOT.md` for the work queue and current readiness.

Pipeline: RQ0 measurement study → measured evidence dependency graph → TEDD (evidence-impact-aware
detection) → VEPA (read-only, budgeted evidence acquisition) → ECAL (evidence-survival metric).

## Status
- `src/crosswitness/schema.py` — normalised `CloudEvent` shared by CloudTrail and Azure Activity Log.
- `src/crosswitness/data/scenarios.json` — RQ0 catalogue: core attack scenarios S1–S8, evasive
  variants V1–V6 (CloudTrail Lake, the trail's KMS key, the trail's log bucket, a Lake integration channel's
  resource policy) and benign look-alikes B1–B11, plus the CloudTrail event type (management = logged by default, data = not) of every AWS
  operation. The "evidence at risk" entries are hypotheses until measured; no measured results exist yet.
- `src/crosswitness/normalise.py` — raw CloudTrail and Azure Activity Log records → `CloudEvent`.

## Develop
```
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

All experiments are for isolated, authorised test accounts only. VEPA must never modify production.
