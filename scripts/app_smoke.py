"""Exercise a running CROSSWITNESS app end to end and print a log of every call.

    python scripts/app_smoke.py [http://127.0.0.1:8000] [--token TOKEN]

Uses only the standard library. Synthetic data only; nothing touches a cloud account.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
from datetime import datetime


def main(argv: list[str]) -> int:
    base = next((a for a in argv if a.startswith("http")), "http://127.0.0.1:8000").rstrip("/")
    token = argv[argv.index("--token") + 1] if "--token" in argv else None

    def call(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", "Bearer " + token)
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
            ms = (time.perf_counter() - t0) * 1000
            print(f"{datetime.now():%H:%M:%S} {method:6} {path:45} {r.status} {len(raw):>8} B {ms:7.0f} ms", flush=True)
            return json.loads(raw) if r.headers.get("content-type", "").startswith("application/json") else raw

    h = call("GET", "/api/health"); print("  health:", h)
    sc = call("GET", "/api/scenarios"); print(f"  scenarios: {len(sc)}")
    c = call("GET", "/api/campaign"); print(f"  campaign: {c['cells']} cells, {c['runs']} runs, {c['trial_days']} trial-days")
    d = call("POST", "/api/datasets/synthetic", {"name": "smoke test", "seed": 3, "runs_per_scenario": 12})
    print(f"  dataset #{d['id']}: {d['runs']} runs, {d['provenance']}, sha256 {d['sha256'][:16]}…")
    e = call("POST", f"/api/datasets/{d['id']}/evaluations")
    for _ in range(600):
        e = call("GET", f"/api/evaluations/{e['id']}") if e["status"] in ("queued", "running") else e
        if e["status"] in ("done", "failed"):
            break
        time.sleep(1)
    print(f"  evaluation #{e['id']}: {e['status']} in {e['seconds']} s {e.get('error', '')}")
    if e["status"] != "done":
        return 1
    for row in e["tables"]["table_detection"][:3]:
        print(f"    {row['detector']:8} attack rate {float(row['attack_rate']):.3f}  benign rate {float(row['benign_rate']):.3f}")
    html = call("GET", f"/api/datasets/{d['id']}/console"); print(f"  console: {len(html)} bytes")
    trial = f"SMOKE-{datetime.now():%Y%m%d%H%M%S}"
    s = call("POST", "/api/sessions", {"trial": trial, "scenario": "S2", "arm": "A"})
    health = call("GET", "/api/health")
    p = call("POST", f"/api/sessions/{s['id']}/plan", {"planned_t0": health["time"]})
    print(f"  session {trial}: {p['marker_count']} marker times, executes={p['executes']}")
    v = call("GET", "/api/audit/verify"); print("  audit chain:", v)
    print("SMOKE TEST PASSED" if v["ok"] else "SMOKE TEST: AUDIT CHAIN BROKEN")
    return 0 if v["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
