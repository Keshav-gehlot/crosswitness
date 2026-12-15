"""Web application: API end to end on a temporary SQLite database (synthetic data only)."""
import io
import time
import zipfile
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")
from fastapi.testclient import TestClient  # noqa: E402

from crosswitness_app.api import create_app  # noqa: E402
from crosswitness_app.config import Settings  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def make(tmp_path, token=None):
    s = Settings(data_dir=tmp_path, database_url=f"sqlite:///{(tmp_path / 'app.db').as_posix()}",
                 api_token=token, repo_root=ROOT, max_upload_bytes=5 * 1024 * 1024)
    return TestClient(create_app(s))


def wait(c, eid):
    for _ in range(300):
        e = c.get(f"/api/evaluations/{eid}").json()
        if e["status"] in ("done", "failed"):
            return e
        time.sleep(0.2)
    raise AssertionError("evaluation did not finish")


def test_full_flow(tmp_path):
    c = make(tmp_path)
    assert c.get("/api/health").json()["status"] == "ok"
    assert "CROSSWITNESS" in c.get("/").text
    sc = c.get("/api/scenarios").json()
    assert {s["id"] for s in sc} >= {"S1", "S8", "V7", "B15"}
    assert any(a["arm"] == "D" for a in c.get("/api/scenarios/S7").json()["arms"])
    camp = c.get("/api/campaign").json()
    assert camp["cells"] == 76
    d = c.post("/api/datasets/synthetic", json={"name": "t", "seed": 3, "runs_per_scenario": 2}).json()
    assert d["provenance"] == "synthetic" and d["runs"] > 0
    detail = c.get(f"/api/datasets/{d['id']}").json()
    assert sum(r["runs"] for r in detail["by_scenario"]) == d["runs"]
    runs = c.get(f"/api/datasets/{d['id']}/runs?scenario=S1").json()
    assert runs["total"] > 0 and all(r["scenario"] == "S1" for r in runs["rows"])
    assert "event" in c.get(f"/api/datasets/{d['id']}/runs/0").json()
    e = wait(c, c.post(f"/api/datasets/{d['id']}/evaluations").json()["id"])
    assert e["status"] == "done", e
    assert "table_detection" in e["tables"] and "MANIFEST.md" in e["files"]
    assert c.get(f"/api/evaluations/{e['id']}/files/MANIFEST.md").status_code == 200
    assert c.get(f"/api/evaluations/{e['id']}/files/..%2Fapp.db").status_code == 404
    html = c.get(f"/api/datasets/{d['id']}/console").text
    assert 'id="cw-data"' in html and "SYNTHETIC" in html
    v = c.get("/api/audit/verify").json()
    assert v["ok"] and v["entries"] >= 3
    assert c.delete(f"/api/datasets/{d['id']}").status_code == 200
    assert c.get(f"/api/datasets/{d['id']}").status_code == 404
    assert not any(tmp_path.joinpath("evaluations").iterdir())


def test_sessions_are_dry_run(tmp_path):
    c = make(tmp_path)
    s = c.post("/api/sessions", json={"trial": "S2-A-001", "scenario": "S2", "arm": "A"}).json()
    assert c.post("/api/sessions", json={"trial": "S2-A-001", "scenario": "S2", "arm": "A"}).status_code == 409
    assert c.post("/api/sessions", json={"trial": "../evil", "scenario": "S2", "arm": "A"}).status_code == 422
    p = c.post(f"/api/sessions/{s['id']}/plan", json={"planned_t0": "2026-12-20T10:00:00Z"}).json()
    assert p["executes"] is False and p["marker_count"] > 100


def test_upload_and_validation(tmp_path):
    c = make(tmp_path)
    from crosswitness.evaluate import write_synthetic
    src = tmp_path / "src"
    write_synthetic(src, seed=1, runs_per_scenario=1)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in ("meta.json", "graph.json", "runs.jsonl"):
            z.write(src / n, f"results/{n}")
    r = c.post("/api/datasets/upload", files={"file": ("r.zip", buf.getvalue())}, data={"name": "up"})
    assert r.status_code == 201, r.text
    bad = io.BytesIO()
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("meta.json", "{}")
    r = c.post("/api/datasets/upload", files={"file": ("b.zip", bad.getvalue())})
    assert r.status_code == 422 and "lacks" in r.json()["detail"]
    assert c.post("/api/datasets/upload", files={"file": ("x.zip", b"not a zip")}).status_code == 422


def test_token_guards_writes_only(tmp_path):
    c = make(tmp_path, token="s3cret")
    assert c.get("/api/datasets").status_code == 200
    assert c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}).status_code == 401
    r = c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}, headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 201


def test_audit_chain_detects_tampering(tmp_path):
    c = make(tmp_path)
    c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1})
    c.post("/api/sessions", json={"trial": "S1-A-001", "scenario": "S1", "arm": "A"})
    from sqlalchemy import update
    from crosswitness_app.db import AuditEvent
    with c.app.state.engine.begin() as conn:
        conn.execute(update(AuditEvent).where(AuditEvent.id == 1).values(actor="someone-else"))
    v = c.get("/api/audit/verify").json()
    assert v == {"ok": False, "entries": 0, "broken_at": 1}
