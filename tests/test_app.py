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
    return TestClient(create_app(s), base_url="http://127.0.0.1")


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
    assert {s["id"] for s in sc} >= {"S1", "S8", "V11", "B19"}
    assert c.get("/api/scenarios/S1").json()["predictions_frozen_on"]
    assert all(x.get("read_on") for x in c.get("/api/scenarios/S1").json()["arms"][0]["sources"])
    assert any(a["arm"] == "D" for a in c.get("/api/scenarios/S7").json()["arms"])
    camp = c.get("/api/campaign").json()
    assert camp["cells"] == 82
    assert camp["sources"] and "31 May 2026" not in camp["rules"]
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
    default_plan = c.post(f"/api/sessions/{s['id']}/plan", json={}).json()
    assert default_plan["executes"] is False and default_plan["first_marker"]


def test_cloud_connection_checks_allowlisted_aws_and_azure_only(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    import crosswitness_app.api as api_module

    class FakeSts:
        meta = SimpleNamespace(method_to_api_mapping={"get_caller_identity": "GetCallerIdentity"})
        def get_caller_identity(self):
            return {"Account": "123456789012"}

    monkeypatch.setattr(api_module, "_botocore_client", lambda profile, service, region: FakeSts())
    monkeypatch.setattr(api_module, "_az", lambda args: json.dumps({"id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}))
    c = make(tmp_path)
    overrides = {
        "aws": {"account_ids": ["123456789012"], "region": "us-east-1", "reader_profile": "reader",
                "operator_profile": "operator", "marker_bucket": "cw-markers-test", "data_markers": False},
        "azure": {"subscription_ids": ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
                  "marker_resource_id": "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/cw/providers/Microsoft.Resources/deployments/cw-marker",
                  "marker_kind": "deployment"},
        "sources": [
            {"name": "aws.event_history", "probe": "aws_event_history", "independence_group": "aws-control-plane"},
            {"name": "azure.activity", "probe": "azure_activity_log", "independence_group": "azure-control-plane",
             "params": {"resource_group": "cw"}},
        ],
    }
    session = c.post("/api/sessions", json={"trial": "CLOUD-001", "scenario": "S2", "arm": "A", "overrides": overrides})
    assert session.status_code == 201, session.text
    result = c.post(f"/api/sessions/{session.json()['id']}/connect")
    assert result.status_code == 200, result.text
    assert result.json()["providers"]["aws"]["identities"] == {"reader_profile": "123456789012", "operator_profile": "123456789012"}
    assert result.json()["providers"]["azure"]["subscription"] == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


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


def test_rq0_protocol_states_are_read_from_dataset_bundle(tmp_path):
    c = make(tmp_path)
    d = c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}).json()
    folder = next((tmp_path / "datasets").iterdir())
    (folder / "states.jsonl").write_text(
        '{"scenario":"S1","state":"surviving","delayed":true,"observed_on":"2026-12-14T12:00:00+00:00"}\n'
        '{"scenario":"S1","state":"not collected","delayed":false,"observed_on":"2026-12-14T12:00:00+00:00"}\n'
        '{"scenario":"S2","state":"deleted","delayed":false,"observed_on":"2026-12-15T12:00:00+00:00"}\n', encoding="utf-8")
    from sqlalchemy import update
    from crosswitness_app.db import Dataset
    from crosswitness_app.services import _digest
    with c.app.state.engine.begin() as conn:                 # as if the states had been in the imported bundle
        conn.execute(update(Dataset).values(sha256=_digest(folder)))
    result = c.get(f"/api/datasets/{d['id']}/rq0/states?scenario=S1").json()
    assert result["available"] and result["total"] == 2
    assert result["counts"] == {"not collected": 1, "surviving": 1}
    assert result["delayed"] == 1 and result["observed_on"].startswith("2026-12-14")


def test_token_guards_data_and_writes(tmp_path):
    c = make(tmp_path, token="s3cret")
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/datasets").status_code == 401
    assert c.get("/api/scenarios").status_code == 401
    assert c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}).status_code == 401
    auth = {"Authorization": "Bearer s3cret"}
    assert c.get("/api/datasets", headers=auth).status_code == 200
    assert c.get("/api/scenarios", headers=auth).status_code == 200
    r = c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}, headers=auth)
    assert r.status_code == 201
    did = r.json()["id"]
    assert c.get(f"/api/datasets/{did}/console").status_code == 401
    assert c.get(f"/api/datasets/{did}/console", headers=auth).status_code == 200


def test_pwa_shell_is_served(tmp_path):
    c = make(tmp_path)
    home = c.get("/")
    assert home.status_code == 200 and 'rel="manifest"' in home.text
    manifest = c.get("/static/manifest.webmanifest")
    assert manifest.status_code == 200 and manifest.json()["display"] == "standalone"
    worker = c.get("/service-worker.js")
    assert worker.status_code == 200 and "/api/" in worker.text


def test_network_bind_requires_token(tmp_path, monkeypatch):
    monkeypatch.delenv("CW_API_TOKEN", raising=False)
    monkeypatch.setenv("CW_DATA_DIR", str(tmp_path))
    from crosswitness_app.__main__ import main
    with pytest.raises(SystemExit):
        main(["--host", "0.0.0.0"])


def test_compose_unauthenticated_mode_stays_local():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert 'CW_LOCALHOST_PUBLISHED_CONTAINER: "1"' in compose
    assert 'ports: ["127.0.0.1:8000:8000"]' in compose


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


def test_session_form_faults(tmp_path):
    c = make(tmp_path)
    new = lambda trial, **o: c.post("/api/sessions", json={"trial": trial, "scenario": "S2", "arm": "B", "overrides": o})
    assert new("S2-B-1", signals=["selector_superset"]).json()["body"]["signals"] == ["selector_superset"]     # was dropped
    assert new("S2-B-2", nonsense=1).status_code == 422
    raw = tmp_path / "sessions" / "S2-B-3" / "vault" / "raw.json"
    raw.parent.mkdir(parents=True)
    raw.write_text("{}")
    assert new("S2-B-3", offsets=["bad"]).status_code == 409 and raw.exists()                                  # was deleted
    assert new("S2-B-4", offsets=["bad"]).status_code == 422 and new("S2-B-4").status_code == 201


def test_a_wrong_token_with_an_accent_is_refused_not_an_error(tmp_path):
    c = TestClient(make(tmp_path, token="secret").app, base_url="http://127.0.0.1", raise_server_exceptions=False)
    assert c.get("/api/stats", headers={"Authorization": "Bearer sécret".encode("latin-1")}).status_code == 401
    assert c.get("/api/stats", headers={"Authorization": "Bearer secret"}).status_code == 200


def test_interrupted_and_running_evaluations(tmp_path):
    from sqlalchemy.orm import Session

    from crosswitness_app.db import Evaluation
    c = make(tmp_path)
    d = c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}).json()["id"]
    with Session(c.app.state.engine) as s:
        s.add(Evaluation(dataset_id=d, status="running"))
        s.commit()
    assert c.delete(f"/api/datasets/{d}").status_code == 409          # the worker still needs it
    c = make(tmp_path)                                                # a restart ends every evaluation it cut off
    e = c.get("/api/evaluations").json()[0]
    assert e["status"] == "failed" and "restarted" in e["error"]
    assert c.delete(f"/api/datasets/{d}").status_code == 200


def test_audit_entries_are_chained_one_at_a_time(tmp_path, monkeypatch):
    """Two requests that both read the last entry before either commits would fork the chain."""
    import threading

    from crosswitness_app import db
    c, real = make(tmp_path), db.audit

    def held(*a, **k):
        assert db._AUDIT_LOCK.locked()
        return real(*a, **k)
    monkeypatch.setattr(db, "audit", held)
    ts = [threading.Thread(target=lambda i=i: c.post("/api/sessions", json={"trial": f"S2-A-{i}", "scenario": "S2", "arm": "A"}))
          for i in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    v = c.get("/api/audit/verify").json()
    assert v["ok"] and v["entries"] == 6


def test_results_changed_after_import_are_refused(tmp_path):
    c = make(tmp_path)
    d = c.post("/api/datasets/synthetic", json={"runs_per_scenario": 2}).json()["id"]
    runs = next((tmp_path / "datasets").iterdir()) / "runs.jsonl"
    runs.write_text(runs.read_text(encoding="utf-8").replace('"lost": true', '"lost": false'), encoding="utf-8")
    e = wait(c, c.post(f"/api/datasets/{d}/evaluations").json()["id"])
    assert e["status"] == "failed" and "SHA-256 differs" in e["error"] and not e["tables"]
    assert c.get(f"/api/datasets/{d}/console").status_code == 422
    assert c.get(f"/api/datasets/{d}/rq0/states").status_code == 422


def test_other_sites_cannot_drive_the_app(tmp_path):
    c = make(tmp_path)
    d = c.post("/api/datasets/synthetic", json={"runs_per_scenario": 1}).json()["id"]
    start = f"/api/datasets/{d}/evaluations"
    assert c.post(start, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert c.post(start, headers={"Sec-Fetch-Site": "same-site"}).status_code == 403       # another port on localhost
    assert c.post(start, headers={"Origin": "https://evil.example"}).status_code == 403
    assert c.get("/api/datasets", headers={"Host": "evil.example"}).status_code == 403     # DNS rebinding
    assert c.get("/api/evaluations").json() == []
    assert c.post(start, headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1"}).status_code == 202
    t = make(tmp_path / "with-token", token="secret")                                      # served under a real name
    assert t.get("/api/stats", headers={"Host": "cw.example", "Authorization": "Bearer secret"}).status_code == 200


def test_pages_carry_a_policy_that_lists_their_own_scripts(tmp_path):
    import re
    from base64 import b64encode
    from hashlib import sha256
    r = make(tmp_path).get("/")
    csp = r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "'unsafe-inline'" not in csp.split("style-src")[0]
    for x in re.findall(r"<script>(.*?)</script>", r.text, re.S):
        assert b64encode(sha256(x.encode()).digest()).decode() in csp
    static = ROOT / "src" / "crosswitness_app" / "static"
    assert not re.search(r"""\son[a-z]+=["']""", (static / "index.html").read_text(encoding="utf-8") + (static / "app.js").read_text(encoding="utf-8"))
