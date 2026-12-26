"""HTTP API and the static frontend."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import shutil
import threading
from base64 import b64encode
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from . import __version__, services
from .config import Settings, load_settings
from .db import (AuditEvent, Base, Dataset, Evaluation, Run, TrialSession, commit_with_audit, make_engine,
                 make_sessionmaker, utcnow, verify_audit)
from crosswitness import console
from crosswitness.collect.__main__ import _botocore_client, _az
from crosswitness.collect.session import ReadOnlyClient, check_aws_account, check_azure_subscription, load_session

log = logging.getLogger("crosswitness_app")
STATIC = Path(__file__).parent / "static"
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
TRIAL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


class SyntheticIn(BaseModel):
    name: str = Field("synthetic", max_length=200)
    seed: int = Field(3, ge=0, le=10**9)
    runs_per_scenario: int = Field(12, ge=1, le=60)


class SessionIn(BaseModel):
    trial: str = Field(..., max_length=100)
    scenario: str = Field(..., max_length=20)
    arm: str = Field(..., pattern=r"^[A-Z]$")
    overrides: dict = Field(default_factory=dict)


class PlanIn(BaseModel):
    planned_t0: str | None = None


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    for sub in ("datasets", "evaluations", "sessions"):
        (settings.data_dir / sub).mkdir(parents=True, exist_ok=True)
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    SessionLocal = make_sessionmaker(engine)
    jobs_lock = threading.Lock()
    with SessionLocal() as s:        # evaluations run in this process: any still open were cut off by a restart
        for e in s.scalars(select(Evaluation).where(Evaluation.status.in_(("queued", "running")))):
            e.status, e.error, e.finished_at = "failed", "interrupted: the server restarted; start it again", utcnow()
        s.commit()

    app = FastAPI(title="CROSSWITNESS", version=__version__,
                  description="Measure, detect and preserve control-plane evidence (synthetic or measured results).")
    app.state.settings = settings
    csp = _csp((STATIC / "index.html").read_text(encoding="utf-8"), console.template())
    app.state.engine = engine

    def db():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    def actor(authorization: Annotated[str | None, Header()] = None) -> str:
        """Identify the caller for audit records; data access is protected below."""
        if settings.api_token is None:
            return "local-user"
        if not _token_ok(authorization, settings.api_token):
            raise HTTPException(401, "missing or wrong API token")
        return "token-user"

    @app.middleware("http")
    async def protect_data_api(request: Request, call_next):
        # Health stays public for container and reverse-proxy checks. All study
        # data and operations require the configured token.
        if (refused := _refuse_origin(request, settings.api_token is None)) is not None:
            return JSONResponse({"detail": refused}, status_code=403)
        if (settings.api_token is not None and request.url.path.startswith("/api/")
                and request.url.path != "/api/health"):
            if not _token_ok(request.headers.get("authorization"), settings.api_token):
                return JSONResponse({"detail": "missing or wrong API token"}, status_code=401)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path == "/":
            response.headers["Content-Security-Policy"] = csp
        return response

    @app.exception_handler(services.AppError)
    async def app_error(_: Request, e: services.AppError):
        return JSONResponse({"detail": str(e)}, status_code=422)

    # ------------------------------------------------------------ system
    @app.get("/api/health")
    def health(s=Depends(db)):
        s.execute(select(1))
        return {"status": "ok", "version": __version__, "database": engine.dialect.name,
                "auth": settings.api_token is not None, "repo_root": bool(settings.repo_root),
                "time": utcnow().isoformat()}

    @app.get("/api/stats")
    def stats(s=Depends(db)):
        n = lambda m: s.scalar(select(func.count()).select_from(m))
        last = s.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(8)).all()
        return {"datasets": n(Dataset), "runs": n(Run), "evaluations": n(Evaluation),
                "sessions": n(TrialSession), "audit_events": n(AuditEvent),
                "scenarios": len(services.scenarios()),
                "recent": [_audit_row(e) for e in last]}

    # ------------------------------------------------------------ catalogue
    @app.get("/api/scenarios")
    def list_scenarios():
        return [{k: v for k, v in x.items() if k != "arms"} | {"arm_count": len(x["arms"])}
                for x in services.scenarios()]

    @app.get("/api/scenarios/{sid}")
    def get_scenario(sid: str):
        for x in services.scenarios():
            if x["id"] == sid:
                return x
        raise HTTPException(404, f"no scenario {sid}")

    @app.get("/api/campaign")
    def campaign():
        return services.campaign(settings.repo_root)

    # ------------------------------------------------------------ datasets
    def _import(s, name: str, results: Path, who: str, how: str, anchor=None) -> Dataset:
        meta, rows = services.summarise_runs(results, anchor=anchor)
        ds = Dataset(name=name, provenance=meta.get("provenance", "measured"), note=meta.get("note", ""),
                     path=str(results), sha256=services._digest(results), meta=meta, run_count=len(rows))
        s.add(ds); s.flush()
        s.add_all(Run(dataset_id=ds.id, **r) for r in rows)
        commit_with_audit(s, who, f"dataset.{how}", f"dataset:{ds.id}",
                          {"name": name, "runs": len(rows), "sha256": ds.sha256, "provenance": ds.provenance})
        return ds

    @app.get("/api/datasets")
    def list_datasets(s=Depends(db)):
        return [_ds_row(d) for d in s.scalars(select(Dataset).order_by(Dataset.created_at.desc(), Dataset.id.desc()))]

    @app.post("/api/datasets/synthetic", status_code=201)
    def create_synthetic(body: SyntheticIn, s=Depends(db), who=Depends(actor)):
        target = settings.data_dir / "datasets" / f"synthetic-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%f}"
        services.make_synthetic(target, body.seed, body.runs_per_scenario)
        return _ds_row(_import(s, body.name, target, who, "synthetic"))

    @app.post("/api/datasets/upload", status_code=201)
    def upload(file: UploadFile = File(...), anchor: UploadFile | None = File(None),
                     name: str = Form("uploaded results"), s=Depends(db), who=Depends(actor)):
        # not async: unpacking and checking a campaign takes seconds and would hold up every other request
        blob = file.file.read(settings.max_upload_bytes + 1)
        anchor_blob = anchor.file.read(1_000_001) if anchor is not None else None
        if anchor_blob == b"":
            anchor_blob = None
        if anchor_blob is not None and len(anchor_blob) > 1_000_000:
            raise services.AppError("custody anchor file too large")
        target = settings.data_dir / "datasets" / f"upload-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%f}"
        try:
            services.extract_upload(blob, target, settings.max_upload_bytes)
            return _ds_row(_import(s, name[:200], target, who, "upload", anchor=anchor_blob))
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise

    @app.get("/api/datasets/{did}")
    def get_dataset(did: int, s=Depends(db)):
        d = _get(s, Dataset, did)
        by = s.execute(select(Run.scenario, Run.label, func.count(), func.sum(Run.markers),
                              func.sum(Run.markers_lost)).where(Run.dataset_id == did)
                       .group_by(Run.scenario, Run.label).order_by(Run.scenario)).all()
        rows = [{"scenario": a, "label": b, "runs": c, "markers": m or 0, "markers_lost": l or 0} for a, b, c, m, l in by]
        return _ds_row(d) | {"meta": d.meta, "by_scenario": sorted(rows, key=lambda r: _natural(r["scenario"]))}

    @app.get("/api/datasets/{did}/runs")
    def get_runs(did: int, scenario: str | None = None, label: str | None = None, limit: int = 200,
                 offset: int = 0, s=Depends(db)):
        _get(s, Dataset, did)
        q = select(Run).where(Run.dataset_id == did)
        if scenario:
            q = q.where(Run.scenario == scenario)
        if label:
            q = q.where(Run.label == label)
        total = s.scalar(select(func.count()).select_from(q.subquery()))
        rows = s.scalars(q.order_by(Run.seq).limit(min(max(limit, 1), 5000)).offset(max(offset, 0))).all()
        return {"total": total, "rows": [{k: getattr(r, k) for k in (
            "seq", "scenario", "label", "config", "operation", "timestamp", "trial_id", "markers", "markers_lost")}
            for r in rows]}

    @app.get("/api/datasets/{did}/runs/{seq}")
    def get_run(did: int, seq: int, s=Depends(db)):
        r = s.scalars(select(Run).where(Run.dataset_id == did, Run.seq == seq)).first()
        if not r:
            raise HTTPException(404, "no such run")
        return r.data

    @app.get("/api/datasets/{did}/rq0/states")
    def get_rq0_states(did: int, scenario: str | None = None, limit: int = 200, offset: int = 0, s=Depends(db)):
        d = _get(s, Dataset, did)
        services.check_unchanged(Path(d.path), d.sha256)
        return services.rq0_states(Path(d.path), scenario=scenario,
                                   limit=min(max(limit, 1), 500), offset=max(offset, 0))

    @app.delete("/api/datasets/{did}")
    def delete_dataset(did: int, s=Depends(db), who=Depends(actor)):
        d = _get(s, Dataset, did)
        root = settings.data_dir.resolve()
        paths = [Path(d.path)] + [Path(e.out_dir) for e in d.evaluations if e.out_dir]
        if any(e.status in ("queued", "running") for e in d.evaluations):
            raise HTTPException(409, "an evaluation of this dataset is still running; wait for it to finish")
        name, digest = d.name, d.sha256
        s.delete(d)
        commit_with_audit(s, who, "dataset.delete", f"dataset:{did}", {"name": name, "sha256": digest})
        for p in paths:  # only ever remove the app's own folders
            if p.resolve().is_relative_to(root):
                shutil.rmtree(p, ignore_errors=True)
        return {"deleted": did}

    @app.get("/api/datasets/{did}/console", response_class=HTMLResponse)
    def dataset_console(did: int, s=Depends(db)):
        d = _get(s, Dataset, did)
        services.check_unchanged(Path(d.path), d.sha256)
        return HTMLResponse(services.build_console(Path(d.path)))

    # ------------------------------------------------------------ evaluations
    def _work(eid: int):
        with jobs_lock:  # evaluations are CPU-bound: one at a time
            s = SessionLocal()
            try:
                e = s.get(Evaluation, eid)
                e.status = "running"; s.commit()
                out = settings.data_dir / "evaluations" / str(eid)
                try:
                    services.check_unchanged(Path(e.dataset.path), e.dataset.sha256)
                    files, tables, secs = services.run_evaluation(Path(e.dataset.path), out)
                    e.status, e.files, e.tables, e.seconds, e.out_dir = "done", files, tables, secs, str(out)
                except Exception as ex:  # recorded for the user; the server keeps running
                    log.exception("evaluation %s failed", eid)
                    e.status, e.error = "failed", f"{type(ex).__name__}: {ex}"
                e.finished_at = utcnow()
                commit_with_audit(s, "worker", f"evaluation.{e.status}", f"evaluation:{eid}",
                                  {"seconds": e.seconds, "files": len(e.files or []), "error": e.error})
            finally:
                s.close()

    @app.post("/api/datasets/{did}/evaluations", status_code=202)
    def start_evaluation(did: int, s=Depends(db), who=Depends(actor)):
        _get(s, Dataset, did)
        e = Evaluation(dataset_id=did, status="queued")
        s.add(e); s.flush()
        commit_with_audit(s, who, "evaluation.start", f"evaluation:{e.id}", {"dataset": did})
        threading.Thread(target=_work, args=(e.id,), daemon=True).start()
        return _ev_row(e)

    @app.get("/api/evaluations")
    def list_evaluations(dataset_id: int | None = None, s=Depends(db)):
        q = select(Evaluation).order_by(Evaluation.created_at.desc(), Evaluation.id.desc())
        if dataset_id:
            q = q.where(Evaluation.dataset_id == dataset_id)
        return [_ev_row(e) for e in s.scalars(q)]

    @app.get("/api/evaluations/{eid}")
    def get_evaluation(eid: int, s=Depends(db)):
        e = _get(s, Evaluation, eid)
        return _ev_row(e) | {"tables": e.tables, "files": e.files}

    @app.get("/api/evaluations/{eid}/files/{name}")
    def evaluation_file(eid: int, name: str, s=Depends(db)):
        e = _get(s, Evaluation, eid)
        if name not in (e.files or []) or "/" in name or "\\" in name:
            raise HTTPException(404, "no such file")
        return FileResponse(Path(e.out_dir) / name, filename=name)

    # ------------------------------------------------------------ collector sessions (dry run)
    @app.get("/api/sessions")
    def list_sessions(s=Depends(db)):
        return [_sess_row(x) for x in s.scalars(select(TrialSession).order_by(TrialSession.created_at.desc(), TrialSession.id.desc()))]

    @app.post("/api/sessions", status_code=201)
    def create_session(body: SessionIn, s=Depends(db), who=Depends(actor)):
        if not TRIAL_ID.match(body.trial):
            raise HTTPException(422, "trial id: letters, digits, '.', '_' or '-' only")
        if s.scalars(select(TrialSession).where(TrialSession.trial == body.trial)).first():
            raise HTTPException(409, f"trial {body.trial} exists")
        data = services.new_session_body(body.trial, body.scenario, body.arm, body.overrides)
        folder = settings.data_dir / "sessions" / body.trial
        try:                       # never reuse a folder: it may hold the raw evidence of an earlier trial
            folder.mkdir(parents=True)
        except FileExistsError:
            raise HTTPException(409, f"a folder for trial {body.trial} already exists; choose another trial id") from None
        data["vault"] = str(folder / "vault")
        path = folder / f"{body.trial}.json"
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        try:
            services.load_session(path)
        except Exception as e:
            shutil.rmtree(folder, ignore_errors=True)
            raise services.AppError(f"session does not validate: {e}") from e
        x = TrialSession(trial=body.trial, scenario=body.scenario, arm=body.arm, path=str(path), body=data)
        s.add(x); s.flush()
        commit_with_audit(s, who, "session.create", f"session:{body.trial}", {"scenario": body.scenario, "arm": body.arm})
        return _sess_row(x) | {"body": data}

    @app.get("/api/sessions/{sid}")
    def get_session(sid: int, s=Depends(db)):
        x = _get(s, TrialSession, sid)
        return _sess_row(x) | {"body": x.body}

    @app.post("/api/sessions/{sid}/plan")
    def plan(sid: int, body: PlanIn, s=Depends(db)):
        x = _get(s, TrialSession, sid)
        try:
            t0 = services.utc(body.planned_t0) if body.planned_t0 else utcnow()
        except ValueError as e:
            raise HTTPException(422, "planned_t0 must be an ISO 8601 time") from e
        return services.plan_session(Path(x.path), t0)

    @app.post("/api/sessions/{sid}/connect")
    def connect_session(sid: int, s=Depends(db), who=Depends(actor)):
        """Check configured cloud identities against the session's isolated-account allowlists."""
        x = _get(s, TrialSession, sid)
        try:
            config = load_session(Path(x.path))
            connected = {}
            if config.aws:
                identities = {}
                for role in ("reader_profile", "operator_profile"):
                    sts = ReadOnlyClient(_botocore_client(config.aws[role], "sts", config.aws["region"]), "sts")
                    identities[role] = check_aws_account(sts, config.aws["account_ids"])
                connected["aws"] = {"status": "connected", "identities": identities}
            if config.azure:
                connected["azure"] = {"status": "connected", "subscription":
                    check_azure_subscription(_az, config.azure["subscription_ids"])}
        except Exception as e:
            # Provider SDK errors can contain request details; return a short actionable message only.
            from crosswitness.collect.session import CollectError
            if isinstance(e, CollectError):
                raise HTTPException(422, str(e)) from e
            log.warning("Cloud connection check failed for session %s (%s)", sid, type(e).__name__)
            raise HTTPException(502, f"Cloud connection check failed ({type(e).__name__}). Check the host login and session settings.") from None
        commit_with_audit(s, who, "session.connect", f"session:{x.trial}", {k: v["status"] for k, v in connected.items()})
        return {"trial": x.trial, "providers": connected}

    # ------------------------------------------------------------ audit
    @app.get("/api/audit")
    def audit_log(limit: int = 200, s=Depends(db)):
        rows = s.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(min(max(limit, 1), 2000)))
        return [_audit_row(e) for e in rows]

    @app.get("/api/audit/verify")
    def audit_verify(s=Depends(db)):
        return verify_audit(s)

    # ------------------------------------------------------------ frontend
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/service-worker.js", include_in_schema=False)
    def service_worker():
        return FileResponse(STATIC / "sw.js", media_type="application/javascript",
                            headers={"Cache-Control": "no-cache"})

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    return app


def _token_ok(header: str | None, expected: str) -> bool:
    """Constant-time comparison on bytes: on text it raises for any non-ASCII character."""
    return secrets.compare_digest((header or "").removeprefix("Bearer ").strip().encode("utf-8", "replace"), expected.encode("utf-8"))


def _refuse_origin(request: Request, local_only: bool) -> str | None:
    """Without a token the app trusts whoever reaches it, and any web page open in the same browser can reach
    127.0.0.1. Refuse other host names (DNS rebinding) and state changes that another site started (CSRF)."""
    if local_only and request.url.hostname not in LOCAL_HOSTS:
        return "without CW_API_TOKEN the app answers only on localhost"
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    site, origin = request.headers.get("sec-fetch-site"), request.headers.get("origin")
    foreign = site not in ("same-origin", "none") if site else bool(origin) and urlsplit(origin).netloc != request.headers.get("host")
    return "request came from another site" if foreign else None


def _csp(*pages: str) -> str:
    """Only our own script files and the inline scripts of our own two pages may run. The analyst console opens
    from a blob: address, which inherits this policy, so its script is listed too."""
    inline = [m for p in pages for m in re.findall(r"<script>(.*?)</script>", p, re.S)]
    hashes = " ".join(f"'sha256-{b64encode(hashlib.sha256(x.encode()).digest()).decode()}'" for x in inline)
    return (f"default-src 'self'; script-src 'self' {hashes}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _get(s, model, key):
    obj = s.get(model, key)
    if obj is None:
        raise HTTPException(404, f"no {model.__tablename__[:-1].replace('_', ' ')} {key}")
    return obj


def _natural(sid: str):
    m = re.match(r"([A-Za-z]+)(\d+)$", sid or "")
    return ("SVB".find(m.group(1)) if m else 9, int(m.group(2)) if m else 0, sid)


def _iso(t):
    """SQLite drops the timezone; every stored time is UTC, so say so."""
    if t is None:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).isoformat()


def _ds_row(d: Dataset) -> dict:
    return {"id": d.id, "name": d.name, "provenance": d.provenance, "note": d.note, "runs": d.run_count,
            "sha256": d.sha256, "created_at": _iso(d.created_at)}


def _ev_row(e: Evaluation) -> dict:
    return {"id": e.id, "dataset_id": e.dataset_id, "status": e.status, "error": e.error,
            "seconds": e.seconds, "created_at": _iso(e.created_at), "finished_at": _iso(e.finished_at)}


def _sess_row(x: TrialSession) -> dict:
    return {"id": x.id, "trial": x.trial, "scenario": x.scenario, "arm": x.arm, "created_at": _iso(x.created_at)}


def _audit_row(e: AuditEvent) -> dict:
    return {"id": e.id, "at": _iso(e.at), "actor": e.actor, "action": e.action, "target": e.target,
            "detail": e.detail, "hash": e.hash, "prev_hash": e.prev_hash}
