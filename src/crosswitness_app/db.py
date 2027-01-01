"""Database models (SQLAlchemy 2). SQLite by default, PostgreSQL through DATABASE_URL."""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone

from sqlalchemy import (JSON, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, event,
                        select)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Dataset(Base):
    """A results directory (synthetic or measured) imported into the app."""
    __tablename__ = "datasets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    provenance: Mapped[str] = mapped_column(String(20))  # synthetic | measured
    note: Mapped[str] = mapped_column(Text, default="")
    path: Mapped[str] = mapped_column(Text)  # results directory on disk
    sha256: Mapped[str] = mapped_column(String(64))  # of meta.json + graph.json + runs.jsonl
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    run_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    runs: Mapped[list["Run"]] = relationship(back_populates="dataset", cascade="all, delete-orphan")
    evaluations: Mapped[list["Evaluation"]] = relationship(back_populates="dataset", cascade="all, delete-orphan")


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    scenario: Mapped[str] = mapped_column(String(20), index=True)
    label: Mapped[str] = mapped_column(String(20), index=True)
    config: Mapped[str] = mapped_column(String(100), default="")
    operation: Mapped[str] = mapped_column(String(200), default="")
    timestamp: Mapped[str] = mapped_column(String(40), default="")
    trial_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    markers: Mapped[int] = mapped_column(Integer, default=0)
    markers_lost: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[dict] = mapped_column(JSON)
    dataset: Mapped[Dataset] = relationship(back_populates="runs")


class Evaluation(Base):
    __tablename__ = "evaluations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued | running | done | failed
    error: Mapped[str] = mapped_column(Text, default="")
    out_dir: Mapped[str] = mapped_column(Text, default="")
    files: Mapped[list] = mapped_column(JSON, default=list)
    tables: Mapped[dict] = mapped_column(JSON, default=dict)
    seconds: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dataset: Mapped[Dataset] = relationship(back_populates="evaluations")


class TrialSession(Base):
    """Collector session configuration for planning and read-only identity checks in the app."""
    __tablename__ = "trial_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    trial: Mapped[str] = mapped_column(String(100), unique=True)
    scenario: Mapped[str] = mapped_column(String(20))
    arm: Mapped[str] = mapped_column(String(5))
    path: Mapped[str] = mapped_column(Text)
    body: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEvent(Base):
    """Append-only, hash-chained record of every change made through the app."""
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    target: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


GENESIS = "0" * 64


def audit_digest(prev: str, at: datetime, actor: str, action: str, target: str, detail: dict) -> str:
    body = json.dumps({"prev": prev, "at": at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
                       "actor": actor, "action": action, "target": target, "detail": detail},
                      sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def audit(db, actor: str, action: str, target: str = "", detail: dict | None = None) -> AuditEvent:
    detail = detail or {}
    last = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1)).first()
    prev = last.hash if last else GENESIS
    at = utcnow()
    ev = AuditEvent(at=at, actor=actor, action=action, target=target, detail=detail, prev_hash=prev,
                    hash=audit_digest(prev, at, actor, action, target, detail))
    db.add(ev)
    return ev


_AUDIT_LOCK = threading.Lock()


def commit_with_audit(db, actor: str, action: str, target: str = "", detail: dict | None = None) -> None:
    """Add the audit entry and commit, one request at a time. Two requests that both read the same last entry
    before either commits would fork the chain, and the log would report itself as tampered with."""
    with _AUDIT_LOCK:
        audit(db, actor, action, target, detail)
        db.commit()


def verify_audit(db) -> dict:
    prev, n = GENESIS, 0
    for ev in db.scalars(select(AuditEvent).order_by(AuditEvent.id)):
        at = ev.at if ev.at.tzinfo else ev.at.replace(tzinfo=timezone.utc)
        if ev.prev_hash != prev or audit_digest(prev, at, ev.actor, ev.action, ev.target, ev.detail) != ev.hash:
            return {"ok": False, "entries": n, "broken_at": ev.id}
        prev, n = ev.hash, n + 1
    return {"ok": True, "entries": n, "head": prev}


def make_engine(url: str):
    kwargs = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk(conn, _):  # enforce ON DELETE CASCADE in SQLite
            cur = conn.cursor(); cur.execute("PRAGMA foreign_keys=ON"); cur.close()
    return engine


def make_sessionmaker(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)
