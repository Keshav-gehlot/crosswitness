"""Append-only custody log with a SHA-256 hash chain (task 5).

Every query, raw record and preserved copy in the RQ0 campaign and in VEPA is recorded here. The log
is a JSON Lines file; each line is one entry::

    {"seq": 0, "time": "2026-12-11T05:30:00.000000+00:00", "actor": "...", "action": "...",
     "source": "...", "source_sha256": "<64 hex>", "details": {...},
     "prev_hash": "<64 hex>", "entry_hash": "<64 hex>"}

``entry_hash`` is the SHA-256 of the canonical JSON of every other field (keys sorted, no whitespace,
UTF-8), and ``prev_hash`` is the previous entry's ``entry_hash`` (64 zeros for the first entry). So
editing, deleting, inserting or reordering any entry breaks the chain from that point on, and
:func:`verify` reports where.

What a hash chain cannot show on its own: that entries were cut off the *end* of the log, or that the
whole log was rewritten from scratch with a consistent chain. Both are caught only against a head hash
kept somewhere the writer cannot change (the evidence vault, a signed message, the paper's artifact):
pass it as ``expected_head`` to :func:`verify`. Recording that anchor is the operator's job.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
FIELDS = ("seq", "time", "actor", "action", "source", "source_sha256", "details", "prev_hash", "entry_hash")


class CustodyError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(entry: dict) -> str:
    """Hash of every field of ``entry`` except ``entry_hash`` itself."""
    return sha256_bytes(_canonical({k: v for k, v in entry.items() if k != "entry_hash"}))


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    head: str                      # entry_hash of the last valid entry (GENESIS if none)
    problems: tuple[str, ...] = field(default_factory=tuple)

    def __bool__(self) -> bool:
        return self.ok


class CustodyLog:
    """Append-only writer. Entries are only ever added at the end; nothing here edits or deletes."""

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)

    def _last(self) -> dict | None:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return None
        last = None
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        return json.loads(last) if last else None

    def append(self, *, actor: str, action: str, source: str, source_sha256: str,
               details: dict | None = None, time: datetime | None = None) -> dict:
        """Append one entry and return it. Refuses to extend a log whose chain does not verify."""
        if not actor or not action or not source:
            raise CustodyError("actor, action and source are required (who, what and from where)")
        if not isinstance(source_sha256, str) or not _HEX64.match(source_sha256):
            raise CustodyError("source_sha256 must be a lowercase 64-character SHA-256 hex digest")
        when = time or datetime.now(timezone.utc)
        if when.tzinfo is None:
            raise CustodyError("time must be timezone-aware")
        check = verify(self.path) if self.path.exists() else VerifyResult(True, 0, GENESIS)
        if not check.ok:
            raise CustodyError(f"refusing to append to a broken log: {check.problems[0]}")
        last = self._last()
        entry = {
            "seq": 0 if last is None else last["seq"] + 1,
            "time": when.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            "actor": actor, "action": action, "source": source, "source_sha256": source_sha256,
            "details": dict(details or {}),
            "prev_hash": GENESIS if last is None else last["entry_hash"],
        }
        entry["entry_hash"] = entry_hash(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(_canonical(entry).decode("utf-8") + "\n")
            f.flush()
            os.fsync(f.fileno())
        return entry

    def append_bytes(self, data: bytes, **kw) -> dict:
        return self.append(source_sha256=sha256_bytes(data), **kw)

    def append_file(self, file: str | os.PathLike, **kw) -> dict:
        return self.append(source_sha256=sha256_file(file), **kw)

    def head(self) -> str:
        last = self._last()
        return GENESIS if last is None else last["entry_hash"]


def verify_lines(lines, expected_head: str | None = None) -> VerifyResult:
    """Check a sequence of JSONL lines; see :func:`verify`."""
    problems: list[str] = []
    prev, seq, n, head = GENESIS, 0, 0, GENESIS
    last_time = None
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            problems.append(f"line {lineno}: blank line inside the log")
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {lineno}: not valid JSON")
            break
        if not isinstance(e, dict) or set(e) != set(FIELDS):
            problems.append(f"line {lineno}: fields are not exactly {FIELDS}")
            break
        if e["seq"] != seq:
            problems.append(f"line {lineno}: seq {e['seq']} where {seq} was expected (gap, insertion or reorder)")
            break
        if e["prev_hash"] != prev:
            problems.append(f"line {lineno}: prev_hash does not match the previous entry (chain broken)")
            break
        if e["entry_hash"] != entry_hash(e):
            problems.append(f"line {lineno}: entry_hash does not match the entry's content (entry edited)")
            break
        if not _HEX64.match(str(e["source_sha256"])):
            problems.append(f"line {lineno}: source_sha256 is not a SHA-256 hex digest")
            break
        try:
            t = datetime.fromisoformat(e["time"])
        except (TypeError, ValueError):
            problems.append(f"line {lineno}: unparseable time")
            break
        if t.tzinfo is None:
            problems.append(f"line {lineno}: time has no timezone")
            break
        if last_time is not None and t < last_time:
            problems.append(f"line {lineno}: time goes backwards")
            break
        last_time = t
        prev = head = e["entry_hash"]
        seq += 1
        n += 1
    if not problems and expected_head is not None and head != expected_head:
        problems.append("head hash differs from the anchored head (entries cut from the end, or log rewritten)")
    return VerifyResult(ok=not problems, entries=n, head=head, problems=tuple(problems))


def verify(path: str | os.PathLike, expected_head: str | None = None) -> VerifyResult:
    """Verify the whole chain in ``path``.

    Detects an edited entry, a deleted, inserted or reordered entry (sequence gap or broken chain),
    malformed lines and time running backwards. With ``expected_head`` (an anchored ``entry_hash``),
    it also detects truncation of the end and wholesale rewriting.
    """
    with open(path, "r", encoding="utf-8") as f:
        return verify_lines(f.read().splitlines(), expected_head)
