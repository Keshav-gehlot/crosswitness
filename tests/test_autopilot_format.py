"""Checks the layout of AUTOPILOT.md.

The nightly paper run and the daily brief both parse this file, so its layout is
a contract: the queue opens with the Target venue and Readiness lines, every task
keeps its number for good, every blocker starts with the same prefix, and the
run log lists the newest entry first.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import pytest

AUTOPILOT = Path(__file__).resolve().parents[1] / "AUTOPILOT.md"

READINESS_VALUES = {
    "draft",
    "internal-review",
    "submission-ready-pending-results",
    "submission-ready",
}
BLOCKER_PREFIX = "BLOCKED: needs Keshav – "  # en dash, as written by every run
TASK_RE = re.compile(r"^- \[( |x)\] (\d+)\. (\S.*)$")
LOG_RE = re.compile(r"^- (\d{4})-(\d{2})-(\d{2}) \(IST\) · ")


def _sections(text: str) -> tuple[list[str], list[str]]:
    lines = text.splitlines()
    assert lines[0] == "# AUTOPILOT — CROSSWITNESS"
    assert lines.count("## Queue") == 1 and lines.count("## Run log") == 1
    q, r = lines.index("## Queue"), lines.index("## Run log")
    assert q < r, "the queue comes before the run log"
    queue = [ln for ln in lines[q + 1 : r] if ln.strip()]
    log = [ln for ln in lines[r + 1 :] if ln.strip()]
    return queue, log


def _parse_tasks(queue: list[str]) -> list[tuple[bool, int, str]]:
    tasks = []
    for line in queue[2:]:
        m = TASK_RE.match(line)
        assert m, f"not a queue task line: {line[:80]!r}"
        tasks.append((m.group(1) == "x", int(m.group(2)), m.group(3)))
    return tasks


def check(text: str) -> None:
    """Raise AssertionError if ``text`` breaks the AUTOPILOT.md layout."""
    queue, log = _sections(text)

    assert queue[0].startswith("Target venue: ")
    assert queue[1].startswith("Readiness: ")
    readiness = queue[1].removeprefix("Readiness: ").strip()
    assert readiness in READINESS_VALUES, f"unknown readiness {readiness!r}"

    tasks = _parse_tasks(queue)
    numbers = [n for _, n, _ in tasks]
    assert len(numbers) == len(set(numbers)), "a task number is used twice"
    assert sorted(numbers) == list(range(1, len(numbers) + 1)), (
        "task numbers must run 1..N with none missing: tasks keep their numbers"
    )

    for done, n, body in tasks:
        if body.startswith("BLOCKED"):
            assert body.startswith(BLOCKER_PREFIX), f"task {n}: blocker prefix"
            assert not done, f"task {n}: a blocked task cannot be checked off"

    if readiness == "submission-ready":
        open_tasks = [n for done, n, _ in tasks if not done]
        assert not open_tasks, f"submission-ready with open tasks {open_tasks}"

    assert log, "the run log has at least one entry"
    dates = []
    for line in log:
        m = LOG_RE.match(line)
        assert m, f"not a run-log line: {line[:80]!r}"
        dates.append(date(*map(int, m.groups())))
    assert dates == sorted(dates, reverse=True), "run log must be newest first"


def test_autopilot_md_layout():
    check(AUTOPILOT.read_text(encoding="utf-8"))


GOOD = """# AUTOPILOT — CROSSWITNESS
## Queue
Target venue: IEEE TDSC
Readiness: draft
- [x] 1. Done task.
- [ ] 3. BLOCKED: needs Keshav – credentials — Run it.
- [ ] 2. Open task.
## Run log
- 2026-12-09 (IST) · research · paper run · b · tests: pass
- 2026-12-08 (IST) · research · a · tests: pass
"""


def test_good_example_passes():
    check(GOOD)


@pytest.mark.parametrize(
    "old, new, why",
    [
        ("Readiness: draft", "Readiness: nearly done", "unknown readiness"),
        ("- [ ] 2. Open task.\n", "", "missing number"),
        ("- [ ] 2. Open", "- [ ] 1. Open", "duplicate number"),
        ("needs Keshav – credentials", "needs Keshav - credentials", "hyphen, not en dash"),
        ("- [ ] 3. BLOCKED", "- [x] 3. BLOCKED", "blocked task checked off"),
        ("Readiness: draft", "Readiness: submission-ready", "ready with open tasks"),
        ("- 2026-12-09 (IST)", "- 2026-12-07 (IST)", "log not newest first"),
        ("Target venue: IEEE TDSC\n", "", "venue line missing"),
        ("- [x] 1. Done task.", "* [x] 1. Done task.", "bad task bullet"),
    ],
)
def test_layout_violations_fail(old, new, why):
    bad = GOOD.replace(old, new, 1)
    assert bad != GOOD, why
    with pytest.raises(AssertionError):
        check(bad)
