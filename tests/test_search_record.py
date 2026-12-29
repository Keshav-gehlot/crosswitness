"""Every search the paper names has a dated entry in docs/NOVELTY.md or docs/REFERENCES.md (task 22).

The paper's "Novelty boundary" paragraph names the indexes searched, each followed by the
date(s) of the search in parentheses, e.g. "OpenAlex and Crossref (2--12 Dec 2026)". Each
index named before a date parenthetical (and after the previous one) must have at least one
dated search entry whose date falls in that range and whose text names the index:

* docs/NOVELTY.md: a bullet in a "## Searches ..." section whose bold label starts with a
  date ("- **12 Dec 2026 (...):**"), or a bullet of a section whose heading carries a single
  date ("## Searches (4 Dec 2026)").
* docs/REFERENCES.md: a section whose heading reads "... search (2 Dec 2026)".

Limitation: an entry counts when it *names* the index; the test cannot tell "searched" from
"could not reach". The planted faults below show what it does catch.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "docs" / "paper" / "crosswitness.tex"
NOVELTY = ROOT / "docs" / "NOVELTY.md"
REFERENCES = ROOT / "docs" / "REFERENCES.md"

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
MONTH_RE = "|".join(MONTHS)

# name as written in the paper -> words that identify it in a search entry (case-insensitive)
SOURCES = {
    "OpenAlex": ("openalex",),
    "Crossref": ("crossref",),
    "IEEE Xplore": ("ieee xplore",),
    "ACM DL": ("acm dl", "acm digital library"),
    "Google Scholar": ("google scholar",),
    "Digital Investigation": ("digital investigation",),
    "DFRWS": ("dfrws",),
    "vendor and practitioner sources": ("industry", "vendor", "practitioner"),
    "forward citations": ("forward citation",),
    "Semantic Scholar": ("semantic scholar",),
    "Scopus": ("scopus",),
    "Web of Science": ("web of science",),
    "ScienceDirect": ("sciencedirect",),
    "dblp": ("dblp",),
}

DATE_PAREN = re.compile(r"\((\d{1,2})(?:--|–)?(\d{1,2})?\s+(" + MONTH_RE + r")(?:\s+\d{4})?\)")


def novelty_paragraph(tex: str) -> str:
    m = re.search(r"\\textbf\{Novelty boundary\.\}(.*?)(?:\n\s*\n|\\section)", tex, re.S)
    assert m, "Novelty-boundary paragraph not found in crosswitness.tex"
    return m.group(1)


def named_searches(paragraph: str) -> list[tuple[str, tuple[int, int], tuple[int, int]]]:
    """(source, first date, last date) for every source named before a date parenthetical."""
    out, start = [], 0
    for m in DATE_PAREN.finditer(paragraph):
        segment = paragraph[start:m.start()]
        month = MONTHS[m.group(3)]
        lo = (month, int(m.group(1)))
        hi = (month, int(m.group(2) or m.group(1)))
        for name in SOURCES:
            if name in segment:
                out.append((name, lo, hi))
        start = m.end()
    return out


def _date(day: str, month: str) -> tuple[int, int]:
    return (MONTHS[month], int(day))


def dated_entries(novelty: str, references: str) -> list[tuple[tuple[int, int], str]]:
    entries: list[tuple[tuple[int, int], str]] = []
    section, heading_date = None, None
    for line in novelty.splitlines():
        if line.startswith("## "):
            section = line
            single = re.fullmatch(r"## Searches \((\d{1,2}) (" + MONTH_RE + r") \d{4}\)", line.strip())
            heading_date = _date(*single.groups()) if single else None
            continue
        if not (section and section.startswith("## Searches") and line.startswith("- **")):
            continue
        m = re.match(r"- \*\*(\d{1,2})\s+(" + MONTH_RE + r")\b", line)
        if m:
            entries.append((_date(*m.groups()), line))
        elif heading_date:
            entries.append((heading_date, line))
    for block in re.split(r"\n(?=## )", references):
        m = re.match(r"## .*search \((\d{1,2}) (" + MONTH_RE + r") \d{4}\)", block)
        if m:
            entries.append((_date(*m.groups()), block))
    return entries


def missing_records(tex: str, novelty: str, references: str) -> list[str]:
    entries = dated_entries(novelty, references)
    missing = []
    for name, lo, hi in named_searches(novelty_paragraph(tex)):
        words = SOURCES[name]
        if not any(lo <= d <= hi and any(w in text.lower() for w in words) for d, text in entries):
            missing.append(f"{name} ({lo[1]}–{hi[1]}/{lo[0]})")
    return missing


@pytest.fixture(scope="module")
def texts():
    # These documents are UTF-8; use the same encoding on Windows and Unix.
    return (
        PAPER.read_text(encoding="utf-8"),
        NOVELTY.read_text(encoding="utf-8"),
        REFERENCES.read_text(encoding="utf-8"),
    )


def test_every_named_search_has_a_dated_record(texts):
    assert missing_records(*texts) == []


def test_paragraph_dates_parse_as_expected(texts):
    # Five dated groups; the year range "(2021--2026)" is not a search date.
    found = named_searches(novelty_paragraph(texts[0]))
    dates = sorted({(lo, hi) for _, lo, hi in found})
    assert dates == [((12, 2), (12, 2)), ((12, 2), (12, 16)), ((12, 7), (12, 29)), ((12, 12), (12, 12)),
                     ((12, 29), (12, 29))]
    names = {n for n, _, _ in found}
    assert {"OpenAlex", "Crossref", "IEEE Xplore", "ACM DL", "Google Scholar",
            "Digital Investigation", "forward citations", "vendor and practitioner sources"} <= names


# ---- planted faults: each must make the check report a missing record --------------------

def test_fault_wrong_date_is_caught(texts):
    tex, nov, ref = texts
    para = novelty_paragraph(tex)
    # Use an unrecorded date; another search entry also exists on 13 Dec.
    planted = tex.replace(para, para.replace("(12 Dec 2026)", "(31 Dec 2026)", 1))
    assert planted != tex
    assert any(m.startswith("IEEE Xplore") for m in missing_records(planted, nov, ref))


def test_fault_unrecorded_index_is_caught(texts):
    tex, nov, ref = texts
    para = novelty_paragraph(tex)
    planted = tex.replace(para, para.replace("(12 Dec)", "(12 Dec), and in Scopus (12 Dec)", 1))
    assert missing_records(planted, nov, ref) == ["Scopus (12–12/12)"]


def test_fault_deleted_novelty_entry_is_caught(texts):
    tex, nov, ref = texts
    planted = "\n".join(l for l in nov.splitlines() if not l.startswith("- **12 Dec"))
    assert planted != nov
    missing = missing_records(tex, planted, ref)
    assert any(m.startswith("Digital Investigation") for m in missing)
    assert any(m.startswith("forward citations") for m in missing)


def test_fault_undated_bullet_does_not_count(texts):
    tex, nov, ref = texts
    # Re-label the 12 Dec entry so it carries no date: the 12 Dec claims lose their record.
    planted = nov.replace("- **12 Dec 2026 (03:07 IST paper run, task 22;", "- **(task 22;", 1)
    assert planted != nov
    assert any(m.startswith("IEEE Xplore") for m in missing_records(tex, planted, ref))
