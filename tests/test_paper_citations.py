"""Citation integrity of the paper source (docs/paper/crosswitness.tex + references.bib).

Checks that can be decided without a network lookup:
- every key cited in the .tex resolves to an entry in the .bib, with the same case;
- no two .bib entries share a key (BibTeX compares keys case-insensitively);
- every DOI field is a bare DOI (10.<registrant>/<suffix>), not a URL;
- no two .bib entries share a DOI (a duplicated record under two keys).

Whether a record matches Crossref or OpenAlex is checked by hand and noted in the
.bib comments (task 16); this test does not claim that.

The paper lives on the PR #1 branch until it is merged, so the same checks can be
run on another checkout: python tests/test_paper_citations.py <repo-or-paper-dir>
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

PAPER_DIR = Path(__file__).resolve().parents[1] / "docs" / "paper"

CITE_RE = re.compile(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]*)\}")
ENTRY_RE = re.compile(r"^\s*@(\w+)\s*\{\s*([^,\s]+)\s*,", re.M)
DOI_FIELD_RE = re.compile(r"^\s*doi\s*=\s*[{\"]([^}\"]*)[}\"]", re.M | re.I)
DOI_RE = re.compile(r"10\.\d{4,9}/\S+")
NON_ENTRY_TYPES = {"comment", "preamble", "string"}


def _strip_tex_comments(text: str) -> str:
    """Drop everything after an unescaped % on each line."""
    return "\n".join(re.sub(r"(?<!\\)%.*", "", line) for line in text.splitlines())


def cite_keys(tex: str) -> set[str]:
    keys: set[str] = set()
    for group in CITE_RE.findall(_strip_tex_comments(tex)):
        keys.update(k.strip() for k in group.split(",") if k.strip())
    return keys


def bib_entries(bib: str) -> list[tuple[str, str, str | None]]:
    """(type, key, doi) for each entry.

    ENTRY_RE and DOI_FIELD_RE are anchored at the start of a line, so a "% ..."
    comment line never opens an entry or supplies a DOI.
    """
    body = bib
    starts = [(m.start(), m.group(1).lower(), m.group(2)) for m in ENTRY_RE.finditer(body)]
    out = []
    for i, (pos, typ, key) in enumerate(starts):
        if typ in NON_ENTRY_TYPES:
            continue
        end = starts[i + 1][0] if i + 1 < len(starts) else len(body)
        doi = DOI_FIELD_RE.search(body[pos:end])
        out.append((typ, key, doi.group(1).strip() if doi else None))
    return out


def problems(tex: str, bib: str) -> list[str]:
    entries = bib_entries(bib)
    keys = [k for _, k, _ in entries]
    found: list[str] = []
    exact = set(keys)
    folded = {k.lower() for k in keys}
    for key in sorted(cite_keys(tex)):
        if key in exact:
            continue
        if key.lower() in folded:
            found.append(f"citation key differs from its bib key only in case: {key}")
        else:
            found.append(f"unresolved citation key: {key}")
    for key, n in Counter(k.lower() for k in keys).items():
        if n > 1:
            found.append(f"duplicate bib key: {key} ({n} entries)")
    dois = [(k, d) for _, k, d in entries if d is not None]
    for key, doi in dois:
        if not DOI_RE.fullmatch(doi):
            found.append(f"malformed DOI in {key}: {doi!r}")
    for doi, n in Counter(d.lower() for _, d in dois).items():
        if n > 1:
            found.append(f"DOI {doi} appears in {n} entries")
    return found


def check_dir(paper_dir: Path) -> list[str]:
    tex = (paper_dir / "crosswitness.tex").read_text(encoding="utf-8")
    bib = (paper_dir / "references.bib").read_text(encoding="utf-8")
    return problems(tex, bib)


# ---- the paper in this checkout -------------------------------------------------

def test_paper_citations_resolve_and_bib_is_clean():
    assert check_dir(PAPER_DIR) == []


def test_parser_sees_the_paper():
    tex = (PAPER_DIR / "crosswitness.tex").read_text(encoding="utf-8")
    bib = (PAPER_DIR / "references.bib").read_text(encoding="utf-8")
    assert len(cite_keys(tex)) >= 10
    assert len(bib_entries(bib)) >= 10


# ---- failure controls: each planted fault must be reported ---------------------

BIB = """% header comment with @misc{fake, in it
@article{alpha2024,
  title = {{A}},
  doi = {10.1000/abc.1}
}

@inproceedings{beta2025,
  title = {{B}},
  doi = {10.1109/XYZ.2025.00036}
}

@misc{gamma,
  howpublished = {\\url{https://example.org}}
}
"""
TEX = r"See \cite{alpha2024} and \cite[p.~3]{beta2025, gamma}. % \cite{commented}"


def test_clean_example_passes():
    assert problems(TEX, BIB) == []
    assert cite_keys(TEX) == {"alpha2024", "beta2025", "gamma"}


def test_unresolved_key_is_reported():
    out = problems(TEX + "\n\\cite{missing2026}", BIB)
    assert out == ["unresolved citation key: missing2026"]


def test_commented_citation_is_ignored_but_escaped_percent_is_not_a_comment():
    assert problems(TEX + "\n% \\cite{nothere}", BIB) == []
    assert problems(r"50\% of runs \cite{nothere}", BIB) == ["unresolved citation key: nothere"]


def test_case_mismatched_citation_is_reported():
    assert problems(TEX + "\n\\cite{Alpha2024}", BIB) == [
        "citation key differs from its bib key only in case: Alpha2024"
    ]


def test_duplicate_key_is_reported_case_insensitively():
    out = problems(TEX, BIB + "\n@misc{Alpha2024,\n  title={{C}}\n}\n")
    assert out == ["duplicate bib key: alpha2024 (2 entries)"]


def test_url_form_doi_is_reported():
    bad = BIB.replace("doi = {10.1000/abc.1}", "doi = {https://doi.org/10.1000/abc.1}")
    assert problems(TEX, bad) == ["malformed DOI in alpha2024: 'https://doi.org/10.1000/abc.1'"]


def test_same_doi_under_two_keys_is_reported():
    dup = BIB + "\n@article{delta,\n  doi = {10.1109/xyz.2025.00036}\n}\n"
    assert problems(TEX, dup) == ["DOI 10.1109/xyz.2025.00036 appears in 2 entries"]


def test_comment_lines_in_bib_do_not_create_entries():
    assert [k for _, k, _ in bib_entries(BIB)] == ["alpha2024", "beta2025", "gamma"]


def test_string_and_comment_blocks_are_not_entries():
    extra = '@string{ieee = "IEEE"}\n@comment{alpha2024, not an entry}\n'
    assert [k for _, k, _ in bib_entries(extra + BIB)] == ["alpha2024", "beta2025", "gamma"]
    assert problems(TEX, extra + BIB) == []

if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else PAPER_DIR
    if (target / "docs" / "paper").is_dir():
        target = target / "docs" / "paper"
    issues = check_dir(target)
    for issue in issues:
        print(issue)
    print(f"{len(issues)} problem(s) in {target}")
    sys.exit(1 if issues else 0)
