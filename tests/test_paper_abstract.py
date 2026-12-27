"""TDSC abstract rules (task 45): 100-200 words, no maths, no references, same in both builds."""
import re
from pathlib import Path

TEX = (Path(__file__).resolve().parents[1] / "docs/paper/crosswitness.tex").read_text(encoding="utf-8")


def abstract(text=TEX):
    m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", text, re.S)
    assert m, "no abstract"
    return m.group(1).strip()


def check(a):
    words = len(re.sub(r"\\[a-zA-Z]+(\{[^}]*\})?", " ", a).split())
    assert 100 <= words <= 200, words
    assert "$" not in a and "\\cite" not in a and "\\ref" not in a
    assert "\\longonly" not in a and "\\shortonly" not in a, "both builds must carry the same abstract"


def test_abstract():
    check(abstract())


def test_checker_catches_faults():
    import pytest
    for bad in ("word " * 50, "word " * 120 + "\\cite{x}", "word " * 120 + "$x$", "word " * 250):
        with pytest.raises(AssertionError):
            check(bad)


def test_the_required_statements_have_one_switch():
    """IEEE requires the AI-use, funding and conflict-of-interest statements; drafts hide them, and CI builds both
    papers with them (\\def\\ACK{}) against the page limits."""
    block = re.search(r"\\ifCWack\n(.*?)\n\\fi\n\n\\bibliographystyle", TEX, re.S)
    assert block and "Use of AI-generated content" in block[1] and "no conflicts of interest" in block[1]
    assert "\\iffalse" not in TEX, "text hidden without a switch is forgotten"
    ci = "".join(p.read_text(encoding="utf-8") for p in (Path(__file__).resolve().parents[1] / ".github/workflows").glob("*.yml"))
    assert "\\def\\ACK{}" in ci and "-le 11" in ci and "-le 8" in ci
