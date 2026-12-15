"""Write docs/paper/generated/repo_stats.tex: lines of code and test count, for the paper's Implementation section.

    python scripts/paper_stats.py        # rerun at submission; the paper reads the file it writes

Counts non-blank lines that are not comment-only in src/ (Python, plus the web app's JS/CSS/HTML) and the
tests pytest collects. Dated, so the paper states when the count was taken.
"""
from __future__ import annotations

import datetime as dt
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "paper" / "generated" / "repo_stats.tex"


def loc(paths, exts, comment):
    n = 0
    for p in paths:
        for f in p.rglob("*"):
            if f.suffix in exts and "__pycache__" not in f.parts and "fonts" not in f.parts:
                for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if s and not comment(s):
                        n += 1
    return n


def main() -> int:
    py = loc([ROOT / "src" / "crosswitness"], {".py"}, lambda s: s.startswith("#"))
    app = loc([ROOT / "src" / "crosswitness_app"], {".py", ".js", ".css", ".html"},
              lambda s: s.startswith(("#", "//", "/*", "*")))
    tests_loc = loc([ROOT / "tests"], {".py"}, lambda s: s.startswith("#"))
    collected = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"], cwd=ROOT,
                               capture_output=True, text=True)
    if collected.returncode != 0:
        details = (collected.stdout + "\n" + collected.stderr).strip()
        print("pytest collection failed; refusing to write a test count:\n" + details[-2000:],
              file=sys.stderr)
        return collected.returncode
    out = collected.stdout
    m = re.search(r"(\d+) tests? collected", out)
    if not m:
        print("could not count tests:\n" + out[-500:], file=sys.stderr)
        return 1
    today = dt.date.today().isoformat()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        "% Written by scripts/paper_stats.py. Do not edit: rerun it.\n"
        f"\\renewcommand{{\\CWlocCore}}{{{py:,}}}\n"
        f"\\renewcommand{{\\CWlocApp}}{{{app:,}}}\n"
        f"\\renewcommand{{\\CWlocTests}}{{{tests_loc:,}}}\n"
        f"\\renewcommand{{\\CWtests}}{{{int(m.group(1)):,}}}\n"
        f"\\renewcommand{{\\CWstatsDate}}{{{dt.date.today().day} {dt.date.today():%B %Y}}}\n".replace(",", "{,}"),
        encoding="utf-8")
    print(f"core {py}, app {app}, tests {tests_loc} lines; {m.group(1)} tests; {today}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
