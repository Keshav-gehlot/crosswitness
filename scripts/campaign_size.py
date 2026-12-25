"""Size of the measurement campaign from the runbooks (task 85).

Reads every "- Horizon, arm X: +N d|h|min" line in docs/runbooks and applies the sample-size rules
fixed on 14 Dec 2026 (docs/paper/EXPERIMENT_PLAN.md):

* n = 39 trials per cell when the arm's horizon is at most 7 days (PROTOCOL P6),
* n = 12 when it is longer (Keshav, 14 Dec 2026),
* S8 is a fixed-outcome control with n = 3, and so is its look-alike B5 (internal review #1, task 83),
* one control run after every three trials, at least three per cell (PROTOCOL P5),
* arms marked "κ_LZ only" in their runbook (S2 D, S3 C) are left out, because kappa_LZ is deferred:
  single-subscription baseline kappa_0 is the primary configuration (kappa_LZ deferred pending a second Azure archive subscription and AWS Organization log-archive account, 16 Dec 2026 amendment),
* the CloudTrail Lake arms (V1-V3, V6) and their look-alikes (B6-B8, B11) are excluded: accounts created after 31 May 2026 cannot use
  Lake (task 62).

Trial-days are trials x horizon: the time each trial occupies its isolation unit, not calendar time
(trials of short arms run side by side). It prints a table and the totals; costs are not estimated
here because the per-arm pricing has not been read (EXPERIMENT_PLAN.md).
"""
from __future__ import annotations

import math
import re
import sys
from pathlib import Path

DEFAULT = re.compile(r"\bhorizon \+(\d+(?:\.\d+)?) ?(d|h|min)\b")
ARM = re.compile(r"^- \*\*(?:\w+ )?[Aa]rm ([A-Z])\b", re.M)
LZ_ONLY = re.compile(r"^- \*\*(?:\w+ )?[Aa]rm ([A-Z])\b[^\n]*?κ_LZ only", re.M)
HORIZON = re.compile(r"^- Horizon, arm ([A-Z]): \+(\d+(?:\.\d+)?) ?(d|h|min)\b", re.M)
UNIT_DAYS = {"d": 1.0, "h": 1 / 24, "min": 1 / 1440}
EXCLUDED = {"V1", "V2", "V3", "V6", "B6", "B7", "B8", "B11"}  # Lake arms and their look-alikes
AS_OTHER = re.compile(r"## Timing points\s+As ([SVB]\d+)\b")
FIXED_N = {"S8": 3, "B5": 3}  # B5 is S8's look-alike and runs as many trials (P6)
TWO_CONFIGS: set[tuple[str, str]] = set()


def trials_for(scenario: str, horizon_days: float) -> int:
    if scenario in FIXED_N:
        return FIXED_N[scenario]
    return 39 if horizon_days <= 7 else 12


def controls_for(n: int) -> int:
    return max(3, math.ceil(n / 3))


def cells(runbooks: Path) -> list[dict]:
    rows = []
    for path in sorted(runbooks.glob("*.md")):
        scenario = path.stem
        if not re.fullmatch(r"[SVB]\d+", scenario) or scenario in EXCLUDED:
            continue
        text = path.read_text(encoding="utf-8")
        explicit = {arm: float(v) * UNIT_DAYS[u] for arm, v, u in HORIZON.findall(text)}
        default = DEFAULT.search(text)
        alias = AS_OTHER.search(text)
        if default is None and alias:
            default = DEFAULT.search((runbooks / f"{alias.group(1)}.md").read_text(encoding="utf-8"))
        arms = sorted((set(ARM.findall(text)) | set(explicit)) - set(LZ_ONLY.findall(text)))
        for arm in arms:
            if arm in explicit:
                days = explicit[arm]
            elif default:
                days = float(default.group(1)) * UNIT_DAYS[default.group(2)]
            else:
                raise SystemExit(f"{path.name}: no horizon for arm {arm}")
            n = trials_for(scenario, days)
            configs = 2 if (scenario, arm) in TWO_CONFIGS else 1
            runs = configs * (n + controls_for(n))
            rows.append({"scenario": scenario, "arm": arm, "configs": configs, "horizon_days": days,
                         "n": n, "runs": runs, "trial_days": runs * days})
    return rows


def main(root: Path) -> int:
    rows = cells(root / "docs" / "runbooks")
    print(f"{'cell':8} {'cfg':>3} {'horizon d':>10} {'n':>4} {'runs':>5} {'trial-days':>11}")
    for r in rows:
        print(f"{r['scenario'] + ' ' + r['arm']:8} {r['configs']:>3} {r['horizon_days']:>10.2f} "
              f"{r['n']:>4} {r['runs']:>5} {r['trial_days']:>11.1f}")
    cells_total = sum(r["configs"] for r in rows)
    print(f"\ncells: {cells_total}  runs (trials + controls): {sum(r['runs'] for r in rows)}  "
          f"trial-days: {sum(r['trial_days'] for r in rows):.0f}")
    write_tex(rows, root / "docs" / "paper" / "generated" / "campaign_plan.tex")
    return 0


def _key(s: str):
    return (s[0], int("".join(c for c in s[1:] if c.isdigit()) or 0))


def _n(x: float) -> str:
    return f"{x:,.0f}".replace(",", "{,}")


def _h(days: float) -> str:
    return f"{days * 24:g}\\,h" if days < 1 else f"{days:g}\\,d"


def write_tex(rows: list[dict], out: Path) -> None:
    """The supplement's planned-trials table, one line per scenario (arms that share n and horizon merged)."""
    by: dict[str, list[dict]] = {}
    for r in rows:
        by.setdefault(r["scenario"], []).append(r)
    lines = ["% Written by scripts/campaign_size.py from docs/runbooks. Do not edit: rerun it.",
             r"\begin{center}\footnotesize\begin{tabular}{@{}lrlrr@{}}\toprule",
             r"Scenario & Arms & Trials per arm ($n$), horizon & Runs & Trial-days\\\midrule"]
    for sid in sorted(by, key=_key):
        rs = by[sid]
        groups: dict[tuple, list[str]] = {}
        for r in rs:
            groups.setdefault((r["n"], r["horizon_days"]), []).append(r["arm"])
        desc = "; ".join(f"{''.join(arms)}: {n} at {_h(h)}" for (n, h), arms in sorted(groups.items()))
        lines.append(f"{sid} & {sum(r['configs'] for r in rs)} & {desc} & {_n(sum(r['runs'] for r in rs))} & "
                     f"{_n(sum(r['trial_days'] for r in rs))}\\\\")
    lines += [r"\midrule", f"Total & {sum(r['configs'] for r in rows)} & & {_n(sum(r['runs'] for r in rows))} & "
              f"{_n(sum(r['trial_days'] for r in rows))}\\\\", r"\bottomrule\end{tabular}\end{center}"]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parents[1]))
