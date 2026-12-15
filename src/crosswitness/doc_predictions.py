"""Documentation-prediction table for RQ0 (queue task 68).

For every attack arm, ``data/doc_predictions.json`` records what the provider documentation predicts: the
lost set, the window in which a read-only defender can still copy the evidence, the window in which an
owner who may write can still save it, the documented survivors, and a class – (a) stated, (b) stated
vaguely or only implied, (c) not documented in the pages read. RQ0 reports per-cell agreement between
these predictions and the measurements; the table is to be frozen with the pre-registration before the
pilot, so a measured value is never written into it.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources

from .catalogue import ACCESS_LABELS, Scenario

CLASSES = ("a", "b", "c")
WINDOW_KINDS = ("zero", "fixed", "typical", "unbounded", "none_lost")


class PredictionError(ValueError):
    pass


@dataclass(frozen=True)
class Window:
    kind: str
    hours: float | None
    text: str


@dataclass(frozen=True)
class Prediction:
    scenario: str
    arm: str
    arm_title: str
    lost: tuple[str, ...]
    window_read_only: Window
    window_owner: Window
    survivors: tuple[str, ...]
    cls: str
    sources: tuple[str, ...]
    notes: str = ""


def _window(where: str, raw: object) -> Window:
    if not isinstance(raw, dict):
        raise PredictionError(f"{where}: window must be an object")
    w = Window(raw.get("kind"), raw.get("hours"), str(raw.get("text", "")))
    if w.kind not in WINDOW_KINDS:
        raise PredictionError(f"{where}: window kind must be one of {WINDOW_KINDS}")
    num = isinstance(w.hours, (int, float)) and not isinstance(w.hours, bool)
    if w.kind == "zero" and w.hours != 0:
        raise PredictionError(f"{where}: a zero window has hours 0")
    if w.kind in ("fixed", "typical") and not (num and w.hours > 0):
        raise PredictionError(f"{where}: a {w.kind} window needs positive hours")
    if w.kind == "unbounded" and w.hours is not None and not (num and w.hours > 0):
        raise PredictionError(f"{where}: an unbounded window has null or positive hours")
    if w.kind == "none_lost" and w.hours is not None:
        raise PredictionError(f"{where}: a none_lost window has null hours")
    if not w.text.strip():
        raise PredictionError(f"{where}: window needs a text saying what the documentation says")
    return w


def parse(doc: dict, catalogue: dict[str, Scenario], arms: dict[str, set[str]]) -> list[Prediction]:
    """Validate the table against the catalogue and each attack's runbook arms (scenario id -> arm letters).
    Every attack arm needs exactly one row, every row's sources must be dated entries of the table's source
    list, and every documented_wait in the catalogue must equal one of its arm's two windows."""
    if not isinstance(doc, dict) or not isinstance(doc.get("rows"), list) or not isinstance(doc.get("sources"), dict):
        raise PredictionError("table must be an object with 'sources' and 'rows'")
    if doc.get("status") not in ("draft", "frozen"):
        raise PredictionError("status must be 'draft' or 'frozen'")
    for key, s in doc["sources"].items():
        if not str(s.get("ref", "")).strip():
            raise PredictionError(f"source {key}: needs a ref")
        if not re.fullmatch(r"20\d\d-[01]\d-[0-3]\d", str(s.get("read_on", ""))):
            raise PredictionError(f"source {key}: read_on must be a YYYY-MM-DD date")
        if s.get("access") not in ACCESS_LABELS:
            raise PredictionError(f"source {key}: access must be one of {ACCESS_LABELS}")
    out: list[Prediction] = []
    seen = set()
    for r in doc["rows"]:
        where = f"{r.get('scenario')} arm {r.get('arm')}"
        try:
            p = Prediction(r["scenario"], r["arm"], r["arm_title"], tuple(r["lost"]),
                           _window(where + " read-only", r["window_read_only"]),
                           _window(where + " owner", r["window_owner"]), tuple(r["survivors"]), r["class"],
                           tuple(r["sources"]), r.get("notes", ""))
        except KeyError as e:
            raise PredictionError(f"{where}: missing field {e}") from None
        sc = catalogue.get(p.scenario)
        if sc is None or sc.kind != "attack":
            raise PredictionError(f"{where}: not an attack scenario in the catalogue")
        if p.arm not in arms.get(p.scenario, set()):
            raise PredictionError(f"{where}: the runbook defines no such arm")
        if (p.scenario, p.arm) in seen:
            raise PredictionError(f"{where}: more than one row")
        seen.add((p.scenario, p.arm))
        if p.cls not in CLASSES:
            raise PredictionError(f"{where}: class must be one of {CLASSES}")
        if not p.lost or not all(str(x).strip() for x in p.lost):
            raise PredictionError(f"{where}: lost set must be stated")
        if not p.sources or any(s not in doc["sources"] for s in p.sources):
            raise PredictionError(f"{where}: every source must be listed in 'sources'")
        out.append(p)
    missing = sorted(f"{sid} arm {a}" for sid, letters in arms.items() if catalogue[sid].kind == "attack"
                     for a in letters if (sid, a) not in seen)
    if missing:
        raise PredictionError(f"no prediction for {missing}")
    rows = {(p.scenario, p.arm): p for p in out}
    for sc in catalogue.values():
        for w in sc.documented_wait:
            p = rows.get((sc.id, w.arm))
            if p is None:
                raise PredictionError(f"{sc.id} arm {w.arm}: documented wait but no prediction row")
            if not any(win.kind == w.kind and win.hours == w.hours for win in (p.window_read_only, p.window_owner)):
                raise PredictionError(f"{sc.id} arm {w.arm}: neither window matches the catalogue's documented wait "
                                      f"({w.kind}, {w.hours} h)")
    return out


ARM_RE = re.compile(r"^- \*\*(?:AWS |Azure )?[Aa]rm ([A-Z])\b", re.M)


def runbook_arms(runbook_text: str) -> set[str]:
    """Arm letters defined in a runbook's '## Arms' section."""
    m = re.search(r"^## Arms\n(.*?)(?=^## |\Z)", runbook_text, re.S | re.M)
    return set(ARM_RE.findall(m.group(1))) if m else set()


def read() -> dict:
    return json.loads(resources.files("crosswitness").joinpath("data/doc_predictions.json").read_text(encoding="utf-8"))


def markdown_table(preds: list[Prediction]) -> str:
    """The table as it appears in docs/DOC_PREDICTIONS.md (regenerated, and checked by a test)."""
    def win(w: Window) -> str:
        return {"zero": "0", "none_lost": "nothing lost"}.get(w.kind, f"{w.kind} {w.hours:g} h" if w.hours else w.kind)
    lines = ["| Scenario | Arm | Lost (documented) | Read-only window | Owner window | Class |", "|---|---|---|---|---|---|"]
    for p in preds:
        lines.append(f"| {p.scenario} | {p.arm} – {p.arm_title} | {'; '.join(p.lost)} | {win(p.window_read_only)} | "
                     f"{win(p.window_owner)} | {p.cls} |")
    return "\n".join(lines) + "\n"
