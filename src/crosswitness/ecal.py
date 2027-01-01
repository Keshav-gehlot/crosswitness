"""ECAL: scoring a defence by the evidence that survives (task 13).

Definitions, as in the paper's ECAL section. For one scenario run with ground-truth marker set M, let
S ⊆ M be the markers recoverable at the end of the investigation window, from an original source, a
surviving witness or the vault. ECAL is a profile, not one number:

* coverage       = |S| / |M|
* integrity      = fraction of S with at least one recovered copy whose hash or provider digest verifies
* completeness   = fraction of S with at least one recovered copy that has all of its fields
* corroboration  = fraction of S recovered from at least two *independent* sources
* time to preservation, per marker: seconds from the operation (t0) to the first vault copy of it

The fractions over S are ``None`` when S is empty (they are undefined, not zero). Alerts play no part:
a defence that raises an alert but preserves nothing scores exactly as a defence that does nothing.
ECAL measures the survival of test markers, not the legal sufficiency of evidence.

The technique's second version adds two parts elsewhere: the *depth* of a loss, which :mod:`crosswitness.ahead` bounds before
an attack, and a certificate for how long a log can have been blind (:mod:`crosswitness.probes`).

Two sources are independent when they have different ``independence_group`` values. Sources fed by the
same upstream record stream (a trail and a CloudTrail Lake store fed by that trail, say) share a group;
a vault copy shares the group of the source it was copied from, so copying alone never corroborates.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from statistics import median

ORIGINS = ("original", "witness", "vault")


class ECALError(ValueError):
    pass


@dataclass(frozen=True)
class Recovery:
    """One copy of one marker found at the end of the investigation window."""
    marker: str
    source: str                    # e.g. "aws:cloudtrail:trail-a", "vault:aws:cloudtrail:trail-a"
    origin: str                    # "original" | "witness" | "vault"
    independence_group: str        # sources with the same group are not independent
    integrity_verified: bool | None = None   # None = no hash or digest to check against
    complete: bool = True          # all fields of the marker's record present
    preserved_at: datetime | None = None     # vault copies: when the copy was made

    def __post_init__(self) -> None:
        if self.origin not in ORIGINS:
            raise ECALError(f"origin must be one of {ORIGINS}, got {self.origin!r}")
        if not self.marker or not self.source or not self.independence_group:
            raise ECALError("marker, source and independence_group are required")
        if self.origin == "vault" and self.preserved_at is None:
            raise ECALError(f"vault copy of {self.marker} needs preserved_at")
        if self.preserved_at is not None and self.preserved_at.tzinfo is None:
            raise ECALError("preserved_at must be timezone-aware")


@dataclass(frozen=True)
class ECALProfile:
    markers: int                   # |M|
    recovered: int                 # |S|
    coverage: float                # |S| / |M|
    integrity: float | None
    completeness: float | None
    corroboration: float | None
    time_to_preservation_s: dict   # marker -> seconds from t0 to its first vault copy
    median_time_to_preservation_s: float | None
    lost: tuple[str, ...]          # M \ S, sorted

    def as_row(self) -> dict:
        return {"markers": self.markers, "recovered": self.recovered, "coverage": self.coverage,
                "integrity": self.integrity, "completeness": self.completeness,
                "corroboration": self.corroboration,
                "preserved": len(self.time_to_preservation_s),
                "median_time_to_preservation_s": self.median_time_to_preservation_s}


def profile(markers, recoveries, t0: datetime) -> ECALProfile:
    """ECAL profile of one scenario run.

    ``markers`` is the ground-truth set M; ``recoveries`` are the copies found at the end of the
    investigation window. A recovery of a marker outside M is an error (it would inflate coverage).
    """
    M = set(markers)
    if not M:
        raise ECALError("the ground-truth marker set M is empty")
    if t0.tzinfo is None:
        raise ECALError("t0 must be timezone-aware")
    by_marker: dict[str, list[Recovery]] = {}
    for r in recoveries:
        if r.marker not in M:
            raise ECALError(f"recovery of {r.marker!r}, which is not a ground-truth marker")
        by_marker.setdefault(r.marker, []).append(r)
    S = set(by_marker)
    ttp = {}
    for m, rs in by_marker.items():
        vault = [r.preserved_at for r in rs if r.origin == "vault"]
        if vault:
            secs = (min(vault) - t0).total_seconds()
            if secs < 0:
                raise ECALError(f"{m}: preserved before t0")
            ttp[m] = secs

    def frac(pred) -> float | None:
        return None if not S else sum(1 for m in S if pred(by_marker[m])) / len(S)

    return ECALProfile(
        markers=len(M), recovered=len(S), coverage=len(S) / len(M),
        integrity=frac(lambda rs: any(r.integrity_verified is True for r in rs)),
        completeness=frac(lambda rs: any(r.complete for r in rs)),
        corroboration=frac(lambda rs: len({r.independence_group for r in rs}) >= 2),
        time_to_preservation_s=dict(sorted(ttp.items())),
        median_time_to_preservation_s=median(ttp.values()) if ttp else None,
        lost=tuple(sorted(M - S)),
    )
