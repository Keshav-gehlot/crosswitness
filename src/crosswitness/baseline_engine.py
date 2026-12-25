"""Running the pinned baseline rules on CloudEvents (task 14).

Each pinned rule in ``data/baselines.json`` is implemented here as written in its pinned version: the
operations it matches and the conditions listed for it (outcome filters, user-agent exclusions,
new-terms and threshold logic, schedules). Two extra baselines from the paper are added:
``ANY-SUCCESS`` (alert on any successful catalogue operation) and ``ANY`` (any catalogue operation,
any outcome).

What cannot be reproduced exactly is stated per rule in ``APPROXIMATIONS`` and reported with the
results; nothing is silently simplified. Conditions that depend on state outside the event (whether
a bucket stores a GuardDuty-associated trail's logs, say) are read from event attributes the harness
sets from the scenario's configuration.

An alert has a time: rules that run on a schedule (Sentinel) alert at the end of the run that first
covers the event, which matters for preservation, because evidence can be lost before a daily rule
even runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .baselines import BaselineRule, load_baselines
from .catalogue import Scenario, load, provider_of
from .schema import CloudEvent, operation_key

IAC_MARKERS = ("terraform", "pulumi")

APPROXIMATIONS = {
    "ELZ-01": "new-terms emulation over 7 days keyed on the resource group, as the rule's ES|QL does; history before the evaluation window is empty",
    "ELZ-02": "new terms on (user, resource group) over 7 days; history before the evaluation window is empty",
    "ELZ-03": "the rule window is taken as 10 minutes (Elastic's default look-back for threshold rules is not stated in the pin)",
    "SEN-01": "alerts at the end of the daily run (00:00 UTC) after the event",
    "SEN-02": "alerts at the end of the hourly run after the event; suppression looks for a resource deletion within the 2-hour period",
    "GD-01": "GuardDuty's detection logic is not public; modelled as the documented trigger list, alert at event time",
}


@dataclass(frozen=True)
class Alert:
    rule: str
    event: CloudEvent
    time: datetime


def _ua(ev: CloudEvent) -> str:
    return str(ev.attributes.get("userAgent", "")).lower()


def _iac(ev: CloudEvent) -> bool:
    return any(m in _ua(ev) for m in IAC_MARKERS)


def _success(ev: CloudEvent) -> bool:
    return ev.outcome == "success"


def _statuses(ev: CloudEvent) -> set[str]:
    """Statuses of the event: every record's for a merged Azure operation, the single one otherwise."""
    return {str(s).lower() for s in (ev.attributes.get("statuses") or [ev.attributes.get("status", "")])}


def _azure_accepted(ev: CloudEvent) -> bool:
    return bool(_statuses(ev) & {"accepted", "succeeded"})


def _next_boundary(t: datetime, period: timedelta) -> datetime:
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    n = (t - epoch) // period + 1
    return epoch + n * period


class BaselineEngine:
    def __init__(self, rules: dict[str, BaselineRule] | None = None, catalogue: dict[str, Scenario] | None = None,
                 threshold_window: timedelta = timedelta(minutes=10)):
        self.catalogue = catalogue or load()
        self.rules = rules or load_baselines(self.catalogue)
        self.threshold_window = threshold_window
        self.catalogue_ops = {operation_key(provider_of(o), o) for s in self.catalogue.values() for o in s.operations}
        self._ops = {k: {operation_key(provider_of(o), o) for o in r.matched_operations} for k, r in self.rules.items()}
        self.keys = sorted(self.rules) + ["ANY-SUCCESS", "ANY"]

    def _matches(self, key: str, ev: CloudEvent) -> bool:
        return operation_key(ev.provider, ev.operation) in self._ops[key]

    def run(self, events) -> list[Alert]:
        """Evaluate every rule over events (processed in time order). Returns alerts sorted by time."""
        evs = sorted(events, key=lambda e: e.timestamp)
        alerts: list[Alert] = []
        seen_rg: dict[str, list[datetime]] = {}
        seen_user_rg: dict[tuple, list[datetime]] = {}
        snap_deletes: dict[str, list[tuple[datetime, str]]] = {}
        resource_deletes = [(e.timestamp, e.resource.lower()) for e in evs
                            if e.provider == "azure" and e.operation.lower().endswith("/delete") and _azure_accepted(e)]
        week = timedelta(days=7)

        for ev in evs:
            a = ev.attributes
            fire = lambda key, when=None: alerts.append(Alert(key, ev, when or ev.timestamp))
            if operation_key(ev.provider, ev.operation) in self.catalogue_ops:
                fire("ANY")
                if _success(ev) or (ev.provider == "azure" and _azure_accepted(ev)):
                    fire("ANY-SUCCESS")
            for key in self.rules:
                if not self._matches(key, ev):
                    continue
                if key in ("ELA-01", "ELA-02", "SIG-02", "GD-01") and not _success(ev):
                    continue
                if key == "GD-01" and ev.operation.endswith(":DeleteBucket") and not a.get("isTrailLogBucket"):
                    continue
                if key == "ELA-03" and (not _success(ev) or _iac(ev)):
                    continue
                if key == "ELA-04" and (not _success(ev) or not a.get("excludesManagementEvents")):
                    continue
                if key == "ELA-05" and (not _success(ev) or not a.get("sourceIPAddress") or _iac(ev)
                                        or "aws internal" in _ua(ev)):
                    continue
                if key == "ELA-06" and (not _success(ev) or _iac(ev)):
                    continue
                if key == "ELA-07" and (not _success(ev) or _iac(ev) or a.get("userIdentityType") == "AWSService"):
                    continue
                if key == "ELA-08" and (not _success(ev) or not a.get("lifecycleHasExpiration") or _iac(ev)):
                    continue
                if key == "ELZ-01":
                    rg = str(a.get("resourceGroup", "")).lower()
                    if not rg or not (_success(ev) or _azure_accepted(ev)):
                        continue
                    hist = seen_rg.setdefault(rg, [])
                    new = not any(ev.timestamp - t <= week for t in hist)
                    hist.append(ev.timestamp)
                    if not new:
                        continue
                if key in ("ELZ-02", "ELZ-03"):
                    if "accepted" not in _statuses(ev) or not a.get("initiatedByUser"):
                        continue
                    if key == "ELZ-02":
                        k2 = (ev.actor.lower(), str(a.get("resourceGroup", "")).lower())
                        hist = seen_user_rg.setdefault(k2, [])
                        new = not any(ev.timestamp - t <= week for t in hist)
                        hist.append(ev.timestamp)
                        if not new:
                            continue
                    else:
                        h = snap_deletes.setdefault(ev.actor.lower(), [])
                        h.append((ev.timestamp, ev.resource.lower()))
                        recent = {r for t, r in h if ev.timestamp - t <= self.threshold_window}
                        if len(recent) < 3:
                            continue
                if key == "SEN-01":
                    if not _success(ev) or a.get("errorCode"):
                        continue
                    fire(key, _next_boundary(ev.timestamp, timedelta(days=1)))
                    continue
                if key == "SEN-02":
                    when = _next_boundary(ev.timestamp, timedelta(hours=1))
                    target = ev.resource.lower().split("/providers/microsoft.insights/diagnosticsettings")[0]
                    if target and any(r == target and abs(t - ev.timestamp) <= timedelta(hours=2)
                                      for t, r in resource_deletes):
                        continue
                    fire(key, when)
                    continue
                fire(key)
        return sorted(alerts, key=lambda x: (x.time, x.rule))

    def run_each(self, events) -> list[Alert]:
        """Evaluate every rule on each event on its own, for independent trials.

        :meth:`run` treats its input as one tenant's log, so new-terms rules stay silent after the first trial
        and threshold rules add up trials that have nothing to do with each other. Trials share a resource
        group and an operator only because one person ran them."""
        return sorted((a for e in events for a in self.run([e])), key=lambda x: (x.time, x.rule))

    def first_alert(self, alerts, key: str, event: CloudEvent) -> Alert | None:
        hits = [a for a in alerts if a.rule == key and a.event is event]
        return min(hits, key=lambda a: a.time) if hits else None
