"""TEDD v2: which records does a configuration change stop? An exact comparison, without weights.

TEDD v1 looked up an operation's name and multiplied hand-set discounts. This module compares the logging
configuration before and after the change instead. A configuration *records* a set of events; the change loses
evidence exactly when some event was recorded before and is not recorded after.

**Events and boxes.** An event is a record with string fields (``eventCategory``, ``readOnly``, ``resources.ARN``, ...).
A :class:`Box` constrains each field with the operators of CloudTrail's advanced event selectors: Equals, StartsWith
and EndsWith are OR'd, NotEquals, NotStartsWith and NotEndsWith must all hold, and fields are AND'd (CloudTrail User
Guide, "Filtering data events by using advanced event selectors"). What a sink records is a union of boxes.

**Why the answer is exact.** A field holds any string, but only finitely many strings behave differently. For the
patterns that occur, a string is told apart only by the longest listed prefix it starts with, the longest listed suffix
it ends with, and whether it equals a listed value. So the listed values, and for every (prefix, suffix) the string
prefix + a fresh character + suffix, represent all strings (:func:`representatives`). :func:`example` searches the
combinations and returns a concrete event, or ``None`` when no event of any length exists. This is the idea of atomic
predicates in network verification (Yang and Lam, 2013), applied to audit logging.

**Where the configurations come from.** From read-only calls (GetTrail, GetEventSelectors, diagnostic-settings list), or from
the audit records themselves: :func:`follow` keeps the state of every trail from the request parameters of the calls that
change it, and reports what each of them did.

**What it does not know.** Whether the provider behaves as documented (RQ0 measures that), and changes no configuration
shows, such as a revoked delivery permission: for those there are the probes (:mod:`crosswitness.probes`).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

# Fields with a fixed set of values. Every other field is a free string; "" stands for "the event has no such field".
CLOSED = {"eventCategory": ("Management", "Data", "NetworkActivity"), "readOnly": ("true", "false"),
          "global": ("true", "false"), "sessionCredentialFromConsole": ("true", "false")}
FRESH = "\ue000"            # a character no configuration contains
ANYTHING = "example"        # readable stand-in for FRESH, used where it changes nothing


class CoverageError(ValueError):
    pass


@dataclass(frozen=True)
class Cond:
    """The conditions on one field. No positive operator means that every value not excluded passes."""
    equals: frozenset = frozenset()
    starts: frozenset = frozenset()
    ends: frozenset = frozenset()
    not_equals: frozenset = frozenset()
    not_starts: frozenset = frozenset()
    not_ends: frozenset = frozenset()

    def holds(self, v: str) -> bool:
        if (self.equals or self.starts or self.ends) and not (
                v in self.equals or any(v.startswith(p) for p in self.starts) or any(v.endswith(s) for s in self.ends)):
            return False
        return not (v in self.not_equals or any(v.startswith(p) for p in self.not_starts)
                    or any(v.endswith(s) for s in self.not_ends))


def cond(equals=(), starts=(), ends=(), not_equals=(), not_starts=(), not_ends=()) -> Cond:
    one = lambda x: frozenset([x]) if isinstance(x, str) else frozenset(x)
    return Cond(one(equals), one(starts), one(ends), one(not_equals), one(not_starts), one(not_ends))


@dataclass(frozen=True)
class Box:
    conds: tuple = ()        # ((field, Cond), ...), at most one per field

    def __post_init__(self) -> None:
        names = [f for f, _ in self.conds]
        if len(names) != len(set(names)):
            raise CoverageError("one Cond per field")

    def holds(self, event: Mapping[str, str]) -> bool:
        return all(c.holds(event.get(f, "")) for f, c in self.conds)


def box(**conds: Cond) -> Box:
    """``box(readOnly=cond("true"))``; write a dotted field name with two underscores: ``resources__ARN``."""
    return Box(tuple(sorted((f.replace("__", "."), c) for f, c in conds.items())))


Region = tuple  # a union of boxes; the empty tuple records nothing


def records(region: Iterable[Box], event: Mapping[str, str]) -> bool:
    return any(b.holds(event) for b in region)


# --- the decision procedure ------------------------------------------------------------------------------------------

def representatives(name: str, conds: Iterable[Cond]) -> list[str]:
    """Values that between them behave like every possible value of the field under ``conds``."""
    if name in CLOSED:
        return list(CLOSED[name])
    cs = list(conds)
    exact = sorted(set().union(*(c.equals | c.not_equals for c in cs)))
    prefixes = sorted({""}.union(*(c.starts | c.not_starts for c in cs)))
    suffixes = sorted({""}.union(*(c.ends | c.not_ends for c in cs)))
    out = list(exact)
    behaviour = lambda v: tuple(c.holds(v) for c in cs)
    for p in prefixes:
        for s in suffixes:
            v, readable = p + FRESH + s, p + ANYTHING + s
            out.append(readable if behaviour(readable) == behaviour(v) else v)
    return list(dict.fromkeys(out))


def example(inside: Sequence[Box], outside: Sequence[Box] = ()) -> dict[str, str] | None:
    """An event that lies in every box of ``inside`` and in no box of ``outside``; ``None`` if there is none.

    Every field independently picks a representative allowed by ``inside``; each choice rules out the ``outside`` boxes
    whose condition it fails. A choice that rules out less than another is never needed, so only the maximal ones are
    tried."""
    names = sorted({f for b in (*inside, *outside) for f, _ in b.conds})
    choices = []
    for f in names:
        ins = [c for b in inside for g, c in b.conds if g == f]
        outs = [(i, c) for i, b in enumerate(outside) for g, c in b.conds if g == f]
        best: dict[frozenset, str] = {}
        for v in representatives(f, [*ins, *(c for _, c in outs)]):
            if all(c.holds(v) for c in ins):
                best.setdefault(frozenset(i for i, c in outs if not c.holds(v)), v)
        if not best:
            return None
        choices.append((f, [(k, v) for k, v in best.items() if not any(k < other for other in best)]))
    choices.sort(key=lambda x: -max(len(k) for k, _ in x[1]))
    everything = frozenset(range(len(outside)))
    dead: set[tuple[int, frozenset]] = set()

    def go(i: int, ruled_out: frozenset, picked: dict) -> dict | None:
        if i == len(choices):
            return dict(picked) if ruled_out == everything else None
        if (i, ruled_out) in dead:
            return None
        for kills, v in choices[i][1]:
            picked[choices[i][0]] = v
            found = go(i + 1, ruled_out | kills, picked)
            if found is not None:
                return found
            del picked[choices[i][0]]
        dead.add((i, ruled_out))
        return None

    return go(0, frozenset(), {})


def lost_example(old: Iterable[Box], new: Sequence[Box], within: Box = Box()) -> dict[str, str] | None:
    """An event of ``within`` recorded by ``old`` and not by ``new``, or ``None``: then ``new`` records all that ``old`` did."""
    return next((e for b in old if (e := example([b, within], new)) is not None), None)


def covers(new: Sequence[Box], old: Iterable[Box], within: Box = Box()) -> bool:
    return lost_example(old, new, within) is None


# --- provider configurations -> regions ------------------------------------------------------------------------------

def _low(x):
    """CloudTrail records write ``eventSelectors``, the API ``EventSelectors``: accept both."""
    if isinstance(x, Mapping):
        return {k[:1].lower() + k[1:]: _low(v) for k, v in x.items()}
    return [_low(v) for v in x] if isinstance(x, (list, tuple)) else x


_OPS = {"equals": "equals", "startsWith": "starts", "endsWith": "ends", "notEquals": "not_equals",
        "notStartsWith": "not_starts", "notEndsWith": "not_ends"}
DEFAULT_SELECTORS = {"eventSelectors": [{"readWriteType": "All", "includeManagementEvents": True}]}


def _arn_cond(kind: str, values: Iterable[str]) -> Cond:
    """Basic data-resource values: a bare service ARN means every resource of the type; S3 values are prefixes;
    function and table ARNs are exact (CloudTrail API reference, DataResource)."""
    values = list(values)
    if any(len(v.split(":")) == 3 for v in values):
        return Cond()
    return cond(starts=values) if kind.startswith("AWS::S3") else cond(equals=values)


def selector_region(selectors: Mapping | None) -> Region:
    """Boxes of a GetEventSelectors answer or a PutEventSelectors request; ``None`` or empty: CloudTrail's default."""
    d = _low(selectors or {})
    if not d.get("advancedEventSelectors") and not d.get("eventSelectors"):
        d = _low(DEFAULT_SELECTORS)
    out = []
    for s in d.get("advancedEventSelectors") or []:
        merged: dict[str, dict[str, set]] = {}
        for f in s["fieldSelectors"]:
            ops = merged.setdefault(f["field"], {})
            for op, vals in f.items():
                if op == "field" or not vals:
                    continue
                if op not in _OPS:
                    raise CoverageError(f"unknown operator {op}")
                ops.setdefault(_OPS[op], set()).update(str(v) for v in vals)
        out.append(Box(tuple(sorted((f, cond(**ops)) for f, ops in merged.items()))))
    for s in d.get("eventSelectors") or []:
        rw = s.get("readWriteType", "All")
        if rw not in ("All", "ReadOnly", "WriteOnly"):
            raise CoverageError(f"unknown ReadWriteType {rw!r}")
        ro = {} if rw == "All" else {"readOnly": cond("true" if rw == "ReadOnly" else "false")}
        if s.get("includeManagementEvents", True):
            skip = s.get("excludeManagementEventSources") or []
            out.append(box(eventCategory=cond("Management"), **ro, **({"eventSource": cond(not_equals=skip)} if skip else {})))
        for r in s.get("dataResources") or []:
            if r.get("values"):
                out.append(box(eventCategory=cond("Data"), **ro, resources__type=cond(r["type"]),
                               resources__ARN=_arn_cond(r["type"], r["values"])))
    return tuple(out)


def trail_region(trail: Mapping, selectors: Mapping | None = None, *, logging: bool = True, home_region: str = "") -> Region:
    """What a trail records. ``trail`` holds IsMultiRegionTrail and IncludeGlobalServiceEvents (either spelling)."""
    if not logging:
        return ()
    t = _low(trail)
    extra = []
    if not t.get("isMultiRegionTrail", False):
        extra.append(("region", cond(t.get("homeRegion") or home_region or "home")))
    if not t.get("includeGlobalServiceEvents", True):
        extra.append(("global", cond("false")))
    return tuple(Box(tuple(sorted((*b.conds, *extra)))) for b in selector_region(selectors))


def event_history_region() -> Region:
    """CloudTrail Event history: management events of the last 90 days; no change to a trail affects it."""
    return (box(eventCategory=cond("Management")),)


ACTIVITY_CATEGORIES = ("Administrative", "Security", "ServiceHealth", "Alert", "Recommendation", "Policy", "Autoscale",
                       "ResourceHealth")
STORAGE_CATEGORIES = ("StorageRead", "StorageWrite", "StorageDelete")
_GROUPS = {"allLogs": STORAGE_CATEGORIES, "audit": STORAGE_CATEGORIES}


def diagnostic_region(setting: Mapping | None, scope: str) -> Region:
    """What an Azure diagnostic setting exports for ``scope`` (a subscription or resource id). ``None``: no setting."""
    if not setting:
        return ()
    d = _low(setting)
    d = d.get("properties", d)
    cats: set[str] = set()
    for entry in d.get("logs") or []:
        if entry.get("enabled"):
            group = entry.get("categoryGroup")
            if group and group not in _GROUPS:
                raise CoverageError(f"unknown category group {group!r}")
            cats.update(_GROUPS[group] if group else [entry["category"]])
    return (box(scope=cond(scope.lower()), category=cond(cats)),) if cats else ()


def activity_log_region(subscription: str) -> Region:
    """The native Azure Activity Log: kept 90 days, and no customer can change or delete its entries."""
    return (box(scope=cond(subscription.lower()), category=cond(ACTIVITY_CATEGORIES)),)


def lifecycle_region(config: Mapping) -> Region:
    """Keys of objects that an S3 lifecycle configuration expires, as boxes over the field ``key``. A prefix is taken
    literally ('*' is an ordinary character). A tag or size filter is ignored, which can only enlarge the region."""
    d = _low(config)
    d = d.get("lifecycleConfiguration", d)
    rules = d.get("rules") or d.get("rule") or []
    out = []
    for r in [rules] if isinstance(rules, Mapping) else rules:
        exp = r.get("expiration") or r.get("noncurrentVersionExpiration")
        if r.get("status") != "Enabled" or not exp:
            continue
        flt = r.get("filter") or {}
        flt = flt.get("and", flt) if isinstance(flt, Mapping) else {}
        prefix = flt.get("prefix", r.get("prefix")) or ""
        out.append(box(key=cond(starts=prefix)) if prefix else Box())
    return tuple(out)


def trail_keys(account: str, prefix: str = "") -> Box:
    """Keys of the log files that a trail delivers: ``[prefix/]AWSLogs/<account>/CloudTrail...``."""
    return box(key=cond(starts=f"{prefix + '/' if prefix else ''}AWSLogs/{account}/CloudTrail"))


# --- kinds of activity, named ----------------------------------------------------------------------------------------

_NONE = cond("")
_mgmt = dict(eventCategory=cond("Management"), resources__type=_NONE, resources__ARN=_NONE)
_s3 = dict(eventCategory=cond("Data"), resources__type=cond("AWS::S3::Object"), resources__ARN=cond(starts="arn:aws:s3:::"),
           eventSource=cond("s3.amazonaws.com"))
_ddb = dict(eventCategory=cond("Data"), resources__type=cond("AWS::DynamoDB::Table"),
            resources__ARN=cond(starts="arn:aws:dynamodb:"), eventSource=cond("dynamodb.amazonaws.com"))
_R, _W = dict(readOnly=cond("true")), dict(readOnly=cond("false"))
AWS_CLASSES: dict[str, Box] = {
    "management reads": box(**_mgmt, **_R), "management writes": box(**_mgmt, **_W),
    "S3 object reads": box(**_s3, **_R), "S3 object writes": box(**_s3, **_W),
    "Lambda invocations": box(eventCategory=cond("Data"), resources__type=cond("AWS::Lambda::Function"), **_W,
                              resources__ARN=cond(starts="arn:aws:lambda:"), eventSource=cond("lambda.amazonaws.com")),
    "DynamoDB reads": box(**_ddb, **_R), "DynamoDB writes": box(**_ddb, **_W)}


def azure_classes(subscription: str, storage_account: str) -> dict[str, Box]:
    return {"control-plane operations": box(scope=cond(subscription.lower()), category=cond("Administrative")),
            "blob reads": box(scope=cond(storage_account.lower()), category=cond("StorageRead")),
            "blob writes": box(scope=cond(storage_account.lower()), category=cond("StorageWrite")),
            "blob deletions": box(scope=cond(storage_account.lower()), category=cond("StorageDelete"))}


# --- TEDD ------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Recorder:
    """One place that records events. ``untouchable``: no right in the account stops or removes it."""
    name: str
    region: Region
    untouchable: bool = False


@dataclass(frozen=True)
class ClassLoss:
    """What a change does to one kind of activity."""
    kind: str
    lost: str                       # "nothing" | "part" | "all" of what was recorded before
    example: dict | None            # an event recorded before and in no unchanged place after the change
    stopped_in: tuple[str, ...]     # recorders that hold less than before
    still_in: tuple[str, ...]       # recorders that still hold everything the class had
    nowhere: bool                   # some of it is no longer recorded anywhere


@dataclass(frozen=True)
class Change:
    losses: tuple[ClassLoss, ...] = field(default_factory=tuple)

    @property
    def loses_evidence(self) -> bool:
        return any(x.lost != "nothing" for x in self.losses)

    @property
    def severity(self) -> int:
        """0: every event is recorded as before. 1: a copy is lost, another recorder still has all of it.
        2: some events are no longer recorded anywhere."""
        return max((2 if x.nowhere else 1 if x.lost != "nothing" else 0 for x in self.losses), default=0)

    def text(self) -> str:
        if not self.loses_evidence:
            return "Nothing is lost: every event recorded before the change is still recorded."
        out = []
        for x in self.losses:
            if x.lost == "nothing":
                continue
            e = ", ".join(f"{k}={v.replace(FRESH, '…')}" for k, v in sorted((x.example or {}).items()) if v)
            where = "no longer recorded anywhere" if x.nowhere else f"still in {', '.join(x.still_in) or 'other recorders together'}"
            out.append(f"{x.kind}: {x.lost} lost in {', '.join(x.stopped_in)}; {where} (for example {e})")
        return "; ".join(out) + "."


def compare(before: Sequence[Recorder], after: Sequence[Recorder], classes: Mapping[str, Box] = AWS_CLASSES) -> Change:
    """The evidence effect of going from ``before`` to ``after``, per kind of activity. Recorders pair up by name."""
    for side in (before, after):
        if len({r.name for r in side}) != len(side):
            raise CoverageError("recorder names must be unique")
    now = {r.name: r.region for r in after}
    all_before = [b for r in before for b in r.region]
    all_after = [b for r in after for b in r.region]
    out = []
    for kind, cls in classes.items():
        stopped, ex, kept = [], None, False
        for r in before:
            e = lost_example(r.region, now.get(r.name, ()), cls)
            if e is not None:
                stopped.append(r.name)
                ex = ex or e
                kept = kept or any(example([o, cls, n]) is not None for o in r.region for n in now.get(r.name, ()))
        gone = lost_example(all_before, all_after, cls)
        still = tuple(r.name for r in after if stopped and covers(r.region, all_before, cls))
        out.append(ClassLoss(kind, "nothing" if not stopped else "part" if kept else "all", gone or ex, tuple(stopped),
                             still, gone is not None))
    return Change(tuple(out))


@dataclass(frozen=True)
class Followed:
    """One configuration call in a stream of audit records and what it did to the evidence."""
    record: Mapping
    change: Change
    assumed: bool              # the state before is not in the stream: CloudTrail's defaults were used


_TRAIL_CALLS = ("CreateTrail", "UpdateTrail", "PutEventSelectors", "StartLogging", "StopLogging", "DeleteTrail")
_TRAIL_SETTINGS = ("isMultiRegionTrail", "includeGlobalServiceEvents", "s3BucketName", "s3KeyPrefix")


def follow(records: Iterable[Mapping], trails: Mapping | None = None, classes: Mapping[str, Box] = AWS_CLASSES) -> Iterator[Followed]:
    """TEDD on a stream: keeps the configuration of every trail from CloudTrail's own records, in time order, and compares
    it before and after each successful call. ``trails``: the state at the start, {(account, trail name): {"settings":
    ..., "selectors": ..., "logging": bool}}, as GetTrail, GetEventSelectors and GetTrailStatus return it.

    A trail counts as recording from its creation, so a missing StartLogging record hides no loss. A trail that changes its
    bucket or prefix counts as a new recorder: nothing reaches the old place any more."""
    state = {k: dict(v) for k, v in (trails or {}).items()}

    def recorders():
        out = []
        for (_, name), t in state.items():
            d = t["settings"]
            place = "/".join(str(d[k]) for k in ("s3BucketName", "s3KeyPrefix") if d.get(k))
            out.append(Recorder(f"trail {name}" + (f" to {place}" if place else ""), trail_region(d, t.get("selectors"), logging=t.get("logging", True))))
        return [*out, Recorder("Event history", event_history_region(), untouchable=True)]

    for r in records:
        call, p = r.get("eventName"), _low(r.get("requestParameters") or {})
        if call not in _TRAIL_CALLS or r.get("errorCode"):
            continue
        key = (r.get("recipientAccountId", ""), str(p.get("name") or p.get("trailName") or "").split("/")[-1])
        default = {"settings": {"isMultiRegionTrail": False, "includeGlobalServiceEvents": True, "homeRegion": r.get("awsRegion", "")}, "selectors": None, "logging": True}
        assumed = key not in state and call != "CreateTrail"
        if assumed:
            state[key] = default
        before = recorders()
        if call == "DeleteTrail":
            del state[key]
        else:
            t = dict(state.get(key, default))
            if call in ("CreateTrail", "UpdateTrail"):
                t["settings"] = {**t["settings"], **{k: p[k] for k in _TRAIL_SETTINGS if k in p}}
            elif call == "PutEventSelectors":
                t["selectors"] = {k: p[k] for k in ("eventSelectors", "advancedEventSelectors") if p.get(k)}
            else:
                t["logging"] = call == "StartLogging"
            state[key] = t
        yield Followed(r, compare(before, recorders(), classes), assumed)


def records_lost(events: Iterable[Mapping[str, str]], before: Sequence[Recorder], after: Sequence[Recorder]) -> tuple[int, int, int]:
    """Replay past events through both configurations: (recorded before, missing in some recorder, missing everywhere)."""
    now = {r.name: r.region for r in after}
    total = some = every = 0
    for e in events:
        held = [r.name for r in before if records(r.region, e)]
        if held:
            total += 1
            some += any(not records(now.get(n, ()), e) for n in held)
            every += not any(records(r.region, e) for r in after)
    return total, some, every
