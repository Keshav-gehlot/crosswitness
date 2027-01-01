"""TALLY: what was read while the log was off?

A provider books a request twice: as a record in a log, which an attacker can stop, and as an amount in a meter, which it
cannot. Azure Storage counts every response, by the minute, API and kind of credential (``Transactions``), and the bytes that
they carried, as a sum, a smallest and a largest value (``Egress``). Nobody has to switch this on, we found no setting that
switches it off, and it is kept for 93 days. The S3 usage report gives requests and bytes per bucket, operation and hour.
Investigators use such meters to say *how much* left. TALLY works out *what* left, from the meter and a listing of names and
sizes. It only reads.

**Counting** (:func:`missing`). Records that a log lacks = responses metered - records found. No sampling, no list of attacks.

**Bounds that hold for every reader** (:func:`bound`, Theorem 4). A response concerns one blob, and a blob read in full weighs
at least its size. So Q responses with B bytes touch at most Q blobs; none larger than B was read in full; and of any set of
blobs at most as many were read in full as its smallest members fit into B. Reading more can only raise these numbers.

**Weighing.** A response weighs its body plus its header (a Microsoft answer, Q&A 172078; the documentation does not say, and
without headers everything below gets easier, because the overhead is then zero). Part of the header follows from the listing
(the digits of the length and of the range, the content type). The rest, the *overhead* h, is unknown but the same for all
responses to one client. So for the responses to one client these three do not depend on h: their number q, largest - smallest,
and sum - q·smallest. This fingerprint can be compared with the listing to the byte, although nobody measured h.

**Copies** (:func:`find`). A copying tool reads a stretch of the sorted listing: a container, a folder, the files with one
ending, or a part of these when it was interrupted. TALLY slides a window of q requests along the listing and keeps the windows
with the metered fingerprint. If they all hold the same blobs, the copy is *named*. What all of them hold was read in any case.
:func:`chance` measures how often as many blobs, picked at random, would have fitted a copy too. If no copy fits,
:func:`find_two` looks for two whole folders or endings that one client copied in the same session. One of the two holds the
smallest response; for each candidate that gives the overhead, hence the exact count and sum of the other, which is looked up.

**Single reads** (:func:`singles`). In a minute with up to three responses the weight of each is known: smallest, largest, and the
rest of the sum. TALLY keeps every overhead that turns all known weights of a session into blobs; after a few reads only one is
left. A read is named if one blob is left for it. Whatever is listed as possible could have been read: no method can say more
from the same readings.

Copies and single reads are named on the premise that whole blobs were read, by the clients listed here, and that the listing is
from the time of the reads (VEPA's reader ``azure_listing`` keeps one whenever it changed). A reader who asks for
odd pieces or adds requests can make TALLY find nothing, or forge the fingerprint of another copy. The count and the bounds do
not depend on that premise.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from array import array
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from itertools import accumulate
from pathlib import Path

MIB = 1 << 20
OVERHEAD = (150, 1500)          # header bytes that the listing does not show: the range tried for an unknown client


class TallyError(ValueError):
    pass


@dataclass(frozen=True)
class Client:
    """How a client fetches a whole blob: the bytes of its first request and of each later one (0: one request without a range)."""
    first: int = 0
    later: int = 0
    skips_empty: bool = False   # sends no request for an empty blob


# AzCopy 10.32.2, rclone 1.76.0 and the Python SDK 12.31.1 were observed; the .NET values are from its documentation.
CLIENTS = {"one request per blob": Client(),                          # browser, curl, rclone up to 256 MiB
           "AzCopy": Client(8 * MIB, 8 * MIB, skips_empty=True),
           "Azure CLI, Python SDK": Client(32 * MIB, 4 * MIB),
           ".NET SDK": Client(256 * MIB, 4 * MIB)}


@dataclass(frozen=True, slots=True)
class Blob:
    name: str
    size: int
    extra: int = 0              # header bytes that follow from the listing (content type, metadata, ...)
    hashed: bool = False        # a stored MD5 is returned too, in a longer header when a range was asked for


@dataclass(frozen=True, slots=True)
class Reading:
    """What a meter shows for some responses, or would show. ``least`` and ``most`` are None if the meter lacks them."""
    count: int
    total: int
    least: int | None = None
    most: int | None = None

    def __add__(self, other: Reading) -> Reading:
        if not self.count or not other.count:
            return self if self.count else other
        pair = lambda f, a, b: None if a is None or b is None else f(a, b)
        return Reading(self.count + other.count, self.total + other.total, pair(min, self.least, other.least), pair(max, self.most, other.most))


NOTHING = Reading(0, 0)


def together(readings: Iterable[Reading]) -> Reading:
    out = NOTHING
    for r in readings:
        out = out + r
    return out


def sessions(minutes: Mapping[int, Reading], idle: int = 1) -> list[dict[int, Reading]]:
    """Stretches of activity, separated by at least ``idle`` minutes without a response."""
    out: list[dict[int, Reading]] = []
    last = None
    for t in sorted(t for t, r in minutes.items() if r.count):
        if last is None or t - last > idle:
            out.append({})
        out[-1][t] = minutes[t]
        last = t
    return out


# --- counting and bounds ----------------------------------------------------------------------------------------------

def missing(metered: Mapping[int, int], logged: Mapping[int, int]) -> dict[int, int]:
    """Records that the log lacks: {minute: responses metered - records found}, without the minutes where both agree."""
    return {t: metered.get(t, 0) - logged.get(t, 0) for t in sorted({*metered, *logged}) if metered.get(t, 0) != logged.get(t, 0)}


@dataclass(frozen=True)
class Bound:
    touched: int                # at most this many blobs were read at all
    in_full: int                # at most this many were read in full
    too_large: int              # this many are larger than all that left: none of them was read in full


def bound(r: Reading, sizes: Iterable[int]) -> Bound:
    """What any reader can have read of the blobs with these sizes."""
    s = sorted(sizes)
    k = used = 0
    while k < min(len(s), r.count) and used + s[k] <= r.total:
        used += s[k]
        k += 1
    return Bound(min(r.count, len(s)), k, sum(x > r.total for x in s))


# --- weights ----------------------------------------------------------------------------------------------------------

def requests(b: Blob, how: Client, header: bool = True) -> list[int]:
    """The weight, without the overhead, of every response when a client reads the whole blob. ``header``: the meter counts
    headers (Azure's ``Egress``); if not, a response weighs its body."""
    if b.size == 0 and how.skips_empty:
        return []
    if not how.first or b.size == 0:
        return [b.size + (len(str(b.size)) + b.extra + 39 * b.hashed if header else 0)]
    out, start = [], 0
    while start < b.size:
        end = min(b.size, start + (how.later if start else how.first))
        out.append(end - start + (len(str(end - start)) + len(f"{start}-{end - 1}/{b.size}") + b.extra + 49 * b.hashed if header else 0))
        start = end
    return out


def _one(ws: Sequence[int]) -> Reading:
    return Reading(len(ws), sum(ws), min(ws), max(ws)) if ws else NOTHING


def weigh(blobs: Iterable[Blob], how: Client, overhead: int, header: bool = True) -> Reading:
    """What the meter shows when a client reads these blobs."""
    return _one([x + overhead for b in blobs for x in requests(b, how, header)])


def overheads(r: Reading, bare: Reading, slack: int = 0, allowed: tuple[int, int] = OVERHEAD) -> range:
    """Every overhead with which responses that weigh ``bare`` read as ``r``. ``slack``: bytes by which one response may differ."""
    lo, hi = [allowed[0], -((bare.total - r.total) // r.count) - slack], [allowed[1], (r.total - bare.total) // r.count + slack]
    for seen, own in ((r.least, bare.least), (r.most, bare.most)):
        if seen is not None:
            lo.append(seen - own - slack)
            hi.append(seen - own + slack)
    return range(max(lo), min(hi) + 1)


# --- the listing and its windows --------------------------------------------------------------------------------------

def _folder(name: str) -> str:
    return name[:name.rfind("/") + 1]


def _ending(name: str) -> str:
    base = name[name.rfind("/") + 1:]
    return base[base.rfind("."):].lower() if "." in base[1:] else ""


def orders(blobs: Sequence[Blob]) -> dict[str, list[Blob]]:
    """The orders in which a copy is one stretch. By name, a folder with all below it is a stretch; folder by folder, so is a
    folder without its subfolders. Each also for the files with one ending."""
    by_name = sorted(blobs, key=lambda b: b.name)
    by_folder = sorted(blobs, key=lambda b: (_folder(b.name), b.name))
    out = {"": by_name}
    if by_folder != by_name:
        out["folder by folder"] = by_folder
    groups: dict[str, list[Blob]] = defaultdict(list)
    for b in by_name:
        groups[_ending(b.name)].append(b)
    for e, g in sorted(groups.items()):
        if e and 1 < len(g) < len(blobs):
            out[f"*{e}"] = g
            other = sorted(g, key=lambda b: (_folder(b.name), b.name))
            if other != g:
                out[f"*{e}, folder by folder"] = other
    return out


class Listing:
    """An account's listing, prepared for sliding windows. Clients that would send the same requests for every blob in it are
    tried once."""

    def __init__(self, blobs: Sequence[Blob], clients: Mapping[str, Client] = CLIENTS, header: bool = True):
        self.blobs, self.header = list(blobs), header
        if len({b.name for b in self.blobs}) != len(self.blobs):
            raise TallyError("names must be unique; for blob versions, add the version to the name")
        self.orders = orders(self.blobs)
        largest, empty = max((b.size for b in self.blobs), default=0), any(not b.size for b in self.blobs)
        self.clients: dict[str, Client] = {}
        tried = set()
        for name, how in clients.items():
            whole = how.first >= largest                 # then a range only adds to the header
            same = ((header and how.first > 0) if not how.first or whole else (how.first, how.later), empty and how.skips_empty)
            if same not in tried:
                tried.add(same)
                self.clients[name] = how
        self.one = {c: {b.name: _one(requests(b, how, header)) for b in self.blobs} for c, how in self.clients.items()}
        self._whole: dict[str, dict] = {}
        self._running: dict[tuple[str, str], tuple] = {}

    def whole(self, client: str) -> dict[tuple[str, str, bool], Reading]:
        """What a copy of each whole folder weighs: {(folder, ending or "", without subfolders?): reading}. Of copies that hold
        the same blobs only one is kept."""
        if client not in self._whole:
            sums: dict[tuple[str, str, bool], list[int]] = {}
            for b in self.orders[""]:
                w, e, home = self.one[client][b.name], _ending(b.name), _folder(b.name)
                if not w.count:
                    continue
                cuts = [0, *(i + 1 for i, c in enumerate(b.name) if c == "/")]
                keys = [(b.name[:c], x, False) for c in cuts for x in {"", e}] + [(home, x, True) for x in {"", e}]
                mark = hash(b.name)
                for k in keys:
                    v = sums.setdefault(k, [0, 0, w.least, w.most, 0])
                    v[0] += w.count
                    v[1] += w.total
                    v[2] = min(v[2], w.least)
                    v[3] = max(v[3], w.most)
                    v[4] ^= mark
            kept, seen = {}, set()
            for k in sorted(sums, key=lambda k: (k[2], bool(k[1]), -len(k[0]))):
                v = sums[k]
                if (v[0], v[1], v[4]) not in seen:
                    seen.add((v[0], v[1], v[4]))
                    kept[k] = Reading(*v[:4])
            self._whole[client] = kept
        return self._whole[client]

    def members(self, key: tuple[str, str, bool], client: str) -> frozenset:
        folder, ending, flat = key
        return frozenset(b.name for b in self.blobs if b.name.startswith(folder) and (not flat or _folder(b.name) == folder)
                         and (not ending or _ending(b.name) == ending) and self.one[client][b.name].count)

    def _sums(self, client: str, label: str) -> tuple[array | None, array]:
        """Running sums of requests (None: one per blob) and of weights along an order."""
        if (client, label) not in self._running:
            ws = [self.one[client][b.name] for b in self.orders[label]]
            simple = all(w.count == 1 for w in ws)
            self._running[client, label] = (None if simple else array("q", accumulate((w.count for w in ws), initial=0)),
                                            array("q", accumulate((w.total for w in ws), initial=0)))
        return self._running[client, label]

    def windows(self, count: int, low: float = 0, high: float = float("inf")) -> Iterator[tuple[str, str, int, int, int]]:
        """(client, order, start, end, total) of every window whose blobs take exactly ``count`` requests and weigh between
        ``low`` and ``high`` together."""
        for client in self.clients:
            for label, order in self.orders.items():
                n, t = self._sums(client, label)
                if n is None:
                    if len(order) >= count:
                        for i, (a, b) in enumerate(zip(t, t[count:])):
                            if low <= b - a <= high:
                                yield client, label, i, i + count, b - a
                elif n[-1] >= count:
                    j, end = 0, len(order)
                    for i in range(end):
                        need = n[i] + count
                        while j < end and n[j] < need:
                            j += 1
                        if n[j] == need and low <= t[j] - t[i] <= high:
                            yield client, label, i, j, t[j] - t[i]


# --- copies -----------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Copy:
    """A copy that fits the meter."""
    what: str
    client: str
    overhead: int
    blobs: frozenset = field(repr=False)              # names


@dataclass(frozen=True)
class Finding:
    copies: tuple[Copy, ...]
    read: frozenset             # blobs in every copy that fits
    possible: frozenset         # blobs in some copy that fits, but not in all

    @property
    def named(self) -> bool:
        return bool(self.copies) and not self.possible


def find(r: Reading, listing: Listing, slack: int = 0, allowed: tuple[int, int] | None = None) -> Finding:
    """Every copy that reads as ``r`` on the meter. If the responses were those of a copy by a listed client, it is among them."""
    allowed = allowed or (OVERHEAD if listing.header else (0, 0))
    found: dict[tuple[str, frozenset], Copy] = {}
    if r.count > 0:
        for client, label, i, j, total in listing.windows(r.count, r.total - (allowed[1] + slack) * r.count, r.total - (allowed[0] - slack) * r.count):
            if not slack and (r.total - total) % r.count:
                continue
            order = listing.orders[label]
            part = [w for b in order[i:j] if (w := listing.one[client][b.name]).count]
            hs = overheads(r, Reading(r.count, total, min(p.least for p in part), max(p.most for p in part)), slack, allowed)
            if hs:
                names = frozenset(b.name for b in order[i:j] if listing.one[client][b.name].count)
                found.setdefault((client, names), Copy(_describe(label, order, i, j), client, hs[0], names))
    sets = [c.blobs for c in found.values()]
    read = frozenset.intersection(*sets) if sets else frozenset()
    return Finding(tuple(found.values()), read, frozenset().union(*sets) - read)


def find_two(r: Reading, listing: Listing, allowed: tuple[int, int] | None = None) -> Finding:
    """Two whole folders or endings, copied by one client in one session. Linear in the number of folders."""
    allowed = allowed or (OVERHEAD if listing.header else (0, 0))
    found: dict[tuple[str, frozenset], Copy] = {}
    for client in listing.clients:
        whole = listing.whole(client)
        by_sum: dict[tuple[int, int], list] = defaultdict(list)
        for key, w in whole.items():
            by_sum[w.count, w.total].append(key)
        for a, wa in whole.items():
            if wa.count >= r.count:
                continue
            h = r.least - wa.least if r.least is not None else allowed[0]
            if not allowed[0] <= h <= allowed[1]:
                continue
            for b in by_sum.get((r.count - wa.count, r.total - r.count * h - wa.total), ()):
                both = wa + whole[b]
                if (r.least is None or both.least + h == r.least) and (r.most is None or both.most + h == r.most):
                    na, nb = listing.members(a, client), listing.members(b, client)
                    if na & nb:
                        continue
                    found.setdefault((client, na | nb), Copy(" and ".join(sorted(map(_title, (a, b)))), client, h, na | nb))
    sets = [c.blobs for c in found.values()]
    read = frozenset.intersection(*sets) if sets else frozenset()
    return Finding(tuple(found.values()), read, frozenset().union(*sets) - read)


def _title(key: tuple[str, str, bool]) -> str:
    folder, ending, flat = key
    return f"{folder or 'everything'}{' without subfolders' if flat else ''}{f' (*{ending})' if ending else ''}"


def _describe(label: str, order: Sequence[Blob], i: int, j: int) -> str:
    """A window in words: the folder that it is, or else its first and last name."""
    pattern = label.partition(",")[0] if label.startswith("*") else ""
    flat = "folder by folder" in label
    first, last = order[i].name, order[j - 1].name
    common = first
    while not last.startswith(common):
        common = common[:-1]
    common = _folder(common)
    inside = (lambda b: _folder(b.name) == common) if flat else (lambda b: b.name.startswith(common))
    if (i and inside(order[i - 1])) or (j < len(order) and inside(order[j])) or not all(map(inside, (order[i], order[j - 1]))):
        what = first if j - i == 1 else f"{first} to {last}"
    else:
        what = f"{common or 'everything'}{' without subfolders' if flat else ''}"
    return what + (f" ({pattern})" if pattern else "")


def _keys(count: int, listing: Listing) -> dict[str, set]:
    """The fingerprints, per client, of all windows of ``count`` requests."""
    out: dict[str, set] = defaultdict(set)
    for (client, label), group in _grouped(listing.windows(count)):
        ws = [listing.one[client][b.name] for b in listing.orders[label]]
        low, high, end = deque(), deque(), 0           # sliding minimum and maximum
        for i, j, total in group:
            for k in range(end, j):
                if not ws[k].count:
                    continue
                while low and ws[low[-1]].least >= ws[k].least:
                    low.pop()
                while high and ws[high[-1]].most <= ws[k].most:
                    high.pop()
                low.append(k)
                high.append(k)
            end = max(end, j)
            while low[0] < i:
                low.popleft()
            while high[0] < i:
                high.popleft()
            out[client].add(fingerprint(Reading(count, total, ws[low[0]].least, ws[high[0]].most), listing.header))
    return out


def _grouped(windows):
    key, group = None, []
    for client, label, *rest in windows:
        if (client, label) != key:
            if group:
                yield key, group
            key, group = (client, label), []
        group.append(rest)
    if group:
        yield key, group


def fingerprint(r: Reading, header: bool = True) -> tuple:
    """What does not depend on the overhead. A meter without headers has none to cancel."""
    return (r.count, r.most - r.least, r.total - r.count * r.least) if header else (r.count, r.total)


def chance(count: int, listing: Listing, rng: random.Random, tries: int = 1000) -> float:
    """How often would ``count`` responses fit some copy although the blobs were picked at random from the same listing?"""
    keys = _keys(count, listing)
    hits = 0
    for _ in range(tries):
        client = rng.choice(list(listing.clients))
        n, picked = 0, []
        for b in rng.sample(listing.blobs, min(len(listing.blobs), 2 * count + 20)):
            w = listing.one[client][b.name]
            if w.count and n + w.count <= count:
                picked.append(w)
                n += w.count
            if n == count:
                break
        hits += n == count and any(fingerprint(together(picked), listing.header) in ks for ks in keys.values())
    return hits / tries


# --- single reads -----------------------------------------------------------------------------------------------------

def known(r: Reading) -> tuple[int, ...]:
    """The weights of single responses that a reading gives away."""
    if r.count == 1:
        return (r.total,)
    if r.count == 0 or r.least is None or r.most is None:
        return ()
    if r.count == 3:
        return tuple(sorted((r.least, r.total - r.least - r.most, r.most)))
    return (r.least,) * r.count if r.least == r.most else (r.least, r.most)


@dataclass(frozen=True)
class Singles:
    overheads: tuple[int, ...]                        # all that explain every known weight
    reads: tuple[tuple[int, frozenset], ...]          # (minute, the blobs that this response can have been)

    @property
    def read(self) -> frozenset:
        return frozenset(n for _, c in self.reads if len(c) == 1 for n in c)


def singles(minutes: Mapping[int, Reading], listing: Listing, client: str = "one request per blob", slack: int = 0,
            allowed: tuple[int, int] | None = None) -> Singles:
    """Reads of whole blobs by one client, in a session that no copy explains. Exact for minutes with up to three responses."""
    allowed = allowed or (OVERHEAD if listing.header else (0, 0))
    index: dict[int, set] = defaultdict(set)
    for b in listing.blobs:
        for x in requests(b, listing.clients[client], listing.header):
            index[x].add(b.name)
    seen = [(t, w) for t, r in sorted(minutes.items()) for w in known(r)]

    def fits(x: int) -> set:
        return index.get(x, set()) if not slack else set().union(*(index.get(x + d, ()) for d in range(-slack, slack + 1)))

    good = [h for h in range(allowed[0], allowed[1] + 1) if seen and all(fits(w - h) for _, w in seen)]
    return Singles(tuple(good), tuple((t, frozenset().union(*(fits(w - h) for h in good))) for t, w in seen) if good else ())


# --- Azure's own output ----------------------------------------------------------------------------------------------

READ_APIS = ("GetBlob", "ReadFile", "GetWebContent", "QueryBlobContents")     # those whose responses carry content


def azure_minutes(metrics: Mapping, api: str = "GetBlob") -> dict[str, dict[int, Reading]]:
    """{kind of credential: {minute: reading}} from ``az monitor metrics list --metrics Transactions Egress --interval PT1M
    --aggregation Total Minimum Maximum --filter "ApiName eq 'GetBlob' and Authentication eq '*'"``."""
    raw: dict[tuple[str, int], dict[str, dict]] = defaultdict(dict)
    for m in metrics["value"]:
        for series in m["timeseries"]:
            dims = {d["name"]["value"].lower(): d["value"] for d in series.get("metadatavalues", [])}
            if dims.get("apiname", api) != api:
                continue
            for p in series["data"]:
                if p.get("total"):
                    t = int(datetime.fromisoformat(p["timeStamp"].replace("Z", "+00:00")).timestamp()) // 60
                    raw[dims.get("authentication", ""), t][m["name"]["value"]] = p
    out: dict[str, dict[int, Reading]] = defaultdict(dict)
    for (kind, t), v in sorted(raw.items()):
        if "Transactions" in v and "Egress" in v:
            e = v["Egress"]
            out[kind][t] = Reading(int(v["Transactions"]["total"]), int(e["total"]), *(None if e.get(k) is None else int(e[k]) for k in ("minimum", "maximum")))
    return dict(out)


_OPTIONAL = {"contentEncoding": "Content-Encoding", "contentLanguage": "Content-Language", "contentDisposition": "Content-Disposition",
             "cacheControl": "Cache-Control"}


def azure_blobs(listing: Iterable[Mapping], container: str = "") -> list[Blob]:
    """Blobs from ``az storage blob list --include m`` with the header bytes that follow from each entry."""
    out = []
    for b in listing:
        p = b["properties"]
        s = p.get("contentSettings") or {}
        extra = len(s.get("contentType") or "")
        extra += sum(len(h) + len(s[k]) + 4 for k, h in _OPTIONAL.items() if s.get(k))
        extra += sum(len("x-ms-meta-") + len(k) + len(v) + 4 for k, v in (b.get("metadata") or {}).items())
        extra += 61 if p.get("blobTierChangeTime") else 0                      # x-ms-access-tier-change-time and a date
        out.append(Blob(f"{container}/{b['name']}" if container else b["name"], p["contentLength"], extra, bool(s.get("contentMd5"))))
    return out


def from_vault(vault, at: float | None = None) -> tuple[dict[str, dict[int, Reading]], list[Blob]]:
    """The same two inputs from VEPA's vault (readers ``azure_meter`` and ``azure_listing`` of :mod:`crosswitness.copier`): the last
    reading of every minute, and each container's last listing before ``at`` (POSIX seconds)."""
    kinds: dict[str, dict[int, Reading]] = defaultdict(dict)
    boxes: dict[str, list[Blob]] = {}
    held = lambda source: (json.loads(json.loads(line)["body"]) for f in sorted(Path(vault).glob(f"{source}/pass-*.jsonl"))
                           for line in f.read_text(encoding="utf-8").split("\n")[:-1])
    for b in held("azure.meter"):
        kinds[b["credential"]][b["minute"]] = Reading(b["count"], b["total"], b["least"], b["most"])
    for b in held("azure.blobs"):
        if at is None or b["seen"] <= at:
            boxes[b["container"]] = azure_blobs(b["blobs"], b["container"])
    return dict(kinds), [x for v in boxes.values() for x in v]


# --- command line ----------------------------------------------------------------------------------------------------

def report(minutes: Mapping[int, Reading], listing: Listing, rng: random.Random, logged: Mapping[int, int] | None = None) -> str:
    clock = lambda t: datetime.fromtimestamp(t * 60, timezone.utc).astimezone().strftime("%d %b %H:%M")
    all_, sizes, n = together(minutes.values()), [b.size for b in listing.blobs], len(listing.blobs)
    b = bound(all_, sizes)
    out = []
    if logged is not None:
        lost = sum(missing({t: r.count for t, r in minutes.items()}, logged).values())
        out.append(f"{lost} of {all_.count} responses have no record in the log.")
    out.append(f"At most {b.touched} of {n} blobs were read, at most {b.in_full} of them in full. {b.too_large} are larger than all {all_.total} bytes that left.")
    for s in sessions(minutes):
        r, when = together(s.values()), f"{clock(min(s))} to {clock(max(s) + 1)}"
        f = find(r, listing)
        if not f.copies and r.count > 3:
            f = find_two(r, listing)
        if f.named and r.count > 1:
            c, q = f.copies[0], chance(r.count, listing, rng)
            out.append(f"{when}: a copy of {c.what} ({len(f.read)} blobs; {c.client}). As many blobs picked at random fit a copy in {q:.1%} of trials.")
            continue
        one = singles(s, listing)
        if one.read:
            out.append(f"{when}: {r.count} responses; read were {', '.join(sorted(one.read))}.")
        elif f.copies:
            out.append(f"{when}: {r.count} responses; {len(f.copies)} copies fit, {len(f.read)} blobs are in all of them, {len(f.possible)} in some.")
        else:
            out.append(f"{when}: {r.count} responses; no copy and no set of whole blobs fits.")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness.tally", description="What was read, from Azure Storage metrics and blob listings.")
    ap.add_argument("metrics", help="output of 'az monitor metrics list' (see azure_minutes), or a VEPA vault")
    ap.add_argument("listing", nargs="*", help="output of 'az storage blob list', one file per container, named after it; not needed with a vault")
    ap.add_argument("--credential", help="only this kind of credential, for example SAS or AccountKey")
    ap.add_argument("--bodies-only", action="store_true", help="the meter leaves headers out (scripts/azure_meter_kit.py finds that out)")
    a = ap.parse_args(argv)
    if Path(a.metrics).is_dir():
        kinds, blobs = from_vault(a.metrics)
    else:
        kinds, blobs = azure_minutes(json.loads(Path(a.metrics).read_text(encoding="utf-8"))), []
    blobs += [b for f in a.listing for b in azure_blobs(json.loads(Path(f).read_text(encoding="utf-8")), Path(f).stem)]
    if not blobs:
        ap.error("a listing is needed")
    listing = Listing(blobs, header=not a.bodies_only)
    for kind, minutes in kinds.items():
        if a.credential in (None, kind):
            print(f"{kind or 'All credentials'}\n{report(minutes, listing, random.Random(0))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
