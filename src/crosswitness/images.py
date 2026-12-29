"""Copies of disks and snapshots for VEPA's runner (:mod:`crosswitness.copier`): read block by block, stored once, restored exactly.

An image is read with calls that change no data: the EBS direct APIs for AWS, a time-limited read link for Azure. The vault keeps
every block once, under its SHA-256 (``blocks/ab/abcd...``), and for every image a record with its size and the hash of each block.
All-zero blocks are noted and not stored. So the next snapshot of a volume costs only what changed, and :func:`restore` gives back
the whole image and its SHA-256.

* **EBS** (:func:`aws_snapshots`, :func:`aws_backup_points`): ListSnapshotBlocks names the blocks that hold data. If an earlier
  snapshot of the same volume is in the vault and still exists, ListChangedBlocks names what changed since, and only that is read.
  Each block comes with a SHA-256 from AWS, which must match. A snapshot can be read when it is complete, not when it is started;
  its record carries both times. Archived snapshots cannot be read with these APIs (Amazon EBS User Guide).
* **Azure** (:func:`azure_snapshots`, :func:`azure_disks`): a read link (beginGetAccess) that lasts ``link_s`` seconds. Opening one
  changes the resource's state, not its data, and a disk cannot be attached to a VM while its link is open, so links are short. They
  are never closed early: closing ends every link of the resource, also the owner's. The address of a link is a credential: it is
  neither printed nor stored. A disk of a running VM has no read link; it is reported, not retried.

What a snapshot holds cannot change, so an interrupted copy of one goes on where it stopped. A disk's copy starts again.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

EBS_BLOCK, AZURE_BLOCK = 512 * 1024, 4 * 2**20      # Azure: the largest range that comes with a checksum
WORKERS = 8
LINK_S = 900
TRIES = 5


class ImageError(ValueError):
    """An image could not be read, or a stored one is not whole."""


@dataclass(frozen=True)
class Image:
    """How to read a disk or snapshot. ``listing`` returns the blocks that may hold data, index -> token, and, if the image
    ``base`` is given, the indexes that changed since it (else ``None``). A block that is not listed is all zeros."""
    size: int
    block: int
    listing: Callable[[], tuple[dict[int, str], set[int] | None]]
    fetch: Callable[[int, str], bytes]
    base: str | None = None
    fixed: bool = True                      # the content cannot change: an interrupted copy may go on
    form: str = "raw"


# --- the vault's side -------------------------------------------------------------------------------------------------

def _path(folder: Path, sha: str) -> Path:
    return folder / "blocks" / sha[:2] / sha


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    tmp.write_bytes(data)
    tmp.replace(path)


def _parallel(fn: Callable, todo: Iterable, workers: int) -> Iterator:
    """Results in order, with a bounded number of calls under way."""
    with ThreadPoolExecutor(workers) as pool:
        waiting: deque = deque()
        try:
            for x in todo:
                waiting.append(pool.submit(fn, x))
                if len(waiting) >= 4 * workers:
                    yield waiting.popleft().result()
            while waiting:
                yield waiting.popleft().result()
        finally:
            for f in waiting:
                f.cancel()


def _lines(text: str) -> dict[int, str]:
    """index -> SHA-256, or "-" for a block of zeros. A line that a crash cut off is left out."""
    return {int(m[1]): m[2] for m in re.finditer(r"^(\d+) ([0-9a-f]{64}|-)$", text, re.M)}


def read_record(raw: bytes) -> tuple[dict, dict[int, str]]:
    head, _, rest = raw.decode("ascii").partition("\n")
    return json.loads(head), _lines(rest)


def store(folder: Path, name: str, img: Image, base: Mapping[int, str] | None = None, workers: int = WORKERS) -> tuple[bytes, int]:
    """Read ``img`` and write what the vault does not hold yet. Returns the image's record and the number of bytes written.
    ``base``: the blocks of the image ``img.base``, from its record."""
    known, changed = img.listing()
    base = {} if base is None or changed is None else base
    partial = folder / "partial" / hashlib.sha256(name.encode("utf-8")).hexdigest()
    partial.parent.mkdir(parents=True, exist_ok=True)
    done: dict[int, str] = {}
    if img.fixed and partial.exists():
        done = {i: s for i, s in _lines(partial.read_text(encoding="ascii")).items() if i in known and (s == "-" or _path(folder, s).exists())}
    kept = {i: base[i] for i in known if i in base and i not in changed and i not in done}
    todo = [i for i in sorted(known) if i not in done and i not in kept]
    zeros, new = bytes(img.block), 0
    with open(partial, "a" if done else "w", encoding="ascii", newline="\n") as notes:
        for i, data in zip(todo, _parallel(lambda i: img.fetch(i, known[i]), todo, workers)):
            if len(data) != min(img.block, img.size - i * img.block):
                raise ImageError(f"block {i} has {len(data)} bytes")
            sha = "-" if data == zeros[:len(data)] else hashlib.sha256(data).hexdigest()
            if sha != "-" and not (p := _path(folder, sha)).exists():
                _write(p, data)
                new += len(data)
            done[i] = sha
            notes.write(f"{i} {sha}\n")
    done.update(kept)
    head = {"image": name, "size": img.size, "block": img.block, "form": img.form, "base": img.base if kept else None, "read": len(todo)}
    record = json.dumps(head, sort_keys=True) + "\n" + "".join(f"{i} {done[i]}\n" for i in sorted(done))
    partial.unlink()
    return record.encode("ascii"), new


def check(folder: Path, record: bytes, seen: dict[str, bool]) -> list[int]:
    """Indexes of the blocks that are missing or changed. ``seen`` remembers blocks that were read before."""
    bad = []
    for i, sha in read_record(record)[1].items():
        if sha != "-" and sha not in seen:
            p = _path(folder, sha)
            seen[sha] = p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == sha
        if sha != "-" and not seen[sha]:
            bad.append(i)
    return bad


def restore(folder: Path, record: bytes, out: Path) -> str:
    """Write the image to ``out`` and return its SHA-256. Every block is checked against its hash."""
    head, blocks = read_record(record)
    if out.exists():
        raise ImageError(f"{out} exists; not overwriting")
    tmp, whole = out.with_name(out.name + ".part"), hashlib.sha256()
    zeros = bytes(head["block"])
    with open(tmp, "wb") as f:
        for i in range(-(-head["size"] // head["block"])):
            n = min(head["block"], head["size"] - i * head["block"])
            data = zeros[:n]
            if (sha := blocks.get(i, "-")) != "-":
                data = _path(folder, sha).read_bytes() if _path(folder, sha).is_file() else b""
                if hashlib.sha256(data).hexdigest() != sha or len(data) != n:
                    raise ImageError(f"block {i} is missing or changed")
            f.write(data)
            whole.update(data)
    tmp.replace(out)
    return whole.hexdigest()


# --- AWS --------------------------------------------------------------------------------------------------------------

def _all(call: Callable, key: str, token: str = "NextToken", **kw) -> list:
    out = []
    while True:
        page = call(**kw)
        out += page.get(key) or []
        if not page.get(token):
            return out
        kw[token] = page[token]


def _error(e: Exception) -> str:
    r = getattr(e, "response", None)
    return str(r.get("Error", {}).get("Code", "")) if isinstance(r, dict) else ""


def ebs_image(ebs, snapshot: str, gib: int, base: str | None = None) -> Image:
    def listing():
        # Listing a snapshot again voids the tokens of the listing before (Amazon EBS User Guide, "Block tokens"): the last one counts.
        changed = None
        if base:
            try:
                changed = {b["BlockIndex"] for b in _all(ebs.list_changed_blocks, "ChangedBlocks", FirstSnapshotId=base, SecondSnapshotId=snapshot, MaxResults=10000)}
            except Exception as e:  # noqa: BLE001
                if _error(e) != "ValidationException":      # not of one lineage, for example a copied snapshot: read it whole
                    raise
        return {b["BlockIndex"]: b["BlockToken"] for b in _all(ebs.list_snapshot_blocks, "Blocks", SnapshotId=snapshot, MaxResults=10000)}, changed

    def fetch(i, token):
        r = ebs.get_snapshot_block(SnapshotId=snapshot, BlockIndex=i, BlockToken=token)
        data = r["BlockData"].read()
        if r["ChecksumAlgorithm"] != "SHA256" or base64.b64encode(hashlib.sha256(data).digest()).decode() != r["Checksum"]:
            raise ImageError(f"block {i} does not match the checksum that came with it")
        return data
    return Image(gib * 2**30, EBS_BLOCK, listing, fetch, base)


def _base(rows: Iterable[Mapping], s: Mapping, have: Callable[[str], bool], name: Callable[[Mapping], str]) -> Mapping | None:
    """The newest earlier snapshot of the same volume that is in the vault and still in the account."""
    older = [r for r in rows if r.get("VolumeId") == s.get("VolumeId") and r["StartTime"] < s["StartTime"] and r["State"] == "completed"
             and r.get("StorageTier") != "archive" and have(name(r))]
    return max(older, key=lambda r: r["StartTime"], default=None)


def _stamp(t) -> float | None:
    return None if t is None else t.timestamp()


def _snapshot_items(aws: Mapping, rows: list[Mapping], every: list[Mapping], have, name, times, cap: float):
    from .copier import Item
    for s in rows:
        key, (at, arrived) = name(s), times(s)
        if have(key):
            yield Item(key, at, arrived=arrived)
        elif s["State"] in ("pending", "recovering"):
            continue                                        # not readable yet: the next pass takes it
        elif s["State"] != "completed" or s.get("StorageTier") == "archive":
            yield Item(key, at, never="archived" if s["State"] == "completed" else f"in state {s['State']}")
        elif s["VolumeSize"] * 2**30 > cap:
            yield Item(key, at, never=f"{s['VolumeSize']} GiB, larger than max_gib")
        else:
            b = _base(every, s, have, name)
            yield Item(key, at, arrived=arrived, base=b and name(b),
                       image=lambda s=s, b=b: ebs_image(aws["ebs"], s["SnapshotId"], s["VolumeSize"], b and b["SnapshotId"]))


def aws_snapshots(aws: Mapping, p: Mapping):
    """The account's EBS snapshots, the newest first. ``only``: a regular expression that the snapshot id or description must
    match. ``skip_backups``: leave the snapshots of AWS Backup to :func:`aws_backup_points`. ``max_gib``: larger ones are reported."""
    only = re.compile(p.get("only", ""))

    def read(since, until, have):
        rows = _all(aws["ec2"].describe_snapshots, "Snapshots", OwnerIds=["self"], MaxResults=1000)
        mine = [s for s in rows if only.search(f"{s['SnapshotId']} {s.get('Description', '')}")
                and not (p.get("skip_backups") and any(t["Key"].startswith("aws:backup:") for t in s.get("Tags", [])))]
        mine.sort(key=lambda s: s["StartTime"], reverse=True)
        yield from _snapshot_items(aws, mine, rows, have, lambda s: s["SnapshotId"],
                                   lambda s: (s["StartTime"].timestamp(), _stamp(s.get("CompletionTime"))), p.get("max_gib", 1024) * 2**30)
    read.lists_all = True
    return read


def aws_backup_points(aws: Mapping, p: Mapping):
    """The recovery points of AWS Backup that are EBS snapshots, or machine images made of them. No read-only call returns the
    content of other kinds (databases, file systems, S3); they are reported."""
    def read(since, until, have):
        from .copier import Item
        for v in _all(aws["backup"].list_backup_vaults, "BackupVaultList", MaxResults=1000):
            behind: dict[str, tuple[str, float, float | None]] = {}             # snapshot -> (recovery point, begun, finished)
            try:
                points = _all(aws["backup"].list_recovery_points_by_backup_vault, "RecoveryPoints", BackupVaultName=v["BackupVaultName"], MaxResults=1000)
            except Exception as e:  # noqa: BLE001 - one closed vault must not hide the others
                yield Item(f"backup vault {v['BackupVaultName']}", 0.0, error=_error(e) or type(e).__name__)
                continue
            for r in sorted(points, key=lambda r: r["CreationDate"], reverse=True):
                arn, at, kind = r["RecoveryPointArn"], r["CreationDate"].timestamp(), r["RecoveryPointArn"].split(":")[-1].split("/")[0]
                if r.get("Status") in ("CREATING", "PARTIAL"):
                    continue
                try:
                    ids = [arn.split("/")[-1]] if kind == "snapshot" else [
                        d["Ebs"]["SnapshotId"] for i in _all(aws["ec2"].describe_images, "Images", ImageIds=[arn.split("/")[-1]])
                        for d in i.get("BlockDeviceMappings", []) if d.get("Ebs", {}).get("SnapshotId")] if kind == "image" else []
                except Exception as e:  # noqa: BLE001
                    yield Item(arn, at, error=_error(e) or type(e).__name__)
                    continue
                if not ids:
                    yield Item(arn, at, never=f"a recovery point of type {r.get('ResourceType', '?')}")
                behind.update({i: (arn, at, _stamp(r.get("CompletionDate"))) for i in ids})
            if behind:
                rows = _all(aws["ec2"].describe_snapshots, "Snapshots", OwnerIds=["self"], MaxResults=1000)
                mine = sorted((s for s in rows if s["SnapshotId"] in behind), key=lambda s: s["StartTime"], reverse=True)
                yield from _snapshot_items(aws, mine, mine, have, lambda s: f"{behind[s['SnapshotId']][0]}#{s['SnapshotId']}",
                                           lambda s: behind[s["SnapshotId"]][1:], p.get("max_gib", 1024) * 2**30)
    read.lists_all = True
    return read


# --- Azure ------------------------------------------------------------------------------------------------------------

def _http(url: str, headers: Mapping[str, str]) -> tuple[int, Mapping[str, str], bytes]:
    """One GET. The address is a credential, so an error names only its kind."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=dict(headers)), timeout=300) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, b""
    except Exception as e:  # noqa: BLE001 - a broken connection is tried again
        return 0, {"x-ms-error-code": type(e).__name__}, b""


def _get(d: Mapping, name: str):
    """Azure CLI writes some names in another case than the API."""
    return next((v for k, v in d.items() if k.lower() == name.lower()), None)


class Link:
    """A read link to one disk or snapshot, opened when it is needed and again when it has run out."""

    def __init__(self, az: Callable[[list], str], kind: str, resource: str, seconds: int, http: Callable = _http, sleep: Callable = time.sleep):
        self._az, self._what, self._seconds, self._http, self._sleep = az, (kind, resource), seconds, http, sleep
        self._url, self._lock = "", threading.Lock()

    def _open(self, old: str) -> str:
        with self._lock:
            if self._url == old:                            # else another thread has opened a new one meanwhile
                kind, resource = self._what
                out = json.loads(self._az([kind, "grant-access", "--ids", resource, "--access-level", "Read", "--duration-in-seconds", str(self._seconds)]))
                self._url = _get(out, "accessSAS") or ""
                if not self._url.startswith("https://"):
                    raise ImageError("Azure returned no read link")
            return self._url

    def get(self, query: str, headers: Mapping[str, str]) -> tuple[Mapping[str, str], bytes]:
        url = self._url or self._open("")
        for n in range(TRIES):
            status, head, body = self._http(url + query, {"x-ms-version": "2021-12-02", **headers})
            if status in (200, 206):
                return head, body
            if status == 403 and n < TRIES - 1:
                url = self._open(url)                       # it has run out
            elif status in (0, 408, 429, 500, 502, 503, 504):
                self._sleep(2.0**n)
            else:
                break
        raise ImageError(f"the read link answered {status or 'nothing'} {head.get('x-ms-error-code', '') if head else ''}".strip())


def azure_image(link: Link, fixed: bool) -> Image:
    first, _ = link.get("", {"x-ms-range": "bytes=0-511"})
    size = int(first["Content-Range"].split("/")[-1])

    def listing():
        """The blocks with pages in use. Some of the others are read too: if one holds data, the list is not to be trusted."""
        blocks, marker, every = {}, "", dict.fromkeys(range(-(-size // AZURE_BLOCK)), "")
        try:
            while True:
                _, xml = link.get(f"&comp=pagelist&maxresults=10000{'&marker=' + urllib.parse.quote(marker) if marker else ''}", {})
                tree = ET.fromstring(xml)
                for r in tree.iter("PageRange"):
                    a, b = int(r.findtext("Start")), int(r.findtext("End"))
                    blocks.update(dict.fromkeys(range(a // AZURE_BLOCK, b // AZURE_BLOCK + 1), ""))
                marker = tree.findtext("NextMarker") or ""
                if not marker:
                    break
        except (ImageError, ET.ParseError):                 # no list: read everything
            return every, None
        rest = [i for i in every if i not in blocks]
        return (every if any(fetch(i, "").strip(b"\0") for i in rest[::max(1, len(rest) // 8)]) else blocks), None

    def fetch(i, _):
        a = i * AZURE_BLOCK
        head, data = link.get("", {"x-ms-range": f"bytes={a}-{min(a + AZURE_BLOCK, size) - 1}", "x-ms-range-get-content-md5": "true"})
        md5 = head.get("Content-MD5")
        if md5 and base64.b64encode(hashlib.md5(data).digest()).decode() != md5:  # noqa: S324 - Azure's transfer check, not our hash
            raise ImageError(f"block {i} does not match the checksum that came with it")
        return data
    return Image(size, AZURE_BLOCK, listing, fetch, fixed=fixed, form="vhd")


def _azure(az: Callable[[list], str], p: Mapping, kind: str, http: Callable, sleep: Callable):
    from .copier import Item, _posix
    only, cap = re.compile(p.get("only", "")), p.get("max_gib", 1024) * 2**30

    def read(since, until, have):
        # Azure CLI 2.94.1 lists disks by resource group only (found on Azure, 29 Dec 2026).
        groups = [g["name"] for g in json.loads(az(["group", "list"]))] if kind == "disk" else [None]
        rows = [r for g in groups for r in json.loads(az([kind, "list", *(["--resource-group", g] if g else [])])) if only.search(r["id"])]
        when = lambda r: kind == "disk" and _get(r, "lastOwnershipUpdateTime") or r["timeCreated"]
        for r in sorted(rows, key=when, reverse=True):
            key, at, state = f"{r['id']}@{when(r)}", _posix(when(r)), r.get("diskState") or ""
            if have(key):
                yield Item(key, at)
            elif state in ("Attached", "Frozen", "ActiveSASFrozen"):
                yield Item(key, at, never="attached to a running VM")
            elif state in ("ReadyToUpload", "ActiveUpload"):
                yield Item(key, at, never="still being filled")
            elif (r.get("diskSizeBytes") or 0) > cap:
                yield Item(key, at, never=f"{r['diskSizeBytes'] / 2**30:.0f} GiB, larger than max_gib")
            else:
                yield Item(key, at, image=lambda r=r: azure_image(Link(az, kind, r["id"], int(p.get("link_s", LINK_S)), http, sleep), kind == "snapshot"))
    read.lists_all = kind == "snapshot"                     # a disk gets a new name whenever it was attached: the old one is not gone
    return read


def azure_snapshots(az: Callable[[list], str], p: Mapping, http: Callable = _http, sleep: Callable = time.sleep):
    """The subscription's managed snapshots, the newest first. ``only``: a regular expression that the resource id must match."""
    return _azure(az, p, "snapshot", http, sleep)


def azure_disks(az: Callable[[list], str], p: Mapping, http: Callable = _http, sleep: Callable = time.sleep):
    """The subscription's managed disks that no running VM uses. A disk is read once, and again after it was attached: in between
    nothing can write to it."""
    return _azure(az, p, "disk", http, sleep)
