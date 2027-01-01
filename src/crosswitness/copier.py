"""VEPA v2's runner: make the copies of a plan on time, read-only, and say when a premise of its bound did not hold.

    python -m crosswitness.copier CONFIG.json                    # dry run: the plan and what would be read
    python -m crosswitness.copier CONFIG.json --execute --once   # one pass over every source
    python -m crosswitness.copier CONFIG.json --execute          # copy until stopped, one thread per source
    python -m crosswitness.copier CONFIG.json --check            # is everything in the vault as the custody log has it?
    python -m crosswitness.copier CONFIG.json --restore aws.ebs snap-1 disk.raw      # a copied disk or snapshot as one file

One pass over a source reads what is new there, stores what the vault does not hold yet, and adds one entry to the custody
log. The bound of :mod:`crosswitness.ahead` rests on three premises, and every pass checks them:

* **delay**: no record becomes readable later than D after its event. A pass reads back to 2·D before the last complete pass
  began, so a record that came later than D is copied all the same, and reported;
* **time**: when a pass ends, everything older than y was in the vault. If not, copies started too late or took too long;
* **floor**: a record that an earlier pass saw is still there while it is younger than the source's floor.

A pass that could not read everything keeps what it got and is not counted: the next one reads from the last complete pass.
One unreadable record therefore never stops the copying of the others.

Disks, snapshots and backups are read block by block (:mod:`crosswitness.images`). What no read-only call returns, such as the
disk of a running VM, is reported at every pass and does not make a pass incomplete.

The tests run this module on simulated sources and against botocore's Stubber; it has not run against a cloud account yet.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import images
from .ahead import AheadError, Source, Step, _span, load_deployment, plan, read_deployment
from .custody import CustodyLog, _exclusive, verify
from .tally import azure_minutes

DAY = 86400.0


class Incomplete(Exception):
    """The source was not read, or not read completely."""


@dataclass(frozen=True)
class Item:
    """One record (``body`` is text), one log file (bytes), or a disk or snapshot (``image`` says how to read it; ``base`` is the
    item that it shares blocks with). None of them: the vault holds it already, or ``error`` says why it could not be read, or
    ``never`` why no read-only call returns it."""
    id: str
    at: float                               # time of its oldest event (POSIX seconds)
    body: str | bytes | None = None
    arrived: float | None = None            # when it became readable, if the source says so
    error: str = ""
    never: str = ""
    image: Callable[[], images.Image] | None = None
    base: str | None = None


Reader = Callable[[float, float, Callable[[str], bool]], Iterable[Item]]    # (since, until, already copied?) -> items


@dataclass(frozen=True)
class Pass:
    start: float
    end: float
    since: float
    complete: bool
    new: int
    problems: tuple[str, ...]


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    tmp.write_bytes(data)
    os.replace(tmp, path)


class Copier:
    """Copies of one source. What the vault holds is read back from the passes' manifests, so a restart changes nothing.

    ``VAULT/<source>/pass-000001.json`` lists the new items of a pass with their SHA-256; the custody log holds the hash of
    that manifest. Log files are stored as they are, under their hash; records together in one file per pass; disks and
    snapshots as a list of blocks, each block once (:mod:`crosswitness.images`)."""

    def __init__(self, source: Source, step: Step, read: Reader, vault, *, floor: float | None = None, first_s: float | None = None,
                 actor: str = "vepa", clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep):
        self.source, self.step, self.read, self.floor = source, step, read, step.floor_s if floor is None else floor
        self.dir, self.log, self.actor = Path(vault) / source.name, CustodyLog(Path(vault) / "custody.jsonl"), actor
        self.clock, self.sleep = clock, sleep
        self.first_s = min(source.keeps_s, 90 * DAY) if first_s is None else first_s
        self.items: dict[str, float] = {}               # id -> arrival, or event time where the source gives no arrival
        self.images: dict[str, str] = {}                # id of a disk or snapshot -> its list of blocks
        self.gone: set[str] = set()                     # reported as no longer in the source
        self.started: float | None = None               # start of the last pass
        self.last: float | None = None                  # start of the last complete pass
        self.n = 0
        self._load()

    def _load(self) -> None:
        """Take in the manifests written since the last look, by this process before a restart or by another one."""
        while (f := self.dir / f"pass-{self.n + 1:06d}.json").exists():
            m = json.loads(f.read_text(encoding="utf-8"))
            self.items.update({i["id"]: i["at"] if i["arrived"] is None else i["arrived"] for i in m["items"]})
            self.images.update({i["id"]: i["file"] for i in m["items"] if i.get("image")})
            self.gone.update(m.get("gone", []))
            self.n, self.started = self.n + 1, m["start"]
            self.last = m["start"] if m["complete"] else self.last

    def exposed_since(self, now: float | None = None) -> float:
        """Events after this time may exist only in the source: what an attack now could destroy."""
        return -math.inf if self.last is None else min(self.clock() if now is None else now, self.last - self.source.delay_s)

    def next_start(self) -> float:
        """The plan's next start; soon again after a pass that was not complete."""
        if self.started is None:
            return self.clock()
        return self.started + self.step.every_s * (1.0 if self.last == self.started else 0.1)

    def copy(self) -> Pass:
        """One pass. Only one process at a time copies a source."""
        with _exclusive(self.dir / "copier"):
            self._load()
            return self._copy()

    def _copy(self) -> Pass:
        d, start, prev = self.source.delay_s, self.clock(), self.last
        since = start - self.first_s if prev is None else max(prev - 2 * d, start - self.source.keeps_s)
        seen, items, problems, unread, never, gone, late, size = set(), [], [], [], [], [], 0.0, 0
        name, complete = f"pass-{self.n + 1:06d}", True
        bundle = self.dir / f"{name}.jsonl.part"
        with open(bundle, "w", encoding="utf-8", newline="\n") as records:
            try:
                for it in self.read(since, start, self.items.__contains__):
                    seen.add(it.id)
                    if it.error:
                        unread.append(f"{it.id}: {it.error}")
                    if it.never:
                        never.append(f"{it.id}: {it.never}")
                    if (it.body is None and it.image is None) or it.id in self.items:
                        continue
                    if it.image is None:
                        raw = it.body.encode("utf-8") if isinstance(it.body, str) else it.body
                    else:
                        try:
                            raw, blocks = images.store(self.dir, it.id, it.image(), self._blocks(it.base))
                        except Exception as e:  # noqa: BLE001 - one unreadable disk must not hide the others
                            unread.append(f"{it.id}: {_code(e)}")
                            continue
                        size += blocks
                    sha, size = hashlib.sha256(raw).hexdigest(), size + len(raw)
                    if isinstance(it.body, str):
                        records.write(json.dumps({"id": it.id, "body": it.body}, ensure_ascii=False) + "\n")
                    else:
                        _write(self.dir / "files" / sha, raw)
                    items.append({"id": it.id, "at": it.at, "arrived": it.arrived, "sha256": sha,
                                  "file": f"{name}.jsonl" if isinstance(it.body, str) else f"files/{sha}", **({"image": True} if it.image else {})})
                    if it.image:
                        self.images[it.id] = f"files/{sha}"
                    self.items[it.id] = it.at if it.arrived is None else it.arrived
                    # Without an arrival time: a record that the last complete pass did not find although it was older than D.
                    late = max(late, it.arrived - it.at if it.arrived is not None else prev - it.at if prev is not None else 0.0)
            except Exception as e:  # noqa: BLE001 - whatever a provider answers, what was read is kept and the pass recorded
                problems.append(f"not read completely: {_code(e)}")
                complete = False
        if unread:
            problems.append(f"{len(unread)} unreadable, the first is {unread[0]}")
            complete = False
        if never:
            problems.append(f"{len(never)} that no read-only call returns, the first is {never[0]}")
        end = self.clock()
        if late > d:
            problems.append(f"delay: a record became readable {_span(late)} after its event or later, planned {_span(d)}")
        if prev is not None and complete and (age := end - prev + d) > self.step.age_s * (1 + 1e-9) + 1e-3:
            problems.append(f"time: records reached the vault only at age {_span(age)}, planned {_span(self.step.age_s)}")
        if complete:
            oldest = -math.inf if getattr(self.read, "lists_all", False) else since + 1
            gone = [i for i, t in self.items.items() if t > oldest and i not in seen and i not in self.gone]
            self.gone.update(gone)
            young = [i for i in gone if start - self.items[i] < self.floor]
            if gone:
                problems.append(f"{'floor: ' if young else ''}{len(gone)} records copied earlier are gone from the source, "
                                f"{len(young)} of them younger than its floor")
        if bundle.stat().st_size:
            os.replace(bundle, self.dir / f"{name}.jsonl")
        else:
            bundle.unlink()
        manifest = json.dumps({"source": self.source.name, "api": self.source.api, "start": start, "end": end, "since": since,
                               "complete": complete, "problems": problems, "gone": gone, "items": items}, ensure_ascii=False, indent=1).encode("utf-8")
        _write(self.dir / f"{name}.json", manifest)
        self.log.append_bytes(manifest, actor=self.actor, action="copy", source=self.source.name, details={
            "manifest": f"{self.source.name}/{name}.json", "api": self.source.api, "from": _iso(since), "to": _iso(start),
            "new": len(items), "bytes": size, "complete": complete, "problems": problems})
        self.n, self.started, self.last = self.n + 1, start, start if complete else self.last
        return Pass(start, end, since, complete, len(items), tuple(problems))

    def _blocks(self, base: str | None) -> dict[int, str] | None:
        return images.read_record((self.dir / self.images[base]).read_bytes())[1] if base in self.images else None

    def run(self, until: float = math.inf, tell: Callable[[str, Pass], None] | None = None) -> None:
        """Copy on time until ``until``."""
        while (at := self.next_start()) < until:
            self.sleep(max(0.0, at - self.clock()))
            p = self.copy()
            if tell:
                tell(self.source.name, p)


def check_vault(vault) -> list[str]:
    """What is wrong in a vault: the custody chain, a manifest, a stored record or a block that does not match its hash, or is
    missing."""
    vault, out, blocks = Path(vault), [], {}
    check = verify(vault / "custody.jsonl")
    out += check.problems
    entries = [json.loads(x) for x in (vault / "custody.jsonl").read_text(encoding="utf-8").split("\n") if x]    # names may hold U+2028
    noted = {e["details"]["manifest"]: e["source_sha256"] for e in entries if e["action"] == "copy"}
    out += [f"{f.relative_to(vault).as_posix()}: not in the custody log" for f in sorted(vault.glob("*/pass-*.json"))
            if f.relative_to(vault).as_posix() not in noted]
    for name, sha in noted.items():
        f = vault / name
        if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != sha:
            out.append(f"{name}: missing or changed")
            continue
        held: dict[str, str] = {}
        if (b := f.with_suffix(".jsonl")).is_file():
            held = {r["id"]: hashlib.sha256(r["body"].encode("utf-8")).hexdigest() for r in map(json.loads, b.read_text(encoding="utf-8").split("\n")[:-1])}
        for i in json.loads(f.read_text(encoding="utf-8"))["items"]:
            g = f.parent / i["file"]
            have = held.get(i["id"]) if i["file"].endswith(".jsonl") else hashlib.sha256(g.read_bytes()).hexdigest() if g.is_file() else None
            if have != i["sha256"]:
                out.append(f"{name}: {i['id']} is missing or changed")
            elif i.get("image") and (bad := images.check(f.parent, g.read_bytes(), blocks)):
                out.append(f"{name}: {i['id']} lacks {len(bad)} blocks, the first is block {bad[0]}")
    return out


def restore(vault, source: str, item: str, out) -> str:
    """Write a copied disk or snapshot to the file ``out``; returns the file's SHA-256."""
    for f in sorted((Path(vault) / source).glob("pass-*.json"), reverse=True):
        for i in json.loads(f.read_text(encoding="utf-8"))["items"]:
            if i["id"] == item and i.get("image"):
                raw = (f.parent / i["file"]).read_bytes()
                if hashlib.sha256(raw).hexdigest() != i["sha256"]:
                    raise images.ImageError(f"the list of blocks of {item} was changed")
                return images.restore(f.parent, raw, Path(out))
    raise images.ImageError(f"no copy of {item} in {source}")


# --- readers ---------------------------------------------------------------------------------------------------------
# Each takes its clients and its settings and returns a Reader. AWS clients are ReadOnlyClients, and ``az`` runs only listed
# read commands, so no reader can change the account.

def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _posix(text: str) -> float:
    m = re.fullmatch(r"(.+?)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?", text.strip())
    zone = (m[3] or "Z").replace("Z", "+00:00")
    return datetime.fromisoformat(m[1] + (zone if ":" in zone else zone[:3] + ":" + zone[3:])).timestamp() + float(f"0.{m[2] or 0}")


def _code(e: Exception) -> str:
    code = getattr(e, "response", {}).get("Error", {}).get("Code") if isinstance(getattr(e, "response", None), dict) else None
    return code or f"{type(e).__name__}: {e}"[:300]


def _dt(t: float) -> datetime:
    return datetime.fromtimestamp(t, timezone.utc)


def _when(text, fallback: float) -> float:
    try:
        return _posix(text)
    except (AttributeError, TypeError, ValueError):
        return fallback                         # an odd record must not stop the copying of the others


def _pages(call: Callable, token_in: str, token_out: str, **kw) -> Iterator[dict]:
    while True:
        page = call(**kw)
        yield page
        if not page.get(token_out):
            return
        kw[token_in] = page[token_out]


def aws_trail_files(aws: Mapping, p: Mapping) -> Reader:
    """The trail's log files, one ``prefix`` or a list (a Region each, and the digest files). CloudTrail files them by day of
    delivery; the hour before is listed too."""
    from .collect.probes import _text
    cap = int(p.get("max_bytes", 100 * 2**20))          # far above what CloudTrail writes; a planted giant must not hold up a pass

    def times(body):
        try:
            return [_posix(r["eventTime"]) for r in json.loads(_text(body))["Records"]]
        except Exception:  # noqa: BLE001 - not a CloudTrail file: copied all the same
            return []

    prefixes = [p["prefix"]] if isinstance(p["prefix"], str) else p["prefix"]

    def read(since, until, have):
        first, last = _dt(since - 3600).date(), _dt(until).date()
        for prefix, n in itertools.product(prefixes, range((last - first).days + 1)):
            for page in _pages(aws["s3"].list_objects_v2, "ContinuationToken", "NextContinuationToken",
                               Bucket=p["bucket"], Prefix=f"{prefix}{first + timedelta(days=n):%Y/%m/%d}/"):
                for o in page.get("Contents", []):
                    name, arrived = f"{o['Key']}@{o['ETag'].strip(chr(34))}", o["LastModified"].timestamp()
                    if have(name):
                        yield Item(name, arrived)
                        continue
                    try:
                        if o.get("Size", 0) > cap:
                            raise Incomplete(f"larger than {cap} bytes")
                        body = aws["s3"].get_object(Bucket=p["bucket"], Key=o["Key"])["Body"].read()
                    except Exception as e:  # noqa: BLE001 - one unreadable file must not hide the others
                        yield Item(name, arrived, error=_code(e))
                        continue
                    yield Item(name, min(times(body), default=arrived), body, arrived)
    return read


def aws_event_history(aws: Mapping, p: Mapping) -> Reader:
    """CloudTrail Event history: at most 50 events a call and two calls a second."""
    def read(since, until, have):
        for page in _pages(aws["cloudtrail"].lookup_events, "NextToken", "NextToken", StartTime=_dt(since), EndTime=_dt(until), MaxResults=50):
            for e in page.get("Events", []):
                yield Item(e["EventId"], e["EventTime"].timestamp(), None if have(e["EventId"]) else e["CloudTrailEvent"])
            time.sleep(float(p.get("pause_s", 0.5)))
    return read


def aws_log_group(aws: Mapping, p: Mapping) -> Reader:
    """A CloudWatch log group."""
    def read(since, until, have):
        for page in _pages(aws["logs"].filter_log_events, "nextToken", "nextToken", logGroupName=p["log_group"],
                           startTime=int(since * 1000), endTime=int(until * 1000)):
            for e in page.get("events", []):
                yield Item(e["eventId"], e["timestamp"] / 1000, None if have(e["eventId"]) else e["message"], e["ingestionTime"] / 1000)
    return read


def aws_config_history(aws: Mapping, p: Mapping) -> Reader:
    """AWS Config: the configuration items of every resource, also deleted ones, of the types in ``p["types"]``."""
    def read(since, until, have):
        for kind in p["types"]:
            for page in _pages(aws["config"].list_discovered_resources, "nextToken", "nextToken", resourceType=kind, includeDeletedResources=True):
                for r in page.get("resourceIdentifiers", []):
                    for h in _pages(aws["config"].get_resource_config_history, "nextToken", "nextToken", resourceType=kind,
                                    resourceId=r["resourceId"], earlierTime=_dt(since), laterTime=_dt(until), limit=100):
                        for ci in h.get("configurationItems", []):
                            at = ci["configurationItemCaptureTime"].timestamp()
                            name = f"{kind}/{r['resourceId']}@{ci.get('configurationStateId') or at}"
                            yield Item(name, at, None if have(name) else json.dumps(ci, default=str, sort_keys=True))
    return read


def azure_activity_log(az: Callable[[list], str], p: Mapping) -> Reader:
    """The subscription's Activity Log."""
    def read(since, until, have):
        cap = int(p.get("max_events", 20_000))
        rows = json.loads(az(["monitor", "activity-log", "list", "--start-time", _iso(since), "--end-time", _iso(until), "--max-events", str(cap)]))
        for r in rows:
            yield Item(r["eventDataId"], _when(r.get("eventTimestamp"), until), None if have(r["eventDataId"]) else json.dumps(r, sort_keys=True),
                       _posix(r["submissionTimestamp"]) if r.get("submissionTimestamp") else None)
        if len(rows) >= cap:
            raise Incomplete(f"{cap} records returned, the cap")
    return read


def azure_table(az: Callable[[list], str], p: Mapping) -> Reader:
    """A Log Analytics table, read by time of arrival."""
    if not re.fullmatch(r"[A-Za-z0-9_]+", p["table"]):
        raise AheadError(f"bad table name {p['table']!r}")

    def read(since, until, have):
        cap = int(p.get("max_rows", 500_000))                    # the service returns no more in one answer
        kql = (f"{p['table']} | where ingestion_time() between (datetime({_iso(since)}) .. datetime({_iso(until)})) "
               "| extend cw_id = _ItemId, cw_arrived = ingestion_time()")
        rows = json.loads(az(["monitor", "log-analytics", "query", "--workspace", p["workspace_id"], "--analytics-query", kql]))
        for r in rows:
            arrived = _posix(r["cw_arrived"])
            yield Item(r["cw_id"], _when(r.get("TimeGenerated"), arrived), None if have(r["cw_id"]) else json.dumps(r, sort_keys=True), arrived)
        if len(rows) >= cap:
            raise Incomplete(f"{cap} rows returned, the cap")
    return read


def _storage_account(p: Mapping) -> str:
    if not re.fullmatch(r"/subscriptions/[\w./()-]+/storageAccounts/[a-z0-9]{3,24}", p["account"]):
        raise AheadError(f"not the id of a storage account: {p['account']!r}")
    return p["account"]


def azure_meter(az: Callable[[list], str], p: Mapping) -> Reader:
    """Azure Storage's meter for the reads of one storage account, minute by minute (see :mod:`crosswitness.tally`). The copy
    survives the deletion of the account. A minute whose reading still changed is kept twice."""
    account, api = _storage_account(p), p.get("api", "GetBlob")

    def read(since, until, have):
        out = json.loads(az(["monitor", "metrics", "list", "--resource", f"{account}/blobServices/default", "--metrics", "Transactions", "Egress",
                             "--aggregation", "Total", "Minimum", "Maximum", "--interval", "PT1M", "--start-time", _iso(since), "--end-time", _iso(until),
                             "--filter", f"ApiName eq '{api}' and Authentication eq '*'"]))
        for kind, minutes in azure_minutes(out, api).items():
            for t, r in minutes.items():
                key = f"{t}/{kind}/{r.count}/{r.total}"
                yield Item(key, t * 60.0, None if have(key) else json.dumps({"minute": t, "credential": kind, "count": r.count, "total": r.total,
                                                                             "least": r.least, "most": r.most}, sort_keys=True))
    return read


def azure_listing(az: Callable[[list], str], p: Mapping) -> Reader:
    """The names, sizes and header fields of the blobs in ``containers``: what TALLY weighs the meter against when the blobs are
    gone. A listing is kept again only when it changed."""
    account, last = _storage_account(p).rsplit("/", 1)[1], {}

    def read(since, until, have):
        for c in p["containers"]:
            out = json.loads(az(["storage", "blob", "list", "--account-name", account, "--container-name", c, "--include", "m", "--num-results", "*",
                                 "--auth-mode", "login"]))
            blobs = [{"name": b["name"], "metadata": b.get("metadata"),
                      "properties": {k: b["properties"].get(k) for k in ("contentLength", "contentSettings", "blobTierChangeTime")}} for b in out]
            body = json.dumps({"container": c, "seen": until, "blobs": blobs}, sort_keys=True)
            mark = json.dumps(blobs, sort_keys=True)
            if last.get(c, ("", ""))[0] != mark:
                last[c] = mark, f"{c}@{_iso(until)}"
            yield Item(last[c][1], until, None if have(last[c][1]) else body)
    return read


AWS_READERS = {"aws_trail_files": aws_trail_files, "aws_event_history": aws_event_history, "aws_log_group": aws_log_group,
               "aws_config_history": aws_config_history, "aws_snapshots": images.aws_snapshots, "aws_backup_points": images.aws_backup_points}
AZURE_READERS = {"azure_activity_log": azure_activity_log, "azure_table": azure_table, "azure_meter": azure_meter, "azure_listing": azure_listing,
                 "azure_snapshots": images.azure_snapshots, "azure_disks": images.azure_disks}


# --- command line ----------------------------------------------------------------------------------------------------

EXAMPLE = {"deployment": "aws", "budget": 8, "vault": "vault",
           "aws": {"account_ids": ["000000000000"], "region": "us-east-1", "profile": "cw-reader"},
           "read": {"aws.trail_s3": {"reader": "aws_trail_files", "bucket": "cw-trail-000000000000",
                                     "prefix": ["AWSLogs/000000000000/CloudTrail/us-east-1/", "AWSLogs/000000000000/CloudTrail-Digest/us-east-1/"]},
                    "aws.event_history": {"reader": "aws_event_history"},
                    "aws.config": {"reader": "aws_config_history", "types": ["AWS::EC2::Instance", "AWS::S3::Bucket"]},
                    "aws.ebs": {"reader": "aws_snapshots", "skip_backups": True, "max_gib": 100},
                    "aws.backup": {"reader": "aws_backup_points", "max_gib": 100}}}


def _clients(cfg: Mapping) -> tuple[dict, Callable[[list], str], dict[str, str]]:
    """Read-only AWS clients, the Azure runner and who they act as, after checking that the account is on the configuration's
    own list."""
    from .collect.__main__ import AWS_SERVICES, _botocore_client
    from .collect.session import ReadOnlyClient, az_runner, check_aws_account, check_azure_subscription
    aws, who = {}, {}
    if a := cfg.get("aws"):
        aws = {k: ReadOnlyClient(_botocore_client(a["profile"], v, a["region"]), k) for k, v in AWS_SERVICES.items()}
        check_aws_account(aws["sts"], a["account_ids"])
        who["aws"] = aws["sts"].get_caller_identity()["Arn"]
    if z := cfg.get("azure"):
        check_azure_subscription(az_runner, z["subscription_ids"])
        who["azure"] = json.loads(az_runner(["account", "show"]))["user"]["name"]
    return aws, az_runner, who


def copiers(cfg: Mapping, aws: Mapping, az: Callable[[list], str], base: Path = Path("."), who: Mapping[str, str] | None = None,
            **kw) -> tuple[list[Copier], list[str]]:
    """One copier per source of the plan that has a reader; the names of the other sources. ``who``: provider -> the identity
    that the custody log names."""
    d = cfg["deployment"]
    d = d if isinstance(d, Mapping) else load_deployment(base / d) if (base / d).is_file() else load_deployment(name=d)
    acts, srcs, floors, _ = read_deployment(d)
    full = read_deployment({**d, "reader_repair_days": 0})[2]
    out, without = [], []
    for step in plan(acts, srcs, floors, float(cfg.get("budget", 8))).steps:
        s, r = next(x for x in srcs if x.name == step.source), cfg.get("read", {}).get(step.source)
        if r is None:
            without.append(step.source)
        elif r["reader"] in AWS_READERS or r["reader"] in AZURE_READERS:
            read = AWS_READERS[r["reader"]](aws, r) if r["reader"] in AWS_READERS else AZURE_READERS[r["reader"]](az, r)
            out.append(Copier(s, step, read, base / cfg["vault"], floor=full[s.name],
                              actor=(who or {}).get(r["reader"].split("_")[0], "vepa"), **kw))
        else:
            raise AheadError(f"{step.source}: unknown reader {r['reader']!r}; choose one of {sorted({**AWS_READERS, **AZURE_READERS})}")
    return out, without


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness.copier", description="Make the copies of a VEPA plan, read-only.")
    ap.add_argument("config", help="JSON file; --example prints one")
    ap.add_argument("--execute", action="store_true", help="read the account and write the vault; without it nothing is called")
    ap.add_argument("--once", action="store_true", help="one pass over every source, then stop")
    ap.add_argument("--check", action="store_true", help="compare the vault with its custody log; nothing is called")
    ap.add_argument("--restore", nargs=3, metavar=("SOURCE", "ID", "FILE"), help="write a copied disk or snapshot to FILE; nothing is called")
    if "--example" in (argv if argv is not None else sys.argv[1:]):
        print(json.dumps(EXAMPLE, indent=2))
        return 0
    a = ap.parse_args(argv)
    path = Path(a.config)
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if a.check:
        wrong = check_vault(path.parent / cfg["vault"])
        print("\n".join(wrong) if wrong else "the vault is whole")
        return 1 if wrong else 0
    if a.restore:
        print(f"{a.restore[2]}: SHA-256 {restore(path.parent / cfg['vault'], *a.restore)}")
        return 0
    aws, az, who = _clients(cfg) if a.execute else ({}, None, {})
    cs, without = copiers(cfg, aws, az, path.parent, who)
    for c in cs:
        print(f"{c.source.name}: every {_span(c.step.every_s)} with {c.source.api}; every record is in the vault by age {_span(c.step.age_s)}")
    if without:
        print(f"no reader, not copied: {', '.join(without)}")
    if not a.execute:
        print("dry run: add --execute to copy")
        return 0
    tell = lambda name, p: print(f"{_iso(p.end)} {name}: {p.new} new" + "".join(f"; {x}" for x in p.problems), flush=True)
    if a.once:
        for c in cs:
            tell(c.source.name, c.copy())
        return 0

    def keep_on(c: Copier) -> None:
        while True:
            try:
                c.run(tell=tell)
            except Exception as e:  # noqa: BLE001 - for example a full disk: say so and try again
                print(f"{c.source.name}: STOPPED, trying again in a minute: {_code(e)}", flush=True)
                c.sleep(60)

    threads = [threading.Thread(target=keep_on, args=(c,), daemon=True) for c in cs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
