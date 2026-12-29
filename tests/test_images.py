"""Copies of disks and snapshots (crosswitness.images): fake EBS, Azure and AWS Backup, botocore's Stubber. No cloud account."""
import base64
import hashlib
import io
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from botocore.exceptions import ClientError
from botocore.response import StreamingBody
from botocore.session import Session as BotoSession
from botocore.stub import Stubber

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import technique_benchmark as bench  # noqa: E402
from crosswitness import copier, images  # noqa: E402
from crosswitness.ahead import Source, Step  # noqa: E402
from crosswitness.collect import session  # noqa: E402
from crosswitness.collect.session import CollectError, ReadOnlyClient  # noqa: E402
from crosswitness.copier import Copier, check_vault, restore  # noqa: E402

NOON = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
B = 4096                        # a small block, so that a "GiB" of the fake is small
BLOCKS = 64


@pytest.fixture(autouse=True)
def small(monkeypatch):
    monkeypatch.setattr(images, "EBS_BLOCK", B)
    monkeypatch.setattr(images, "AZURE_BLOCK", B)
    real = images.ebs_image
    monkeypatch.setattr(images, "ebs_image", lambda ebs, s, gib, base=None: _shrink(real(ebs, s, gib, base)))


def _shrink(img):
    return images.Image(B * BLOCKS, img.block, img.listing, img.fetch, img.base, img.fixed, img.form)


def make(tmp_path, reader, name="aws.ebs", clock=None):
    src, clock = Source(name, 0, 1800, api="ebs:GetSnapshotBlock"), clock or bench.Clock(NOON.timestamp())
    return Copier(src, Step(name, 3600, 0.0, src.age_s(3600), ()), reader, tmp_path / "vault", clock=clock, sleep=clock.sleep)


class Ebs:
    """Volumes and their snapshots, as the EBS direct APIs show them: only written blocks are listed, listing again voids older
    tokens, and snapshots of different volumes cannot be compared."""

    def __init__(self):
        self.snaps, self.volume, self.tokens, self.reads, self.fail_after, self.n = {}, {}, {}, [], None, 0
        self.exceptions = None

    def write(self, vol, index, data):
        self.volume.setdefault(vol, {})[index] = data

    def snapshot(self, sid, vol, start, took=0, **more):
        self.snaps[sid] = {"blocks": dict(self.volume.get(vol, {})), "row": {
            "SnapshotId": sid, "VolumeId": vol, "StartTime": start, "CompletionTime": start + timedelta(seconds=took), "State": "completed",
            "VolumeSize": 1, "OwnerId": "1", "Description": "", **more}}

    def raw(self, sid):
        return b"".join(self.snaps[sid]["blocks"].get(i, bytes(B)) for i in range(BLOCKS))

    # the API
    def describe_snapshots(self, OwnerIds, MaxResults, NextToken=None):
        rows = [s["row"] for s in self.snaps.values()]
        k = int(NextToken or 0)
        return {"Snapshots": rows[k:k + 2], **({"NextToken": str(k + 2)} if len(rows) > k + 2 else {})}

    def _fresh(self, sid):
        self.n += 1
        self.tokens[sid] = f"t{self.n}"
        return self.tokens[sid]

    def _page(self, rows, key, NextToken):
        k = int(NextToken or 0)
        return {key: rows[k:k + 7], "BlockSize": B, **({"NextToken": str(k + 7)} if len(rows) > k + 7 else {})}

    def list_snapshot_blocks(self, SnapshotId, MaxResults, NextToken=None):
        if SnapshotId not in self.snaps:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "ListSnapshotBlocks")
        t = self.tokens[SnapshotId] if NextToken else self._fresh(SnapshotId)
        return self._page([{"BlockIndex": i, "BlockToken": f"{t}/{i}"} for i in sorted(self.snaps[SnapshotId]["blocks"])], "Blocks", NextToken)

    def list_changed_blocks(self, FirstSnapshotId, SecondSnapshotId, MaxResults, NextToken=None):
        a, b = self.snaps[FirstSnapshotId], self.snaps[SecondSnapshotId]
        if a["row"].get("lineage", a["row"]["VolumeId"]) != b["row"].get("lineage", b["row"]["VolumeId"]):
            raise ClientError({"Error": {"Code": "ValidationException"}}, "ListChangedBlocks")
        t = self.tokens[SecondSnapshotId] if NextToken else self._fresh(SecondSnapshotId)
        diff = sorted(i for i in a["blocks"].keys() | b["blocks"].keys() if a["blocks"].get(i) != b["blocks"].get(i))
        return self._page([{"BlockIndex": i, **({"SecondBlockToken": f"{t}/{i}"} if i in b["blocks"] else {})} for i in diff], "ChangedBlocks", NextToken)

    def get_snapshot_block(self, SnapshotId, BlockIndex, BlockToken):
        if SnapshotId not in self.snaps:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetSnapshotBlock")
        assert BlockToken == f"{self.tokens[SnapshotId]}/{BlockIndex}", "a token that a later listing voided"
        if self.fail_after is not None and len(self.reads) >= self.fail_after:
            raise ClientError({"Error": {"Code": "RequestThrottledException"}}, "GetSnapshotBlock")
        self.reads.append((SnapshotId, BlockIndex))
        data = self.snaps[SnapshotId]["blocks"][BlockIndex]
        return {"BlockData": io.BytesIO(data), "DataLength": len(data), "ChecksumAlgorithm": "SHA256",
                "Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode()}


def aws(e):
    return {"ec2": e, "ebs": e}


def restored(tmp_path, source, item):
    out = tmp_path / f"out-{random.random()}"
    sha = restore(tmp_path / "vault", source, item, out)
    data = out.read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha
    return data


def test_every_snapshot_comes_back_bit_by_bit_and_costs_only_what_changed(tmp_path):
    """Random volumes with random writes between snapshots and a pass after each, against the volumes themselves."""
    r, e = random.Random(5), Ebs()
    clock = bench.Clock(NOON.timestamp())
    c, read_before, want = make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock), 0, {}
    for k in range(25):
        vol = f"vol-{r.randrange(3)}"
        for _ in range(r.choice((0, 1, 5, 20))):
            e.write(vol, r.randrange(BLOCKS), bytes(B) if r.random() < .2 else r.randbytes(B))
        if e.volume.get(vol) and r.random() < .1:
            e.volume[vol].pop(next(iter(e.volume[vol])))                                # a block that is no longer in use
        e.snapshot(f"snap-{k}", vol, NOON + timedelta(minutes=10 * k), took=0)
        want[f"snap-{k}"] = e.raw(f"snap-{k}")
        older = [x for x in range(k) if e.snaps[f"snap-{x}"]["row"]["VolumeId"] == vol]
        now, then = e.snaps[f"snap-{k}"]["blocks"], e.snaps[f"snap-{older[-1]}"]["blocks"] if older else {}
        clock.t = (NOON + timedelta(minutes=10 * k + 5)).timestamp()
        p = c.copy()
        assert p.complete and p.new == 1 and not p.problems
        assert len(e.reads) - read_before == sum(1 for i in now if i not in then or now[i] != then[i])
        read_before = len(e.reads)
    assert all(restored(tmp_path, "aws.ebs", s) == raw for s, raw in want.items())
    vault = tmp_path / "vault" / "aws.ebs"
    stored = {f.name for f in vault.glob("blocks/*/*")}
    assert stored == {hashlib.sha256(raw[i:i + B]).hexdigest() for raw in want.values() for i in range(0, len(raw), B)} - {hashlib.sha256(bytes(B)).hexdigest()}
    assert check_vault(tmp_path / "vault") == [] and not list(vault.glob("partial/*"))


def test_an_attacker_finds_the_snapshots_already_copied(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    e.write("vol-1", 3, b"evidence".ljust(B, b"."))
    e.snapshot("snap-1", "vol-1", NOON - timedelta(hours=2))
    c = make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock)
    c.copy()
    raw = e.raw("snap-1")
    e.snaps.clear()                                                                     # the attack
    clock.t += 3600
    p = c.copy()
    assert p.complete and p.problems == ("1 records copied earlier are gone from the source, 0 of them younger than its floor",)
    clock.t += 3600
    assert not make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock).copy().problems      # told once, also after a restart
    assert restored(tmp_path, "aws.ebs", "snap-1") == raw


def test_an_interrupted_copy_goes_on(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    for i in range(40):
        e.write("vol-1", i, bytes([i + 1]) * B)
    e.snapshot("snap-1", "vol-1", NOON - timedelta(hours=2))
    e.snapshot("snap-0", "vol-2", NOON - timedelta(hours=3))
    e.fail_after = 25
    c = make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock)
    p = c.copy()
    assert not p.complete and p.new == 1 and "1 unreadable, the first is snap-1: RequestThrottledException" in p.problems[0]
    (part,) = (tmp_path / "vault" / "aws.ebs" / "partial").iterdir()
    kept = part.read_text().count("\n")
    part.write_text(part.read_text() + "39 abc")                                        # a crash in the middle of a line
    e.fail_after, e.reads = None, []
    clock.t += 360
    p = make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock).copy()
    assert p.complete and p.new == 1 and 0 < kept < 40 and len(e.reads) == 40 - kept
    assert restored(tmp_path, "aws.ebs", "snap-1") == e.raw("snap-1") and not part.exists()


def test_a_snapshot_is_readable_when_it_is_complete(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    e.write("vol-1", 0, b"x" * B)
    e.snapshot("snap-1", "vol-1", NOON - timedelta(minutes=5), took=1500, State="pending")
    c = make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock)
    p = c.copy()
    assert p.complete and p.new == 0 and not p.problems
    e.snaps["snap-1"]["row"]["State"] = "completed"
    clock.t += 3600
    p = c.copy()
    assert p.new == 1 and p.problems[0].startswith("delay: a record became readable 25.0 min after its event or later, planned 0 s")


def test_what_cannot_be_read_is_reported_and_stops_nothing(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    e.write("vol-1", 0, b"x" * B)
    t = NOON - timedelta(hours=1)
    e.snapshot("snap-1", "vol-1", t)
    e.snapshot("snap-old", "vol-1", t - timedelta(days=99), StorageTier="archive")
    e.snapshot("snap-huge", "vol-1", t, VolumeSize=4000)
    e.snapshot("snap-broken", "vol-1", t, State="error")
    e.snapshot("snap-b", "vol-1", t, Tags=[{"Key": "aws:backup:source-resource", "Value": "x"}])
    c = make(tmp_path, images.aws_snapshots(aws(e), {"skip_backups": True}), clock=clock)
    p = c.copy()
    assert p.complete and p.new == 1 and len(p.problems) == 1 and p.problems[0].startswith("3 that no read-only call returns, the first is snap-")
    assert c.copy().new == 0 and c.last == clock.t


def test_a_copied_snapshot_has_no_lineage(tmp_path):
    """CopySnapshot writes an arbitrary volume id. If two such snapshots share it, comparing them is refused: read in full."""
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    for k, sid in enumerate(("snap-1", "snap-2")):
        for i in range(9):
            e.write("vol-ffffffff", i, bytes([i + 9 * k + 1]) * B)
        e.snapshot(sid, "vol-ffffffff", NOON - timedelta(hours=2 - k), lineage=sid)
        make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock).copy()
    assert len(e.reads) == 18 and all(restored(tmp_path, "aws.ebs", s) == e.raw(s) for s in ("snap-1", "snap-2"))


def test_a_block_that_does_not_match_its_checksum_is_refused(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    e.write("vol-1", 0, b"x" * B)
    e.snapshot("snap-1", "vol-1", NOON - timedelta(hours=1))
    honest = e.get_snapshot_block
    e.get_snapshot_block = lambda **k: {**honest(**k), "BlockData": io.BytesIO(b"y" * B)}
    p = make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock).copy()
    assert not p.complete and "does not match the checksum" in p.problems[0] and not list((tmp_path / "vault").rglob("blocks/*/*"))


def test_check_and_restore_notice_a_changed_vault(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    for i in (0, 5):
        e.write("vol-1", i, bytes([i + 1]) * B)
    e.snapshot("snap-1", "vol-1", NOON - timedelta(hours=1))
    make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock).copy()
    vault = tmp_path / "vault"
    block = vault / "aws.ebs" / "blocks" / (s := hashlib.sha256(bytes([6]) * B).hexdigest())[:2] / s
    block.write_bytes(bytes([7]) * B)
    assert check_vault(vault) == ["aws.ebs/pass-000001.json: snap-1 lacks 1 blocks, the first is block 5"]
    with pytest.raises(images.ImageError, match="block 5 is missing or changed"):
        restore(vault, "aws.ebs", "snap-1", tmp_path / "out")
    assert not (tmp_path / "out").exists()
    block.write_bytes(bytes([6]) * B)
    (tmp_path / "there").write_text("mine")
    with pytest.raises(images.ImageError, match="not overwriting"):
        restore(vault, "aws.ebs", "snap-1", tmp_path / "there")
    with pytest.raises(images.ImageError, match="no copy of snap-2"):
        restore(vault, "aws.ebs", "snap-2", tmp_path / "out")
    record = next((vault / "aws.ebs" / "files").iterdir())
    record.write_text(record.read_text().replace("\n5 ", "\n6 "))
    with pytest.raises(images.ImageError, match="list of blocks"):
        restore(vault, "aws.ebs", "snap-1", tmp_path / "out")
    assert check_vault(vault) == ["aws.ebs/pass-000001.json: snap-1 is missing or changed"]


def test_the_calls_are_the_ones_aws_documents():
    """The requests and answers against botocore's own service models."""
    c = {s: ReadOnlyClient(BotoSession().create_client(s, region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"), s)
         for s in ("ebs", "ec2", "backup")}
    data = b"z" * B
    with Stubber(c["ec2"]._client) as ec2, Stubber(c["ebs"]._client) as ebs:
        row = lambda sid, hour: {"SnapshotId": sid, "VolumeId": "vol-1", "State": "completed", "StartTime": NOON.replace(hour=hour), "VolumeSize": 1}
        ec2.add_response("describe_snapshots", {"Snapshots": [row("snap-0", 1), row("snap-1", 2)]}, {"OwnerIds": ["self"], "MaxResults": 1000})
        ebs.add_response("list_changed_blocks", {"ChangedBlocks": [{"BlockIndex": 2, "FirstBlockToken": "a", "SecondBlockToken": "b"}]},
                         {"FirstSnapshotId": "snap-0", "SecondSnapshotId": "snap-1", "MaxResults": 10000})
        ebs.add_response("list_snapshot_blocks", {"Blocks": [{"BlockIndex": 2, "BlockToken": "c"}], "BlockSize": B}, {"SnapshotId": "snap-1", "MaxResults": 10000})
        ebs.add_response("get_snapshot_block", {"BlockData": StreamingBody(io.BytesIO(data), B), "DataLength": B, "ChecksumAlgorithm": "SHA256",
                                                "Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode()},
                         {"SnapshotId": "snap-1", "BlockIndex": 2, "BlockToken": "c"})
        new, old = images.aws_snapshots(c, {})(0, 0, {"snap-0"}.__contains__)
        img = new.image()
        assert (new.id, new.base, old.id, old.image) == ("snap-1", "snap-0", "snap-0", None) and img.listing() == ({2: "c"}, {2}) and img.fetch(2, "c") == data
        ec2.assert_no_pending_responses(), ebs.assert_no_pending_responses()
    with pytest.raises(CollectError, match="not read-only"):
        c["ebs"].start_snapshot(VolumeSize=1)


def test_backups_are_read_through_the_snapshots_behind_them(tmp_path):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    for k in range(3):
        e.write("vol-1", k, bytes([k + 1]) * B)
        e.snapshot(f"snap-{k}", "vol-1", NOON - timedelta(hours=9 - k))
    arn = "arn:aws:ec2:us-east-1::snapshot/"
    point = lambda a, h, **m: {"RecoveryPointArn": a, "CreationDate": NOON - timedelta(hours=h), "CompletionDate": NOON - timedelta(hours=h), "Status": "COMPLETED", **m}

    class Backup:
        def list_backup_vaults(self, MaxResults):
            return {"BackupVaultList": [{"BackupVaultName": "closed"}, {"BackupVaultName": "v"}]}

        def list_recovery_points_by_backup_vault(self, BackupVaultName, MaxResults):
            if BackupVaultName == "closed":
                raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "x")
            return {"RecoveryPoints": [point(arn + "snap-0", 9, ResourceType="EBS"), point("arn:aws:ec2:us-east-1::image/ami-1", 8, ResourceType="EC2"),
                                       point("arn:aws:backup:us-east-1:1:recovery-point:x", 7, ResourceType="S3"), point(arn + "snap-9", 1, Status="CREATING")]}

    e.describe_images = lambda ImageIds: {"Images": [{"BlockDeviceMappings": [{"Ebs": {"SnapshotId": "snap-1"}}, {"Ebs": {"SnapshotId": "snap-2"}}, {"VirtualName": "ephemeral0"}]}]}
    p = make(tmp_path, images.aws_backup_points({**aws(e), "backup": Backup()}, {}), "aws.backup", clock).copy()
    assert p.new == 3 and not p.complete and "backup vault closed: AccessDeniedException" in p.problems[0] and "a recovery point of type S3" in p.problems[1]
    assert restored(tmp_path, "aws.backup", "arn:aws:ec2:us-east-1::image/ami-1#snap-2") == e.raw("snap-2") and check_vault(tmp_path / "vault") == []


# --- Azure ------------------------------------------------------------------------------------------------------------

RG = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Compute"


class Azure:
    """Disks and snapshots behind read links: ranges, page lists in pages, links that run out."""

    def __init__(self, lives=10**9):
        self.things, self.links, self.calls, self.lives, self.asked, self.flaky, self.pages = {}, {}, [], lives, [], 0, True

    def add(self, kind, name, data, **more):
        self.things[f"{RG}/{kind}s/{name}"] = {"kind": kind, "data": data, "row": {"id": f"{RG}/{kind}s/{name}", "name": name, "timeCreated": "2026-12-20T10:00:00.5+00:00",
                                                                                  "diskSizeBytes": len(data), **more}}

    def az(self, args):
        self.calls.append(args)
        if args == ["group", "list"]:
            return json.dumps([{"name": "cw-rg"}, {"name": "empty"}])
        if args[1] == "list":
            assert args[0] == "snapshot" or args[2] == "--resource-group"          # Azure CLI 2.94.1 refuses "disk list" without a group
            return json.dumps([t["row"] for t in self.things.values() if t["kind"] == args[0] and args[3:] != ["empty"]])
        assert args[1:3] == ["grant-access", "--ids"] and args[4:6] == ["--access-level", "Read"]
        url = f"https://md-{len(self.links)}.blob.example/x?sig=SECRET{len(self.links)}"
        self.links[url] = [args[3], self.lives]
        return json.dumps({"accessSAS": url})

    def http(self, url, headers):
        base, _, query = url.partition("&comp=pagelist")
        link = self.links[base]
        if self.flaky:
            self.flaky -= 1
            return 503, {"x-ms-error-code": "ServerBusy"}, b""
        if link[0] not in self.things:
            return 404, {"x-ms-error-code": "BlobNotFound"}, b""
        if link[1] <= 0:
            return 403, {"x-ms-error-code": "AuthenticationFailed"}, b""
        link[1] -= 1
        data = self.things[link[0]]["data"]
        if "comp=pagelist" in url:
            if not self.pages:
                return 400, {}, b""
            used = [i for i in range(0, len(data), 512) if data[i:i + 512].strip(b"\0")]
            k = int(query.split("marker=")[1]) if "marker=" in query else 0
            more = f"<NextMarker>{k + 5}</NextMarker>" if len(used) > k + 5 else "<NextMarker />"
            return 200, {}, ("<?xml version='1.0'?><PageList>" + "".join(f"<PageRange><Start>{i}</Start><End>{i + 511}</End></PageRange>" for i in used[k:k + 5]) + more + "</PageList>").encode()
        a, b = map(int, headers["x-ms-range"][6:].split("-"))
        self.asked.append((link[0], a))
        part = data[a:b + 1]
        md5 = {"Content-MD5": base64.b64encode(hashlib.md5(part).digest()).decode()} if "x-ms-range-get-content-md5" in headers else {}
        return 206, {"Content-Range": f"bytes {a}-{b}/{len(data)}", **md5}, part


def disk(r, blocks=20, used=6):
    d = bytearray(blocks * B + 512)                             # a fixed VHD: the disk and a footer
    for _ in range(used):
        i = r.randrange(blocks) * B + 512 * r.randrange(B // 512)
        d[i:i + 512] = r.randbytes(512)
    d[-512:] = b"conectix".ljust(512, b"f")
    return bytes(d)


@pytest.mark.parametrize("lives, flaky", [(10**9, 0), (3, 0), (7, 3)])
def test_azure_snapshots_and_disks_come_back_bit_by_bit(tmp_path, lives, flaky):
    r, a, clock = random.Random(lives), Azure(lives), bench.Clock(NOON.timestamp())
    for k in range(4):
        a.add("snapshot", f"s{k}", disk(r, used=k * 3))
    a.add("disk", "free", disk(r), diskState="Unattached", LastOwnershipUpdateTime="2026-12-20T11:00:00+00:00")
    a.add("disk", "stopped", disk(r), diskState="Reserved")
    a.add("disk", "busy", disk(r), diskState="Attached")
    a.flaky = flaky
    snaps, disks = (make(tmp_path, f(a.az, {}, a.http, clock.sleep), n, clock) for f, n in ((images.azure_snapshots, "azure.snapshots"), (images.azure_disks, "azure.disks")))
    p, q = snaps.copy(), disks.copy()
    assert p.complete and p.new == 4 and not p.problems
    assert q.complete and q.new == 2 and q.problems == (f"1 that no read-only call returns, the first is {RG}/disks/busy@2026-12-20T10:00:00.5+00:00: attached to a running VM",)
    for name, t in a.things.items():
        if "busy" not in name:
            when = "2026-12-20T11:00:00+00:00" if "free" in name else "2026-12-20T10:00:00.5+00:00"
            assert restored(tmp_path, f"azure.{t['kind']}s", f"{name}@{when}") == t["data"]
    assert check_vault(tmp_path / "vault") == [] and snaps.copy().new == disks.copy().new == 0
    held = b"".join(f.read_bytes() for f in (tmp_path / "vault").rglob("*") if f.is_file())
    assert b"SECRET" not in held                                # the links are credentials
    # The disk was attached and is free again: read again, whatever the vault holds of it.
    t = a.things[f"{RG}/disks/free"]
    t["row"]["LastOwnershipUpdateTime"], t["data"] = "2026-12-20T12:30:00+00:00", disk(r)
    clock.t += 3600
    assert disks.copy().new == 1 and restored(tmp_path, "azure.disks", f"{RG}/disks/free@2026-12-20T12:30:00+00:00") == t["data"]


def test_only_pages_in_use_are_read_unless_the_list_is_wrong(tmp_path):
    r, clock = random.Random(1), bench.Clock(NOON.timestamp())
    a = Azure()
    a.add("snapshot", "s", disk(r, blocks=200, used=3))
    image = images.azure_image(images.Link(a.az, "snapshot", f"{RG}/snapshots/s", 900, a.http, clock.sleep), True)
    assert len(image.listing()[0]) <= 4
    a.pages = False                                             # no list: everything is read
    assert len(image.listing()[0]) == 201
    a.pages, data = True, bytearray(a.things[f"{RG}/snapshots/s"]["data"])
    honest = a.http
    a.http = lambda url, h: (200, {}, b"<PageList><NextMarker/></PageList>") if "pagelist" in url else honest(url, h)      # a list that hides data
    data[0:512] = b"hidden".ljust(512, b"!")
    a.things[f"{RG}/snapshots/s"]["data"] = bytes(data)
    image = images.azure_image(images.Link(a.az, "snapshot", f"{RG}/snapshots/s", 900, a.http, clock.sleep), True)
    assert len(image.listing()[0]) == 201


def test_a_deleted_or_refused_snapshot_is_reported_without_its_link(tmp_path):
    r, a, clock = random.Random(2), Azure(), bench.Clock(NOON.timestamp())
    a.add("snapshot", "s", disk(r))
    seen = json.dumps([a.things[f"{RG}/snapshots/s"]["row"]])
    a.things.clear()                                            # deleted between the listing and the reading
    az = lambda args: seen if args[1] == "list" else a.az(args)
    p = make(tmp_path, images.azure_snapshots(az, {}, a.http, clock.sleep), "azure.snapshots", clock).copy()
    assert not p.complete and "the read link answered 404 BlobNotFound" in p.problems[0] and "SECRET" not in p.problems[0]
    a.add("snapshot", "s", disk(r))
    a.lives = 0                                                 # every link is refused
    p = make(tmp_path, images.azure_snapshots(a.az, {}, a.http, clock.sleep), "azure.snapshots", clock).copy()
    assert "answered 403 AuthenticationFailed" in p.problems[0] and sum(c[1] == "grant-access" for c in a.calls) == 1 + images.TRIES
    p = make(tmp_path, images.azure_snapshots(lambda args: seen if args[1] == "list" else "{}", {}, a.http, clock.sleep), "azure.snapshots", clock).copy()
    assert "Azure returned no read link" in p.problems[0]


@pytest.mark.parametrize("extra, ok", [(["--access-level", "Read"], True), (["--access-level", "Write"], False), (["--access-level=Read"], False), ([], False),
                                       (["--access-level", "Read", "--access-level", "Write"], False), (["--access-level", "Read", "--access=Write"], False)])
def test_a_link_can_only_be_opened_for_reading(monkeypatch, extra, ok):
    ran = []
    monkeypatch.setattr(session.shutil, "which", lambda _: "az")
    monkeypatch.setattr(session, "_az_cli_python", lambda _: Path("python"))
    monkeypatch.setattr(session.subprocess, "run", lambda cmd, **k: ran.append(cmd) or type("P", (), {"returncode": 0, "stdout": "{}", "stderr": ""}))
    call = lambda: session.az_runner(["disk", "grant-access", "--ids", "x", *extra])
    if ok:
        assert call() == "{}" and len(ran) == 1
    else:
        with pytest.raises(CollectError, match="for reading only"):
            call()
        assert not ran


def test_the_real_http_call_hides_the_address(monkeypatch):
    def boom(req, timeout):
        raise OSError(f"cannot reach {req.full_url}")
    monkeypatch.setattr(images.urllib.request, "urlopen", boom)
    assert images._http("https://x.example/?sig=SECRET", {}) == (0, {"x-ms-error-code": "OSError"}, b"")


def test_command_line_restores(tmp_path, capsys):
    e, clock = Ebs(), bench.Clock(NOON.timestamp())
    e.write("vol-1", 1, b"q" * B)
    e.snapshot("snap-1", "vol-1", NOON - timedelta(hours=1))
    make(tmp_path, images.aws_snapshots(aws(e), {}), clock=clock).copy()
    f = tmp_path / "c.json"
    f.write_text(json.dumps(copier.EXAMPLE), encoding="utf-8")
    assert copier.main([str(f), "--restore", "aws.ebs", "snap-1", str(tmp_path / "disk.raw")]) == 0
    assert (tmp_path / "disk.raw").read_bytes() == e.raw("snap-1") and hashlib.sha256(e.raw("snap-1")).hexdigest() in capsys.readouterr().out
