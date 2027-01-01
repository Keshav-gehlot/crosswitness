"""The S7 kit against a simulated Azure: it prepares, reads back and watches, and it can never delete."""
import json
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import azure_s7_kit as kit  # noqa: E402


class FakeAzure:
    def __init__(self):
        self.res = {"disk": {}, "snapshot": {}}
        self.blobs, self.sas, self.calls, self.grants = {}, {}, [], 0
        self.lock = threading.Lock()

    def az(self, *a):
        with self.lock:
            return self._az(*a)

    def _az(self, *a):
        words = tuple(x for x in a if not x.startswith("-"))
        assert any(words[:len(c)] == c for c in kit.ALLOWED), a
        self.calls.append(a)
        opt = lambda k: a[a.index(k) + 1]
        kind, verb = a[0], a[1]
        if a[:2] == ("account", "show"):
            return {"id": kit.SUB}
        if verb == "create":
            n = opt("-n")
            tags = dict(t.split("=", 1) for t in a[a.index("--tags") + 1:])
            self.res[kind][n] = {"name": n, "id": f"/x/{kind}s/{n}", "timeCreated": "2026-12-26T00:00:00Z",
                                 "provisioningState": "Succeeded", "tags": tags, "managedBy": None}
            self.blobs[n] = bytearray(kit.DATA + 512) if kind == "disk" else bytearray(self.blobs[opt("--source")])
            return self.res[kind][n]
        if verb == "list":
            return list(self.res[kind].values())
        n = opt("-n")
        if n not in self.res[kind]:
            raise kit.AzError("ResourceNotFound")
        if verb == "show":
            return self.res[kind][n]
        if verb == "grant-access":
            self.grants += 1
            self.sas[f"https://sas/{n}?sig=SECRET{self.grants}"] = n
            return {"accessSAS": f"https://sas/{n}?sig=SECRET{self.grants}"}
        if verb == "revoke-access":
            self.sas = {k: v for k, v in self.sas.items() if v != n}

    def http(self, url, method="GET", data=None, headers=None, timeout=0):
        base = url.replace("&comp=page", "")
        if base not in self.sas:
            return 403, b"AuthenticationFailed"
        lo, hi = map(int, headers["x-ms-range"][6:].split("-"))
        b = self.blobs[self.sas[base]]
        if method == "PUT":
            b[lo:hi + 1] = data
            return 201, b""
        return 206, bytes(b[lo:hi + 1])


@pytest.fixture
def fake(monkeypatch, tmp_path):
    f = FakeAzure()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(kit, "SUB", "11111111-2222-3333-4444-555555555555")
    monkeypatch.setattr(kit, "az", f.az)
    monkeypatch.setattr(kit, "http", f.http)
    monkeypatch.setattr(kit, "clock", lambda run: None)
    return f


def test_the_kit_stops_without_or_outside_the_test_subscription(fake, monkeypatch):
    kit.main(["plan", "P0", "--arms", "A", "--trials", "1", "--controls", "0", "--seed", "1"])
    monkeypatch.setattr(kit, "SUB", "")
    with pytest.raises(SystemExit, match="CW_AZURE_SUBSCRIPTION"):
        kit.main(["create", "P0"])
    monkeypatch.setattr(kit, "SUB", "99999999-2222-3333-4444-555555555555")
    monkeypatch.setattr(kit, "az", lambda *a: {"id": "11111111-2222-3333-4444-555555555555"})
    with pytest.raises(SystemExit, match="not the isolated test subscription"):
        kit.main(["create", "P0"])


def test_the_kit_refuses_every_delete():
    real = kit.az
    for args in (("snapshot", "delete", "-n", "x"), ("disk", "delete", "-n", "x"), ("group", "delete", "-n", "x"),
                 ("monitor", "diagnostic-settings", "subscription", "delete")):
        with pytest.raises(SystemExit, match="refused"):
            real(*args)
    assert not any("delete" in w for c in kit.ALLOWED for w in c)


def test_footer_is_a_valid_fixed_vhd():
    f = kit.footer()
    assert len(f) == 512 and f[:8] == b"conectix"
    chk = int.from_bytes(f[64:68], "big")
    assert chk == ~sum(f[:64] + f[68:]) & 0xFFFFFFFF
    assert int.from_bytes(f[48:56], "big") == kit.DATA and f[60:64] == b"\0\0\0\2"


def test_prepare_read_and_print_commands(fake, capsys):
    kit.main(["plan", "P1", "--arms", "ABCD", "--trials", "1", "--controls", "1", "--seed", "7"])
    with pytest.raises(SystemExit):
        kit.main(["plan", "P1", "--seed", "8"])                    # a plan is never overwritten
    kit.main(["create", "P1"])
    kit.main(["create", "P1"])                                     # a second run changes nothing
    assert len(fake.res["disk"]) == len(fake.res["snapshot"]) == 8
    assert not fake.sas                                            # no SAS left open
    broken = "cws7-A-P1-T01-snap"
    fake.blobs[broken][5] ^= 1                                     # planted fault: content differs
    kit.main(["read", "P1", "T-5min"])
    assert not fake.sas
    capsys.readouterr()
    kit.main(["commands", "P1"])
    out = capsys.readouterr().out
    assert "S7-A-P1-T01: SKIPPED" in out and "-K0" not in out       # unread content and controls get no command
    assert all(f"--subscription {kit.SUB}" in x for x in out.splitlines() if x.startswith("az "))      # P8.1
    assert out.count("az disk delete") == 2 and "az snapshot revoke-access" in out
    fake.res["disk"]["cws7-B-P1-T01-disk"]["managedBy"] = "/vm"
    kit.main(["commands", "P1"])
    assert "S7-B-P1-T01: SKIPPED, the disk is attached" in capsys.readouterr().out
    saved = "".join(p.read_text() for p in Path("runs/P1").iterdir())
    assert "SECRET" not in saved and "https://sas" not in saved     # a SAS is a credential


def test_a_deleted_snapshot_reads_as_a_refused_grant(fake):
    kit.main(["plan", "P2", "--arms", "A", "--trials", "1", "--controls", "0", "--seed", "1"])
    kit.main(["create", "P2"])
    del fake.res["snapshot"]["cws7-A-P2-T01-snap"]
    kit.main(["read", "P2", "T+5min"])
    got = {x["resource"]: x for x in map(json.loads, Path("runs/P2/reads.jsonl").read_text().splitlines())}
    assert got["snapshot"]["ok"] is False and got["snapshot"]["stage"] == "grant" and got["disk"]["ok"] is True


def test_a_stuck_call_is_an_error_not_a_hang(monkeypatch):
    def stuck(*a, timeout, **k):
        raise kit.subprocess.TimeoutExpired("az", timeout)
    monkeypatch.setattr(kit.subprocess, "run", stuck)
    with pytest.raises(kit.AzError, match="no answer"):
        kit.az("disk", "list", "-g", kit.RG)


@pytest.mark.parametrize("behind, stops", [(0, False), (60, True)])
def test_the_clock_check_records_the_offset_and_stops_when_it_is_large(monkeypatch, tmp_path, behind, stops):
    from email.message import Message
    from email.utils import format_datetime
    monkeypatch.chdir(tmp_path)
    Path("runs/P9").mkdir(parents=True)

    def refuse(req, timeout):
        h = Message()
        h["Date"] = format_datetime(kit.datetime.now(kit.timezone.utc) - kit.timedelta(seconds=behind), usegmt=True)
        raise kit.urllib.error.HTTPError(req.full_url, 401, "Unauthorized", h, None)
    monkeypatch.setattr(kit.urllib.request, "urlopen", refuse)
    if stops:
        with pytest.raises(SystemExit, match="clock"):
            kit.clock("P9")
    else:
        kit.clock("P9")
    assert abs(json.loads(Path("runs/P9/clock.jsonl").read_text())["host_minus_azure_s"] - behind) < 1.5


def test_a_capped_activity_log_is_refused(fake, monkeypatch):
    kit.main(["plan", "P4", "--arms", "A", "--trials", "1", "--controls", "0", "--seed", "1"])
    monkeypatch.setattr(kit, "az", lambda *a: {"id": kit.SUB} if a[0] == "account" else [{}] * 5000)
    with pytest.raises(SystemExit, match="5,000"):
        kit.main(["log", "P4"])
    assert not Path("runs/P4/activity-log.json").exists()


def test_a_failed_poll_is_not_an_absence(fake, monkeypatch):
    kit.main(["plan", "P3", "--arms", "A", "--trials", "1", "--controls", "0", "--seed", "1"])
    kit.main(["create", "P3"])
    ok = fake.az

    def flaky(*a):
        if a[:2] == ("disk", "list"):
            raise kit.AzError("timeout")
        return ok(*a)
    monkeypatch.setattr(kit, "az", flaky)
    kit.main(["watch", "P3", "--hours", "0"])
    p = json.loads(Path("runs/P3/polls.jsonl").read_text())
    assert p["disk"] is None and p["error"] and p["snapshot"] == {"cws7-A-P3-T01-snap": "Succeeded"}


def test_sas_hold_copies_everything_and_records_the_hash(fake, monkeypatch):
    kit.main(["plan", "P4", "--arms", "D", "--trials", "1", "--controls", "0", "--seed", "1"])
    kit.main(["create", "P4"])
    clock = [0.0]
    monkeypatch.setattr(kit.time, "time", lambda: clock[0])
    monkeypatch.setattr(kit.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    kit.main(["sas", "P4", "--seconds", "600", "--copy-minutes", "5"])
    log = [json.loads(x) for x in Path("runs/P4/sas.jsonl").read_text().splitlines()]
    want = json.loads(Path("runs/P4/created.jsonl").read_text())["sha256"]
    assert log[-1]["copied"] == kit.DATA and log[-1]["sha256"] == want


def test_parallel_writers_lose_no_line(tmp_path, monkeypatch):
    """CI on Windows, 26 Dec 2026: two set-up threads appended at once, one row vanished, its trial was skipped."""
    monkeypatch.chdir(tmp_path)
    Path("runs/P5").mkdir(parents=True)
    ts = [threading.Thread(target=lambda k=k: [kit.save("P5", "x.jsonl", {"k": k, "i": i}) for i in range(200)]) for k in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    got = [json.loads(x) for x in Path("runs/P5/x.jsonl").read_text().splitlines()]
    assert len({(g["k"], g["i"]) for g in got}) == 1600


def test_create_stops_if_a_planned_row_has_no_record(fake, monkeypatch):
    kit.main(["plan", "P6", "--arms", "A", "--trials", "2", "--controls", "0", "--seed", "1"])
    real, n = kit.save, []

    def lossy(run, name, obj):                                     # planted fault: the first record is lost
        n.append(1)
        if len(n) > 1:
            real(run, name, obj)
    monkeypatch.setattr(kit, "save", lossy)
    with pytest.raises(SystemExit, match="no record of S7-A-P6"):
        kit.main(["create", "P6"])


def test_watch_outlives_bad_answers_and_says_so(tmp_path, monkeypatch, capsys):
    """A half-written answer used to end the watch; an expired sign-in used to go by without a word."""
    import subprocess
    from types import SimpleNamespace
    monkeypatch.chdir(tmp_path)
    (tmp_path / "runs" / "W").mkdir(parents=True)
    monkeypatch.setattr(kit, "SUB", "sub")
    monkeypatch.setattr(kit, "rows", lambda run: [{"disk": "d", "snapshot": "s"}])
    monkeypatch.setattr(kit, "clock", lambda run: None)
    clock = iter(range(0, 10_000, 600))
    monkeypatch.setattr(kit, "time", SimpleNamespace(time=lambda: next(clock), sleep=lambda s: None))

    def run(cmd, **k):
        if "account" in cmd:
            return SimpleNamespace(returncode=0, stdout='{"id": "sub"}', stderr="")
        if "disk" in cmd:
            raise OSError("no more processes")
        return SimpleNamespace(returncode=0, stdout='[{"na', stderr="")
    monkeypatch.setattr(kit, "subprocess", SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired))
    kit.main(["watch", "W", "--hours", "2"])
    polls = [json.loads(x) for x in (tmp_path / "runs" / "W" / "polls.jsonl").read_text().splitlines()]
    assert len(polls) >= 3 and all(p["snapshot"] is None and p["disk"] is None and p["error"] for p in polls)
    assert capsys.readouterr().out.count("NOT WATCHING") == len(polls) - 2
