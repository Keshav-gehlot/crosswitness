"""The meter kit against a simulated Azure whose meter keeps, or breaks, the premises."""
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import azure_meter_kit as kit  # noqa: E402
from crosswitness.tally import CLIENTS, Client, azure_blobs, requests  # noqa: E402


class FakeAzure:
    """Blobs, clients and a meter with the documented meaning. ``fault``: the premise that it breaks."""

    def __init__(self, fault=""):
        self.now, self.blobs, self.sent, self.fault = 1_798_500_000.0, {}, [], fault

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s

    def entries(self):
        return [{"name": n, "metadata": None, "properties": {"contentLength": s, "blobTierChangeTime": None, "contentSettings": {"contentType": "application/pdf", "contentMd5": "x"}}}
                for n, s in sorted(self.blobs.items())]

    def serve(self, names, client, credential, overhead):
        listed = {b.name: b for b in azure_blobs(self.entries())}
        for n in names:
            for k, w in enumerate(requests(listed[n], CLIENTS.get(client, Client()))):
                extra = 7 if self.fault == "M2" and k == 0 and n.endswith("0.pdf") else 0
                if self.fault == "body only":
                    w, extra = requests(listed[n], CLIENTS.get(client, Client()), header=False)[k], -overhead
                self.sent.append((self.now, credential, w + overhead + extra))
                self.now += .2

    def az(self, *a):
        words = tuple(x for x in a if not x.startswith("-"))
        assert any(words[:len(c)] == c for c in kit.ALLOWED), a
        opt = lambda k: a[a.index(k) + 1]
        if a[:2] == ("account", "show"):
            return {"id": kit.SUB}
        if a[:3] == ("storage", "container", "generate-sas"):
            return "sig=SECRET"
        if a[:3] == ("storage", "blob", "upload-batch"):
            root = Path(opt("-s"))
            self.blobs = {f.relative_to(root).as_posix(): f.stat().st_size for f in root.rglob("*") if f.is_file()}
        if a[:3] == ("storage", "blob", "download-batch"):
            self.serve([n for n in sorted(self.blobs) if n.startswith(opt("--pattern")[:-1])], "Azure CLI, Python SDK", "OAuth", 512)
        if a[:2] == ("storage", "copy"):
            folder = opt("--source").split("?")[0].rsplit("/", 1)[1] + "/"
            self.serve([n for n in sorted(self.blobs) if n.startswith(folder)], "AzCopy", "SAS", 530)
        if a[:3] == ("storage", "blob", "list"):
            return self.entries()
        if a[:3] == ("storage", "account", "show"):
            return {"id": "/subscriptions/s/resourceGroups/g/providers/Microsoft.Storage/storageAccounts/acct"}
        if a[:3] == ("monitor", "metrics", "list"):
            return self.metrics()

    def get(self, url):
        name, start = url.split("?")[0].split("/cw-meter-m1/")[1], self.now
        self.serve([name], "browser", "SAS", 400)
        return {"start": start, "end": self.now, "status": 200, "header": 460, "body": self.blobs[name]}

    def metrics(self):
        cells = defaultdict(list)
        for t, cred, w in self.sent:
            cells[cred, int(t) // 60].append(w)
        if self.fault == "M1":
            cells = {k: v[:-1] if len(v) > 3 else v for k, v in cells.items()}
        def series(value):
            return [{"metadatavalues": [{"name": {"value": "apiname"}, "value": "GetBlob"}, {"name": {"value": "authentication"}, "value": cred}],
                     "data": [{"timeStamp": datetime.fromtimestamp(m * 60, timezone.utc).isoformat().replace("+00:00", "Z"), **value(v)} for (c, m), v in sorted(cells.items()) if c == cred]}
                    for cred in sorted({c for c, _ in cells})]
        return {"value": [{"name": {"value": "Transactions"}, "timeseries": series(lambda v: {"total": float(len(v))})},
                          {"name": {"value": "Egress"}, "timeseries": series(lambda v: {"total": float(sum(v)), "minimum": float(min(v)), "maximum": float(max(v) - (100 if self.fault == "M3" else 0))})}]}


def run(monkeypatch, tmp_path, fault=""):
    fake = FakeAzure(fault)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(kit, "SUB", "test-subscription")
    monkeypatch.setattr(kit, "az", fake.az)
    monkeypatch.setattr(kit, "get", fake.get)
    monkeypatch.setattr(kit.time, "time", fake.time)
    monkeypatch.setattr(kit.time, "sleep", fake.sleep)
    for cmd in ("plan", "upload", "read"):
        kit.main([cmd, "M1", *(["--account", "acct"] if cmd != "plan" else [])])
    with pytest.raises(SystemExit, match="too early"):
        kit.main(["fetch", "M1", "--account", "acct"])
    fake.now += 1000
    kit.main(["fetch", "M1", "--account", "acct"])
    kit.main(["judge", "M1"])
    return json.loads((tmp_path / "runs/M1/report.json").read_text())


def test_kit_finds_the_premises_kept_and_names_both_copies(monkeypatch, tmp_path, capsys):
    rep = run(monkeypatch, tmp_path)
    assert all(rep["premises"].values()) and len(rep["premises"]) == 3 and rep["weighs"] == "header and body"
    assert [c["named_right"] for c in rep["copies"]] == [True, True] and [c["overhead"] for c in rep["copies"]] == [512, 530]
    assert rep["single_reads"]["wrong"] == 0 and rep["single_reads"]["named"] >= 8
    everything = capsys.readouterr().out + "".join(f.read_text() for f in (tmp_path / "runs/M1").iterdir())
    assert "SECRET" not in everything
    assert not any(x in (tmp_path / "runs/M1/report.json").read_text() for x in ("acct", "test-subscription", "cw-meter"))


@pytest.mark.parametrize("fault", ["M1", "M2", "M3"])
def test_kit_notices_a_broken_premise(monkeypatch, tmp_path, fault):
    premises = run(monkeypatch, tmp_path, fault)["premises"]
    assert not next(v for k, v in premises.items() if k.startswith(fault))


def test_kit_recognises_a_meter_that_leaves_headers_out(monkeypatch, tmp_path):
    rep = run(monkeypatch, tmp_path, "body only")
    assert rep["weighs"] == "body only" and all(rep["premises"].values())
    assert [c["named_right"] for c in rep["copies"]] == [True, True] and rep["single_reads"]["wrong"] == 0


def test_kit_cannot_delete():
    assert not any("delete" in w for c in kit.ALLOWED for w in c)
    with pytest.raises(SystemExit, match="refused"):
        kit.az("storage", "container", "delete", "--name", "x")
