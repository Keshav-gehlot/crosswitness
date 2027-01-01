#!/usr/bin/env python3
"""M0 kit: does Azure's meter count and weigh as TALLY assumes? No attack operation, logging stays as it is, nothing is deleted.

    python scripts/azure_meter_kit.py plan M1                  # names, sizes and reads; no Azure call
    python scripts/azure_meter_kit.py upload M1 --account A    # 45 random blobs, about 45 MB, into one new container of A
    python scripts/azure_meter_kit.py read M1 --account A      # 45 minutes: two copies and single reads, with idle minutes between
    python scripts/azure_meter_kit.py fetch M1 --account A     # 15 minutes later or more: the meter and the listing
    python scripts/azure_meter_kit.py judge M1                 # which premises held, and what TALLY makes of the meter; no Azure call

Premises: (M1) every response is counted once, in the minute in which it was sent; (M2) it weighs its body and a header whose part
unknown to the listing is the same for all responses to one client; (M3) smallest and largest value are those of single responses.
Microsoft's documentation does not say whether headers count (an answer on Q&A, 172078, adds them), so the judge tries both.

A must be a storage account of the isolated test subscription (set CW_AZURE_SUBSCRIPTION) in which nobody else reads blobs
meanwhile; the signed-in user needs the role "Storage Blob Data Contributor" on it. Everything is saved under runs/<run>/, which git
ignores; report.json holds no names or ids. The read address is a credential: it is never printed or saved. AzCopy is the one that
``az storage copy`` brings. Afterwards the container can go: the last command prints the line for it.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from crosswitness.tally import CLIENTS, Client, Listing, azure_blobs, azure_minutes, find, requests, sessions, singles, together  # noqa: E402

SUB = os.environ.get("CW_AZURE_SUBSCRIPTION", "")
ALLOWED = (("account", "show"), ("storage", "container", "create"), ("storage", "container", "generate-sas"), ("storage", "blob", "upload-batch"),
           ("storage", "blob", "download-batch"), ("storage", "blob", "list"), ("storage", "copy"), ("storage", "account", "show"),
           ("monitor", "metrics", "list"))
IDLE = 180          # seconds without a read between two sessions


def az(*args):
    """Run an allow-listed Azure CLI command. No delete is on the list, so the kit cannot delete."""
    words = tuple(a for a in args if not a.startswith("-"))
    if not any(words[:len(c)] == c for c in ALLOWED):
        raise SystemExit(f"refused: az {' '.join(args[:3])}")
    p = subprocess.run(["az.cmd" if sys.platform == "win32" else "az", *args, "-o", "json"], capture_output=True, text=True, timeout=1800)
    if p.returncode:
        raise SystemExit(f"az {' '.join(args[:3])}: {p.stderr.strip()[-400:]}")
    try:
        return json.loads(p.stdout) if p.stdout.strip() else None
    except ValueError:
        return None                    # az storage copy prints AzCopy's own text


def guard() -> None:
    if not SUB:
        raise SystemExit("set CW_AZURE_SUBSCRIPTION to the id of the isolated test subscription first")
    if az("account", "show")["id"] != SUB:
        raise SystemExit("STOP: the signed-in subscription is not the isolated test subscription")


def files(run: str) -> Path:
    return Path("runs") / run


def load(run: str, name: str):
    return json.loads((files(run) / name).read_text(encoding="utf-8"))


def save(run: str, name: str, obj) -> None:
    (files(run) / name).write_text(json.dumps(obj, indent=1), encoding="utf-8")


def cmd_plan(a) -> None:
    rng = random.Random(a.seed)
    blobs = {f"{d}/{i:02d}-{rng.randrange(16 ** 6):06x}.{rng.choice(['pdf', 'csv', 'bin'])}": rng.randrange(2_000, 1_500_000)
             for d, n in (("a", 12), ("b", 14), ("c", 18)) for i in range(n)}
    blobs["b/large.bin"] = 20 * 1024 * 1024 + 4321          # three parts for AzCopy
    c = [n for n in blobs if n.startswith("c/")]
    rng.shuffle(c)
    reads = [["copy", "cli", "a/"], ["copy", "azcopy", "b/"], *(["get", [n]] for n in c[:6]), ["get", c[6:9]], ["get", c[9:17]]]
    files(a.run).mkdir(parents=True, exist_ok=True)
    save(a.run, "plan.json", {"seed": a.seed, "container": f"cw-meter-{a.run.lower()}", "blobs": blobs, "reads": reads})
    print(f"{len(blobs)} blobs, {sum(blobs.values()) / 1e6:.0f} MB; two copies and {sum(len(r[1]) for r in reads if r[0] == 'get')} single reads")


def cmd_upload(a) -> None:
    guard()
    p = load(a.run, "plan.json")
    az("storage", "container", "create", "--account-name", a.account, "--name", p["container"], "--auth-mode", "login")
    with tempfile.TemporaryDirectory() as d:
        for name, size in p["blobs"].items():
            f = Path(d) / name
            f.parent.mkdir(exist_ok=True)
            f.write_bytes(os.urandom(size))
        az("storage", "blob", "upload-batch", "--account-name", a.account, "-d", p["container"], "-s", d, "--auth-mode", "login")
    print("uploaded")


def get(url: str) -> dict:
    """One plain read, with the length of the header as it came."""
    u, start = urllib.parse.urlsplit(url), time.time()
    c = http.client.HTTPSConnection(u.netloc, timeout=300)
    c.request("GET", f"{u.path}?{u.query}", headers={"x-ms-version": "2021-12-02"})
    r = c.getresponse()
    header = len(f"HTTP/1.1 {r.status} {r.reason}") + 4 + sum(len(k) + len(v) + 4 for k, v in r.getheaders())
    body = len(r.read())
    c.close()
    return {"start": start, "end": time.time(), "status": r.status, "header": header, "body": body}


def cmd_read(a) -> None:
    guard()
    p, out = load(a.run, "plan.json"), []
    end = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%MZ")
    sas = az("storage", "container", "generate-sas", "--account-name", a.account, "--name", p["container"], "--permissions", "r",
             "--expiry", end, "--as-user", "--auth-mode", "login")
    base = f"https://{a.account}.blob.core.windows.net/{p['container']}"
    for k, (kind, *what) in enumerate(p["reads"]):
        single = kind == "get" and len(what[0]) == 1 and k and p["reads"][k - 1][0] == "get" and len(p["reads"][k - 1][1]) == 1
        time.sleep(0 if not k else 120 if single else IDLE)
        time.sleep(max(0, 8 - time.time() % 60) if time.time() % 60 < 8 else 60 - time.time() % 60 + 8 if time.time() % 60 > 40 else 0)
        start = time.time()
        if kind == "get":
            rows = [{"blob": n, **get(f"{base}/{urllib.parse.quote(n)}?{sas}")} for n in what[0]]
        else:
            d = Path(tempfile.mkdtemp())
            if what[0] == "cli":
                az("storage", "blob", "download-batch", "--account-name", a.account, "-s", p["container"], "-d", str(d), "--pattern", what[1] + "*", "--auth-mode", "login")
            else:
                az("storage", "copy", "--source", f"{base}/{what[1].rstrip('/')}?{sas}", "--destination", str(d), "--recursive")
            rows = [{"files": sum(f.is_file() for f in d.rglob("*"))}]
            shutil.rmtree(d, ignore_errors=True)
        out.append({"read": [kind, *what], "start": start, "end": time.time(), "rows": rows})
        save(a.run, "reads.json", out)
        print(f"{k + 1} of {len(p['reads'])} done", flush=True)


def cmd_fetch(a) -> None:
    guard()
    p, r = load(a.run, "plan.json"), load(a.run, "reads.json")
    if time.time() < r[-1]["end"] + 900:
        raise SystemExit("too early: the meter needs some minutes; try again 15 minutes after the last read")
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:00Z")
    rid = az("storage", "account", "show", "--name", a.account)["id"]
    save(a.run, "metrics.json", az("monitor", "metrics", "list", "--resource", f"{rid}/blobServices/default", "--metrics", "Transactions", "Egress",
                                  "--aggregation", "Total", "Minimum", "Maximum", "--interval", "PT1M", "--start-time", iso(r[0]["start"] - 300),
                                  "--end-time", iso(r[-1]["end"] + 300), "--filter", "ApiName eq 'GetBlob' and Authentication eq '*'"))
    save(a.run, "listing.json", az("storage", "blob", "list", "--account-name", a.account, "-c", p["container"], "--include", "m", "--auth-mode", "login"))
    print(f"fetched. Remove the container when done: az storage container delete --name {p['container']} --account-name <account> --auth-mode login")


def cmd_judge(a) -> None:
    rep = judge(load(a.run, "plan.json"), load(a.run, "reads.json"), load(a.run, "metrics.json"), load(a.run, "listing.json"))
    save(a.run, "report.json", rep)
    print(json.dumps(rep, indent=1))


def judge(plan: dict, reads: list, metrics: dict, listing: list) -> dict:
    """Premises and names, without anything that identifies the account. The meter is taken to weigh headers unless bodies alone fit."""
    for header in (True, False):
        rep = _judge(plan, reads, metrics, listing, header)
        if all(rep["premises"].values()):
            return {"weighs": "header and body" if header else "body only", **rep}
    return {"weighs": "neither fits", **_judge(plan, reads, metrics, listing, True)}


def _judge(plan: dict, reads: list, metrics: dict, listing: list, header: bool) -> dict:
    blobs = azure_blobs(listing)
    by_name, acct = {b.name: b for b in blobs}, Listing(blobs, header=header)
    cells = azure_minutes(metrics)
    minutes: dict[int, list] = {}
    for kind, ms in cells.items():
        for t, r in ms.items():
            minutes.setdefault(t, []).append((kind, r))
    out = {"copies": [], "single": [], "headers": sorted({x["header"] for r in reads if r["read"][0] == "get" for x in r["rows"]})}
    alone, truth = {}, {}
    for r in reads:
        t0, t1 = int(r["start"]) // 60, int(r["end"]) // 60
        got = [(kind, m) for t in range(t0, t1 + 2) for kind, m in minutes.get(t, [])]
        total = together(m for _, m in got)
        row = {"credential": sorted({k for k, _ in got}), "minutes": t1 - t0 + 1, "counted": total.count}
        if r["read"][0] == "copy":
            want = frozenset(n for n in plan["blobs"] if n.startswith(r["read"][2]))
            client = {"cli": "Azure CLI, Python SDK", "azcopy": "AzCopy"}[r["read"][1]]
            sent = [w for n in want for w in requests(by_name[n], CLIENTS[client], header)]
            f = find(total, acct) if total.count else None
            row |= {"client": client, "expected": len(sent), "named_right": bool(f and f.named and f.read == want), "named_wrong": bool(f and f.named and f.read != want),
                    "overhead": f.copies[0].overhead if f and f.copies else None,
                    "overhead_from": {"sum": (total.total - sum(sent)) / len(sent), "least": total.least - min(sent), "most": total.most - max(sent)} if total.count == len(sent) else None}
            out["copies"].append(row)
        else:
            names, w = r["read"][1], [requests(by_name[x["blob"]], Client(), header)[0] for x in r["rows"]]
            row |= {"expected": len(names), "minute_of_answer": all(minutes.get(int(x["end"]) // 60) for x in r["rows"]),
                    "overhead_from": {"sum": (total.total - sum(w)) / len(w), "least": total.least - min(w), "most": total.most - max(w)} if total.count == len(w) else None}
            out["single"].append(row)
            if len(names) <= 3 and total.count == len(names):
                alone[t0], truth[t0] = total, frozenset(names)
    if alone:
        s = singles(alone, acct)
        names = frozenset().union(*truth.values())
        out["single_reads"] = {"reads": len(names), "named": len(s.read), "wrong": len(s.read - names), "overheads_left": len(s.overheads)}
    rows = out["copies"] + out["single"]
    whole = [r for r in rows if r["overhead_from"]]
    out["premises"] = {"M1 every response counted once": all(r["counted"] == r["expected"] for r in rows),
                       "M2 one overhead per client": bool(whole) and all(float(r["overhead_from"]["sum"]).is_integer() if header else not r["overhead_from"]["sum"] for r in whole),
                       "M3 smallest and largest are single responses": bool(whole) and all(len(set(r["overhead_from"].values())) == 1 for r in whole)}
    out["sessions"] = {k: len(sessions(m)) for k, m in cells.items()}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, f in (("plan", cmd_plan), ("upload", cmd_upload), ("read", cmd_read), ("fetch", cmd_fetch), ("judge", cmd_judge)):
        p = sub.add_parser(name)
        p.add_argument("run")
        p.set_defaults(f=f)
        if name == "plan":
            p.add_argument("--seed", type=int, default=1)
        elif name != "judge":
            p.add_argument("--account", required=True)
    a = ap.parse_args(argv)
    if not a.run.isalnum():
        raise SystemExit("the run needs a name of letters and digits")
    a.f(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
