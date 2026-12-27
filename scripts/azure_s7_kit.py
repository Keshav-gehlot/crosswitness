#!/usr/bin/env python3
"""S7 kit (Azure snapshot / disk deletion): prepare trials, watch them, never delete anything.

Standard library and the Azure CLI only, so it runs unchanged in Azure Cloud Shell or on the PC.
The deletion itself is always run by hand (docs/runbooks/PROTOCOL.md): `commands` prints it.

    kit.py plan P1 --arms ABC --trials 3 --controls 3 --seed 7   # names and random order, no Azure call
    kit.py create P1        # one marked disk + one snapshot per row (writes: disk, snapshot)
    kit.py read P1 T-5min   # read every snapshot and disk through a 10-minute read-only SAS, check SHA-256
    kit.py commands P1      # print the delete commands for the operator to run by hand
    kit.py sas P1           # arm D: hold a read SAS and copy slowly while the operator deletes
    kit.py watch P1         # list snapshots and disks every 30 s until 1 h after the last delete, then every
                            # 10 min until 24.5 h after it. After a restart, start it again: it carries on
    kit.py log P1           # save the resource group's Activity Log (raw, keep out of git)

Set CW_AZURE_SUBSCRIPTION first: every Azure step stops if the CLI is in any other subscription.
Everything is saved under runs/<run>/ (ignored by git). SAS addresses are credentials: they are never printed or saved.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

SUB = os.environ.get("CW_AZURE_SUBSCRIPTION", "")      # the isolated test subscription; never written in the repo
RG = "cw-msobb-rg"
LOC = "centralindia"
DATA = 20 * 1024 * 1024            # smallest direct-upload disk: 20 MiB of data + a 512-byte VHD footer
CHUNK = 4 * 1024 * 1024
DELETES = {"A": ("snapshot",), "B": ("disk",), "C": ("disk", "snapshot"), "D": ("snapshot",)}      # what the operator deletes, by arm
FAST_S, LAST_S = 3600, 24.5 * 3600      # how long after the LAST delete the watch lists every 30 s, and how long at all
TAGS = ["project=crosswitness", "purpose=rq0-isolated-test", "test=MSOBB"]
ALLOWED = (("account", "show"), ("version",), ("disk", "create"), ("disk", "list"), ("disk", "show"),
           ("disk", "grant-access"), ("disk", "revoke-access"), ("snapshot", "create"), ("snapshot", "list"),
           ("snapshot", "show"), ("snapshot", "grant-access"), ("snapshot", "revoke-access"),
           ("monitor", "activity-log", "list"))


def now():
    return datetime.now(timezone.utc).isoformat()


class AzError(RuntimeError):
    pass


def az(*args):
    """Run an allow-listed Azure CLI command. No delete is on the list, so the kit cannot delete."""
    words = tuple(a for a in args if not a.startswith("-"))
    if not any(words[:len(c)] == c for c in ALLOWED):
        raise SystemExit(f"refused: az {' '.join(args[:3])}")
    exe = "az.cmd" if sys.platform == "win32" else "az"
    try:
        p = subprocess.run([exe, *args, "-o", "json"], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:      # one stuck call must not end the watch
        raise AzError(f"az {' '.join(args[:2])}: no answer in 300 s") from None
    except OSError as e:
        raise AzError(f"az could not be started: {e}") from None
    if p.returncode:
        raise AzError(p.stderr.strip()[-400:])
    try:
        return json.loads(p.stdout) if p.stdout.strip() else None
    except ValueError:                     # half an answer is a failed call, not the end of a 24 h watch
        raise AzError(f"az {' '.join(args[:2])}: the answer was not JSON") from None


def guard():
    if not SUB:
        raise SystemExit("set CW_AZURE_SUBSCRIPTION to the id of the isolated test subscription first (P1.1)")
    got = az("account", "show")["id"]
    if got != SUB:
        raise SystemExit(f"STOP: subscription {got} is not the isolated test subscription (P8.1)")


def run_dir(run):
    return Path("runs") / run


def rows(run):
    return json.loads((run_dir(run) / "plan.json").read_text())["rows"]


WRITING = threading.Lock()


def save(run, name, obj):
    """One line per record. The lock matters: on Windows two threads appending at once can lose a line."""
    with WRITING, open(run_dir(run) / name, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, sort_keys=True) + "\n")


def content(marker):
    """20 MiB that only this marker produces: a readable first line, then a SHA-256 key stream."""
    out = bytearray(f"CROSSWITNESS {marker}\n".encode())
    seed, i = marker.encode(), 0
    while len(out) < DATA:
        block = hashlib.sha256(seed + struct.pack(">Q", i)).digest()
        out += block * 2048        # 64 KiB per hash keeps this fast and still unique per marker and position
        i += 1
    return bytes(out[:DATA])


def footer():
    """Fixed-VHD footer, as Azure requires at the end of a direct upload."""
    def pack(chk):
        return struct.pack(">8sIIQI4sI4sQQHBBII16sB427s", b"conectix", 2, 0x10000, 2**64 - 1, 0, b"cw  ", 0x10000,
                           b"Wi2k", DATA, DATA, DATA // (512 * 4 * 17), 4, 17, 2, chk, uuid.UUID(int=7).bytes, 0, b"")
    return pack(~sum(pack(0)) & 0xFFFFFFFF)


def http(url, method="GET", data=None, headers=None, timeout=60):
    """(status, body). The address is a SAS, so errors carry only the status and Azure's error code."""
    req = urllib.request.Request(url, data=data, method=method, headers={"x-ms-version": "2021-12-02", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, (e.headers.get("x-ms-error-code") or "").encode()
    except Exception as e:  # noqa: BLE001
        return 0, type(e).__name__.encode()


def clock(run):
    """Save how far this host's clock is from Azure's (P1.4): the listings are timed here, t0 is Azure's."""
    t = time.time()
    try:
        with urllib.request.urlopen(urllib.request.Request("https://management.azure.com/", method="HEAD"), timeout=30) as r:
            head = r.headers.get("Date") or ""
    except urllib.error.HTTPError as e:      # no sign-in is sent, so Azure may refuse; the refusal carries its time too
        head = e.headers.get("Date") or ""
    except Exception:  # noqa: BLE001
        head = ""
    took = time.time() - t
    off = round(t + took / 2 - parsedate_to_datetime(head).timestamp() - 0.5, 2) if head else None
    save(run, "clock.jsonl", {"at": now(), "host_minus_azure_s": off, "round_trip_s": round(took, 2)})
    print(f"clock: this host is {off} s ahead of Azure (known to about 1 s)" if head else "clock: Azure's time could not be read", flush=True)
    if off is not None and abs(off) > 5:
        raise SystemExit("this host's clock is more than 5 s off: correct it first (P1.4)")


def grant(kind, name, level, seconds):
    r = az(kind, "grant-access", "-g", RG, "-n", name, "--access-level", level, "--duration-in-seconds", str(seconds))
    return r.get("accessSAS") or r.get("accessSas")


def cmd_plan(a):
    d = run_dir(a.run)
    if (d / "plan.json").exists():
        raise SystemExit(f"{d}/plan.json exists; a plan is never overwritten")
    out = []
    for arm in a.arms:
        for kind, n, letter in (("trial", a.trials, "T"), ("control", a.controls, "K")):
            for i in range(1, n + 1):
                t = f"S7-{arm}-{a.run}-{letter}{i:02d}"
                m = f"cw-{t}-100000"          # one marker for both: the snapshot is a copy of the disk, the same evidence twice
                out.append({"trial": t, "arm": arm, "kind": kind, "disk": f"cws7-{t[3:]}-disk", "snapshot": f"cws7-{t[3:]}-snap",
                            "snapshot_marker": m, "disk_marker": m})
    random.Random(a.seed).shuffle(out)
    d.mkdir(parents=True)
    (d / "plan.json").write_text(json.dumps({"run": a.run, "seed": a.seed, "planned_at": now(), "rows": out}, indent=1))
    print(f"{len(out)} rows in {d}/plan.json")


def cmd_create(a):
    guard()
    have = {x["name"] for x in az("disk", "list", "-g", RG)} | {x["name"] for x in az("snapshot", "list", "-g", RG)}

    def make(r):
        if r["snapshot"] in have:
            print(r["trial"], "exists"); return
        body = content(r["disk_marker"])
        if r["disk"] in have:
            raise RuntimeError(f"{r['disk']} exists without its snapshot: a half-made row; use a new run name")
        az("disk", "create", "-g", RG, "-n", r["disk"], "-l", LOC, "--sku", "Standard_LRS", "--upload-type", "Upload",
           "--upload-size-bytes", str(DATA + 512), "--tags", *TAGS, f"cwmarker={r['disk_marker']}")
        sas = grant("disk", r["disk"], "Write", 3600)
        full = body + footer()
        try:
            for off in range(0, len(full), CHUNK):
                part = full[off:off + CHUNK]
                st, msg = http(sas + "&comp=page", "PUT", part, {"x-ms-page-write": "update", "x-ms-blob-type": "PageBlob",
                               "x-ms-range": f"bytes={off}-{off + len(part) - 1}", "Content-Length": str(len(part))})
                if st != 201:
                    raise RuntimeError(f"{r['trial']}: upload refused ({st} {msg.decode()})")
        finally:
            az("disk", "revoke-access", "-g", RG, "-n", r["disk"])
        az("snapshot", "create", "-g", RG, "-n", r["snapshot"], "-l", LOC, "--source", r["disk"], "--sku", "Standard_LRS",
           "--incremental", "false", "--tags", *TAGS, f"cwmarker={r['snapshot_marker']}")
        d, s = az("disk", "show", "-g", RG, "-n", r["disk"]), az("snapshot", "show", "-g", RG, "-n", r["snapshot"])
        save(a.run, "created.jsonl", {"trial": r["trial"], "at": now(), "sha256": hashlib.sha256(body).hexdigest(), "bytes": DATA,
             "disk": {k: d.get(k) for k in ("id", "timeCreated", "diskState", "provisioningState", "diskSizeGB", "diskSizeBytes")},
             "snapshot": {k: s.get(k) for k in ("id", "timeCreated", "diskState", "provisioningState", "incremental")}})
        print(r["trial"], "disk", d["timeCreated"], "snapshot", s["timeCreated"], flush=True)

    # One row takes about two minutes, nearly all of it waiting for Azure (rehearsal, 26 Dec 2026).
    with concurrent.futures.ThreadPoolExecutor(a.parallel) as ex:
        for f in [ex.submit(make, r) for r in rows(a.run)]:
            f.result()
    missing = [r["trial"] for r in rows(a.run) if r["trial"] not in created(a.run)]
    if missing:                    # never carry on with fewer trials than the plan says
        raise SystemExit(f"created.jsonl has no record of {', '.join(missing)}: use a new run name")


def read_back(kind, name, want):
    """One read-only recovery attempt: grant a SAS, read the data, compare, end the SAS."""
    t0 = time.time()
    try:
        sas = grant(kind, name, "Read", 600)
    except AzError as e:
        return {"ok": False, "stage": "grant", "error": str(e)[-300:]}
    try:
        st, body = http(sas, headers={"x-ms-range": f"bytes=0-{DATA - 1}"}, timeout=300)
    finally:
        az(kind, "revoke-access", "-g", RG, "-n", name)
    if st not in (200, 206):
        return {"ok": False, "stage": "read", "status": st, "error": body.decode()}
    got = hashlib.sha256(body).hexdigest()
    return {"ok": got == want, "stage": "read", "status": st, "bytes": len(body), "sha256": got, "seconds": round(time.time() - t0, 1)}


def created(run):
    return {c["trial"]: c for c in map(json.loads, (run_dir(run) / "created.jsonl").read_text().splitlines())}


def cmd_read(a):
    guard()
    made = created(a.run)
    for r in rows(a.run):
        if r["trial"] not in made or (a.kind and r["kind"] != a.kind):
            continue
        for kind in ("snapshot", "disk"):
            t = now()
            res = read_back(kind, r[kind], made[r["trial"]]["sha256"])
            save(a.run, "reads.jsonl", {"trial": r["trial"], "resource": kind, "pass": a.label, "started": t, "ended": now(), **res})
            print(r["trial"], kind, "OK" if res["ok"] else "NOT READ", res.get("error", ""), flush=True)


def saved(run, name):
    """The lines of a raw file. A line cut short by a power failure is one lost reading, not the end of the run."""
    f, out = run_dir(run) / name, []
    for x in f.read_text(encoding="utf-8").splitlines() if f.exists() else ():
        try:
            out.append(json.loads(x))
        except ValueError:
            print(f"{f}: one unreadable line skipped", file=sys.stderr)
    return out


def read_back_ok(run):
    return {(x["trial"], x["resource"]) for x in saved(run, "reads.jsonl") if x["ok"]}


def cmd_commands(a):
    """Print only. Refuses rows whose content was not confirmed readable first, or with a disk in use."""
    guard()
    good = read_back_ok(a.run)
    disks = {d["name"]: d for d in az("disk", "list", "-g", RG)}
    print("# Run by hand, as the operator, only after the written permission and the plan freeze (P1).")
    at = f"-g {RG} --subscription {SUB}"      # named in every command, so a changed default cannot redirect a delete
    for r in rows(a.run):
        if r["kind"] != "trial":
            continue
        if {(r["trial"], "snapshot"), (r["trial"], "disk")} - good:
            print(f"# {r['trial']}: SKIPPED, its content was not read back before the operation"); continue
        if (disks.get(r["disk"]) or {}).get("managedBy"):
            print(f"# {r['trial']}: SKIPPED, the disk is attached to a VM (stop condition)"); continue
        snap, disk = f"az snapshot delete {at} -n {r['snapshot']}", f"az disk delete {at} -n {r['disk']} --yes"
        print(f"# {r['trial']}")
        print({"A": snap, "B": disk, "C": f"{disk}; {snap}",
               "D": f"{snap}\n#   if refused: az snapshot revoke-access {at} -n {r['snapshot']}; {snap}"}[r["arm"]])


def cmd_sas(a):
    guard()
    picked = [r for r in rows(a.run) if r["arm"] == "D"]

    def hold(r):
        try:
            sas = grant("snapshot", r["snapshot"], "Read", a.seconds)
        except AzError as e:
            save(a.run, "sas.jsonl", {"trial": r["trial"], "at": now(), "error": str(e)}); return
        end, off, h, step = time.time() + a.seconds + 60, 0, hashlib.sha256(), 64 * 1024
        pace = a.copy_minutes * 60 / (DATA / step)
        while time.time() < end:
            size = step if off < DATA else 512
            at = off if off < DATA else 0
            st, body = http(sas, headers={"x-ms-range": f"bytes={at}-{at + size - 1}"}, timeout=30)
            if off < DATA and st == 206:
                h.update(body); off += len(body)
            save(a.run, "sas.jsonl", {"trial": r["trial"], "at": now(), "status": st, "copied": off, "code": "" if st == 206 else body.decode(errors="replace")[:80],
                                      **({"sha256": h.hexdigest()} if off == DATA else {})})
            time.sleep(pace if off < DATA and st == 206 else 15)
    ts = [threading.Thread(target=hold, args=(r,)) for r in picked]
    print(f"holding a read SAS on {len(ts)} snapshots for {a.seconds} s", flush=True)
    [t.start() for t in ts]; [t.join() for t in ts]


def cmd_watch(a):
    """List the run's snapshots and disks until 24.5 h after the last delete, however long the deletes take: 156 of them,
    by hand, are more than an hour's work, and the last trial needs its +24 h reading as much as the first."""
    guard()
    clock(a.run)
    rs = rows(a.run)
    names = {k: {r[k] for r in rs} for k in ("snapshot", "disk")}
    seen, gone = set(), {}                 # gone: resource -> when a listing first lacked it

    def note(rec, at):
        for kind, mine in names.items():
            if rec.get(kind) is None:      # a failed poll is not an absence
                continue
            seen.update(rec[kind])
            for n in rec[kind]:
                gone.pop(n, None)          # left out of one listing only: not a delete
            for n in (mine - set(rec[kind])) & seen:
                gone.setdefault(n, at)

    f = run_dir(a.run) / "polls.jsonl"
    if f.exists() and not f.read_bytes().endswith(b"\n"):
        with open(f, "ab") as h:           # the line a power failure cut short must not swallow the next one
            h.write(b"\n")
    for rec in saved(a.run, "polls.jsonl"):
        note(rec, datetime.fromisoformat(rec["ended"]).timestamp())
    start, failed = time.time(), 0
    while True:
        rec = {"started": now()}
        for kind in ("snapshot", "disk"):
            try:
                rec[kind] = {x["name"]: x.get("provisioningState") for x in az(kind, "list", "-g", RG) if x["name"] in names[kind]}
            except AzError as e:
                rec[kind], rec["error"] = None, str(e)
        rec["ended"] = now()
        save(a.run, "polls.jsonl", rec)
        t = time.time()
        note(rec, t)
        good = read_back_ok(a.run)
        left = {r[k] for r in rs if r.get("kind") == "trial" and {(r["trial"], "snapshot"), (r["trial"], "disk")} <= good
                for k in DELETES[r["arm"]]} - set(gone)
        last = max(gone.values(), default=None)
        print(rec["ended"], {k: None if rec[k] is None else len(rec[k]) for k in ("snapshot", "disk")},
              f"{len(left)} planned deletes to come" if left or last is None else f"{max(0.0, last + LAST_S - t) / 3600:.1f} h to go", flush=True)
        failed = failed + 1 if "error" in rec else 0
        if failed >= 3:                    # an expired sign-in would otherwise cost the rest of the window unseen
            print(f"\a*** NOT WATCHING: {failed} polls in a row failed. Sign in again (az login) in another window; "
                  f"this watch goes on by itself. {rec['error'][:200]}", flush=True)
        if not left and last is not None and t >= last + LAST_S:
            clock(a.run)
            print("done: every planned delete was followed for 24 h", flush=True)
            return
        if t - start >= a.hours * 3600:
            clock(a.run)
            print(f"\a*** STOPPED after --hours {a.hours:g}: {len(left)} planned delete{'' if len(left) == 1 else 's'} not seen"
                  + (f", and the last one seen was followed for {(t - last) / 3600:.1f} h of 24" if last is not None and t < last + LAST_S else "")
                  + ". Start the watch again to go on", flush=True)
            return
        time.sleep(a.every if left or last is None or t < last + FAST_S else 600)


def cmd_log(a):
    guard()
    end, found = datetime.now(timezone.utc), {}
    s = end - timedelta(hours=a.hours)
    while s < end:                         # hour by hour: preparing and reading 156 trials alone writes thousands of records
        e = min(s + timedelta(hours=1), end)
        r = az("monitor", "activity-log", "list", "-g", RG, "--start-time", s.isoformat(), "--end-time", e.isoformat(), "--max-events", "5000")
        if len(r) >= 5000:
            raise SystemExit(f"5,000 events came back for the hour from {s:%Y-%m-%d %H:%M} UTC, the most this step asks for: a delete may be missing")
        found.update((x.get("eventDataId") or json.dumps(x, sort_keys=True), x) for x in r)      # a record on the hour comes twice
        s = e
    (run_dir(a.run) / "activity-log.json").write_text(json.dumps({"queried_at": now(), "events": list(found.values())}))
    print(len(found), "events")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("plan", cmd_plan), ("create", cmd_create), ("read", cmd_read), ("commands", cmd_commands),
                     ("sas", cmd_sas), ("watch", cmd_watch), ("log", cmd_log)):
        p = sub.add_parser(name)
        p.add_argument("run")
        p.set_defaults(fn=fn)
        if name == "plan":
            p.add_argument("--arms", default="ABC", help="arm D waits (EXPERIMENT_PLAN, 26 Dec 2026): name it to plan it"); p.add_argument("--trials", type=int, default=3)
            p.add_argument("--controls", type=int, default=3); p.add_argument("--seed", type=int, required=True)
        if name == "create":
            p.add_argument("--parallel", type=int, default=6)
        if name == "read":
            p.add_argument("label"); p.add_argument("--kind", choices=("trial", "control"))
        if name == "sas":
            p.add_argument("--seconds", type=int, default=3600); p.add_argument("--copy-minutes", type=float, default=25)
        if name == "watch":
            p.add_argument("--hours", type=float, default=36, help="stop after this long even if a planned delete never came")
            p.add_argument("--every", type=int, default=30)
        if name == "log":
            p.add_argument("--hours", type=float, default=40)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
