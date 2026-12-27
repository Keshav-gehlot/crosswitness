"""Copy raw evidence into one checked ZIP on another disk, and prove that the copy can be read back.

    python scripts/backup_evidence.py runs vault cw-data infra/azure/terraform.tfstate --to F:/cw-backup

A trial cannot be repeated once its disks are deleted and the Azure trial has ended, and runs/, vault/ and
cw-data/ are not in git. Neither is the Terraform state, without which S3 cannot put a deleted setting back. Folders
and single files can be named. Files are read once, so a log that is still growing is copied as it was at that moment.
The archive holds account and subscription identifiers, and with the Terraform state also storage keys: keep it private.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path


def backup(folders, to) -> tuple[Path, int]:
    to = Path(to)
    folders = [Path(f).resolve() for f in folders]
    for f in folders:
        if not f.exists():
            raise SystemExit(f"{f} does not exist; nothing was written")
        if to.resolve().is_relative_to(f):
            raise SystemExit("the backup must be outside the folders it copies; nothing was written")
    names = [f.name for f in folders]
    if len(set(names)) != len(names):
        raise SystemExit("two of them have the same name; back them up separately")
    to.mkdir(parents=True, exist_ok=True)
    if any(f.stat().st_dev == to.stat().st_dev for f in folders):
        print("warning: the backup is on the same disk as the evidence; one disk failure loses both", file=sys.stderr)
    archive = to / f"cw-evidence-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}.zip"
    sums = {}
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
        for f in folders:
            for p in [f] if f.is_file() else sorted(x for x in f.rglob("*") if x.is_file()):
                name, data = p.relative_to(f.parent).as_posix(), p.read_bytes()
                sums[name] = hashlib.sha256(data).hexdigest()
                z.writestr(name, data)
        z.writestr("SHA256SUMS", "".join(f"{h}  {n}\n" for n, h in sums.items()))
    check(archive)
    return archive, len(sums)


def check(archive) -> int:
    """Read every file back out of the archive and compare it with the list written beside it."""
    with zipfile.ZipFile(archive) as z:
        want = dict(reversed(line.split("  ", 1)) for line in z.read("SHA256SUMS").decode().split("\n") if line)
        if set(z.namelist()) != {*want, "SHA256SUMS"}:
            raise SystemExit(f"{archive}: the files and the list differ")
        bad = [n for n, h in want.items() if hashlib.sha256(z.read(n)).hexdigest() != h]
    if bad:
        raise SystemExit(f"{archive}: {len(bad)} files do not match their SHA-256, first {bad[0]}")
    return len(want)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folders", nargs="*", metavar="PATH", help="folders or single files to copy")
    ap.add_argument("--to", help="a folder on another disk")
    ap.add_argument("--check", metavar="ZIP", help="only read an existing backup back and verify it")
    a = ap.parse_args(argv)
    if a.check:
        print(f"{check(a.check)} files read back and verified")
        return 0
    if not a.folders or not a.to:
        ap.error("give the folders to copy and --to, or --check ZIP")
    archive, n = backup(a.folders, a.to)
    print(f"{n} files copied, read back and verified\n{archive}\nSHA-256 {hashlib.sha256(archive.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())