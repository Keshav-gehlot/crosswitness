"""Real, public CloudTrail records of log-impairment operations -> CloudEvents and a CSV.

    python scripts/public_logs.py CLONES_DIR OUT_DIR

CLONES_DIR holds local copies of three public sources (see docs/data/public-control-plane-logs.md):
    aws_dataset/         github.com/invictus-ir/aws_dataset (MIT)
    stratus-red-team/    github.com/DataDog/stratus-red-team, docs/detonation-logs (Apache-2.0; identifiers altered by its authors)
    splunk_raw/          CloudTrail files of github.com/splunk/attack_data, LFS content (Apache-2.0)

Exploratory only. These records show what the operations look like in real logs; nobody recorded
which evidence survived afterwards, so they are NOT RQ0 data and must never fill an RQ0 cell.
"""
from __future__ import annotations

import collections
import csv
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from crosswitness.catalogue import load, provider_of  # noqa: E402
from crosswitness.normalise import from_cloudtrail  # noqa: E402
from crosswitness.schema import SchemaError, operation_key  # noqa: E402

SOURCES = {"invictus": "aws_dataset/CloudTrail/*", "stratus": "stratus-red-team/docs/detonation-logs/*.json",
           "splunk": "splunk_raw/*"}


def records(text: str) -> list[dict]:
    """CloudTrail records in a JSON document, a JSON-lines file or a Splunk export of either."""
    dec, i, docs = json.JSONDecoder(), 0, []
    while i < len(text):
        if text[i] in " \r\n\t,":
            i += 1
            continue
        try:
            doc, i = dec.raw_decode(text, i)
            docs.append(doc)
        except ValueError:
            nl = text.find("\n", i)
            if nl < 0:
                break
            i = nl + 1
    found: list[dict] = []

    def walk(o) -> None:
        if isinstance(o, list):
            for x in o:
                walk(x)
        elif isinstance(o, dict):
            if isinstance(o.get("eventSource"), str) and isinstance(o.get("eventName"), str):
                found.append(o)
                return
            for k in ("Records", "_raw", "result", "records", "value"):
                v = o.get(k)
                if isinstance(v, str):
                    try:
                        v = json.loads(v)
                    except ValueError:
                        continue
                if v is not None:
                    walk(v)

    walk(docs)
    return found


def main(clones: Path, out: Path) -> int:
    ops = collections.defaultdict(list)
    for sid, s in load().items():
        for o in s.operations:
            ops[operation_key(provider_of(o), o)].append(sid)
    out.mkdir(parents=True, exist_ok=True)
    seen, total, rejected, hits, hashes = set(), collections.Counter(), 0, [], []
    for name, pattern in SOURCES.items():
        for f in sorted(p for p in clones.glob(pattern) if p.is_file()):
            raw = f.read_bytes()
            used = 0
            for rec in records(raw.decode("utf-8", "replace")):
                try:
                    ev = from_cloudtrail(rec)
                except SchemaError:
                    rejected += 1
                    continue
                key = rec.get("eventID") or ev.raw_ref
                if key in seen:
                    continue
                seen.add(key)
                total[name] += 1
                used += 1
                sids = ops.get(operation_key("aws", ev.operation))
                if sids:
                    hits.append((name, f.name, ev, sids, rec))
            if used:
                hashes.append((name, f.name, hashlib.sha256(raw).hexdigest(), used))
    hits.sort(key=lambda h: (h[2].operation, h[2].timestamp))
    with open(out / "log_impairment_events.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["dataset", "file", "event_time_utc", "operation", "outcome", "error_code", "catalogue_scenarios", "raw_sha256"])
        for name, fn, ev, sids, rec in hits:
            w.writerow([name, fn, ev.timestamp.isoformat(), ev.operation, ev.outcome, rec.get("errorCode", ""),
                        " ".join(sids), ev.raw_ref.removeprefix("sha256:")])
    with open(out / "log_impairment_records.jsonl", "w", encoding="utf-8") as fh:
        for h in hits:
            fh.write(json.dumps({"dataset": h[0], "file": h[1], "record": h[4]}, sort_keys=True) + "\n")
    with open(out / "source_files_sha256.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["dataset", "file", "sha256", "new_records_used"])
        w.writerows(hashes)
    ok = [h for h in hits if h[2].outcome == "success"]
    print(json.dumps({"records": dict(total), "total": sum(total.values()), "rejected": rejected,
                      "catalogue_events": len(hits), "successful": len(ok),
                      "operations": len({h[2].operation for h in hits}),
                      "attack_scenarios": sorted({s for h in hits for s in h[3] if s[0] in "SV"})}))
    for (op, oc), n in sorted(collections.Counter((h[2].operation, h[2].outcome) for h in hits).items()):
        print(f"{n:3} {oc:8} {op}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
