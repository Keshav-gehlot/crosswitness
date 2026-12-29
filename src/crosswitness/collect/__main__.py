"""Command line for RQ0 collection; see the package docstring and docs/runbooks/COLLECTOR.md."""

from __future__ import annotations

import dataclasses

import argparse
import json
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..normalise import azure_operations, from_azure_operation, from_cloudtrail
from . import logconfig, record
from .classify import came_back, summarise
from .markers import (AwsMarkerWriter, AzureMarkerWriter, MarkerRecord, marker_id, marker_kinds, marker_times,
                      write_marker)
from .probes import AZ_MAX_EVENTS, run_probe
from .session import (TEMPLATE, CollectError, ReadOnlyClient, az_runner, check_aws_account,
                      check_azure_subscription, format_offset, load_session, parse_offset, schedule)

# Each marker kind has its own id range, so one id never names two writes. Registered resources use 100000….
ID_BASE = {"aws_data": 200000, "azure_blob": 300000}
AWS_SERVICES = {"cloudtrail": "cloudtrail", "s3": "s3", "logs": "logs", "sts": "sts", "ec2": "ec2", "ebs": "ebs",
                "kms": "kms", "backup": "backup", "config": "config"}


def _utc(text: str) -> datetime:
    # Python 3.10 takes at most six fractional digits; normalise Z and longer fractions first.
    t = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00")))
    if t.tzinfo is None:
        raise CollectError("give an ISO 8601 time with a timezone, e.g. YYYY-MM-DDTHH:MM:SSZ")
    return t.astimezone(timezone.utc)


def _botocore_client(profile: str, service: str, region: str):
    try:
        import botocore.session
    except ImportError:  # pragma: no cover - environment
        raise CollectError("AWS collection needs botocore: pip install -e '.[collect]'") from None
    return botocore.session.Session(profile=profile).create_client(service, region_name=region)


def reader_clients(sess):
    """ReadOnlyClient per service for the reader profile, after the account guard."""
    a = sess.aws
    clients = {k: ReadOnlyClient(_botocore_client(a["reader_profile"], v, a["region"]), k)
               for k, v in AWS_SERVICES.items()}
    check_aws_account(clients["sts"], a["account_ids"])
    return clients


def _az(args, allow_write=False):
    return az_runner(args, allow_write=allow_write)


def cmd_init(a):
    p = Path(a.session)
    if p.exists():
        raise CollectError(f"{p} exists; not overwriting")
    p.write_text(json.dumps(TEMPLATE, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {p}: fill it from the infra outputs and the scenario's runbook")


def cmd_check(a):
    s = load_session(a.session)
    print(f"trial {s.trial} ({s.kind}) {s.scenario} arm {s.arm}, {s.operation}, κ={s.config}")
    print(f"vault {s.vault}; offsets {', '.join(format_offset(o) for o in s.offsets)}; horizon {format_offset(s.horizon)}")
    for src in s.sources:
        print(f"  source {src.name}: {src.probe}" + (f" (recovers {src.recovers})" if src.recovers else ""))
    if not a.execute:
        print("dry run: add --execute to check the reader and operator identities (read-only STS / az account show)")
        return
    if s.aws:
        for role in ("reader_profile", "operator_profile"):
            sts = ReadOnlyClient(_botocore_client(s.aws[role], "sts", s.aws["region"]), "sts")
            print(f"  aws {role}: account {check_aws_account(sts, s.aws['account_ids'])} allowed")
    if s.azure:
        print(f"  azure subscription {check_azure_subscription(_az, s.azure['subscription_ids'])} allowed")


def cmd_markers(a):
    s = load_session(a.session)
    planned = _utc(a.planned_t0)
    times = marker_times(s, planned)
    kinds = marker_kinds(s)
    print(f"{len(times)} marker times x {kinds}, {times[0]:%Y-%m-%d %H:%M} to {times[-1]:%Y-%m-%d %H:%M} UTC")
    if not a.execute:
        print("dry run: add --execute to write markers as the operator identity")
        return
    done = {(m.id, m.kind) for m in record.load_markers(s) if m.kind != "resource"}
    if (s.trial_dir / "plan.json").exists():
        before = datetime.fromisoformat(record.load_plan(s)["planned_t0"])
        if before != planned:
            raise CollectError(f"this trial was planned for {before.isoformat()}: resume with that --planned-t0, "
                               "or the marker numbers would stand for other times")
    else:
        record.save_plan(s, planned, len(times), actor="operator")
    aws = azure = None
    if s.aws:
        aws = AwsMarkerWriter(s, _botocore_client(s.aws["operator_profile"], "s3", s.aws["region"]),
                              ReadOnlyClient(_botocore_client(s.aws["operator_profile"], "sts", s.aws["region"]), "sts"))
    if s.azure:
        azure = AzureMarkerWriter(s, _az)
    fails = 0
    for n, t in enumerate(times):
        todo = [(k, mid) for k in kinds if ((mid := marker_id(s.trial, n + ID_BASE.get(k, 0))), k) not in done]
        if not todo:
            continue
        wait = (t - datetime.now(timezone.utc)).total_seconds()
        if wait > 0:
            time.sleep(wait)
        for k, mid in todo:
            rec = write_marker(mid, k, aws, azure)
            record.save_marker(s, rec, actor="operator")
            fails = 0 if rec.ok else fails + 1
            print(f"{rec.written_at} {rec.id} {k} {'ok' if rec.ok else 'FAILED ' + rec.detail}", flush=True)
            if fails >= 3:
                raise CollectError("STOP: three marker failures in a row (P8.4); record why and run clean-up")


def find_t0_aws(s, clients, since: datetime, until: datetime):
    source, name = s.operation.split(":")
    kw = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
          "StartTime": since, "EndTime": until}
    page = clients["cloudtrail"].lookup_events(**kw)
    recs = [json.loads(e["CloudTrailEvent"]) for e in page.get("Events", [])]
    recs = [r for r in recs if r.get("eventSource") == source]
    return recs


def find_t0_azure(s, since: datetime, until: datetime):
    """The Activity Log records of the operation on this session's target, grouped per call.

    The lookup covers the whole subscription, because a subscription-level setting (S3 arm A) belongs to no resource
    group and a lookup by group never shows its deletion. It names --max-events, because Azure CLI otherwise returns the
    newest 50 records, and the marker workload alone writes about ten a minute."""
    target = str(s.azure.get("target_resource_id") or "").rstrip("/").lower()
    group = str(s.azure.get("target_resource_group") or "").lower()
    if not target and not group:
        raise CollectError("azure.target_resource_id (or target_resource_group) is needed to find the operation's record")
    out = json.loads(_az(["monitor", "activity-log", "list", "--start-time", since.isoformat(), "--end-time", until.isoformat(),
                          "--max-events", str(AZ_MAX_EVENTS)]))
    if len(out) >= AZ_MAX_EVENTS:
        raise CollectError(f"{len(out)} records came back, the most this lookup asks for: the operation may be missing. Use a smaller --within")

    def ours(r):
        rid = str(r.get("resourceId") or "").rstrip("/").lower()
        return (str((r.get("operationName") or {}).get("value", "")).lower() == s.operation.lower()
                and (rid == target if target else f"/resourcegroups/{group}/" in rid or "/resourcegroups/" not in rid))
    return azure_operations([r for r in out if ours(r)])


def cmd_t0(a):
    s = load_session(a.session)
    if s.kind == "control":
        print("control run: no operation, t0 is the planned time in plan.json")
        return
    planned, near = datetime.fromisoformat(record.load_plan(s)["planned_t0"]), timedelta(hours=a.within)
    since, until = planned - near, min(planned + near, datetime.now(timezone.utc))      # not "until now": the next run may have followed
    if not a.execute:
        print(f"dry run: would look up {s.operation} within {a.within:g} h of the planned {planned:%Y-%m-%d %H:%M} UTC as the reader")
        return
    if s.aws:
        recs = find_t0_aws(s, reader_clients(s), since, until)
        events = [(r, from_cloudtrail(r)) for r in recs]
    else:
        check_azure_subscription(_az, s.azure["subscription_ids"])
        ops = [(g, from_azure_operation(g)) for g in find_t0_azure(s, since, until)]
        events = [({"records": g}, e) for g, e in ops]      # several records with one correlation id
    if not a.event_id:                                       # a refused attempt is not the operation, unless named
        events = [(r, e) for r, e in events if e.outcome != "failure"]
    names = lambda r: {str(x.get(k)) for x in r.get("records", [r]) for k in ("eventID", "eventDataId", "operationId", "correlationId")}
    if a.event_id:
        events = [(r, e) for r, e in events if a.event_id in names(r)]
    if len(events) != 1:
        for r, e in events:
            first = r.get("records", [r])[0]
            print(f"  candidate {e.timestamp.isoformat()} {e.operation} {first.get('eventID') or first.get('correlationId')}")
        raise CollectError(f"found {len(events)} calls of {s.operation} within {a.within:g} h of the planned time; " + (
            "pass --event-id to choose exactly one" if events else
            "a new record can take some minutes to be listed, so try again; use --within if the operation ran much earlier or later"))
    raw, ev = events[0]
    evd = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in ev.__dict__.items()}
    record.save_t0(s, raw, evd, actor="reader")
    print(f"t0 = {ev.timestamp.isoformat()} ({ev.operation}, outcome {ev.outcome})")


def cmd_schedule(a):
    s = load_session(a.session)
    t0 = record.load_t0(s)
    for off, when in schedule(s, t0):
        line = f"{when:%Y-%m-%dT%H:%M:%SZ}  {off}"
        if a.cron:      # cron starts at the full minute: round up, or the pass would come early and be refused
            when = (when + timedelta(seconds=59, microseconds=999999)).replace(second=0, microsecond=0)
            line = (f"{when.minute} {when.hour} {when.day} {when.month} *  cd {Path.cwd()} && "
                    f"python -m crosswitness.collect observe {s.path} --offset {off} --execute")
        print(line)
    if a.cron:
        print("# cron runs in the host's local time zone; set CRON_TZ=UTC or convert. One line per timing point.")


def _reference_time(s, off) -> datetime:
    """t0 for a timing point. A point before the operation is taken before the operation, when no record of it
    exists, so it is timed from the planned t0. Once t0 is recorded that point can no longer be taken: a pass made
    after a deletion but labelled -5min would show the evidence as never having existed."""
    if off < timedelta(0) and s.kind == "trial":
        if (s.trial_dir / "t0.json").exists():
            raise CollectError(f"{format_offset(off)} must be observed before the operation; t0 is already recorded")
        return datetime.fromisoformat(record.load_plan(s)["planned_t0"])
    return record.load_t0(s)


def cmd_observe(a):
    s = load_session(a.session)
    off = parse_offset(a.offset)
    if off not in s.offsets:
        raise CollectError(f"{a.offset} is not one of the session's timing points (P3)")
    t0, now = _reference_time(s, off), datetime.now(timezone.utc)
    due = t0 + off
    if now < due and not a.force:
        raise CollectError(f"timing point {a.offset} is due at {due:%Y-%m-%d %H:%M:%S} UTC; observing early mislabels it")
    later = [t0 + o for o in s.offsets if o > off]
    if later and now >= later[0] and not a.force:
        raise CollectError(f"timing point {a.offset} was due at {due:%Y-%m-%d %H:%M:%S} UTC and the next one has passed; "
                           "observing now mislabels it (record it as missed)")
    plan = record.load_plan(s)
    start = marker_times(s, datetime.fromisoformat(plan["planned_t0"]))[0] - timedelta(seconds=300)
    if not a.execute:
        for src in s.sources:
            print(f"dry run: {src.name} ({src.probe}) for cw-{s.trial}-* between {start:%Y-%m-%d %H:%M} and now")
        if logconfig.changes_logging(s):
            print("dry run: the logging configuration, for TEDD")
        return
    clients = reader_clients(s) if s.aws else None
    if s.azure:
        check_azure_subscription(_az, s.azure["subscription_ids"])
    failed = []
    if logconfig.changes_logging(s):
        try:
            record.save_configuration(s, off, logconfig.read(s, clients, _az), actor="reader", mode="live", observed_at=now)
            print(f"logging configuration {a.offset}: kept")
        except CollectError as e:
            print(f"logging configuration {a.offset}: NOT READ; {e}")
            failed.append("the logging configuration")
    for src in s.sources:
        params = dict(src.params)
        if src.probe == "azure_activity_log" and "resource_group" not in params:
            params["resource_group"] = s.azure["marker_resource_id"].rstrip("/").split("/")[-1]
        src2 = dataclasses.replace(src, params=params)
        began = time.monotonic()
        res = run_probe(src2, s.trial, start, now, aws_clients=clients, az=_az)
        obs = record.save_observation(s, src.name, off, res, actor="reader", mode="live", observed_at=now, took_s=time.monotonic() - began)
        print(f"{src.name} {a.offset}: {len(obs['found'])} markers" + (" INACCESSIBLE" if res.inaccessible else "")
              + (" NOT READ" if res.failed else "") + (f"; notes: {'; '.join(res.notes)}" if res.notes else ""))
        if res.failed:
            failed.append(src.name)
    if failed:
        raise CollectError(f"{', '.join(failed)} could not be read at {a.offset}: run this pass again before the next timing "
                           "point. A failed reading never counts as lost evidence")


def cmd_classify(a):
    s = load_session(a.session)
    others = [load_session(c) for c in a.controls]
    states = record.classify_session(s, others)
    rel = "states.jsonl"
    data = "".join(json.dumps(st.as_dict(), sort_keys=True) + "\n" for st in states).encode()
    (s.trial_dir / rel).write_bytes(data)
    print(json.dumps(summarise(states), indent=2, sort_keys=True))
    if s.classify_at < s.horizon:
        print(f"classified at {format_offset(s.classify_at)}; found again by later passes:")
        print(json.dumps(came_back(states, record.load_observations(s), s.classify_at.total_seconds()), indent=2))
    if not others:
        print("no control runs given: absences are 'uncontrolled', not 'not collected' (P5)")


def cmd_export(a):
    sessions = [load_session(p) for p in a.sessions]
    analysis = json.loads(Path(a.analysis).read_text(encoding="utf-8"))
    rep = record.export(a.results_dir, sessions, analysis, allow_partial=a.allow_partial)
    print(json.dumps(rep, indent=2))
    print(f"next: python -m crosswitness.evaluate run {a.results_dir} OUT_DIR")


def cmd_bundle(a):
    path = record.bundle(a.results_dir, a.output)
    print(f"created {path}; includes trial states and custody logs when present")


RESOURCE_MARKER_BASE = 100000   # resource marker ids cw-<trial>-100000… never collide with timed markers


def cmd_register(a):
    """Register a resource marker (a snapshot, disk or blob that the baseline created and tagged)."""
    s = load_session(a.session)
    n = len([m for m in record.load_markers(s) if m.kind == "resource"])
    mid = marker_id(s.trial, RESOURCE_MARKER_BASE + n)
    print(f"next resource marker: {mid}")
    print("  tag the resource cwmarker=" + mid + " (EBS snapshots: also put it in the description, which the "
          "Recycle Bin listing returns; Azure blobs: put it in the blob content or name)")
    if not a.execute:
        print("dry run: add --execute --resource-id ID --created-at TIME after the resource exists")
        return
    if not a.resource_id or not a.created_at:
        raise CollectError("--execute needs --resource-id and --created-at (the provider's creation time, UTC)")
    rec = MarkerRecord(mid, "resource", _utc(a.created_at).isoformat(), True, a.resource_id)
    record.save_marker(s, rec, actor="operator")
    print(f"registered {mid} for {a.resource_id}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness.collect", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("session"); p.set_defaults(fn=cmd_init)
    p = sub.add_parser("check"); p.add_argument("session"); p.add_argument("--execute", action="store_true"); p.set_defaults(fn=cmd_check)
    p = sub.add_parser("markers"); p.add_argument("session"); p.add_argument("--planned-t0", required=True)
    p.add_argument("--execute", action="store_true"); p.set_defaults(fn=cmd_markers)
    p = sub.add_parser("register"); p.add_argument("session"); p.add_argument("--resource-id"); p.add_argument("--created-at")
    p.add_argument("--execute", action="store_true"); p.set_defaults(fn=cmd_register)
    p = sub.add_parser("t0"); p.add_argument("session"); p.add_argument("--event-id")
    p.add_argument("--within", type=float, default=1, help="how many hours from the planned time to look (default 1)")
    p.add_argument("--execute", action="store_true"); p.set_defaults(fn=cmd_t0)
    p = sub.add_parser("schedule"); p.add_argument("session"); p.add_argument("--cron", action="store_true"); p.set_defaults(fn=cmd_schedule)
    p = sub.add_parser("observe"); p.add_argument("session"); p.add_argument("--offset", required=True)
    p.add_argument("--execute", action="store_true"); p.add_argument("--force", action="store_true"); p.set_defaults(fn=cmd_observe)
    p = sub.add_parser("classify"); p.add_argument("session"); p.add_argument("--controls", nargs="*", default=[]); p.set_defaults(fn=cmd_classify)
    p = sub.add_parser("export"); p.add_argument("results_dir"); p.add_argument("sessions", nargs="+")
    p.add_argument("--analysis", required=True); p.add_argument("--allow-partial", action="store_true"); p.set_defaults(fn=cmd_export)
    p = sub.add_parser("bundle"); p.add_argument("results_dir"); p.add_argument("--output"); p.set_defaults(fn=cmd_bundle)
    words = list(sys.argv[1:] if argv is None else argv)
    for i, w in enumerate(words[:-1]):          # argparse reads "--offset -5min" as two options
        if w == "--offset":
            words[i:i + 2] = [f"--offset={words[i + 1]}"]
            break
    a = ap.parse_args(words)
    try:
        a.fn(a)
    except CollectError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
