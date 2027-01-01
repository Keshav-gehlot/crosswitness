"""Session configuration, timing points and the safety guards (PROTOCOL P1, P3, P8).

A session file describes one trial (or one control run) of one scenario arm. Example: ``TEMPLATE``.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..catalogue import load as load_catalogue, provider_of
from ..vepa import is_read_only


class CollectError(ValueError):
    pass


PROBES = ("aws_event_history", "aws_trail_s3", "aws_s3_versions", "aws_cloudwatch_logs",
          "aws_ebs_snapshots", "aws_ebs_recycle_bin", "aws_lake", "aws_kms_key",
          "aws_backup_recovery_points", "aws_config_history",
          "azure_activity_log", "azure_log_analytics", "azure_compute", "azure_blobs", "azure_resource_changes")
DEFAULT_OFFSETS = ("-5min", "+0", "+5min", "+15min", "+30min", "+1h", "+2h", "+6h", "+24h")  # P3
_OFFSET_RE = re.compile(r"^([+-])(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)min)?$")

# The setting is re-created right after this pass, so later passes no longer observe the impaired export.
CLASSIFY_AT = {("S3", "A"): "+1h", ("S3", "B"): "+1h"}

TEMPLATE = {
    "trial": "S2-A-001",
    "kind": "trial",
    "scenario": "S2",
    "arm": "A",
    "operation": "cloudtrail.amazonaws.com:StopLogging",
    "config": "kappa0-default-trail",
    "seed": 1,
    "vault": "vault",
    "offsets": list(DEFAULT_OFFSETS),
    "horizon": "+24h",
    "signals": [],
    "aws": {
        "account_ids": ["000000000000"],
        "region": "us-east-1",
        "reader_profile": "cw-reader",
        "operator_profile": "cw-operator",
        "marker_bucket": "cw-markers-000000000000",
        "data_markers": False,
    },
    "azure": None,
    "markers": {"every_s": 60, "before_s": 600, "dense_until_s": 3600, "sparse_every_s": 900,
                "seed_from_s": 0, "seed_every_s": 3600},      # retention arms: old records, e.g. from 172800 s before t0
    "sources": [
        {"name": "aws.event_history", "probe": "aws_event_history", "independence_group": "aws-control-plane"},
        {"name": "aws.trail_s3", "probe": "aws_trail_s3", "independence_group": "trail",
         "params": {"bucket": "cw-trail-000000000000", "prefix": "AWSLogs/000000000000/CloudTrail/us-east-1/"}},
        {"name": "aws.trail_s3.versions", "probe": "aws_s3_versions", "recovers": "aws.trail_s3",
         "independence_group": "trail",
         "params": {"bucket": "cw-trail-000000000000", "prefix": "AWSLogs/000000000000/CloudTrail/us-east-1/"}},
    ],
    "note": "Fill every value from infra/aws outputs; never point a session at an account not in account_ids.",
}


def parse_offset(text: str) -> timedelta:
    """'+15min', '-5min', '+0', '+2h', '+7d', '+7d1h' -> timedelta."""
    t = text.strip()
    if t in ("+0", "0", "-0"):
        return timedelta(0)
    m = _OFFSET_RE.match(t)
    if not m or not any(m.group(i) for i in (2, 3, 4)):
        raise CollectError(f"bad offset {text!r} (use e.g. -5min, +0, +15min, +2h, +7d, +7d1h)")
    d = timedelta(days=int(m.group(2) or 0), hours=int(m.group(3) or 0), minutes=int(m.group(4) or 0))
    return -d if m.group(1) == "-" else d


def format_offset(d: timedelta) -> str:
    s = int(d.total_seconds())
    if s == 0:
        return "+0"
    sign, s = ("-" if s < 0 else "+"), abs(s)
    days, rem = divmod(s, 86400) if s >= 2 * 86400 else (0, s)   # runbook style: +24h, +48h, +7d, +7d1h
    h, rem = divmod(rem, 3600)
    mins = rem // 60
    return sign + (f"{days}d" if days else "") + (f"{h}h" if h else "") + (f"{mins}min" if mins else "")


@dataclass(frozen=True)
class Source:
    name: str
    probe: str
    independence_group: str
    params: dict = field(default_factory=dict)
    recovers: str | None = None      # a recovery method for another source (P4 "not recovered")


@dataclass
class Session:
    path: Path
    trial: str
    kind: str
    scenario: str
    arm: str
    operation: str
    config: str
    seed: int
    vault: Path
    offsets: tuple[timedelta, ...]
    horizon: timedelta
    aws: dict | None
    azure: dict | None
    markers: dict
    sources: tuple[Source, ...]
    classify_at: timedelta = timedelta(0)      # the pass that decides loss; the horizon unless the plan says otherwise

    @property
    def trial_dir(self) -> Path:
        return self.vault / self.trial

    @property
    def custody_path(self) -> Path:
        return self.vault / "custody.jsonl"

    def source(self, name: str) -> Source:
        for s in self.sources:
            if s.name == name:
                return s
        raise CollectError(f"no source named {name!r}")

    def evidence_sources(self) -> list[Source]:
        """Sources that hold evidence (not recovery methods for another source)."""
        return [s for s in self.sources if not s.recovers]


def load_session(path) -> Session:
    p = Path(path)
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise CollectError(f"cannot read session {p}: {e}") from None
    for k in ("trial", "kind", "scenario", "arm", "operation", "config", "vault", "sources"):
        if k not in d:
            raise CollectError(f"session missing {k!r}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,40}", d["trial"]):
        raise CollectError("trial id: letters, digits and '-', at most 41 characters (it goes into every marker id)")
    if d["kind"] not in ("trial", "control"):
        raise CollectError("kind must be 'trial' or 'control' (P5)")
    cat = load_catalogue()
    if d["scenario"] not in cat:
        raise CollectError(f"scenario {d['scenario']!r} is not in the catalogue")
    if d["operation"] not in cat[d["scenario"]].operations:
        raise CollectError(f"{d['operation']} is not an operation of {d['scenario']}")
    provider = provider_of(d["operation"])
    if not d.get(provider):
        raise CollectError(f"{d['operation']} is an {provider} operation: the session needs its '{provider}' block")
    offsets = tuple(sorted({parse_offset(o) for o in d.get("offsets", DEFAULT_OFFSETS)}))
    horizon = parse_offset(d.get("horizon", format_offset(offsets[-1])))
    if horizon != offsets[-1]:
        raise CollectError(f"horizon {format_offset(horizon)} must be the last offset ({format_offset(offsets[-1])}), P3")
    fixed = CLASSIFY_AT.get((d["scenario"], d["arm"]))
    at = parse_offset(d.get("classify_at") or fixed or format_offset(horizon))
    if fixed and at != parse_offset(fixed):
        raise CollectError(f"{d['scenario']} arm {d['arm']} is classified at {fixed} (EXPERIMENT_PLAN.md, 26 Dec 2026)")
    if at not in offsets:
        raise CollectError(f"classify_at {format_offset(at)} must be one of the offsets")
    if not d.get("aws") and not d.get("azure"):
        raise CollectError("session needs an 'aws' or 'azure' block")
    if d.get("aws"):
        a = d["aws"]
        ids = a.get("account_ids") or []
        if not ids or not all(re.fullmatch(r"\d{12}", str(x)) for x in ids):
            raise CollectError("aws.account_ids must list the isolated test accounts (12 digits each)")
        for k in ("region", "reader_profile", "operator_profile", "marker_bucket"):
            if not a.get(k):
                raise CollectError(f"aws.{k} is required")
        if a["reader_profile"] == a["operator_profile"]:
            raise CollectError("reader and operator must be different identities (P1.6)")
    if d.get("azure"):
        z = d["azure"]
        subs = z.get("subscription_ids") or []
        if not subs or not all(re.fullmatch(r"[0-9a-f-]{36}", str(x)) for x in subs):
            raise CollectError("azure.subscription_ids must list the isolated test subscriptions")
        rid = z.get("marker_resource_id", "")
        if not any(rid.lower().startswith(f"/subscriptions/{s}/".lower()) for s in subs):
            raise CollectError("azure.marker_resource_id must be inside an allow-listed subscription")
        target = z.get("target_resource_id")
        if target and not any(str(target).lower().startswith(f"/subscriptions/{s}/".lower()) for s in subs):
            raise CollectError("azure.target_resource_id must be the resource id of the operation's target, inside an allow-listed subscription")
        if z.get("marker_kind", "deployment") not in ("deployment", "tag", "both"):
            raise CollectError("azure.marker_kind must be 'deployment' (P2), 'tag' or 'both'")
        msa = z.get("marker_storage_account")
        if msa is not None and not re.fullmatch(r"[a-z0-9]{3,24}", str(msa)):
            raise CollectError("azure.marker_storage_account must be a storage account name (3-24 lowercase letters and digits)")
    mk = {**TEMPLATE["markers"], **d.get("markers", {})}
    if set(mk) != set(TEMPLATE["markers"]) or any(not isinstance(v, (int, float)) or v < 0 for v in mk.values()) \
            or min(mk["every_s"], mk["sparse_every_s"], mk["seed_every_s"]) <= 0:
        raise CollectError(f"markers takes {', '.join(TEMPLATE['markers'])}, in seconds; the steps must be above 0")
    sources = []
    for s in d["sources"]:
        src = Source(name=s["name"], probe=s["probe"], independence_group=s.get("independence_group", s["name"]),
                     params=dict(s.get("params", {})), recovers=s.get("recovers"))
        if src.probe not in PROBES:
            raise CollectError(f"source {src.name}: unknown probe {src.probe!r}; known: {PROBES}")
        if src.probe.startswith("aws_") and not d.get("aws"):
            raise CollectError(f"source {src.name}: AWS probe without an 'aws' block")
        if src.probe.startswith("azure_") and not d.get("azure"):
            raise CollectError(f"source {src.name}: Azure probe without an 'azure' block")
        if src.probe == "azure_log_analytics" and not re.fullmatch(r"(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", str(src.params.get("workspace_id"))):
            raise CollectError(f"source {src.name}: workspace_id must be the workspace's GUID (Terraform output workspace_guid), "
                               "not its name or resource id: `az monitor log-analytics query` takes nothing else")
        sources.append(src)
    names = [s.name for s in sources]
    if len(names) != len(set(names)):
        raise CollectError("source names must be unique")
    for s in sources:
        if s.recovers and s.recovers not in names:
            raise CollectError(f"source {s.name} recovers unknown source {s.recovers!r}")
    vault = Path(d["vault"])
    if not vault.is_absolute():
        vault = (p.parent / vault).resolve()
    return Session(path=p, trial=d["trial"], kind=d["kind"], scenario=d["scenario"], arm=d["arm"],
                   operation=d["operation"], config=d["config"], seed=int(d.get("seed", 0)), vault=vault,
                   offsets=offsets, horizon=horizon, aws=d.get("aws"), azure=d.get("azure"),
                   markers=mk, sources=tuple(sources), classify_at=at)


def schedule(session: Session, t0: datetime) -> list[tuple[str, datetime]]:
    """Each timing point as (offset text, UTC time) for the trial's t0 (P3)."""
    if t0.tzinfo is None:
        raise CollectError("t0 must be timezone-aware")
    return [(format_offset(o), (t0 + o).astimezone(timezone.utc)) for o in session.offsets]


# --- safety guards ---------------------------------------------------------------------------------

class ReadOnlyClient:
    """Wraps a botocore client so that only read-only APIs (VEPA's allow-list) can be called."""

    def __init__(self, client, service_prefix: str):
        self._client = client
        self._prefix = service_prefix
        self.calls: list[str] = []

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        attr = getattr(self._client, name)
        mapping = self._client.meta.method_to_api_mapping
        if name in mapping:
            api = f"{self._prefix}:{mapping[name]}"
            if not is_read_only(api):
                raise CollectError(f"refused: {api} is not read-only (reader identity, PROTOCOL P1.6)")

            def call(*a, **kw):
                self.calls.append(api)
                return attr(*a, **kw)
            return call
        if name in ("get_paginator", "can_paginate"):
            raise CollectError("paginators are not used; probes page explicitly so every call is checked")
        return attr


def check_aws_account(sts_client, allowed: list[str]) -> str:
    """STS GetCallerIdentity (read-only) -> account id; refuse anything not on the allow-list (P1.1, P8.1)."""
    ident = sts_client.get_caller_identity()
    acct = str(ident.get("Account", ""))
    if acct not in {str(a) for a in allowed}:
        raise CollectError(f"STOP: caller account {acct or '?'} is not in the session's allow-list (P8.1)")
    return acct


AZ_READ_COMMANDS = (("account", "show"), ("monitor", "activity-log", "list"), ("monitor", "log-analytics", "query"), ("monitor", "metrics", "list"),
                    ("group", "list"), ("snapshot", "list"), ("disk", "list"), ("snapshot", "grant-access"), ("disk", "grant-access"), ("storage", "blob", "list"),
                    ("storage", "blob", "download"), ("graph", "query"), ("monitor", "diagnostic-settings", "list"),
                    ("monitor", "diagnostic-settings", "subscription", "list"), ("monitor", "log-analytics", "workspace", "list"))
AZ_WRITE_COMMANDS = (("tag", "update"), ("deployment", "group", "create"), ("storage", "blob", "upload"))


def _az_cli_python(az_path: str | None) -> Path | None:
    """Find the Azure CLI's bundled Python next to the resolved az launcher, or in its default install."""
    if az_path:
        shim = Path(az_path)
        candidates = (shim.parent / "python.exe", shim.parent.parent / "python.exe")
    else:
        candidates = (Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
                      / "Microsoft SDKs" / "Azure" / "CLI2" / "python.exe",)
    return next((p for p in candidates if p.is_file()), None)


def az_runner(args: list[str], *, allow_write: bool = False, timeout: int = 300) -> str:
    """Run the Azure CLI with JSON output. Only listed read commands, or listed marker writes when allowed."""
    try:
        return _az_run(args, allow_write=allow_write, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CollectError(f"az {' '.join(args[:3])} gave no answer within {timeout} s") from None


def _az_run(args: list[str], *, allow_write: bool, timeout: int) -> str:
    words = tuple(a for a in args if not a.startswith("-"))
    ok = [c for c in AZ_READ_COMMANDS if words[:len(c)] == c]
    if not ok and allow_write:
        ok = [c for c in AZ_WRITE_COMMANDS if words[:len(c)] == c]
    if not ok:
        raise CollectError(f"refused az command: {' '.join(shlex.quote(a) for a in args[:4])} ...")
    if words[1:2] == ("grant-access",):                     # a link may only read; Azure CLI also accepts shortened option names
        level = [i for i, a in enumerate(args) if a.startswith("--a")]
        if len(level) != 1 or args[level[0]:level[0] + 2] != ["--access-level", "Read"]:
            raise CollectError("refused: a link to a disk or snapshot must be opened for reading only")
    resolved = shutil.which("az")
    if os.name == "nt":
        cli_python = _az_cli_python(resolved)
        if cli_python is not None:
            # The Windows MSI exposes az.cmd, which CreateProcess cannot execute directly.
            command = [str(cli_python), "-IBm", "azure.cli", *args, "--output", "json"]
            out = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        elif resolved is None:
            raise CollectError("Azure CLI is not installed or not available on PATH")
        elif resolved.lower().endswith((".cmd", ".bat")):
            comspec = os.environ.get("ComSpec", "cmd.exe")
            line = subprocess.list2cmdline([resolved, *args, "--output", "json"])
            out = subprocess.run(f'"{comspec}" /d /s /c "{line}"', capture_output=True, text=True, timeout=timeout)
        else:
            out = subprocess.run([resolved, *args, "--output", "json"], capture_output=True, text=True, timeout=timeout)
    else:
        if resolved is None:
            raise CollectError("Azure CLI is not installed or not available on PATH")
        out = subprocess.run(["az", *args, "--output", "json"], capture_output=True, text=True, timeout=timeout)
    if out.returncode != 0:
        raise CollectError(f"az {' '.join(args[:3])} failed: {out.stderr.strip()[:300]}")
    return out.stdout


def check_azure_subscription(run, allowed: list[str]) -> str:
    acct = json.loads(run(["account", "show"]))
    sub = str(acct.get("id", ""))
    if sub.lower() not in {s.lower() for s in allowed}:
        raise CollectError(f"STOP: current subscription {sub or '?'} is not in the session's allow-list (P8.1)")
    return sub
