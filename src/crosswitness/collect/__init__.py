"""RQ0 data collection (the measurement campaign's tooling; docs/runbooks/COLLECTOR.md).

Runs one trial of docs/runbooks/PROTOCOL.md in an isolated test account:

    python -m crosswitness.collect init   SESSION.json            # write a session template
    python -m crosswitness.collect check  SESSION.json            # identities and allow-list, nothing written
    python -m crosswitness.collect markers SESSION.json --execute # P2 marker workload (operator identity)
    python -m crosswitness.collect t0     SESSION.json --execute  # find the scenario operation's own record
    python -m crosswitness.collect schedule SESSION.json          # P3 timing points as UTC times / cron lines
    python -m crosswitness.collect observe SESSION.json --offset +15min --execute   # one read-only pass
    python -m crosswitness.collect classify SESSION.json          # P4 states for the trial
    python -m crosswitness.collect export RESULTS_DIR SESSION.json [SESSION.json ...]  # P10 results directory

Every command is a dry run (prints what it would call) unless ``--execute`` is given. Nothing here
performs the scenario operation itself: the operator runs the runbook's command by hand, and ``t0``
takes the operation time from the provider's own record. Observation passes run only as the reader
identity through a wrapper that refuses any API outside VEPA's read-only allow-list, and only after
the caller's account or subscription is checked against the session's allow-list.
"""
