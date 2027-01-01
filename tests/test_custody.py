import json
from datetime import datetime, timedelta, timezone

import pytest

from crosswitness.custody import (GENESIS, CustodyError, CustodyLog, entry_hash, sha256_bytes,
                                  sha256_file, verify, verify_lines)

T0 = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)


def _log(tmp_path, n=4):
    log = CustodyLog(tmp_path / "custody.jsonl")
    for i in range(n):
        log.append_bytes(f"record {i}".encode(), actor="arn:aws:iam::111111111111:role/cw-reader",
                         action="query", source=f"cloudtrail:trail-a:marker-{i}",
                         details={"offset_s": 60 * i}, time=T0 + timedelta(minutes=i))
    return log


def _lines(log):
    return log.path.read_text(encoding="utf-8").splitlines()


def _write(log, lines):
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_clean_log_verifies_and_chains(tmp_path):
    log = _log(tmp_path)
    res = verify(log.path)
    assert res.ok and res.entries == 4 and res.head == log.head()
    entries = [json.loads(x) for x in _lines(log)]
    assert entries[0]["prev_hash"] == GENESIS
    for a, b in zip(entries, entries[1:]):
        assert b["prev_hash"] == a["entry_hash"] and b["seq"] == a["seq"] + 1
    assert all(e["entry_hash"] == entry_hash(e) for e in entries)
    assert verify(log.path, expected_head=log.head()).ok


def test_empty_log(tmp_path):
    p = tmp_path / "empty.jsonl"
    p.write_text("")
    res = verify(p)
    assert res.ok and res.entries == 0 and res.head == GENESIS


def test_hash_helpers(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"abc")
    assert sha256_file(f) == sha256_bytes(b"abc") == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    log = CustodyLog(tmp_path / "c.jsonl")
    e = log.append_file(f, actor="a", action="copy", source="vault:x")
    assert e["source_sha256"] == sha256_bytes(b"abc")


def _edit(entries, i, key, value):
    entries[i][key] = value


@pytest.mark.parametrize("mutate, why", [
    (lambda L: L.__setitem__(1, L[1].replace("marker-1", "marker-9")), "edited field"),
    (lambda L: L.pop(1), "deleted middle entry"),
    (lambda L: L.insert(1, L[1]), "duplicated entry"),
    (lambda L: L.__setitem__(slice(1, 3), [L[2], L[1]]), "reordered entries"),
    (lambda L: L.insert(2, ""), "blank line"),
    (lambda L: L.__setitem__(2, "{not json"), "garbage line"),
    (lambda L: L.pop(0), "deleted first entry"),
])
def test_tampering_is_detected(tmp_path, mutate, why):
    log = _log(tmp_path)
    lines = _lines(log)
    mutate(lines)
    _write(log, lines)
    assert not verify(log.path).ok, why


def test_recomputed_entry_hash_still_breaks_chain(tmp_path):
    """An attacker who edits an entry and recomputes its own hash still breaks the next link."""
    log = _log(tmp_path)
    entries = [json.loads(x) for x in _lines(log)]
    entries[1]["details"] = {"offset_s": 999}
    entries[1]["entry_hash"] = entry_hash(entries[1])
    _write(log, [json.dumps(e, sort_keys=True, separators=(",", ":")) for e in entries])
    res = verify(log.path)
    assert not res.ok and "line 3" in res.problems[0]


def test_truncation_and_rewrite_need_the_anchor(tmp_path):
    log = _log(tmp_path)
    anchor = log.head()
    lines = _lines(log)
    _write(log, lines[:-1])
    assert verify(log.path).ok                       # a chain alone cannot see a cut tail
    assert not verify(log.path, expected_head=anchor).ok


def test_time_backwards_detected(tmp_path):
    log = CustodyLog(tmp_path / "c.jsonl")
    log.append_bytes(b"a", actor="a", action="q", source="s", time=T0)
    entries = [json.loads(x) for x in _lines(log)]
    e = dict(entries[0], seq=1, prev_hash=entries[0]["entry_hash"],
             time=(T0 - timedelta(seconds=1)).isoformat())
    e["entry_hash"] = entry_hash(e)
    assert not verify_lines(_lines(log) + [json.dumps(e)]).ok


def test_append_refuses_broken_log_and_bad_input(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log)
    lines.pop(1)
    _write(log, lines)
    with pytest.raises(CustodyError):
        log.append_bytes(b"x", actor="a", action="q", source="s")
    good = CustodyLog(tmp_path / "g.jsonl")
    with pytest.raises(CustodyError):
        good.append(actor="", action="q", source="s", source_sha256=sha256_bytes(b""))
    with pytest.raises(CustodyError):
        good.append(actor="a", action="q", source="s", source_sha256="ABC")
    with pytest.raises(CustodyError):
        good.append_bytes(b"x", actor="a", action="q", source="s", time=datetime(2026, 1, 1))


def test_extra_field_rejected(tmp_path):
    log = _log(tmp_path, 1)
    e = json.loads(_lines(log)[0])
    e["note"] = "added later"
    e["entry_hash"] = entry_hash(e)
    assert not verify_lines([json.dumps(e)]).ok


def test_renumbered_last_entry_detected(tmp_path):
    """Changing the last entry's seq and recomputing its hash keeps the chain; the seq check catches it."""
    log = _log(tmp_path, 3)
    entries = [json.loads(x) for x in _lines(log)]
    entries[-1]["seq"] = 7
    entries[-1]["entry_hash"] = entry_hash(entries[-1])
    _write(log, [json.dumps(e, sort_keys=True, separators=(",", ":")) for e in entries])
    assert not verify(log.path).ok


def test_line_separators_in_names_do_not_break_the_log(tmp_path):
    """JSON holds U+2028 and U+0085 unescaped and str.splitlines() splits there, so one odd name ended the log."""
    log = CustodyLog(tmp_path / "custody.jsonl")
    log.append_bytes(b"x", actor="reader", action="query", source="snap\u2028a\x85b", time=T0)
    log.append_bytes(b"y", actor="reader", action="query", source="next", time=T0)
    assert verify(log.path).ok and verify(log.path).entries == 2
