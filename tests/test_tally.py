"""TALLY: counting, bounds, copies and single reads, against brute force and against recorded downloads by real clients."""
import itertools
import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import tally_benchmark as bench  # noqa: E402
from crosswitness import tally  # noqa: E402
from crosswitness.tally import (CLIENTS, MIB, Blob, Client, Listing, Reading, bound, chance, find, find_two, fingerprint, known,  # noqa: E402
                                missing, requests, sessions, singles, together, weigh)


def account(rng, folders=6, blobs=60, largest=200_000):
    names = [f"c{rng.randrange(2)}/" + "/".join(f"d{rng.randrange(3)}" for _ in range(rng.randrange(3))) for _ in range(folders)]
    out = {}
    for i in range(blobs):
        out[f"{rng.choice(names)}/f{i:03d}.{rng.choice(['txt', 'pdf', 'csv'])}".replace("//", "/")] = Blob("", rng.randrange(largest), rng.randrange(9, 60), rng.random() < .5)
    return [Blob(n, b.size, b.extra, b.hashed) for n, b in out.items()]


def test_what_a_log_lacks_is_the_meter_minus_the_log():
    assert missing({1: 5, 2: 3, 3: 1}, {1: 5, 2: 1}) == {2: 2, 3: 1}
    assert missing({1: 5}, {1: 6}) == {1: -1}          # more records than responses: the meter or the log is wrong


def test_no_reader_gets_past_the_bounds():
    rng = random.Random(1)
    for _ in range(300):
        blobs = account(rng, blobs=30, largest=5000)
        read, full, sent = set(), set(), []
        parts = {}
        for _ in range(rng.randrange(1, 40)):          # any reads: whole, partial, repeated
            b = rng.choice(blobs)
            a = rng.randrange(b.size + 1)
            z = b.size if rng.random() < .5 else rng.randrange(a, b.size + 1)
            a = 0 if rng.random() < .5 else a
            read.add(b.name)
            sent.append(z - a + rng.randrange(150, 900))
            parts.setdefault(b.name, []).append((a, z))
            if covered(parts[b.name]) >= b.size:
                full.add(b.name)
        r = Reading(len(sent), sum(sent), min(sent), max(sent))
        some = {b.name for b in rng.sample(blobs, 12)}
        assert len(read) <= bound(r, [b.size for b in blobs]).touched and len(full) <= bound(r, [b.size for b in blobs]).in_full
        assert len(full & some) <= bound(r, [b.size for b in blobs if b.name in some]).in_full
        assert not any(b.name in full for b in blobs if b.size > r.total)


def covered(parts):
    end = 0
    for a, z in sorted(parts):
        if a > end:
            break
        end = max(end, z)
    return end


def test_the_bounds_are_reached():
    r = Reading(3, 100, 10, 60)
    assert bound(r, [30, 40, 50, 200]) == tally.Bound(3, 2, 1)
    assert bound(Reading(9, 100), [1, 1, 1]) == tally.Bound(3, 3, 0)


def test_requests_match_what_real_clients_sent():
    """Observed on 29 Dec 2026 with AzCopy 10.32.2, the Python SDK 12.31.1 and rclone 1.76.0: header and body of each response."""
    rest = lambda client, size, headers: {h - (w - body) for w, (h, body) in zip(requests(Blob("f", size), CLIENTS[client]), headers, strict=True)}
    assert rest("AzCopy", 9437307, [(819, 8388608), (825, 1048699)]) == {795}
    assert rest("Azure CLI, Python SDK", 41943817, [(822, 33554432), (828, 4194304), (828, 4194304), (824, 777)]) == {795}
    assert {h - (requests(Blob("f", s), Client())[0] - s) for h, s in ((738, 10), (740, 5000), (743, 3145745), (744, 41943817))} == {736}
    assert requests(Blob("e", 0), CLIENTS["AzCopy"]) == [] and len(requests(Blob("e", 0), Client())) == 1


def test_the_fingerprint_does_not_depend_on_the_overhead():
    rng = random.Random(2)
    blobs = account(rng)
    for how in CLIENTS.values():
        some = rng.sample(blobs, 7)
        a, b = weigh(some, how, 300), weigh(some, how, 871)
        assert a != b and fingerprint(a) == fingerprint(b)


def every_copy(listing, client, rng):
    order = listing.orders[rng.choice(list(listing.orders))]
    i = rng.randrange(len(order))
    return [b for b in order[i:rng.randrange(i, len(order)) + 1] if listing.one[client][b.name].count]


def test_a_copy_by_a_listed_client_is_always_found():
    rng = random.Random(3)
    for _ in range(40):
        listing = Listing(account(rng, largest=rng.choice([300, 20_000, 40 * MIB])))
        for client in listing.clients:
            some = every_copy(listing, client, rng)
            if not some:
                continue
            h = rng.randrange(tally.OVERHEAD[0], tally.OVERHEAD[1] + 1)
            names = frozenset(b.name for b in some)
            f = find(weigh(some, listing.clients[client], h), listing)
            assert any(c.blobs == names for c in f.copies) and f.read <= names
            assert not f.named or f.read == names


def test_find_agrees_with_trying_every_window_and_overhead():
    rng = random.Random(4)
    for _ in range(12):
        listing = Listing(account(rng, blobs=14, largest=60), {"one": Client()})
        some = every_copy(listing, "one", rng)
        r = weigh(some, Client(), 200)
        fits = set()
        for order in listing.orders.values():
            for i, j in itertools.combinations(range(len(order) + 1), 2):
                if j - i == r.count and any(weigh(order[i:j], Client(), h) == r for h in range(150, 260)):
                    fits.add(frozenset(b.name for b in order[i:j]))
        assert {c.blobs for c in find(r, listing, allowed=(150, 259)).copies} == fits


def test_slack_only_adds_copies():
    rng = random.Random(5)
    listing = Listing(account(rng), {"one": Client()})
    some = every_copy(listing, "one", rng)
    r = weigh(some, Client(), 400)
    off = Reading(r.count, r.total + r.count, r.least + 2, r.most + 1)          # headers that are up to two bytes longer
    names = frozenset(b.name for b in some)
    assert any(c.blobs == names for c in find(off, listing, slack=2).copies)
    assert {c.blobs for c in find(r, listing).copies} <= {c.blobs for c in find(r, listing, slack=2).copies}


def test_two_copies_in_one_session():
    rng = random.Random(6)
    done = 0
    while done < 25:
        listing = Listing(account(rng, blobs=80))
        client = rng.choice(list(listing.clients))
        w = listing.whole(client)
        a, b = rng.sample(list(w), 2)
        na, nb = listing.members(a, client), listing.members(b, client)
        if na & nb:
            continue
        done += 1
        r = w[a] + w[b]
        r = Reading(r.count, r.total + 333 * r.count, r.least + 333, r.most + 333)
        f = find_two(r, listing)
        assert any(c.blobs == na | nb for c in f.copies) and f.read <= na | nb


def test_whole_folders_weigh_what_their_members_weigh():
    listing = Listing(account(random.Random(7)))
    for client in listing.clients:
        for key, w in listing.whole(client).items():
            names = listing.members(key, client)
            assert w == weigh([b for b in listing.blobs if b.name in names], listing.clients[client], 0)


def test_single_reads_are_exact():
    """Against every assignment of blobs and every overhead."""
    rng = random.Random(8)
    for _ in range(60):
        blobs = [Blob(f"b{i}", rng.randrange(40)) for i in range(7)]
        listing = Listing(blobs, {"one": Client()})
        read = [rng.choice(blobs) for _ in range(3)]
        minutes = {0: weigh(read[:1], Client(), 180), 1: weigh(read[1:], Client(), 180)}
        allowed = (170, 195)
        possible = [set(), set(), set()]
        for h in range(allowed[0], allowed[1] + 1):
            for a, b, c in itertools.product(blobs, repeat=3):
                if weigh([a], Client(), h) == minutes[0] and weigh([b, c], Client(), h) == minutes[1]:
                    low, high = sorted((b, c), key=lambda x: requests(x, Client())[0])
                    for k, x in enumerate((a, low, high)):
                        possible[k] |= {y.name for y in blobs if requests(y, Client()) == requests(x, Client())}
        s = singles(minutes, listing, "one", allowed=allowed)
        assert [set(c) for _, c in s.reads] == possible
        assert s.read <= {b.name for b in read}


def test_known_weights():
    assert known(Reading(1, 9, 9, 9)) == (9,) and known(Reading(2, 9, 4, 5)) == (4, 5) and known(Reading(3, 12, 3, 5)) == (3, 4, 5)
    assert known(Reading(4, 40, 10, 10)) == (10,) * 4 and known(Reading(5, 40, 3, 12)) == (3, 12) and known(Reading(2, 9)) == ()


def test_readings_add_up_and_sessions_split_at_idle_minutes():
    a, b = Reading(1, 5, 5, 5), Reading(2, 9, 4, 5)
    assert together([a, b]) == Reading(3, 14, 4, 5) and together([a, Reading(2, 9)]) == Reading(3, 14) and together([]) == Reading(0, 0)
    assert [sorted(s) for s in sessions({1: a, 2: a, 4: a, 5: Reading(0, 0), 9: a})] == [[1, 2], [4], [9]]


def test_s3_usage_report_has_no_headers_and_no_extremes():
    rng = random.Random(9)
    listing = Listing(account(rng), bench.S3_CLIENTS, header=False)
    assert list(listing.clients) == ["one request per object"]          # nothing here is larger than one part
    some = every_copy(listing, "one request per object", rng)
    f = find(Reading(len(some), sum(b.size for b in some)), listing)
    assert any(c.blobs == frozenset(b.name for b in some) for c in f.copies)


def test_random_picks_rarely_look_like_a_copy():
    listing = Listing(account(random.Random(10), blobs=400), {"one": Client()})
    assert chance(6, listing, random.Random(1), 300) < 0.02 < chance(1, listing, random.Random(1), 50)


def test_recorded_downloads():
    """A sample of the 315 downloads that AzCopy, rclone and the Azure SDK made from the emulator."""
    blobs, runs = bench.load()
    listing = Listing(blobs)
    assert len(runs) == 315 and len(blobs) == 22815
    seen = [bench.verdict(find(r["reading"], listing), r["read"]) for r in runs[::9]]
    assert "wrong" not in seen and seen.count("right") >= 0.8 * len(seen)


def test_saved_results_match_the_paper():
    """docs/data/tally-benchmark.json -> generated/tally.tex; a wrong name anywhere would have to be reported in the paper."""
    assert bench.TEX.read_text(encoding="utf-8") == bench.tex(), "rerun: python scripts/tally_benchmark.py tex"
    d = json.loads(bench.RESULTS.read_text(encoding="utf-8"))
    assert d["downloads"]["ways"]["TALLY"] == {"right": 273, "open": 40, "none": 2} and d["downloads"]["open_with_truth"] == 40
    assert d["odd"]["bounds_broken"] == 0 and not any("wrong" in x for k in ("odd", "listings") for x in d[k].values() if isinstance(x, dict))
    assert not any("wrong" in x for x in d["traffic"]["minutes"].values()) and "wrong" not in {**d["pairs"]["4+"], **d["pairs"]["fewer"]}


METRICS = {"value": [
    {"name": {"value": "Transactions"}, "timeseries": [{"metadatavalues": [{"name": {"value": "apiname"}, "value": "GetBlob"}, {"name": {"value": "authentication"}, "value": "SAS"}],
                                                       "data": [{"timeStamp": "2026-12-29T10:00:00Z", "total": 2.0}, {"timeStamp": "2026-12-29T10:01:00Z", "total": 0.0}]}]},
    {"name": {"value": "Egress"}, "timeseries": [{"metadatavalues": [{"name": {"value": "apiname"}, "value": "GetBlob"}, {"name": {"value": "authentication"}, "value": "SAS"}],
                                                 "data": [{"timeStamp": "2026-12-29T10:00:00Z", "total": 6431.0, "minimum": 712.0, "maximum": 5719.0}, {"timeStamp": "2026-12-29T10:01:00Z"}]}]}]}
BLOBS = [{"name": n, "metadata": m, "properties": {"contentLength": s, "blobTierChangeTime": None, "contentSettings": {"contentType": "text/plain", "contentMd5": None, "cacheControl": c}}}
         for n, s, m, c in (("a/x.txt", 10, None, None), ("a/y.txt", 4990, None, "no-store"), ("b.txt", 77, {"k": "v"}, None), ("c.txt", 7000, None, None))]


def test_azure_output_is_read(tmp_path, capsys):
    minutes = tally.azure_minutes(METRICS)
    assert list(minutes) == ["SAS"] and list(minutes["SAS"].values()) == [Reading(2, 6431, 712, 5719)]
    blobs = tally.azure_blobs(BLOBS, "box")
    assert [(b.name, b.extra) for b in blobs] == [("box/a/x.txt", 10), ("box/a/y.txt", 10 + len("Cache-Control") + 8 + 4), ("box/b.txt", 10 + len("x-ms-meta-k") + 5), ("box/c.txt", 10)]
    assert weigh(blobs[:2], Client(), 690) == minutes["SAS"][min(minutes["SAS"])]
    (tmp_path / "m.json").write_text(json.dumps(METRICS), encoding="utf-8")
    (tmp_path / "box.json").write_text(json.dumps(BLOBS), encoding="utf-8")
    assert tally.main([str(tmp_path / "m.json"), str(tmp_path / "box.json"), "--credential", "SAS"]) == 0
    out = capsys.readouterr().out
    assert "At most 2 of 4 blobs were read" in out and "1 are larger" in out


def test_report_names_a_copy_and_counts_missing_records():
    rng = random.Random(11)
    listing = Listing(account(rng, blobs=120))
    order = listing.orders[""]
    minutes = {600: weigh(order[10:30], Client(), 500), 601: weigh(order[30:41], Client(), 500), 700: weigh(order[3:4], Client(), 500)}
    text = tally.report(minutes, listing, random.Random(1), {600: 5})
    assert "27 of 32 responses have no record in the log." in text and f"{order[10].name} to {order[40].name} (31 blobs" in text


def test_report_names_two_copies_and_single_reads():
    rng = random.Random(12)
    blobs = [Blob(f"{'abc'[i % 3]}/f{i:03d}", rng.randrange(9000)) for i in range(90)]
    listing = Listing(blobs)
    a, b = ([x for x in blobs if x.name.startswith(k)] for k in "ac")
    minutes = {600: weigh(a, Client(), 500), 601: weigh(b, Client(), 500), **{700 + 2 * i: weigh([blobs[7 * i]], Client(), 500) for i in range(5)}}
    lines = tally.report(minutes, listing, random.Random(1)).splitlines()
    assert "a copy of a/ and c/ (60 blobs" in lines[1] and len(lines) == 7


def test_names_must_be_unique():
    with pytest.raises(tally.TallyError):
        Listing([Blob("a", 1), Blob("a", 2)])
