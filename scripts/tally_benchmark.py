"""TALLY against the usual ways of reading a meter.

    python scripts/tally_benchmark.py traffic TRACE.csv.bz2   # sample real blob traffic (Azure Functions Blob Access Trace 2020)
    python scripts/tally_benchmark.py run [LISTING.json ...]  # everything else, from the recorded downloads in docs/data
    python scripts/tally_benchmark.py tex                     # docs/data/tally-benchmark.json -> docs/paper/generated/tally.tex

**Recorded downloads** (docs/data/tally-downloads.json.gz, how: docs/data/tally.md). Five public file collections were put into
Microsoft's storage emulator as one account of 22,815 blobs. AzCopy, rclone and the Azure SDK for Python then copied folders,
folders without subfolders and files with one ending. A proxy weighed every response. The *reading* of a download is the number of
responses and the sum, the smallest and the largest of their weights, which is what Azure's meter is documented to show.

This is not a measurement of Azure's meter. That Azure counts every response once and weighs header and body is a premise.
"""
from __future__ import annotations

import bz2
import collections
import gzip
import json
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from crosswitness.tally import (CLIENTS, MIB, OVERHEAD, Blob, Client, Listing, Reading, _folder, bound, chance, find, find_two,  # noqa: E402
                                requests, sessions, singles, together, weigh)

OUT = ROOT / "docs" / "data"
DOWNLOADS, TRAFFIC, RESULTS = OUT / "tally-downloads.json.gz", OUT / "tally-traffic.json", OUT / "tally-benchmark.json"
TEX = ROOT / "docs" / "paper" / "generated" / "tally.tex"
SEED = 20261229
S3_CLIENTS = {"one request per object": Client(), "AWS CLI": Client(8 * MIB, 8 * MIB)}     # AWS CLI 1.46.3 and rclone 1.76.0, observed


def load() -> tuple[list[Blob], list[dict]]:
    d = json.loads(gzip.decompress(DOWNLOADS.read_bytes()))
    blobs = [Blob(*b) for b in d["listing"]]
    for r in d["runs"]:
        r["read"] = frozenset(blobs[i].name for i in r["read"])
        w = r["weights"]
        r["reading"] = Reading(len(w), sum(w), min(w), max(w))
    return blobs, d["runs"]


def group(n: int) -> str:
    return "1" if n == 1 else "2-3" if n <= 3 else "4-9" if n <= 9 else "10+"


def verdict(f, truth: frozenset) -> str:
    """right: named, and it is that. wrong: named, and it is not. open: several copies fit. none: no copy fits."""
    return ("right" if f.read == truth else "wrong") if f.named else "open" if f.copies else "none"


# --- the usual ways to read a meter -----------------------------------------------------------------------------------

def folders(blobs) -> dict[str, tuple[int, int, frozenset]]:
    sums = collections.defaultdict(lambda: [0, 0, []])
    for b in blobs:
        parts = b.name.split("/")[:-1]
        for k in range(1, len(parts) + 1):
            s = sums["/".join(parts[:k]) + "/"]
            s[0] += 1
            s[1] += b.size
            s[2].append(b.name)
    return {f: (n, t, frozenset(names)) for f, (n, t, names) in sums.items()}


def downloads(blobs, runs) -> dict:
    """The same 315 readings, read in four ways."""
    listing, fs = Listing(blobs), folders(blobs)
    out = {k: collections.Counter() for k in ("volume", "volume and count", "without cancelling", "TALLY")}
    by_size = collections.defaultdict(collections.Counter)
    by_tool = collections.defaultdict(collections.Counter)
    in_open, seconds = 0, []
    for r in runs:
        w, truth = r["reading"], r["read"]
        best = min(fs, key=lambda f: abs(fs[f][1] - w.total))
        out["volume"]["right" if fs[best][2] == truth else "wrong"] += 1
        same = [f for f in fs if fs[f][0] == w.count]
        best = min(same, key=lambda f: abs(fs[f][1] - w.total), default=None)
        out["volume and count"]["none" if best is None else "right" if fs[best][2] == truth else "wrong"] += 1
        fits = set()                                  # the overhead only as a range, separately for sum, smallest and largest
        for client, label, i, j, total in listing.windows(w.count):
            if OVERHEAD[0] * w.count <= w.total - total <= OVERHEAD[1] * w.count:
                order, one = listing.orders[label], listing.one[client]
                part = [x for b in order[i:j] if (x := one[b.name]).count]
                if all(OVERHEAD[0] <= d <= OVERHEAD[1] for d in (w.least - min(p.least for p in part), w.most - max(p.most for p in part))):
                    fits.add(frozenset(b.name for b in order[i:j] if one[b.name].count))
        out["without cancelling"]["none" if not fits else "open" if len(fits) > 1 else "right" if truth in fits else "wrong"] += 1
        t = time.perf_counter()
        f = find(w, listing)
        seconds.append(time.perf_counter() - t)
        v = verdict(f, truth)
        out["TALLY"][v] += 1
        by_size[group(len(truth))][v] += 1
        by_tool[r["tool"]][v] += 1
        in_open += v == "open" and any(c.blobs == truth for c in f.copies)
    return {"runs": len(runs), "blobs_read": sum(len(r["read"]) for r in runs), "responses": sum(r["reading"].count for r in runs),
            "listing": len(blobs), "ways": out, "by_size": by_size, "by_tool": by_tool, "open_with_truth": in_open,
            "seconds_median": round(statistics.median(seconds), 2), "largest": max(len(r["read"]) for r in runs)}


# --- two copies, chance, odd readers -----------------------------------------------------------------------------------

def pairs(blobs, runs, cases: int = 600) -> dict:
    """Two recorded downloads by the same tool, read as one session."""
    rng, listing, out = random.Random(SEED + 1), Listing(blobs), collections.defaultdict(collections.Counter)
    by_tool = collections.defaultdict(list)
    for r in runs:
        by_tool["sdk" if r["tool"].startswith("sdk") else r["tool"]].append(r)
    done = 0
    while done < cases:
        a, b = rng.sample(by_tool[rng.choice(sorted(by_tool))], 2)
        if a["read"] & b["read"]:
            continue
        done += 1
        w, truth = a["reading"] + b["reading"], a["read"] | b["read"]
        f = find(w, listing)
        f = f if f.copies else find_two(w, listing)
        out["4+" if min(len(a["read"]), len(b["read"])) >= 4 else "fewer"][verdict(f, truth)] += 1
    return {"cases": cases, **out}


def picks(blobs, tries: int = 2000) -> dict:
    """How often does a set of blobs picked at random read like some copy?"""
    rng, listing = random.Random(SEED + 2), Listing(blobs)
    return {str(q): chance(q, listing, rng, tries) for q in (2, 3, 4, 5, 10, 30, 100, 1000)}


def odd(blobs, runs, cases: int = 300) -> dict:
    """Readers outside the premise: TALLY must stay silent, and the bounds must hold."""
    rng, listing, sizes = random.Random(SEED + 3), Listing(blobs), {b.name: b.size for b in blobs}
    out, broken = collections.defaultdict(collections.Counter), 0
    big = [r for r in runs if len(r["read"]) >= 4]
    for _ in range(cases):
        r = rng.choice(big)
        names = sorted(r["read"])
        h = rng.randint(300, 900)
        pieces = [rng.randint(1, max(1, sizes[n])) + h for n in names]
        extra = [weigh([rng.choice(blobs)], Client(), h) for _ in range(rng.choice((1, 3, 10)))]
        small = weigh([Blob(n, sizes[n], 24, True) for n in names], Client(MIB, MIB), h)
        for kind, w, touched, full in (
                ("odd pieces", Reading(len(pieces), sum(pieces), min(pieces), max(pieces)), len(names), sum(p - h >= sizes[n] for p, n in zip(pieces, names))),
                ("a copy and 1 to 10 other reads", together([r["reading"], *extra]), len(names) + len(extra), len(names) + len(extra)),
                ("parts of 1 MiB", small, len(names), len(names))):
            f = find(w, listing)
            truth = r["read"] if kind == "parts of 1 MiB" else None
            out[kind]["none" if not f.copies else "open" if not f.named else "right" if f.read == truth else "wrong"] += 1
            b = bound(w, sizes.values())
            broken += b.touched < min(touched, len(blobs)) or b.in_full < min(full, len(blobs))
    return {"cases": cases, "bounds_broken": broken, **out}


# --- single reads ------------------------------------------------------------------------------------------------------

def single_reads(blobs, runs: int = 200) -> dict:
    """k reads of whole blobs, one in a minute, by one client of unknown overhead."""
    rng, out = random.Random(SEED + 4), {}
    boxes = collections.defaultdict(list)
    for b in blobs:
        boxes[b.name.split("/")[0]].append(b)
    for box, bs in sorted(boxes.items()):
        listing = Listing(bs, {"one": Client()})
        weights = collections.Counter(requests(b, Client())[0] for b in bs)
        row = {"blobs": len(bs), "own_weight": sum(n == 1 for n in weights.values()) / len(bs)}
        for k in (1, 2, 3, 5, 10):
            named = few = wrong = 0
            for _ in range(runs):
                pick, h = rng.sample(bs, k), rng.randint(300, 900)
                s = singles({t: weigh([b], Client(), h) for t, b in enumerate(pick)}, listing, "one")
                for t, c in s.reads:
                    named += len(c) == 1
                    few += len(c) <= 10
                    wrong += pick[t].name not in c
            row[f"k={k}"] = {"named": named / runs / k, "at_most_10": few / runs / k, "wrong": wrong}
        out[box] = row
    return out


# --- other listings and S3 ---------------------------------------------------------------------------------------------

def random_copy(listing: Listing, rng: random.Random, blobs_at_least: int = 4):
    while True:
        client = rng.choice(list(listing.clients))
        w = listing.whole(client)
        key = rng.choice(list(w))
        names = listing.members(key, client)
        if len(names) >= blobs_at_least:
            return client, w[key], names


def listings(blobs, files, cases: int = 300) -> dict:
    """Simulated copies of whole folders of at least four files, on listings of other sizes, and for the S3 usage report."""
    out = {}
    jobs = [("recorded account", blobs, CLIENTS, True), ("recorded account, S3 usage report", blobs, S3_CLIENTS, False)]
    jobs += [(Path(f).stem, [Blob(n, s, 24, True) for n, s in json.loads(Path(f).read_text(encoding="utf-8"))], CLIENTS, True) for f in files]
    for title, bs, clients, header in jobs:
        rng, listing = random.Random(SEED + 5), Listing(bs, clients, header)
        c, seconds = collections.Counter(), []
        for _ in range(cases):
            _, w, names = random_copy(listing, rng)
            h = rng.randint(300, 900) if header else 0
            r = Reading(w.count, w.total + h * w.count, *((w.least + h, w.most + h) if header else (None, None)))
            t = time.perf_counter()
            c[verdict(find(r, listing), names)] += 1
            seconds.append(time.perf_counter() - t)
        out[title] = {"blobs": len(bs), "bytes": sum(b.size for b in bs), "cases": cases, **c, "seconds_median": round(statistics.median(seconds), 2)}
        print(title, out[title], flush=True)
    return out


# --- real traffic around a copy ------------------------------------------------------------------------------------------

WINDOW, PER_APP = 60, 3          # minutes; windows per account


def traffic(trace: Path) -> dict:
    """Per account of the public trace, the reads in a few random hours, minute by minute, and how quiet the accounts are."""
    start = 1606089600000 // 60000             # 23 Nov 2020, 00:00 UTC
    minutes, wins, seen, hours = 14 * 1440, {}, {}, collections.defaultdict(set)
    sizes: dict[str, dict[str, int]] = collections.defaultdict(dict)
    with bz2.open(trace, "rt", encoding="utf-8") as f:
        next(f)
        for line in f:
            t, region, user, app, _, blob, _, _, size, read, _ = line.rstrip("\n").split(",")
            if not size:
                continue
            a, m = f"{region}/{user}/{app}", int(t) // 60000 - start
            s = int(float(size))
            if len(sizes[a]) < 50001:
                sizes[a][blob] = s
            if read != "True":
                continue
            if a not in wins:
                rng = random.Random(f"{SEED}/{a}")
                wins[a] = [rng.randrange(minutes - WINDOW) for _ in range(PER_APP)]
                seen[a] = [{} for _ in range(PER_APP)]
            hours[a].add(m // 60)
            for w, got in zip(wins[a], seen[a]):
                if w <= m < w + WINDOW:
                    g = got.setdefault(m - w, [0, 0, s, s])
                    g[0] += 1
                    g[1] += s
                    g[2], g[3] = min(g[2], s), max(g[3], s)
    own, few = [], []
    for a, d in sizes.items():
        if 100 <= len(d) <= 50000:
            n = collections.Counter(s + len(str(s)) for s in d.values())
            own.append(sum(c for c in n.values() if c == 1) / len(d))
            few.append(sum(c for c in n.values() if c <= 10) / len(d))
    q = lambda v: [round(x, 3) for x in statistics.quantiles(v, n=4)]
    return {"source": "Azure Functions Blob Access Trace 2020 (Romero et al., SoCC 2021), CC-BY", "accounts": len(wins),
            "account_hours": len(wins) * 336, "quiet_hours": len(wins) * 336 - sum(map(len, hours.values())),
            "accounts_100_to_50000_blobs": len(own), "own_weight_quartiles": q(own), "at_most_10_quartiles": q(few),
            "windows": [{str(m): g for m, g in sorted(got.items())} for a in sorted(seen) for got in seen[a]]}


def in_traffic(blobs, runs) -> dict:
    """Recorded downloads of at least four blobs, spread over D minutes and dropped into real traffic of the same credential kind.
    Every stretch without an idle minute is read on its own. The blobs of the traffic are not in the listing, so whatever is named
    in a stretch without the copy is false."""
    d = json.loads(TRAFFIC.read_text(encoding="utf-8"))
    rng, listing, out = random.Random(SEED + 6), Listing(blobs), {}
    others = {g: collections.Counter() for g in ("2-3", "4-9", "10+")}
    for span in (1, 5, 20):
        c = collections.Counter()
        big = [r for r in runs if len(r["read"]) >= 4 and len(r["weights"]) >= 2 * span]
        for win in d["windows"]:
            r, at, h = rng.choice(big), rng.randrange(1, WINDOW - span - 1), rng.randint(300, 900)
            mins = {int(m): Reading(n, t + n * (h + 4), lo + h + 4, hi + h + 4) for m, (n, t, lo, hi) in win.items()}
            w = r["weights"]
            for k in range(span):
                part = w[len(w) * k // span:len(w) * (k + 1) // span]
                mins[at + k] = mins.get(at + k, Reading(0, 0)) + Reading(len(part), sum(part), min(part), max(part))
            c["alone"] += not any(at - 1 <= int(m) <= at + span for m in win)
            for s in sessions(mins):
                total = together(s.values())
                if at in s:                                              # the copy has no idle minute, so one stretch holds it
                    c[verdict(find(total, listing), r["read"])] += 1
                elif span == 1 and total.count > 1:
                    others[group(total.count)]["sessions"] += 1
                    others[group(total.count)]["named"] += find(total, listing).named
        out[str(span)] = {"cases": len(d["windows"]), **c}
        print("span", span, out[str(span)], flush=True)
    return {"minutes": out, "sessions_without_copy": others, **{k: v for k, v in d.items() if k != "windows"}}


# --- results ----------------------------------------------------------------------------------------------------------

def run(files) -> dict:
    blobs, runs = load()
    d = {"note": "Recorded downloads from an emulator and simulations; not a measurement of Azure's meter."}
    for name, job in (("downloads", lambda: downloads(blobs, runs)), ("pairs", lambda: pairs(blobs, runs)), ("picks", lambda: picks(blobs)),
                      ("odd", lambda: odd(blobs, runs)), ("singles", lambda: single_reads(blobs)), ("listings", lambda: listings(blobs, files)),
                      ("traffic", lambda: in_traffic(blobs, runs))):
        t = time.time()
        d[name] = job()
        print(name, json.dumps(d[name])[:900], round(time.time() - t), "s", flush=True)
    return d


def _n(x) -> str:
    return f"{x:,}".replace(",", "{,}")


def _p(x: float) -> str:
    return f"{100 * x:.0f}\\%"


def tex() -> str:
    d = json.loads(RESULTS.read_text(encoding="utf-8"))
    dl, pr, od, tr, li, si, pk = (d[k] for k in ("downloads", "pairs", "odd", "traffic", "listings", "singles", "picks"))
    ways, T = dl["ways"], dl["ways"]["TALLY"]
    four = {v: sum(dl["by_size"][g].get(v, 0) for g in ("4-9", "10+")) for v in ("right", "wrong", "open", "none")}
    odd_ = [v for k, v in od.items() if isinstance(v, dict)]
    usage, linux, pypi = (li[k] for k in ("recorded account, S3 usage report", "Linux source", "PyPI files"))
    share = lambda x: _p(x.get("right", 0) / x["cases"])
    m = {"TYRuns": _n(dl["runs"]), "TYListing": _n(dl["listing"]), "TYResponses": _n(dl["responses"]), "TYOpenTruth": _n(dl["open_with_truth"]),
         "TYSeconds": f"{dl['seconds_median']:.2f}", "TYLargest": _n(dl["largest"]), "TYOpenOne": _n(dl["by_size"]["1"].get("open", 0)),
         "TYFour": _n(sum(four.values())),
         "TYPairs": _n(pr["cases"]), "TYPairsBig": _n(sum(pr["4+"].values())), "TYPairsBigRight": _n(pr["4+"].get("right", 0)),
         "TYPairsWrong": _n(sum(pr[k].get("wrong", 0) for k in ("4+", "fewer"))),
         "TYPicksTwo": _p(pk["2"]), "TYPicksThree": f"{100 * pk['3']:.1f}\\%", "TYPicksMore": f"{100 * max(v for k, v in pk.items() if int(k) > 3):.2f}\\%",
         "TYOdd": _n(3 * od["cases"]), "TYOddWrong": _n(sum(x.get("wrong", 0) for x in odd_)), "TYOddRight": _n(sum(x.get("right", 0) for x in odd_)),
         "TYBoundsBroken": _n(od["bounds_broken"]),
         "TYHours": _n(tr["account_hours"]), "TYQuiet": _p(tr["quiet_hours"] / tr["account_hours"]), "TYAccounts": _n(tr["accounts"]),
         "TYWindows": _n(tr["minutes"]["5"]["cases"]), "TYTrafficWrong": _n(sum(x.get("wrong", 0) for x in tr["minutes"].values())),
         "TYTrafficOne": share(tr["minutes"]["1"]), "TYTrafficFive": share(tr["minutes"]["5"]), "TYTrafficTwenty": share(tr["minutes"]["20"]),
         "TYTrafficOther": _n(sum(tr["sessions_without_copy"][g]["sessions"] for g in ("4-9", "10+"))),
         "TYTrafficFalse": _n(sum(tr["sessions_without_copy"][g]["named"] for g in ("4-9", "10+"))),
         "TYTrafficOtherSmall": _n(tr["sessions_without_copy"]["2-3"]["sessions"]), "TYTrafficFalseSmall": _n(tr["sessions_without_copy"]["2-3"]["named"]),
         "TYOwnQuarter": _p(tr["own_weight_quartiles"][0]), "TYOwnMedian": _p(tr["own_weight_quartiles"][1]), "TYOwnUpper": _p(tr["own_weight_quartiles"][2]),
         "TYTenMedian": _p(tr["at_most_10_quartiles"][1]), "TYOwnAccounts": _n(tr["accounts_100_to_50000_blobs"]),
         "TYUsage": share(usage), "TYUsageWrong": _n(usage.get("wrong", 0)),
         "TYPypiFiles": _n(pypi["blobs"]), "TYPypiSeconds": f"{pypi['seconds_median']:.1f}",
         "TYSimCases": _n(linux["cases"]),
         "TYSinglesLow": _p(min(x["k=5"]["named"] for x in si.values())), "TYSinglesHigh": _p(max(x["k=5"]["named"] for x in si.values())),
         "TYSinglesTenLow": _p(min(x["k=10"]["named"] for x in si.values())), "TYSinglesTenHigh": _p(max(x["k=10"]["named"] for x in si.values())),
         "TYSinglesWrong": _n(sum(x[k]["wrong"] for x in si.values() for k in x if k.startswith("k=")))}
    for name, key in (("Volume", "volume"), ("Count", "volume and count"), ("Range", "without cancelling"), ("Tally", "TALLY")):
        for v in ("right", "wrong", "open", "none"):
            m[f"TY{name}{v.title()}"] = _n(ways[key].get(v, 0))
    for v in four:
        m[f"TYFour{v.title()}"] = _n(four[v])
    m["TYVolumeShare"] = _p(ways["volume"]["wrong"] / dl["runs"])
    m["TYTallyShare"] = _p(T["right"] / dl["runs"])
    m["TYFourShare"] = _p(four["right"] / sum(four.values()))
    rows = lambda name, lines: f"\\newcommand{{\\{name}}}{{%\n" + "\n".join(lines) + "}"
    size = [f"{k.replace('-', '--').replace('10+', '10 or more')} & " + " & ".join(_n(dl["by_size"][k].get(v, 0)) for v in ("right", "wrong", "open", "none")) + "\\\\" for k in ("1", "2-3", "4-9", "10+")]
    tool = [f"{ {'azcopy': 'AzCopy', 'rclone': 'rclone', 'sdk': 'Azure SDK, one thread', 'sdk, 8 threads': 'Azure SDK, eight threads'}[k]} & " + " & ".join(_n(dl["by_tool"][k].get(v, 0)) for v in ("right", "wrong", "open", "none")) + "\\\\"
            for k in ("azcopy", "rclone", "sdk", "sdk, 8 threads")]
    single = [f"{k} & {_n(x['blobs'])} & {_p(x['own_weight'])} & " + " & ".join(f"{_p(x[f'k={n}']['named'])}" for n in (1, 2, 3, 5, 10)) + f" & {_p(x['k=10']['at_most_10'])}\\\\" for k, x in sorted(si.items())]
    odds = [f"{k[0].upper() + k[1:]} & " + " & ".join(_n(od[k].get(v, 0)) for v in ("right", "wrong", "open", "none")) + "\\\\" for k in od if isinstance(od[k], dict)]
    names = {"recorded account": "The recorded account", "recorded account, S3 usage report": "The same, read from an S3 usage report",
             "Linux source": "Linux 7.4, source files", "PyPI files": "PyPI, release files of 163 packages"}
    lists = [f"{names[k]} & {_n(x['blobs'])} & {_n(x.get('right', 0))} & {x['seconds_median']:.2f}\\\\" for k, x in li.items()]
    head = "% Written by scripts/tally_benchmark.py tex. Do not edit: rerun it. Recorded downloads and simulations, not a measurement of Azure's meter."
    return "\n".join([head, *(f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in m.items()), rows("TYsizerows", size), rows("TYtoolrows", tool),
                      rows("TYsinglerows", single), rows("TYoddrows", odds), rows("TYlistingrows", lists)]) + "\n"


def main(argv) -> int:
    if argv[:1] == ["tex"]:
        TEX.write_text(tex(), encoding="utf-8")
    elif argv[:1] == ["traffic"]:
        TRAFFIC.write_text(json.dumps(traffic(Path(argv[1])), separators=(",", ":")), encoding="utf-8")
    elif argv[:1] == ["run"]:
        RESULTS.write_text(json.dumps(run(argv[1:]), indent=1), encoding="utf-8")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
