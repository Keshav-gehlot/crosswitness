# TALLY: data and how to repeat it (29 Dec 2026)

What `scripts/tally_benchmark.py` uses and writes. **Nothing here is a measurement of Azure's or AWS's meter.** The copies come from an emulator behind a proxy that weighed every response. `scripts/azure_meter_kit.py` is the check that is still to be run on Azure.

| File | Content |
|---|---|
| `tally-downloads.json.gz` | 315 recorded copies: tool, what was asked for, the files read, the weight of every response; and the listing of the account (22,815 files: name, size, header bytes known from the listing, whether an MD5 is stored) |
| `tally-traffic.json` | From the public trace below: three random hours of each of 697 accounts, minute by minute (number of reads; sum, smallest and largest size), and how quiet the accounts are |
| `tally-benchmark.json` | Results. `python scripts/tally_benchmark.py tex` turns them into the paper's numbers |

## Recorded copies

- **Files.** Five public repositories, one container each: `fivethirtyeight/data` (4c1ff5e3aef1816ae04af63218015066e186c147, *datasets*, 899 files), `openpreserve/format-corpus` (be8d9e968cf857859ef2da032baaaa37252bd977, *documents*, 726), `yavuzceliker/sample-images` (18f67efa323906d68e497b49ae0163b4b938270b, *photos*, 2,004), `apache/tika` (547ce4af36acac6006c4112351d575ead0a45595, *source*, 5,451), `kubernetes/website` (9a877df69b081db8d150fc81ac0a9447620ee7ae, *website*, 13,735). 2.5 GB. Only names, sizes and header lengths are stored here, no content.
- **Server.** Azurite 3.38.0, Microsoft's storage emulator. Uploaded with AzCopy, which stores an MD5 and a content type.
- **Clients.** AzCopy 10.32.2, rclone 1.76.0, Azure SDK for Python 12.31.1 with one and with eight threads.
- **What was copied.** Container, tool, folder and kind (a folder, a folder without its subfolders, the files with one ending) were drawn at random; folders whose files add up to more than 150 MB only from *photos*.
- **Scale.** A pass-through proxy noted the header and body bytes of every response. A copy's *reading* is the number of successful `GetBlob` responses and the sum, the smallest and the largest of their weights: what Azure's `Transactions` and `Egress` show per minute.
- The emulator's headers are not Azure's. That does not matter to TALLY, because the part of a header that the listing does not show is treated as unknown.

## Real traffic

Azure Functions Blob Access Trace 2020 (<https://github.com/Azure/AzurePublicDataset/blob/master/AzureFunctionsBlobDataset2020.md>, 900 MB, SHA-256 5f8fc581d14d55f114b3f7bdc159bc7a22294e8053ad9d871f188cf4f146454b; CC-BY; Romero et al., *Faa$T*, SoCC 2021, doi 10.1145/3472883.3486974): 44.3 million accesses of 14 days, with anonymised names. `python scripts/tally_benchmark.py traffic TRACE.csv.bz2` makes `tally-traffic.json` from it. A read there has the size of its blob; whether it read all of it is not recorded.

## Other listings

- *Linux source*: names and sizes of the 97,294 files of release v7.4 (`git ls-tree -r -l`, without links).
- *PyPI files*: names and sizes of all 259,225 release files (1.6 TB) of 163 packages, from PyPI's JSON interface on 28 Dec 2026.

Both are given to `run` as JSON lists of `[name, size]`. They are not stored here (24 MB).

## Results in short

| Reading of | Right | Wrong | Open | None |
|---|---|---|---|---|
| 315 recorded copies: folder nearest in volume | 45 | 270 | | |
| … with the same number of files | 164 | 148 | | 3 |
| … TALLY, overhead known only as a range (150 to 1,500 bytes) | 58 | 0 | 257 | 0 |
| … **TALLY** | **273** | **0** | **40** | **2** |
| 286 pairs of copies of four or more files, in one session | 280 | 0 | 0 | 6 |
| 314 pairs with a smaller one | 241 | 0 | 71 | 2 |
| copies of four or more files in 2,091 hours of real traffic, spread over 1 / 5 / 20 minutes | 1,811 / 1,771 / 1,754 | 0 | 58 / 54 / 0 | 222 / 266 / 337 |
| 900 readers outside the premises | 118 | 0 | 2 | 780 |

*Open*: several copies fit; the true one was always among them. *None*: no copy fits. Of 547 stretches of real traffic with four or more reads and no copy, 2 were taken for one; of 305 with two or three reads, 16.

The first four rows, and TALLY's result for the 220 copies of four or more files (213 right, 5 open, 2 none), were recomputed on 29 Dec 2026 with separately written code from the same file: same numbers.
