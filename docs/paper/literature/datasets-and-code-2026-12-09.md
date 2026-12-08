# CROSSWITNESS: datasets and code used by the reviewed papers (9 Dec 2026)

Live spreadsheet: https://claude.ai/artifact/G6Jjd6dPq1Wz657vvPiBvf

Checked from full texts where open access (CELF, Okoye SoK, Nitro, FA-SEAL via NSF PAR, BiSHM, Morić, Malik, Shin & Moon, Badiujjaman), dataset pages and GitHub. Paywalled papers (AFTID, Gulec, PQ-ABL, BCFL, Kim, Park, Sanda 2022) rely on the 9 Dec full-text notes or abstracts, so their reference lists were not re-checked for links. Springer chapters (Sanda 2026, Aboalenen 2025) not reached.

| Paper | Dataset or repository | Type | Relevance | Link |
|---|---|---|---|---|
| Dhooghe et al. 2026 (DSN; found while tracing the Thakur code) | Redacted AWS, Azure and GCP telemetry for 35 attacks, plus attack and analysis scripts (CC BY 4.0) | Dataset and code | High | https://doi.org/10.5281/zenodo.19228517 |
| Dhooghe et al. 2026 (DSN) | s3lab-code/public/telemetry (linked from the authors' page; not opened) | Code | High | https://gitlab.com/s3lab-code/public/telemetry |
| Thakur 2026 (Zenodo artifact) | cloud-forensic-provenance v2.0-revision2 (restricted) | Dataset and code | High | https://zenodo.org/records/24116604 |
| Related to Thakur 2026 | deep1789/cloud-forensic-provenance ("fcep"; reads Zenodo 19228517; MIT); link to Thakur not confirmed | Code | Medium | https://github.com/deep1789/cloud-forensic-provenance |
| Lowetz et al. 2024 (ISDFS) | EC2 VM disk images with anti-forensics applied (images.zip 45.5 GB; CC BY 4.0) | Dataset | Medium | https://doi.org/10.7281/T1/FFU0LR |
| Gulec, Guvensan 2025 (ICoABCD) | AWS attack logs, 316,518 records (~42,000 labelled); no public copy found | Not released | Medium | https://doi.org/10.1109/ICOABCD67551.2025.11470869 |
| Okoye et al. 2026 (DFRWS SoK) | Coded corpus of the 197 studies and RQ1–RQ3 data | Dataset | Medium | https://github.com/BiTLab-BaggiliTruthLab/Mobile-Anti-Forensics |
| Chaulagain, Lee 2024 (FA-SEAL) | AIT Log Data Set V1.1 (CC BY-NC-SA 4.0, 6.7 GB); plus a re-run AIT "cup" testbed and 8 own attack scenarios | Dataset | Low | https://doi.org/10.5281/zenodo.4264796 |
| Chaulagain, Lee 2024 (FA-SEAL) | Implementation | Code | Low | https://github.com/BasantaChaulagain/faseal |
| Chaulagain, Lee 2024 (FA-SEAL) | linux-audit/audit-kernel (cited) | Mentioned only | Low | https://github.com/linux-audit/audit-kernel |
| Zhao et al. 2025 (Nitro, CCS) | Source code and benchmarks (ACM Artifacts Available, Evaluated & Functional) | Code | Low | https://github.com/DART-Laboratory/Nitro |
| Zhao et al. 2025 (Nitro, CCS) | Benchmarks: 7 eAudit stress tests (e.g. PostMark); Firefox/Speedometer, OpenSSL, lmbench from HardLog | Benchmarks | Low | in the Nitro repo, eval/ |
| Zhao et al. 2025 (Nitro, CCS) | DARPA TC and OpTC (named, then explicitly not used) | Mentioned only | Low | https://github.com/darpa-i2o/Transparent-Computing ; https://github.com/FiveDirections/OpTC-data |
| Zhao et al. 2025 (Nitro, CCS) | eBPF tools cited: Falco, Tetragon, Tracee, BCC, eBPF for Windows | Mentioned only | Low | github.com/falcosecurity/falco ; github.com/cilium/tetragon ; github.com/aquasecurity/tracee ; github.com/iovisor/bcc ; github.com/microsoft/ebpf-for-windows |
| Purnaye, Kulkarni 2022 (BiSHM) | OpenNebula and KVM synthetic hypervisor datasets (IEEE DataPort, open access) | Dataset | Low | https://dx.doi.org/10.21227/2yr5-7z67 |
| Gupta et al. 2026 (CELF) | Screenshots and figures; the paper says no data was used | Supplementary files | Low | https://github.com/Devyansh-Gupta/Cloud-Forensic-Resources |
| Fugkeaw et al. 2026 (PQ-ABL) | kaopanneeranuch/pq-abl, found by GitHub search; possible match, not confirmed | Code | Low | https://github.com/kaopanneeranuch/pq-abl |
| Mohiddin et al. 2025 (AFTID) | NSL-KDD only (link not opened) | Dataset | None | https://www.unb.ca/cic/datasets/nsl.html |
| Badiujjaman, Alfa 2026; Shin, Moon 2025; Awuson-David et al. 2021 (BCFL); Morić et al. 2024 | Own lab or test data, not released | Not released | Low / None | — |
| Park et al. 2026; Kim et al. 2026 | Unknown (full text paywalled); no GitHub repository found | Unknown | Low / None | — |
| Malik et al. 2024; Sanda et al. 2022 | Surveys, no datasets | None used | None | — |
| Sanda et al. 2026; Aboalenen et al. 2025 | Not checked (Springer blocked) | Unknown | — | — |

## Use for CROSSWITNESS
- The Dhooghe et al. logs are the only public multi-provider cloud telemetry with attack labels found so far. They are candidate baseline data for TEDD, but contain no log-impairment attacks, so RQ0 still needs its own measurement campaign.
- Zenodo is not on the build environment's network allowlist. Downloading the archive needs Keshav (see AUTOPILOT.md).
