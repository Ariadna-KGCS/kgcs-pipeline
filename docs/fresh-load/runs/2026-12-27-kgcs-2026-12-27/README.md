# Fresh load 2026-12-27 — `kgcs-2026-12-27`

**Verdict: GREEN.** 16/16 ETL steps, no ERROR line, 7,384,506 nodes equal to the
sum of the step counters, every post-load check and SHACL export passes, and the
offline expected values equal the graph. First build from a fresh download with
the loaders of spec 1.3.0. Procedure:
[`../../../fresh-load.md`](../../../fresh-load.md). Previous build:
[`2026-11-27-kgcs-2026-11-27`](../2026-11-27-kgcs-2026-11-27/README.md). The
same code was first checked on the inputs of that build:
[`2026-12-27-kgcs-v13-check`](../2026-12-27-kgcs-v13-check/README.md).

| | 2026-11-27 `kgcs-2026-11-27` | 2026-12-27 `kgcs-2026-12-27` |
| --- | --- | --- |
| Pipeline commit / spec | `683f42b` / 1.2.1 | `3ec5b54` / 1.3.0 |
| CWE · CAPEC · D3FEND · ATLAS | 5.0 · 3.9 · 1.3.0 · 2026.09 | **5.1** · 3.9 · 1.3.0 · 2026.09 |
| ATT&CK bundle | modified-max 2026-11-04 | modified-max 2026-12-23, same techniques and tactics |
| KEV catalog · EPSS date | 2026.11.25 · 2026-11-26 | **2026.12.23** · **2026-12-26** |
| Raw inputs | 275 files, 8.06 GB | 279 files, 8.39 GB |
| ETL duration | 72.5 min | 91.9 min (cpe step 52.0) |
| Nodes | 7,203,640 | **7,384,506** |
| Relationships | 43,400,274 | **45,545,250** |
| Vulnerability / Platform | 433,070 / 1,884,010 | 454,379 / 1,902,876 |
| Weakness / CAUSED_BY | 984 / 379,138 | 985 / 399,447 |
| Technique / SubTechnique / PART_OF | 383 / 552 / 441 | 383 / 552 / 441 |
| KEV / EPSS / SSVC leaves | 1,805 / 413,377 / 227,528 | 1,867 / 434,526 / 245,454 |
| CVE → CWE coverage | 78.28 % | 78.55 % |
| CVE without CVSS · CVSS 4.0 scores | 5.46 % · 49,860 | 5.85 % · 57,871 |
| Post-load checks | 34/35 | 41/41 |

## Findings

**F1 — A month of upstream growth.** Against 2026-11-27: +21,309
`Vulnerability`, +18,866 `Platform`, +1,907,846 `MATCHES_PLATFORM`, +21,149
`EpssScore`, +17,926 `SsvcDecision`, +62 `KevEntry`. CWE 5.1 adds one weakness
and four consequences.

**F2 — ATT&CK changed, the loaded part did not.** Objects modified after
2026-11-04 are 3 groups, 3 campaigns, 1 software entry and 179 relationships. No
technique or tactic was added, removed or edited.

**F3 — Three bridge counts differ from 1.2.1, as in the verification load.**
`DETECTED_BY` 278 → 286, `COUNTERED_BY` 255 → 259, `DISRUPTS` 593 → 596: an
ATT&CK id that CAR, SHIELD or ENGAGE cites and ATT&CK has revoked now follows
`revoked-by` (ADR-0009). `IMPLEMENTS` (244) and `MITIGATED_BY` (3,087) keep
their counts.

**F4 — `ATTCK.skipped_revoked` is 251.** It counts revoked or deprecated tactics
and attack patterns only.

**F5 — 8 EPSS rows have no `Vulnerability`.** `CVE-2026-99998` and seven
`CVE-2027-*` ids are in the EPSS file of 2026-12-26 and in no NVD feed
downloaded. They are not loaded and `EPSS.dropped_no_vulnerability` says so.

**F6 — `SSVC.duplicates_collapsed` is 0 while the SSVC step reports 4,657.** The
counter counts repeated entries inside the record used for each CVE; the step
statistic counts the same CVE read again from a second file.

**F7 — Warnings.** 11 `WARNING` lines in `etl.log`: the 8 EPSS rows of F5, 9
lines of SSVC entries dropped by source, and the CWE `CAUSED_BY` pairs that
point at categories and views. `shacl_export_v12.py` keeps its one known warning
(an `ADAPTED_FROM` target that differs from the cited id after a `revoked-by`
remap).

## Sample

1. `BuildMetadata`: one node, `specVersion` 1.3.0, commit `3ec5b54`, 13 source
   snapshots, 16 `loadCounters`.
2. `CVE-2021-44228`: `Analyzed`, description of 713 characters, CVSS 2.0 9.3 and
   3.1 10.0, `CAUSED_BY` CWE-20, CWE-400, CWE-502 and CWE-917, KEV entry of
   2021-12-10, with EPSS and SSVC leaves.
3. `CVE-2026-102629` (published 2026-12-09): `Rejected`, description "Rejected
   reason: Reserved in error", no score, weakness, KEV, EPSS or SSVC.
4. `CVE-2026-0342` (published 2026-12-09): `Analyzed`, CVSS 3.1 7.5 and 4.0 8.3,
   `CAUSED_BY` CWE-347, KEV entry of 2026-12-10, with EPSS and SSVC leaves.
5. `CWE-79`: consequences `C1` to `C3`; no weakness or attack pattern in the
   graph has a gap in its consequence ordinals.
6. ATLAS "Impersonation" `ADAPTED_FROM` `T1684.001`.
7. Provenance against the raw files: CAPEC-1 cites `1574.010` and the edge
   reaches `T1574` (`subtechnique_rollup`); `CAR-2013-04-002` cites `T1562`,
   `T1562.001` and `T1562.006`, all revoked by `T1685`, and `T1685` is
   `DETECTED_BY` it (`revoked_remap`).

The graph tests of `kgcs-server` (`4956cc0`) ran against this database: 48
passed.

## Not verified

- No technique changed in ATT&CK since the previous build (F2), so there was none to read as "touched by the latest release"; the 179 edited relationships were not inspected.
- Node-by-node content: the gates compare counts, shapes and expected totals; a handful of records were read.
- The schemas written by `download_schemas.py` (exit code 0, files not inspected).
- The MCP server ran its graph tests against this database; it was not tried from a client.
- Dump and restore, which come after this file.
- Reloading an existing database in place with this code was not tried.
