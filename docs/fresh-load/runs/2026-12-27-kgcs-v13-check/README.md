# Verification load 2026-12-27 — `kgcs-v13-check`

**Verdict: GREEN.** 16/16 ETL steps, no ERROR line, every post-load check and
SHACL export passes, the offline expected values equal the graph, and the
comparison with `kgcs-2026-11-27` is equal to the expected values on 50 of 50
labels and relationship types. This is not a build to publish: it loads the raw
data archived by the 2026-11-27 build, to verify the code for spec 1.3.0.
Procedure: [`../../../fresh-load.md`](../../../fresh-load.md), "Same inputs as an
earlier build". Base:
[`2026-11-27-kgcs-2026-11-27`](../2026-11-27-kgcs-2026-11-27/README.md).

| | `kgcs-2026-11-27` | `kgcs-v13-check` |
| --- | --- | --- |
| Pipeline commit / spec | `683f42b` / 1.2.1 | `da0a51e` / 1.3.0 |
| Source snapshots (13) | | identical |
| ETL duration | 72.5 min | 78.3 min (cpe step 55.7) |
| Nodes | 7,203,640 | 7,203,640 |
| Relationships | | 43,400,289 |
| Post-load checks | 34/35 (CWE vocabulary) | all pass |
| Server graph tests (`kgcs-server` `4956cc0`) | | 48 passed, 0 skipped |

## Controls

All exit 0: `validate_all_standards.py --post-load`, `shacl_export_check.py`,
`shacl_export_v12.py`, `shacl_export_v13.py`, `expected_v12_deltas.py
--compare-neo4j --skip-cve`, `expected_v13_deltas.py --compare-neo4j`,
`expected_graph_deltas.py` with `check_graph_quality.py`,
`extract_neo4j_stats.py --check-minimums`, `compare_builds.py`.

## Findings

**F1 — Three relationship counts differ from 1.2.1.** `DETECTED_BY` 278 → 286,
`COUNTERED_BY` 255 → 259, `DISRUPTS` 593 → 596. An ATT&CK id that CAR, SHIELD or
ENGAGE cites and ATT&CK has revoked now follows `revoked-by` (ADR-0009). Every
other label and relationship type has the same count. `IMPLEMENTS` (244) and
`MITIGATED_BY` (3,087) keep their counts.

**F2 — New data on existing nodes and edges.** `vulnStatus` and `description` on
433,070 `Vulnerability` nodes; `ruleIds`, `citedIds` and `declaredBy` on the
4,472 bridge edges, none without them; `baseSeverity` on 197,620 CVSS 2.0 scores;
full ATT&CK and CAR texts; 16 `loadCounters` and `specVersion` 1.3.0 on
`BuildMetadata`. By `vulnStatus`: Modified 245,819 · Analyzed 81,383 · Deferred
65,788 · Rejected 19,226 · Awaiting Analysis 12,926 · Received 7,250 ·
Undergoing Analysis 678.

**F3 — `ATTCK.skipped_revoked` counts more than its name says.** It is 579: every
revoked or deprecated STIX object of the three bundles, of any type. Counting
only tactics and attack patterns gives 251 (249 techniques and sub-techniques, 2
tactics). Decided on 2026-12-27, after this load: count tactics and attack
patterns only. The loader was changed; the graph loaded here still says 579.
The wording of the coverage matrix in `kgcs-spec` ("ATT&CK objects") is left
as published in v1.3.0.

**F4 — `SSVC.duplicates_collapsed` is 0 while the SSVC step reports 6,536.** The
counter counts repeated entries inside the record used for each CVE; the step
statistic counts the same CVE read again from a second file.

**F5 — Warnings.** 9 `WARNING` lines in `etl.log`: 8 SSVC entries dropped by
source and the CWE `CAUSED_BY` pairs that point at categories and views. The CWE
consequence vocabulary warning of 1.2.1 is gone, and so is its red post-load
check. `shacl_export_v12.py` keeps its one warning (an `ADAPTED_FROM` target that
differs from the cited id after a `revoked-by` remap).

## Sample

1. `BuildMetadata`: one node, `specVersion` 1.3.0, the 13 source snapshots of the
   base, 16 `loadCounters`.
2. `CVE-2026-111560` (published 2026-11-02): `Analyzed`, CVSS 3.1 7.2 and 4.0 8.6,
   `CAUSED_BY` CWE-78, KEV entry of 2026-11-10, with EPSS and SSVC leaves.
3. `CWE-79`: consequences `C1` to `C3`; no weakness or attack pattern in the graph
   has a gap in its consequence ordinals.
4. ATLAS "OS Credential Dumping" `ADAPTED_FROM` `T1003`, neither revoked nor
   deprecated in the bundle.
5. `T1701` under `TA0104` with six sub-techniques; `T1700` under `TA0010`.
6. Provenance against the raw files: CAPEC-1 cites `1574.010` and the edge reaches
   `T1574` (`subtechnique_rollup`); CAPEC-11 cites `1036.006` and reaches `T1036`;
   ENGAGE `EAC0003` and `EAC0006` cite `T1562`, revoked by `T1685`, and reach
   `T1685` (`revoked_remap`).

## Not verified

- The two builds were compared count by count and against the offline values, not
  edge by edge or property by property.
- `shacl_export_v12.py` and `shacl_export_v13.py` check samples of the nodes (the
  v13 export takes every bridge edge); `shacl_export_check.py` checks every CWE
  and CAPEC record.
- The MCP server ran its graph tests against this database; it was not tried from
  a client.
- The sample is a handful of records.
- No fresh download, no dump, no restore, no `report.html`.
- Reloading an existing database in place with this code was not tried.
