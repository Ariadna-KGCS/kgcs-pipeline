# Change ledger between source snapshots: design — 2026-12-27

**Authors:** Humbert Costas, Laia Cabot · **Layer:** MotherHacker (R+I+D) · **Status:** Proposed (nothing implemented)
**Question:** how do we keep, without loss, what changed in the published sources between two downloads, so that any later use (state at a date, change between two dates, series over time) can be derived from it?

## Summary

- A **snapshot** is one archived download (`<archive-root>\standards\<YYYYMMDD>\`, step 6 of `docs/fresh-load.md`). A **ledger** is the list of records added, removed and modified between two snapshots, per source, down to the field.
- The ledger is computed **from the source records, offline**. It does not read or write Neo4j, it does not depend on the KGCS schema and it needs no kgcs-spec change.
- It is a file set beside the archives, not part of the graph. KGCS stays what it is: one build, one instant, one database.
- Incremental loading into Neo4j is a separate question (ariadna-org F7). The ledger is its prerequisite, not its implementation.

## Why

Two snapshots a month apart (2026-11-27 → 2026-12-27) share 0.17 GB of 8.39 GB byte-identical: comparing files says almost nothing. Comparing records says this (measured for this document, see "Trial"):

| Source | Before | After | Added | Removed | Modified |
|---|---|---|---|---|---|
| KEV | 1,805 | 1,867 | 62 | 0 | 24 |
| ATT&CK (objects) | 31,793 | 31,959 | 183 | 17 | 1 |
| CWE 5.0 → 5.1 (weaknesses, categories, views) | 1,046 | 1,048 | 2 | 0 | 94 |
| EPSS | 413,377 | 434,534 | 21,185 | 28 | 413,281 |
| CVE | 432,561 | 454,358 | not measured per record | | |
| CPE | 1,884,010 | 1,902,998 | not measured per record | | |

Each row holds something no build shows today: 24 KEV entries rewritten in place with no date that says so, 17 ATT&CK relationships that left the bundles without a tombstone, 94 weaknesses edited in a minor CWE release.

## Terms

- **Source time**: when the source says something happened (`published`, `lastModified`, KEV `dateAdded`, STIX `modified`, a catalog `Version`).
- **Observation time**: the snapshot in which we saw it. A ledger entry says "between snapshot A and snapshot B", never "on day D".
- **Record**: the unit a source publishes under one identifier (one CVE, one STIX object, one weakness).

The ledger runs between **snapshots, not builds**: one snapshot can feed several builds (`kgcs-2026-11-27` and `kgcs-v13-check` read the same inputs), and a pipeline change alters the graph without any source changing.

## Three levels

| Level | Unit | Answers | Cost |
|---|---|---|---|
| L0 | file | which sources moved at all | none: diff of two `manifest.csv` |
| L1 | record | which keys were added, removed, modified | one pass over each snapshot |
| L2 | field | what changed inside a modified record | only for modified records |

L0 on the trial pair: ATLAS, CAPEC, D3FEND, ENGAGE, SHIELD and CAR unchanged (150 files, same SHA-256); ATT&CK, KEV, CVE, CPE, CPE-MATCH changed; CWE and EPSS replaced by a file with another name. L0 decides which sources L1 has to open. It is useless inside NVD: all 18 CPE chunks and all 76 CPE-MATCH chunks differ, because chunk boundaries move.

## Record identity per source

"Read" means the key was read from the 2026-12-27 files for this document; "assumed" means it follows from the format and must be checked when implemented.

| Source | Record | Key | Status |
|---|---|---|---|
| CVE (also CVSS, SSVC) | `vulnerabilities[].cve` | `id` | read |
| CPE | `products[].cpe` | `cpeNameId` (`cpeName` is an attribute) | read |
| CPE-MATCH | `matchStrings[].matchString` | `matchCriteriaId` | read |
| KEV | `vulnerabilities[]` | `cveID` | read, diffed |
| EPSS | CSV row | `cve` | read, diffed |
| ATT&CK | STIX object | `id` | read, diffed |
| CWE | `Weakness`, `Category`, `View` | element name + `ID` | read, diffed |
| CAPEC | `Attack_Pattern`, `Category`, `View` | element name + `ID` | read (615 / 78 / 13), not diffed |
| D3FEND ontology | `@graph[]` | `@id` | read (7,172), not diffed |
| D3FEND mappings | SPARQL binding | none: whole row | read (13,574), not diffed |
| ATLAS | entries of `tactics`, `techniques`, `mitigations`, `case-studies` | `id` | assumed (337 ids found by pattern) |
| ATLAS relationships | entry of `relationships` | none: whole row | assumed |
| CAR | one YAML file per analytic | analytic id | assumed |
| SHIELD, ENGAGE entities | list entry or dict key | `id` | read |
| SHIELD, ENGAGE mappings | pair row | none: whole row | read |

Rules that follow from the files:

1. **A record with no identifier is keyed by its own canonical content.** It can be added or removed, never modified.
2. **CVE: one record per CVE per snapshot.** A CVE can be in `nvdcve-2.0-modified.json` and in its year file; the snapshot's record is the one with the greatest `lastModified`, the rule `etl/newest_record.py` already applies.
3. **ATT&CK: the key is the STIX id, the domain is an attribute.** 181 objects are in more than one bundle, all identical copies. Copies that differ are an error, not a choice.
4. **Catalog headers are records too** (`catalogVersion`, `Version`, feed `timestamp`, EPSS `model_version` and `score_date`), one per file, so a release change is an entry like any other.

## Canonical form and hash

- JSON and YAML: UTF-8, keys sorted, no insignificant whitespace, arrays in source order. XML: C14N of the element.
- The hash covers the whole record. **Nothing is excluded**: a record whose only change is `lastModified` is a modified record. Classifying a change as cosmetic is a job for whoever reads the ledger.
- An array that only changed order is reported as such in L2, not hidden.

## Files

Per snapshot, an **index** (built once, kept with the archive):

```
<archive-root>\ledger\index\<YYYYMMDD>\<source>.jsonl.gz
{"key": "...", "sha256": "...", "sourceModified": "...", "file": "raw/CVE/nvdcve-2.0-2026.json"}
```

Per pair of snapshots, the **ledger**:

```
<archive-root>\ledger\<from>__<to>\<source>.jsonl.gz
<archive-root>\ledger\<from>__<to>\summary.json
```

One entry:

```json
{
  "ledgerVersion": "1",
  "from": {"snapshot": "20261127", "manifestSha256": "..."},
  "to":   {"snapshot": "20261227", "manifestSha256": "..."},
  "source": "KEV",
  "recordType": "vulnerability",
  "key": "CVE-2026-104935",
  "op": "modified",
  "sourceModified": {"before": null, "after": null},
  "sha256": {"before": "...", "after": "..."},
  "changes": [{"path": "notes", "before": "https:/forums...", "after": "https://forums..."}],
  "record": { }
}
```

`op` is `added`, `removed` or `modified`. `changes` exists only for `modified`. `record` is the full record after the change (before it, for `removed`); see decision D1. `summary.json` holds the counts per source, record type and `op`, plus the header records of both sides: it is the only part committed to the repository (in the run directory), and it replaces the manual feed comparison of step 0.

JSON Lines, gzip: no new dependency, one entry per line, readable with `jq`. Raw data and ledgers are never committed (same terms as `DATASET-NOTICE.md`).

## Failing hard

The tool writes nothing and exits non-zero when:

- a source present in one snapshot yields zero records in the other;
- a key appears twice in one snapshot with different content (after rule 2 for CVE);
- a file has a root element, namespace or top-level key the reader does not know (the CWE 5.0 namespace change of 2026-10 would have read as "985 weaknesses removed");
- a snapshot has no `manifest.csv`, or a file does not match it.

A source that loses more than a set share of its records stops the run unless the command names that source as acknowledged.

## Acceptance

1. **Replay.** Index of `from` + ledger = index of `to`, key by key and hash by hash, for every source.
2. **Composition.** Ledger A→C equals A→B followed by B→C, net of changes that went back.
3. **Null.** A snapshot against itself gives an empty ledger.
4. **Sample.** For each source, five entries of each `op` read beside the two raw files, written into the run's README with what was not checked.
5. **Agreement with what exists.** `added − removed` per source equals the difference between the counts `expected_v13_deltas.py` derives from the same two snapshots, where both count the same thing.

## Trial (2026-11-27 → 2026-12-27)

A throwaway script, not kept, over the two archives. Individual entries read:

- **KEV** `CVE-2026-104935`: `notes` went from `https:/forums.ivanti.com/...` to `https://forums.ivanti.com/...`. Of the 24 modified entries: `shortDescription` 10, `vulnerabilityName` 9, `product` 7, `notes` 3, `knownRansomwareCampaignUse` 3. The catalog went from `2026.11.25` to `2026.12.23`.
- **ATT&CK** `intrusion-set--a07a367a-…`: `x_mitre_version` 1.1 → 1.2, `x_mitre_domains` gained `enterprise-attack`, an alias spelling was corrected. Added: 179 relationships, 2 campaigns, 1 intrusion set, 1 tool. Removed: 17 relationships. No object changed without its `modified` changing.
- **CWE**: 94 elements differ as canonical XML. The trial compared whole elements; which child elements changed was not looked at.
- **EPSS**: same model (`v2026.06.15`); 254,395 scores changed, 158,886 more changed only in percentile, 28 CVEs left the file.

Not covered: CVE, CPE and CPE-MATCH at record level (the three large sources, where memory and run time have to be measured); CAPEC, D3FEND, ATLAS, CAR, SHIELD and ENGAGE (unchanged in this pair, so no diff was exercised); snapshot 2026-11-01; the replay and composition tests.

## Snapshots that exist

`kgcs-datasets\standards\`: `20260707` (raw and schemas, **no manifest**), `20261101`, `20261127`, `20261227` (manifest with 300, 302 and 311 rows). The builds of 2026-09-06 and 2026-09-28 have run directories in `docs/fresh-load/runs/` but no archived inputs there. The series starts with three verified snapshots and a fourth that needs a manifest written after the fact, which then proves nothing about what was downloaded on that day.

## Out of scope

- Writing to Neo4j, in any mode.
- A temporal graph or validity properties in KGCS.
- **Changes in derived edges.** The graph also changes when the spec or the loaders change. A graph-level ledger between two builds is a different instrument (`compare_builds.py` gives counts only).
- Back-filling history from what sources publish about their own past (ATT&CK and CWE release archives, EPSS daily files, NVD change history). A kgcs-research experiment if wanted.
- Granularity finer than the snapshots: a change that happens and is undone between two downloads leaves no entry.

## Decisions to confirm

**D1 — Does the ledger carry the full record?**

- *Self-contained* (recommended): `record` holds the whole record. Any snapshot can be rebuilt, at record level, from one base snapshot plus the ledgers, and the replay test proves it; old raw archives could then be dropped. Cost: larger ledgers (size not measured; the month has about 50,000 changed NVD records).
- *Index only*: entries carry keys, hashes and changed fields. Small, but every raw archive must be kept for ever (8.4 GB per snapshot today).

**D2 — EPSS.**

- *By reference* (recommended): the ledger records added and removed CVEs and the header; scores stay in their dated file, which FIRST also publishes per day. 413,281 of 434,534 rows change in a month: entries per row would be the file again.
- *Per row*: uniform with the other sources; about 400,000 entries per snapshot pair for one source.

## Decisions taken here

- Name and place: `scripts/snapshot_diff.py`, readers per source in a `ledger/` package that imports the loaders' own parsing helpers where they exist. Output under `<archive-root>\ledger\`.
- Step 6 of the fresh load builds the index of the snapshot it archives; step 0 of the next build runs the ledger against it and gates on `summary.json`.
- No kgcs-spec change. If a build should later name the ledger it came with, that is a `BuildMetadata` property and a spec release first.

## Not implemented

- The tool itself.
- A manifest for `20260707`.
- ariadna-org `ROADMAP.md` F7 and this repository's README disagree on incremental loading (planned with acceptance criteria; "not planned" since 2026-12-21). Proposed wording: F7 splits into the ledger (this document) and incremental apply (on hold).
