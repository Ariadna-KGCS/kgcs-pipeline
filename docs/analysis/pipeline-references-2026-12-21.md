# Pipeline references: GraphKer, cve-search, CveXplore, ssvc.me, Threat-Hunting-with-CAR, osv-scanner — 2026-12-21

**Authors:** Humbert Costas, Laia Cabot · **Layer:** MotherHacker (R+I+D)
**Question:** how do the repositories listed as references for kgcs-pipeline fit ARIADNA?
**The same document is kept in kgcs-pipeline, kgcs-spec and kgcs-integrations**; each repository lists the decisions that concern it. The kgcs-research copy is in Catalan.

## Method

- Clones and static reading (README, load code, sources, data format): `amberzovitis/GraphKer` (`aa52a85`, 2023-09-08), `adulau/cve-search` (`5be698d`, 2024-06-28) and its upstream `cve-search/cve-search` (`57f1bf6`, 2026-09-02), `cve-search/CveXplore` (`240054a`, 2026-06-06), `ralvares/ssvc.me` (`ecfd3f1`, 2025-01-20), `bhattarai-b/Threat-Hunting-with-CAR` (`7d4843d`, 2020-07-15), `google/osv-scanner` (`891965e`, 2026-12-21). None was executed.
- kgcs-pipeline `devel` (`bf18e56`).
- The graph through the `kgcs-neo4j` connector: database `kgcs-2026-11-27` (spec 1.2.1, pipeline `683f42b`).

## Summary

1. **None of these repositories enters kgcs-pipeline as a dependency or as code.** The reasons differ: license (AGPL/GPL for cve-search and CveXplore; none for GraphKer, ssvc.me and Threat-Hunting-with-CAR), non-reproducible data (ssvc.me), retired feeds (GraphKer), a different model (MongoDB for cve-search).
2. **GraphKer no longer loads against NVD.** It reads `item.cve.problemtype.problemtype_data`, the retired NVD JSON 1.1 schema, and has neither ATT&CK nor CAPEC→ATT&CK. It is the closest engineering precedent (Neo4j with CVE, CWE, CAPEC, CPE) — **without ontology, without validation, without a chain to ATT&CK**.
3. **cve-search and CveXplore offer patterns, not data.** Incremental updates by NVD API 2.0 `lastModStartDate`/`lastModEndDate` windows (`CveXplore/core/nvd_nist/nvd_nist_api.py`) and CIRCL's VIA4 cross-references. kgcs-pipeline **rebuilds every build into a new database from the NVD JSON 2.0 feeds** (yearly plus `modified`), which is what keeps builds reproducible; an incremental mode would matter only for the explorer's "Update control plane".
4. **ssvc.me against CISA's SSVC: one CVE, different exploitation signals.** In a stratified sample (150 CVEs from 2024 that ssvc.me marks with an exploit, 150 without), of those ssvc.me marks `poc` or `weaponized` and that carry a CISA decision, CISA says `none` for **78 of 139**; of those ssvc.me marks `none`, CISA says `poc` for **32 of 147**. The 7 ssvc.me marks `exploited` are `active` at CISA and in KEV. This supports KGCS storing the published decision (ADR-0003) and never computing it. ssvc.me has no license, aggregates web sources (0day.today, Packet Storm) and has not been updated since January 2025: not a KGCS source.
5. **Threat-Hunting-with-CAR uses pre-sub-technique ATT&CK ids.** **40 of the 62** technique ids it cites are no longer in the graph (`T1086`, `T1117`, `T1170`, `T1193`, …). Useful to understand CAR's eCAR data model, not as data.
6. **osv-scanner (Apache-2.0, very active) is an organisation-side tool, not a pipeline one.** It scans dependencies (lockfiles, SBOMs, containers) against OSV.dev. In ARIADNA it fits as an inbound seam in kgcs-integrations: SBOM → OSV/GHSA ids → CVE aliases → KGCS key, as local data (kgcs-spec ADR-0005). **The OSV database as a KGCS source** (PURL applicability beside CPE) is the decision already opened by the NotHoly comparison and by experiment E6 (a purl/SBOM seam in the spec); it needs an ADR.

## Repository by repository

| Repository | What it is | License · activity | Fit with ARIADNA |
|---|---|---|---|
| `amberzovitis/GraphKer` | Python and Cypher (APOC) scripts loading CVE, CWE, CAPEC and CPE into Neo4j with `Problem_Type` (CVE→CWE), `Related_Weakness`/`RelatedAttackPattern`, `applicableIn`, `hasMember`, `hasMitigation` | none · 2023-09 | Precedent for the related-work section; does not load (retired NVD 1.1 schema); no ATT&CK or D3FEND; no SHACL or contracts |
| `adulau/cve-search` | Stale fork of cve-search | AGPL-3.0 · 2024-06 | Use the upstream |
| `cve-search/cve-search` | Imports CVE, CPE, CWE, CAPEC, VIA4 and EPSS into MongoDB; web UI and API (CIRCL) | AGPL-3.0 · 2026-09 | Architecture contrast (local search, not a causal graph); sources in `etc/sources.ini.sample` |
| `cve-search/CveXplore` | cve-search's loading backend: NVD API 2.0 with `lastMod*` windows, Celery, MongoDB or SQL | GPL-3.0 · 2026-06 | Incremental-update pattern, if ever wanted |
| `ralvares/ssvc.me` | One JSON per CVE (1999–2025): `exploit_maturity` (`none`/`poc`/`weaponized`/`exploited`), `cisaKEV`, exploit counts, timeline; own API | none · 2025-01 | Contrast for E2 and ADR-0003; not a source |
| `bhattarai-b/Threat-Hunting-with-CAR` | 62 hunting rules per technique (Sysmon, Security events) on the eCAR model | none · 2020-07 | CAR / OpTC context; obsolete ATT&CK ids |
| `google/osv-scanner` | Dependency and container scanner against OSV.dev (OSV-Scalibr) | Apache-2.0 · 2026-12 (278 commits since June) | Organisation inbound seam (kgcs-integrations); OSV as a source needs an ADR |

## ssvc.me ↔ CISA SSVC in the graph

Sample: from ssvc.me's `2024/` folder (34,178 CVEs; `exploit_maturity`: 33,116 `none`, 616 `poc`, 325 `weaponized`, 121 `exploited`), 150 CVEs with an exploit and 150 without, at random (seed 1). In the graph, `SsvcDecision.exploitation`; with several decisions per CVE, the highest is taken.

| ssvc.me \ CISA | `active` | `poc` | `none` | no SSVC |
|---|---|---|---|---|
| `exploited` (7) | 7 | 0 | 0 | 0 |
| `weaponized` (58) | 1 | 29 | 27 | 1 |
| `poc` (85) | 1 | 30 | 51 | 3 |
| `none` (150) | 0 | 32 | 115 | 3 |

The two sources agree on confirmed exploitation; in the proof-of-concept band they disagree in both directions in roughly half of the cases. They are not measured at the same time (ssvc.me is from January 2025; CISA's decision carries its own date). **The sample is stratified: the shares are not prevalence.**

## What is taken, and where

| Piece | Destination | How |
|---|---|---|
| GraphKer | kgcs-research (related work) | Cite as engineering precedent; the contrast is no ontology, no validation, no chain to ATT&CK, and an expired NVD schema |
| CveXplore incremental update | kgcs-pipeline, on hold | Only if the explorer's "Update control plane" happens; today the design is one new database per build |
| VIA4 (CIRCL) | — | Cross-references (exploit-db, bulletins, …); license and provenance not checked; nothing without an ADR |
| ssvc.me | kgcs-research (E2, ADR-0003) | The measured disagreement as evidence; not a source |
| Threat-Hunting-with-CAR | kgcs-research (future work with OpTC) | eCAR model; obsolete ids would need remapping |
| osv-scanner | kgcs-integrations | SBOM → CVE → KGCS key seam, as local data (ADR-0005) |
| OSV.dev database | kgcs-spec (ADR), then kgcs-pipeline | PURL applicability beside CPE |

## Open decisions

1. **OSV in ARIADNA:** (a) an ADR in kgcs-spec admitting OSV.dev as a source — PURL applicability from `Vulnerability` beside the CPE configurations, with per-ecosystem licensing and a dated snapshot; tied to E6 and to D-Q9 (CVE 5.1 records as primary source); then a downloader and loader in kgcs-pipeline — cost: ADR, module, loader, build; gain: opens the SBOM seam and the link with cpe-ops (purl2cpe); or (b) only osv-scanner in kgcs-integrations as the organisation's inbound seam, public graph untouched — cheaper, but the graph keeps speaking CPE only.
2. **ssvc.me ↔ CISA disagreement in kgcs-research:** (a) keep it as an evidence note for ADR-0003 and E2; or (b) nothing beyond this document.

GraphKer, cve-search, CveXplore and Threat-Hunting-with-CAR need no decision: references only.

## Not verified

- None was executed; that GraphKer fails against NVD is inferred from the schema it reads.
- The ssvc.me comparison is a sample (300), not the population, and not aligned in time.
- OSV.dev data licensing per ecosystem was not checked.
- VIA4 provenance and license were not checked.
- Whether cve-search's `cve` feed still comes from the NVD API or from CIRCL sources was not checked.
