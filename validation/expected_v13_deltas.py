"""
Offline expected values of a spec 1.3.0 build: what the loaded graph must hold
of the new content, computed from data/raw only (no Neo4j) with the loaders'
own functions and their MATCH semantics.

  vulnStatus                nodes per value ("(none)" = no property)
  description               Vulnerability nodes with one, and their characters
  attack_description_chars  Technique and SubTechnique descriptions
  car_description_chars     DetectionAnalytic descriptions
  cvss2_with_severity       CVSS 2.0 Score nodes with a baseSeverity
  bridges                   per edge type: edges, entries per ruleId and per
                            declaredBy
  counters                  the 16 of BuildMetadata.loadCounters

vulnStatus and description replicate the CVE loader's Cypher: the greatest
lastModified wins and, on a tie, the later file. The NVD-derived counters
replicate the counters, which keep the modified-feed record on a tie
(etl/newest_record.py).

A missing input, or any error an etl module logs, fails the run: a figure
computed from part of the inputs would agree with a graph loaded from the same
part.

With --compare-neo4j the connection is checked first: reading the NVD files
takes minutes.

Usage (from the repo root):
    python validation/expected_v13_deltas.py --raw-data-dir <raw> --json out.json
    $env:NEO4J_DATABASE='kgcs-q-smoke'; python validation/expected_v13_deltas.py --raw-data-dir <raw> --compare-neo4j
        # read NEO4J_DATABASE (read-only) and exit 1 on any difference
"""

import argparse
import json
import logging
import os
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Set, Tuple

_REPO = Path(__file__).resolve().parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from etl.bridge_provenance import resolve_citations  # noqa: E402
from etl.build_metadata import LOAD_COUNTERS  # noqa: E402
from etl.load_attck import (  # noqa: E402
    _bundle_citations,
    _capec_citations,
    _external_id,
    _find_attck_dir,
    _load_stix_bundle,
    _ordered_stix_files,
    load_revocation_remap,
)
from etl.load_capec import _iter_capec_records  # noqa: E402
from etl.load_car import _load_analytic, car_edges  # noqa: E402
from etl.load_cve import _ordered_cve_files, _vulnerability_record  # noqa: E402
from etl.load_cvss import _iter_score_records  # noqa: E402
from etl.load_cwe import (  # noqa: E402
    _iter_weakness_records,
    _weakness_entries,
    select_cwe_xml,
    unloaded_weakness_counts,
)
from etl.load_d3fend import (  # noqa: E402
    _build_d3fend_id_lookup,
    _extract_mappings,
    d3fend_edges,
)
from etl.load_engage import (  # noqa: E402
    _load_concepts,
    _probe_and_load_attack_mapping,
    engage_edges,
)
from etl.load_epss import epss_files, iter_epss_rows, read_header  # noqa: E402
from etl.load_kev import KEV_FILE, kev_records, read_catalog  # noqa: E402
from etl.load_shield import (  # noqa: E402
    _load_techniques,
    _probe_and_load_mapping,
    shield_edges,
)
from etl.load_ssvc import ssvc_counts, ssvc_records  # noqa: E402
from etl.newest_record import NewestRecordCounter  # noqa: E402

_NONE = "(none)"
_MODIFIED = "nvdcve-2.0-modified.json"
_BRIDGES = ("IMPLEMENTS", "MITIGATED_BY", "DETECTED_BY", "COUNTERED_BY", "DISRUPTS")


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

def _inputs(raw: Path) -> Dict:
    """The files the figures come from; FileNotFoundError when one is absent."""
    cve = _ordered_cve_files(raw / "CVE")
    attck_dir = _find_attck_dir(raw) or raw / "ATTCK-STIX"
    car_dir = raw / "car" / "analytics"
    if not car_dir.exists():                    # as CARLoader does
        car_dir = raw / "CAR" / "analytics"
    found = {
        "cve": cve,
        "attck": _ordered_stix_files(attck_dir),
        "car": sorted(car_dir.glob("*.yaml")),
        "epss": epss_files(raw / "EPSS"),
        "cwe": select_cwe_xml(raw / "CWE"),
    }
    required = [
        raw / "CVE" / _MODIFIED,
        *(attck_dir / f"{domain}-attack.json" for domain in ("enterprise", "ics", "mobile")),
        raw / "CAPEC" / "capec_latest.xml",
        raw / "D3FEND" / "d3fend.json",
        raw / "D3FEND" / "d3fend-full-mappings.json",
        raw / "SHIELD" / "techniques.json",
        raw / "SHIELD" / "attack_mapping.json",
        raw / "ENGAGE" / "activities.json",
        raw / "ENGAGE" / "attack_mapping.json",
        raw / "KEV" / KEV_FILE,
    ]
    missing = [str(p) for p in required if not p.is_file()]
    if not any(p.name != _MODIFIED for p in cve):
        missing.append(str(raw / "CVE" / "nvdcve-2.0-<year>.json"))
    missing += [
        str(path) for name, path in (
            ("car", car_dir / "*.yaml"),
            ("epss", raw / "EPSS" / "epss_scores-*.csv.gz"),
            ("cwe", raw / "CWE" / "cwec_v*.xml"),
        ) if not found[name]
    ]
    if missing:
        raise FileNotFoundError(f"missing inputs: {', '.join(missing)}")
    return found


class _Errors(logging.Handler):
    """The errors the etl modules log, to fail on them."""

    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())

    def check(self) -> None:
        if self.messages:
            raise RuntimeError(f"an input was not read whole: {'; '.join(self.messages[:5])}")


# ---------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------

def _scan_cves(files: List[Path], cwe_ids: Set[str]) -> Dict:
    """Everything the NVD files give, one file in memory at a time."""
    # cveId -> (lastModified, vulnStatus, description length or None)
    vulns: Dict[str, Tuple] = {}
    cvss2: Dict[str, bool] = {}        # CVSS 2.0 scoreId -> has a baseSeverity
    not_selected, unloaded, ssvc = (NewestRecordCounter() for _ in range(3))
    for path in files:
        print(f"  reading {path.name}", file=sys.stderr, flush=True)
        from_modified = path.name == _MODIFIED
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        for item in data["vulnerabilities"]:
            cve = item.get("cve", {})
            if not cve.get("id"):
                continue
            row = _vulnerability_record(cve)
            cve_id, modified = row["cveId"], row["lastModified"]
            # _CYPHER_VULNERABILITY: >=, so on a tie the later file wins
            if cve_id not in vulns or modified >= vulns[cve_id][0]:
                text = row["description"]
                vulns[cve_id] = (modified, row["vulnStatus"],
                                 None if text is None else len(text))
            unloaded.add(
                cve_id, modified,
                unloaded_weakness_counts(_weakness_entries(cve), cwe_ids), from_modified)
            records, drops = ssvc_records(cve)
            ssvc.add(cve_id, modified, ssvc_counts(records, drops), from_modified)
        del data
        for score in _iter_score_records(path, not_selected):
            if score["version"] == "2.0":
                # ON CREATE SET: the first record of a scoreId stays
                cvss2.setdefault(score["scoreId"], bool(score["baseSeverity"]))
    return {
        "vulns": vulns,
        "cvss2_with_severity": sum(cvss2.values()),
        "not_selected": not_selected.totals(),
        "unloaded": unloaded.totals(),
        "ssvc": ssvc.totals(),
    }


def _read_attck(files: List[Path]) -> Dict:
    """Mirror ATTCKLoader.run over the bundles, enterprise first."""
    techniques: Dict[str, str] = {}        # attackId -> description
    subtechniques: Dict[str, str] = {}
    citations: List = []
    skipped = 0
    for path in files:
        bundle = _load_stix_bundle(path)
        skipped += bundle["skipped"]
        citations.extend(_bundle_citations(bundle))
        for nodes, key in ((techniques, "techniques"), (subtechniques, "subtechniques")):
            for obj in bundle[key].values():
                attack_id = _external_id(obj, "mitre-attack")
                if attack_id:              # the first bundle's text stays
                    nodes.setdefault(attack_id, obj.get("description", ""))
    return {"techniques": techniques, "subtechniques": subtechniques,
            "citations": citations, "skipped": skipped}


def _bridge(rows: List[Dict], sources: Set[str], targets: Set[str]) -> Dict:
    """The edges written: the rows whose two endpoint nodes exist."""
    kept = [r for r in rows if r["source"] in sources and r["attackId"] in targets]

    def tally(field: str) -> Dict[str, int]:
        return dict(sorted(Counter(v for r in kept for v in r[field]).items()))

    return {"edges": len(kept), "rules": tally("ruleIds"), "declaredBy": tally("declaredBy")}


def _figures(raw: Path, inputs: Dict, errors: _Errors) -> Dict:
    # The XML catalogs first: cheap, and their errors stop the run early
    cwe_ids = {node["cweId"] for node, _ in _iter_weakness_records(inputs["cwe"])}
    capec_xml = raw / "CAPEC" / "capec_latest.xml"
    patterns = {record[0]["capecId"] for record in _iter_capec_records(capec_xml)}
    errors.check()

    attck = _read_attck(inputs["attck"])
    remap = load_revocation_remap(raw)
    techniques = set(attck["techniques"])
    attack_nodes = techniques | set(attck["subtechniques"])

    implements, impl_counts = resolve_citations(
        _capec_citations(capec_xml) + attck["citations"], remap, rollup_to=techniques)

    d3fend = raw / "D3FEND"
    def_techs, mappings, _ = _extract_mappings(
        d3fend / "d3fend-full-mappings.json",
        _build_d3fend_id_lookup(d3fend / "d3fend.json"))
    mitigated, mit_stats = d3fend_edges(mappings, remap)

    analytics: Dict[str, str] = {}
    car_rels: List[Dict] = []
    for path in inputs["car"]:
        analytic, rels = _load_analytic(path)
        if analytic:
            analytics.setdefault(analytic["analyticId"], analytic["description"])
            car_rels.extend(rels)
    detected, car_stats = car_edges(car_rels, remap)

    dtes = _load_techniques(raw / "SHIELD" / "techniques.json")
    ok, shield_mapping = _probe_and_load_mapping(raw / "SHIELD" / "attack_mapping.json")
    if not ok:
        raise RuntimeError("SHIELD attack_mapping.json not loadable")
    countered, shield_stats = shield_edges(shield_mapping, remap)

    ok, engage_mapping = _probe_and_load_attack_mapping(raw / "ENGAGE" / "attack_mapping.json")
    if not ok:
        raise RuntimeError("ENGAGE attack_mapping.json not loadable")
    activities = {a["activityId"] for a in
                  _load_concepts(raw / "ENGAGE" / "activities.json", "activityId")}
    disrupts, engage_stats = engage_edges(
        engage_mapping, {a for a in activities if a.startswith("EAC")}, remap)

    cves = _scan_cves(inputs["cve"], cwe_ids)
    vulns = cves["vulns"]

    kev, _ = kev_records(read_catalog(raw / "KEV" / KEV_FILE))
    epss_dropped, days = 0, set()
    for path in inputs["epss"]:
        day = read_header(path)["score_day"]
        if day not in days:                     # as EPSSLoader does
            days.add(day)
            epss_dropped += sum(rec["cveId"] not in vulns for _, rec in iter_epss_rows(path))

    counters = {
        "KEV.dropped_no_vulnerability": sum(r["cveId"] not in vulns for r in kev),
        "EPSS.dropped_no_vulnerability": epss_dropped,
        "SSVC.dropped_non_adp": cves["ssvc"]["dropped_non_adp"],
        "SSVC.duplicates_collapsed": cves["ssvc"]["duplicates_collapsed"],
        # a decision's cveId is that of its NVD record, which is a node
        "SSVC.dropped_no_vulnerability": 0,
        "CVSS.entries_not_selected": cves["not_selected"]["entries_not_selected"],
        "CWE.caused_by_placeholder": cves["unloaded"]["caused_by_placeholder"],
        "CWE.caused_by_not_a_weakness": cves["unloaded"]["caused_by_not_a_weakness"],
        "ATTCK.skipped_revoked": attck["skipped"],
        "ATTCK.implements_dropped_deprecated": impl_counts["dropped_deprecated"],
        "ATTCK.implements_unresolved": impl_counts["unresolved"],
        "D3FEND.mitigated_by_dropped_deprecated": mit_stats["mitigated_by_dropped_deprecated"],
        "D3FEND.mitigated_by_unresolved": mit_stats["mitigated_by_unresolved"],
        "CAR.detected_by_dropped": car_stats["detected_by_dropped"],
        "SHIELD.countered_by_dropped": shield_stats["countered_by_dropped"],
        "ENGAGE.disrupts_dropped": engage_stats["disrupts_dropped"],
    }
    if set(counters) != set(LOAD_COUNTERS):
        raise RuntimeError("counters differ from build_metadata.LOAD_COUNTERS")

    statuses = Counter(_NONE if status is None else status for _, status, _ in vulns.values())
    lengths = [length for _, _, length in vulns.values() if length is not None]
    return {
        "vulnStatus": dict(sorted(statuses.items())),
        "description": {"nodes": len(lengths), "chars": sum(lengths)},
        "attack_description_chars": sum(
            len(text or "") for key in ("techniques", "subtechniques")
            for text in attck[key].values()),
        "car_description_chars": sum(len(text) for text in analytics.values()),
        "cvss2_with_severity": cves["cvss2_with_severity"],
        "bridges": {
            "IMPLEMENTS": _bridge(implements, patterns, techniques),
            "MITIGATED_BY": _bridge(mitigated, set(def_techs), attack_nodes),
            "DETECTED_BY": _bridge(detected, set(analytics), attack_nodes),
            "COUNTERED_BY": _bridge(countered, set(dtes), attack_nodes),
            "DISRUPTS": _bridge(disrupts, activities, attack_nodes),
        },
        "counters": {name: counters[name] for name in LOAD_COUNTERS},
    }


def compute(raw: Path) -> Dict:
    """The expected values from data/raw. Raises when an input is missing or
    cannot be read whole."""
    raw = Path(raw)
    inputs = _inputs(raw)
    errors = _Errors()
    etl_log = logging.getLogger("etl")
    etl_log.addHandler(errors)
    try:
        result = _figures(raw, inputs, errors)
    except ET.ParseError:
        errors.check()      # the reader logged which file: name it
        raise
    finally:
        etl_log.removeHandler(errors)
    errors.check()
    return result


# ---------------------------------------------------------------------------
# Comparison with a loaded graph
# ---------------------------------------------------------------------------

def observed(writer) -> Dict:
    """The same figures read from the graph. read_rows raises on a failed
    query, so none passes for a zero."""
    def value(cypher: str, column: str = "n"):
        rows = writer.read_rows(cypher)
        return rows[0][column] if rows else None

    def tally(cypher: str) -> Dict[str, int]:
        return {_NONE if r["value"] is None else r["value"]: r["n"]
                for r in writer.read_rows(cypher)}

    def bridge(rel: str) -> Dict:
        match = f"MATCH ()-[r:{rel}]->()"      # rel comes from _BRIDGES, never input
        return {
            "edges": value(f"{match} RETURN count(r) AS n"),
            "rules": tally(f"{match} UNWIND r.ruleIds AS value RETURN value, count(*) AS n"),
            "declaredBy": tally(
                f"{match} UNWIND r.declaredBy AS value RETURN value, count(*) AS n"),
        }

    builds = writer.read_rows("MATCH (b:BuildMetadata) RETURN b.loadCounters AS loadCounters")
    if len(builds) != 1:
        counters = {"BuildMetadata nodes": len(builds)}
    else:
        counters = {}
        for item in builds[0]["loadCounters"] or []:
            name, _, number = item.partition("=")
            counters[name] = "written twice" if name in counters else int(number)

    with_text = "MATCH (v:Vulnerability) WHERE v.description IS NOT NULL RETURN "
    return {
        "vulnStatus": tally("MATCH (v:Vulnerability) RETURN v.vulnStatus AS value, count(*) AS n"),
        "description": {
            "nodes": value(with_text + "count(v) AS n"),
            "chars": value(with_text + "sum(size(v.description)) AS n"),
        },
        "attack_description_chars": value(
            "MATCH (t) WHERE t:Technique OR t:SubTechnique "
            "RETURN sum(size(t.description)) AS n"),
        "car_description_chars": value(
            "MATCH (d:DetectionAnalytic) RETURN sum(size(d.description)) AS n"),
        "cvss2_with_severity": value(
            "MATCH (s:Score) WHERE s.version = '2.0' AND coalesce(s.baseSeverity, '') <> '' "
            "RETURN count(s) AS n"),
        "bridges": {rel: bridge(rel) for rel in _BRIDGES},
        "counters": counters,
    }


def check_neo4j() -> None:
    """Raise unless the connection variables are set and the database answers."""
    from etl import Neo4jWriter

    missing = [name for name in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD")
               if not os.environ.get(name)]
    if missing:
        raise RuntimeError(f"environment variable not set: {', '.join(missing)}")
    with Neo4jWriter() as writer:
        writer.read_rows("RETURN 1 AS n")


def read_neo4j() -> Dict:
    from etl import Neo4jWriter

    with Neo4jWriter() as writer:
        return observed(writer)


def _flatten(figures: Dict, prefix: str = "") -> Iterator[Tuple[str, object]]:
    for key, value in figures.items():
        if isinstance(value, dict):
            yield from _flatten(value, f"{prefix}{key}.")
        else:
            yield f"{prefix}{key}", value


def differences(expected: Dict, got: Dict) -> List[Tuple[str, object, object]]:
    """(name, expected, observed) of every figure that differs or is on one side only."""
    left, right = dict(_flatten(expected)), dict(_flatten(got))
    return [(name, left.get(name), right.get(name))
            for name in sorted(left.keys() | right.keys())
            if left.get(name) != right.get(name)]


def _table(header: Iterable[str], rows: Iterable[Iterable]) -> str:
    header = list(header)
    lines = [f"| {' | '.join(header)} |", f"|{' --- |' * len(header)}"]
    lines += [f"| {' | '.join('-' if c is None else str(c) for c in row)} |" for row in rows]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--raw-data-dir", default="data/raw")
    parser.add_argument("--json", metavar="PATH", help="also write the full result as JSON")
    parser.add_argument("--compare-neo4j", action="store_true",
                        help="compare with NEO4J_DATABASE (read-only); exit 1 on any difference")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")

    if args.compare_neo4j:
        try:
            check_neo4j()
        except Exception as exc:
            print(f"Cannot compare, Neo4j not readable: {exc}")
            return 1

    result = compute(Path(args.raw_data_dir))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n",
                                   encoding="utf-8", newline="\n")
    print(_table(("Figure", "Expected"), _flatten(result)))
    if not args.compare_neo4j:
        return 0
    print(f"\nComparing with database {os.environ.get('NEO4J_DATABASE') or '(server default)'}")
    bad = differences(result, read_neo4j())
    if bad:
        print(_table(("Figure", "Expected", "Observed"), bad))
    print(f"\n{f'{len(bad)} DIFFERENCES' if bad else 'EQUAL'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
