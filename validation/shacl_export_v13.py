"""
SHACL check of exported spec 1.3 data: CVE status and description, bridge
provenance and load counters.

Exports to RDF, using the OWL property names of cve-enrichment-v1.0.owl,
derivation-provenance-v1.0.owl and build-metadata-v1.1.owl:

    Vulnerability   the first --limit nodes by cveId of every vulnStatus value
                    (a missing value counts as one), node properties only
    bridge edges    every IMPLEMENTS, MITIGATED_BY, DETECTED_BY, COUNTERED_BY
                    and DISRUPTS edge, as its triple plus one
                    derivation:BridgeStatement
    BuildMetadata   the node

and validates them with pySHACL against the pinned spec/shapes/cve, derivation
and build .shacl.ttl (inference "none", like shacl_export_check.py). The
applicability and CAUSED_BY shapes of cve.shacl.ttl have nothing to check here:
their edges are not exported.

Read-only queries on NEO4J_DATABASE; set it in the SAME command and check the
log line "Neo4jWriter connected ... (database=...)".

Usage (from the repo root):
    $env:NEO4J_DATABASE='kgcs-q-smoke'; python validation/shacl_export_v13.py

Exit 0 when the export conforms; 1 when it does not, or when one of the three
groups is empty (an empty export would conform to anything).
"""

import argparse
import logging
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

_REPO = Path(__file__).resolve().parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from rdflib import RDF, XSD, BNode, Graph, Literal, Namespace, URIRef  # noqa: E402
from rdflib.collection import Collection  # noqa: E402

logger = logging.getLogger("shacl_export_v13")

KGCS = Namespace("http://www.motherhacker.me/kgcs/ontology/core#")
CVE = Namespace("http://www.motherhacker.me/kgcs/ontology/cve#")
DERIVATION = Namespace("http://www.motherhacker.me/kgcs/ontology/derivation#")
BUILD = Namespace("http://www.motherhacker.me/kgcs/ontology/build#")
EX = "urn:kgcs:export:"

SHAPE_FILES = ("cve.shacl.ttl", "derivation.shacl.ttl", "build.shacl.ttl")
# bridge edges per validation run (see validate_export)
_BRIDGE_BATCH = 10

# graph property -> (OWL property, datatype; None = plain string)
VULN_PROPS = {
    "cveId": (CVE.cveId, None),
    "published": (CVE.published, XSD.dateTime),
    "source": (CVE.source, None),
    "vulnStatus": (CVE.vulnStatus, None),
    "description": (CVE.description, None),
}
BUILD_PROPS = {
    "specVersion": (BUILD.spec_version, None),
    "buildTimestamp": (BUILD.build_timestamp, XSD.dateTime),
    "pipelineCommit": (BUILD.pipeline_commit, None),
    "sourceSnapshots": (BUILD.source_snapshot, None),
    "loadCounters": (BUILD.load_counter, None),
}
# graph relationship type -> core property; same direction as the graph edge
# (core-ontology-v1.0.owl domain / range)
BRIDGES = {
    "IMPLEMENTS": KGCS.implemented_as,
    "MITIGATED_BY": KGCS.mitigated_by,
    "DETECTED_BY": KGCS.detected_by,
    "COUNTERED_BY": KGCS.countered_by,
    "DISRUPTS": KGCS.disrupts,
}
# graph edge property -> list property of derivation:BridgeStatement
BRIDGE_LISTS = {
    "ruleIds": DERIVATION.ruleIds,
    "citedIds": DERIVATION.citedIds,
    "declaredBy": DERIVATION.declaringSources,
}


def _add_props(g: Graph, node: URIRef, row: Dict, mapping: Dict) -> None:
    for key, (prop, datatype) in mapping.items():
        value = row.get(key)
        if value is None:
            continue
        for v in value if isinstance(value, list) else [value]:
            g.add((node, prop, Literal(v, datatype=datatype)))


def _uri(kind: str, key: str) -> URIRef:
    return URIRef(f"{EX}{kind}/{quote(str(key), safe=':.-_')}")


def to_rdf(vulns: List[Dict], bridges: List[Dict], build: Optional[Dict]) -> Graph:
    """vulns: Vulnerability properties; bridges: {type, src, tgt, ruleIds,
    citedIds, declaredBy}; build: BuildMetadata properties."""
    g = Graph()
    for prefix, ns in (("kgcs", KGCS), ("cve", CVE), ("derivation", DERIVATION),
                       ("build", BUILD)):
        g.bind(prefix, ns)
    for row in vulns:
        node = _uri("cve", row.get("cveId"))
        g.add((node, RDF.type, KGCS.Vulnerability))
        _add_props(g, node, row, VULN_PROPS)
    for edge in bridges:
        # one URI space for both ends: the key forms of the sources do not collide
        src, tgt = _uri("node", edge["src"]), _uri("node", edge["tgt"])
        predicate = BRIDGES[edge["type"]]
        g.add((src, predicate, tgt))
        st = BNode()
        g.add((st, RDF.type, DERIVATION.BridgeStatement))
        g.add((st, RDF.subject, src))
        g.add((st, RDF.predicate, predicate))
        g.add((st, RDF.object, tgt))
        for key, prop in BRIDGE_LISTS.items():
            values = edge.get(key)
            if values is None:   # no triple: the shape's minCount reports it
                continue
            head = BNode() if values else RDF.nil
            if values:
                Collection(g, head, [Literal(v) for v in values])
            g.add((st, prop, head))
    if build:
        node = URIRef(f"{EX}build")
        g.add((node, RDF.type, BUILD.BuildMetadata))
        _add_props(g, node, build, BUILD_PROPS)
    return g


def shapes_graph(shapes_dir: Path) -> Graph:
    g = Graph()
    for name in SHAPE_FILES:
        g.parse(str(shapes_dir / name), format="turtle")
    return g


def validate(data: Graph, shapes: Graph) -> Tuple[bool, List[str]]:
    import pyshacl

    conforms, results, _ = pyshacl.validate(
        data_graph=data, shacl_graph=shapes, inference="none",
        abort_on_first=False, allow_warnings=True, meta_shacl=False,
    )
    SH = Namespace("http://www.w3.org/ns/shacl#")
    messages = []
    for r in results.subjects(RDF.type, SH.ValidationResult):
        focus = results.value(r, SH.focusNode)
        if isinstance(focus, BNode):   # a bridge statement: name its edge
            focus = " ".join(
                str(data.value(focus, p)).removeprefix(EX + "node/").split("#")[-1]
                for p in (RDF.subject, RDF.predicate, RDF.object))
        messages.append(
            f"{results.value(r, SH.resultSeverity).split('#')[-1]} "
            f"{focus}: {results.value(r, SH.resultMessage)}")
    return conforms, sorted(messages)


def validate_export(
    vulns: List[Dict], bridges: List[Dict], build: Optional[Dict], shapes: Graph,
    batch: int = _BRIDGE_BATCH,
) -> Tuple[bool, List[str]]:
    """validate() of the whole export, one part at a time.

    rdflib answers the "one statement per edge" constraint by scanning every
    statement, so one graph with all the bridge edges takes quadratic time.
    The nodes are one part and the bridge edges go `batch` at a time; the
    statements of one triple stay in one part, the only ones a shape compares.
    """
    edges: Dict[Tuple[str, str, str], List[Dict]] = {}
    for b in bridges:
        edges.setdefault((b["type"], b["src"], b["tgt"]), []).append(b)
    groups = list(edges.values())

    conforms, messages = validate(to_rdf(vulns, [], build), shapes)
    for start in range(0, len(groups), batch):
        part = [b for group in groups[start:start + batch] for b in group]
        ok, found = validate(to_rdf([], part, None), shapes)
        conforms = conforms and ok
        messages += found
    return conforms, sorted(messages)


# ---------------------------------------------------------------------------
# Neo4j source
# ---------------------------------------------------------------------------

_Q_STATUSES = "MATCH (v:Vulnerability) RETURN DISTINCT v.vulnStatus AS status"
_Q_VULNS = (
    "MATCH (v:Vulnerability) "
    "WHERE v.vulnStatus = $status OR ($status IS NULL AND v.vulnStatus IS NULL) "
    "RETURN v {.cveId, .published, .source, .vulnStatus, .description} AS p "
    "ORDER BY v.cveId LIMIT $limit"
)
_Q_BRIDGES = (
    "MATCH (a)-[r:IMPLEMENTS|MITIGATED_BY|DETECTED_BY|COUNTERED_BY|DISRUPTS]->(b) "
    "RETURN type(r) AS type, "
    "coalesce(a.capecId, a.attackId, a.activityId, a.approachId, a.goalId, "
    "         elementId(a)) AS src, "
    "coalesce(b.attackId, b.d3fendId, b.analyticId, b.techniqueId, elementId(b)) AS tgt, "
    "r.ruleIds AS ruleIds, r.citedIds AS citedIds, r.declaredBy AS declaredBy"
)
_Q_BUILD = (
    "MATCH (b:BuildMetadata) "
    "RETURN b {.specVersion, .pipelineCommit, .sourceSnapshots, .loadCounters, "
    "          buildTimestamp: toString(b.buildTimestamp)} AS p LIMIT 1"
)


def from_neo4j(limit: int) -> Tuple[List[Dict], List[Dict], Dict]:
    """(Vulnerability sample, every bridge edge, BuildMetadata or {})."""
    from etl import Neo4jWriter

    with Neo4jWriter() as writer:
        vulns = [
            row["p"]
            for status in writer.read_rows(_Q_STATUSES)
            for row in writer.read_rows(_Q_VULNS, {**status, "limit": limit})
        ]
        bridges = writer.read_rows(_Q_BRIDGES)
        build = writer.read_rows(_Q_BUILD)
    return vulns, bridges, build[0]["p"] if build else {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--limit", type=int, default=200,
                        help="first N Vulnerability nodes per vulnStatus (default 200)")
    parser.add_argument("--shapes-dir", default=str(_REPO / "spec" / "shapes"))
    parser.add_argument("--ttl-out", help="also write the export as Turtle")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)-8s %(name)s: %(message)s")

    vulns, bridges, build = from_neo4j(args.limit)
    if args.ttl_out:
        to_rdf(vulns, bridges, build).serialize(args.ttl_out, format="turtle")
    per_type = ", ".join(
        f"{sum(b['type'] == t for b in bridges)} {t}" for t in BRIDGES)
    logger.info(
        f"export: {len(vulns)} Vulnerability, {per_type}, "
        f"{1 if build else 0} BuildMetadata"
    )
    empty = [name for name, rows in (("Vulnerability", vulns), ("bridge edge", bridges),
                                     ("BuildMetadata", build)) if not rows]
    if empty:
        logger.error(f"nothing to check: no {', no '.join(empty)} in the graph")
        return 1
    logger.info("validating (several minutes on a full build) ...")
    conforms, messages = validate_export(
        vulns, bridges, build, shapes_graph(Path(args.shapes_dir)))
    warnings = [m for m in messages if m.startswith("Warning")]
    if conforms:
        logger.info(f"CONFORMS against {', '.join(SHAPE_FILES)} (pinned spec/shapes); "
                    f"{len(warnings)} warnings")
        for m in warnings[:20]:
            logger.info(f"  {m}")
        return 0
    logger.error(f"{len(messages)} SHACL results:")
    for m in messages[:50]:
        logger.error(f"  {m}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
