"""The spec 1.3.0 validation queries, run against a real graph.

The conforming graph is written with the loaders' own statements, so the
checks and the SHACL export read the labels, keys, directions and property
names the loaders write.
"""

import sys
from pathlib import Path

import pytest

from etl.build_metadata import LOAD_COUNTERS, _CYPHER_BUILD_METADATA, write_load_counters
from etl.load_attck import _CYPHER_IMPLEMENTS
from etl.load_car import _CYPHER_DETECTED_BY
from etl.load_cve import _CYPHER_REFERENCE, _CYPHER_REFERENCES_REL, _CYPHER_VULNERABILITY
from etl.load_cwe import _CYPHER_WEAKNESS
from etl.load_d3fend import _CYPHER_MITIGATED_BY
from etl.load_engage import _CYPHER_DISRUPTS
from etl.load_shield import _CYPHER_COUNTERED_BY
from validation.extract_neo4j_stats import NODE_LABELS, REL_TYPES, collect_stats
from validation.shacl_export_v13 import from_neo4j, main, shapes_graph, validate_export
from validation.validate_all_standards import (
    _POST_LOAD_CHECKS, _check_load_counters, _run_post_load_checks,
)

SHAPES = Path(__file__).resolve().parents[2] / "spec" / "shapes"

NEW_CHECKS = (
    "vuln_status_present_and_known",
    "vuln_description_present",
    "isolated_vulnerabilities_are_rejected",
    "bridge_provenance_aligned",
    "bridge_provenance_vocabulary",
    "weakness_vocabulary",
)
BRIDGE_TYPES = ("IMPLEMENTS", "MITIGATED_BY", "DETECTED_BY", "COUNTERED_BY", "DISRUPTS")

WEAKNESS = {
    "cweId": "CWE-79", "name": "XSS", "abstraction": "Base", "description": "d",
    "extendedDescription": None, "mappingUsage": "Allowed",
    "mappingReasons": ["Frequently-Resultant", "Grouping"], "structure": "Simple",
    "status": "Stable", "alternateTerms": None, "likelihoodOfExploit": "High",
    "functionalAreas": ["Authentication"], "affectedResources": ["Memory"],
    "modesOfIntroduction": ["Implementation"], "ordinalities": ["Primary"],
}


def _vuln(cve_id, status="Analyzed", modified="2026-01-02T00:00:00.000"):
    return {"cveId": cve_id, "source": "cve@mitre.org",
            "published": "2026-01-01T00:00:00.000", "lastModified": modified,
            "vulnStatus": status, "description": f"Description of {cve_id}."}


def _edge(source, attack_id, declared_by):
    return {"source": source, "attackId": attack_id, "ruleIds": ["declared"],
            "citedIds": [attack_id], "declaredBy": [declared_by]}


def _write(writer, cypher, rows=None):
    result = (writer.execute_one(cypher) if rows is None
              else writer.execute_batch(cypher, rows))
    assert result["success"], result["errors"]


@pytest.fixture
def graph(scratch_writer):
    """A small graph that passes every spec 1.3.0 check.

    CVE-2026-0001 (Analyzed) has a reference; CVE-2026-0002 (Rejected) is
    isolated; one edge of each of the five bridges.
    """
    w = scratch_writer
    _write(w, _CYPHER_VULNERABILITY,
           [_vuln("CVE-2026-0001"), _vuln("CVE-2026-0002", "Rejected")])
    _write(w, _CYPHER_REFERENCE, [{"referenceUrl": "https://example.org/a", "source": "s"}])
    _write(w, _CYPHER_REFERENCES_REL,
           [{"cveId": "CVE-2026-0001", "referenceUrl": "https://example.org/a"}])
    _write(w, _CYPHER_WEAKNESS, [WEAKNESS])
    _write(w, "CREATE (:AttackPattern {capecId: 'CAPEC-63'}), "
              "(:Technique {attackId: 'T1059'}), (:SubTechnique {attackId: 'T1059.001'}), "
              "(:DefensiveTechnique {d3fendId: 'D3-EDL'}), "
              "(:DetectionAnalytic {analyticId: 'CAR-2014-04-003'}), "
              "(:DeceptionTechnique {techniqueId: 'DTE0001'}), "
              "(:EngagementConcept {activityId: 'EAC0001'})")
    _write(w, _CYPHER_IMPLEMENTS, [_edge("CAPEC-63", "T1059", "CAPEC")])
    _write(w, _CYPHER_MITIGATED_BY, [_edge("D3-EDL", "T1059", "D3FEND")])
    _write(w, _CYPHER_DETECTED_BY,
           [{**_edge("CAR-2014-04-003", "T1059.001", "CAR"), "coverageLevel": "Low"}])
    _write(w, _CYPHER_COUNTERED_BY, [_edge("DTE0001", "T1059", "SHIELD")])
    _write(w, _CYPHER_DISRUPTS, [_edge("EAC0001", "T1059", "ENGAGE")])
    result = w.execute_one(_CYPHER_BUILD_METADATA, {
        "specVersion": "1.3.0", "buildTimestamp": "2026-12-27T10:00:00Z",
        "pipelineCommit": "0123456789abcdef", "sourceSnapshots": ["CWE=5.0"]})
    assert result["success"], result["errors"]
    assert write_load_counters(w, {name: 0 for name in LOAD_COUNTERS})["success"]
    return w


def _count(writer, name):
    (check,) = [c for c in _POST_LOAD_CHECKS if c[0] == name]
    _, cypher, _, *params = check
    # read_rows raises where the runner's read_one would return None
    return writer.read_rows(cypher, params[0] if params else None)[0]["n"]


@pytest.mark.parametrize("name", NEW_CHECKS)
def test_the_conforming_graph_passes(graph, name):
    assert _count(graph, name) == 0


_ON_VULN = "MATCH (v:Vulnerability {cveId: 'CVE-2026-0001'}) "
_ON_WEAKNESS = "MATCH (w:Weakness) "

VIOLATIONS = [
    ("vuln_status_present_and_known", _ON_VULN + "REMOVE v.vulnStatus"),
    ("vuln_status_present_and_known", _ON_VULN + "SET v.vulnStatus = 'analyzed'"),
    ("vuln_description_present", _ON_VULN + "REMOVE v.description"),
    ("isolated_vulnerabilities_are_rejected",
     "CREATE (:Vulnerability {cveId: 'CVE-2026-0003', vulnStatus: 'Received', "
     "description: 'd'})"),
    ("isolated_vulnerabilities_are_rejected",
     "CREATE (:Vulnerability {cveId: 'CVE-2026-0003', description: 'd'})"),
    *[("weakness_vocabulary", _ON_WEAKNESS + change) for change in (
        "REMOVE w.abstraction",
        "SET w.abstraction = 'Category'",
        "SET w.mappingUsage = 'Maybe'",
        "SET w.mappingReasons = ['Grouping', 'Because']",
        "SET w.structure = 'Tree'",
        "SET w.status = 'New'",
        "SET w.likelihoodOfExploit = 'Certain'",
        "SET w.functionalAreas = ['Printing']",
        "SET w.affectedResources = ['Disk']",
        "SET w.modesOfIntroduction = ['Sales']",
        "SET w.ordinalities = ['Secondary']",
    )],
]


@pytest.mark.parametrize("name, violation", VIOLATIONS)
def test_a_violation_is_counted(graph, name, violation):
    _write(graph, violation)

    assert _count(graph, name) == 1


@pytest.mark.parametrize("edge", BRIDGE_TYPES)
@pytest.mark.parametrize("change", [
    "REMOVE r.ruleIds",
    "REMOVE r.citedIds",
    "REMOVE r.declaredBy",
    "REMOVE r.ruleIds, r.citedIds, r.declaredBy",
    "SET r.ruleIds = [], r.citedIds = [], r.declaredBy = []",
    "SET r.citedIds = ['T1059', 'T1059']",
    "SET r.declaredBy = ['CAPEC', 'CAPEC']",
])
def test_broken_provenance_lists_are_counted_on_every_bridge(graph, edge, change):
    _write(graph, f"MATCH ()-[r:{edge}]->() {change}")

    assert _count(graph, "bridge_provenance_aligned") == 1


@pytest.mark.parametrize("edge", BRIDGE_TYPES)
@pytest.mark.parametrize("change", [
    "SET r.ruleIds = ['guessed']",
    "SET r.declaredBy = ['MITRE']",
])
def test_a_value_outside_the_vocabulary_is_counted_on_every_bridge(graph, edge, change):
    _write(graph, f"MATCH ()-[r:{edge}]->() {change}")

    assert _count(graph, "bridge_provenance_vocabulary") == 1
    assert _count(graph, "bridge_provenance_aligned") == 0


# ---------------------------------------------------------------------------
# The load counters of the BuildMetadata node
# ---------------------------------------------------------------------------

def test_the_node_with_every_counter_passes(graph):
    assert _check_load_counters(graph, False) == (True, [], [])


@pytest.mark.parametrize("change, named", [
    ("REMOVE b.loadCounters", LOAD_COUNTERS[0]),
    ("SET b.loadCounters = b.loadCounters[1..]", "missing"),
    ("SET b.loadCounters = b.loadCounters + ['CAR.invented=1']", "CAR.invented"),
    ("SET b.loadCounters = b.loadCounters + [b.loadCounters[0]]", "repeated"),
])
@pytest.mark.parametrize("partial", [False, True])
def test_a_node_without_exactly_the_sixteen_counters(graph, change, named, partial):
    _write(graph, f"MATCH (b:BuildMetadata) {change}")

    passed, failures, warnings = _check_load_counters(graph, partial)

    assert passed is partial
    (message,) = warnings if partial else failures
    assert "[load_counters_complete]" in message and named in message


def test_the_runner_reports_a_missing_counter(graph, caplog):
    _write(graph, "MATCH (b:BuildMetadata) "
                  "SET b.loadCounters = ['CAR.detected_by_dropped=0']")

    _, failures = _run_post_load_checks()
    assert any("[load_counters_complete]" in f for f in failures)

    _, failures = _run_post_load_checks(partial_load=True)
    assert not any("[load_counters_complete]" in f for f in failures)
    assert any("[load_counters_complete]" in r.getMessage() and r.levelname == "WARNING"
               for r in caplog.records)


# ---------------------------------------------------------------------------
# Coverage of the count lists
# ---------------------------------------------------------------------------

def test_a_graph_with_every_listed_label_and_type_has_no_gaps(scratch_writer):
    for label in NODE_LABELS:
        _write(scratch_writer, f"CREATE (:{label})")
    for rel_type in REL_TYPES:
        _write(scratch_writer, f"CREATE ()-[:{rel_type}]->()")

    stats = collect_stats(scratch_writer)

    assert stats["coverage_gaps"] == []
    assert set(stats["nodes"].values()) == {1}
    assert set(stats["relationships"].values()) == {1}


def test_gaps_are_read_from_what_the_graph_holds_now(scratch_writer):
    """A label or type whose last node or edge is gone is not in the graph."""
    for label in NODE_LABELS:
        _write(scratch_writer, f"CREATE (:{label})")
    for rel_type in REL_TYPES:
        _write(scratch_writer, f"CREATE ()-[:{rel_type}]->()")
    _write(scratch_writer, "MATCH (n:Score) DETACH DELETE n")
    _write(scratch_writer, "MATCH ()-[r:HAS_NODE]->() DELETE r")
    _write(scratch_writer, "CREATE (:Grouping)-[:MEMBER_OF]->(:Weakness)")

    assert collect_stats(scratch_writer)["coverage_gaps"] == [
        "label Grouping: in the graph, not in the count list",
        "label Score: in the count list, not in the graph",
        "relationship type MEMBER_OF: in the graph, not in the count list",
        "relationship type HAS_NODE: in the count list, not in the graph",
    ]


# ---------------------------------------------------------------------------
# SHACL export, read from Neo4j
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def shapes():
    if not SHAPES.exists():
        pytest.skip("spec/ not materialized (run python scripts/sync_spec.py)")
    return shapes_graph(SHAPES)


def test_the_export_of_the_conforming_graph_conforms(graph, shapes):
    vulns, bridges, build = from_neo4j(200)

    assert [v["cveId"] for v in sorted(vulns, key=lambda v: v["cveId"])] == [
        "CVE-2026-0001", "CVE-2026-0002"]
    assert {(b["type"], b["src"], b["tgt"]) for b in bridges} == {
        ("IMPLEMENTS", "CAPEC-63", "T1059"),
        ("MITIGATED_BY", "T1059", "D3-EDL"),
        ("DETECTED_BY", "T1059.001", "CAR-2014-04-003"),
        ("COUNTERED_BY", "T1059", "DTE0001"),
        ("DISRUPTS", "EAC0001", "T1059"),
    }
    assert sorted(build["loadCounters"]) == sorted(f"{n}=0" for n in LOAD_COUNTERS)
    conforms, messages = validate_export(vulns, bridges, build, shapes)
    assert conforms, messages
    assert messages == []


@pytest.mark.parametrize("violation, message", [
    (_ON_VULN + "REMOVE v.description", "exactly one description"),
    (_ON_VULN + "REMOVE v.vulnStatus", "exactly one vulnStatus"),
    ("MATCH ()-[r:DISRUPTS]->() SET r.citedIds = ['T1059', 'T1059']",
     "index-aligned lists of equal length"),
    ("MATCH ()-[r:COUNTERED_BY]->() REMOVE r.declaredBy",
     "exactly one declaringSources list"),
    ("MATCH (b:BuildMetadata) SET b.loadCounters = ['bad']", "loadCounters values"),
])
def test_a_violation_in_the_graph_reaches_the_shapes(graph, shapes, violation, message):
    _write(graph, violation)

    conforms, messages = validate_export(*from_neo4j(200), shapes)

    assert not conforms
    assert any(message in m for m in messages), messages


def test_the_sample_is_the_first_n_of_every_status(graph):
    _write(graph, _CYPHER_VULNERABILITY,
           [_vuln("CVE-2025-0002"), _vuln("CVE-2025-0001"), _vuln("CVE-2025-0009", None)])

    vulns, bridges, _ = from_neo4j(1)

    # a Vulnerability without status is sampled too, so the shape sees it
    assert sorted(v["cveId"] for v in vulns) == [
        "CVE-2025-0001", "CVE-2025-0009", "CVE-2026-0002"]
    assert len(bridges) == 5      # every bridge edge, whatever the limit


@pytest.mark.parametrize("violation, code", [
    (None, 0),
    (_ON_VULN + "REMOVE v.description", 1),
    # an export without one of the three groups would conform to anything
    ("MATCH (b:BuildMetadata) DELETE b", 1),
    ("MATCH ()-[r:IMPLEMENTS|MITIGATED_BY|DETECTED_BY|COUNTERED_BY|DISRUPTS]->() DELETE r", 1),
])
def test_the_export_command_exit_code(graph, shapes, monkeypatch, violation, code):
    if violation:
        _write(graph, violation)
    monkeypatch.setattr(sys, "argv", ["shacl_export_v13.py"])

    assert main() == code


def test_no_post_load_query_errors_on_neo4j(graph):
    """A query error fails the run, so every query must run on a real graph.

    The older checks report violations on this graph and no constraint exists in
    it; only errored queries are looked for here.
    """
    _, failures = _run_post_load_checks()

    assert not [f for f in failures if "errored" in f or "connection error" in f]
    for name, cypher, _, *params in _POST_LOAD_CHECKS:
        (row,) = graph.read_rows(cypher, params[0] if params else None)
        assert isinstance(row["n"], int), name
