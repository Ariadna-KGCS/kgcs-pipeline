"""SHACL export of the spec 1.3 rows against the pinned cve / derivation / build shapes."""

from pathlib import Path

import pytest
from rdflib import RDF

from validation.shacl_export_v13 import (
    BRIDGES, DERIVATION, shapes_graph, to_rdf, validate, validate_export,
)

SHAPES = Path(__file__).resolve().parents[1] / "spec" / "shapes"

VULN = {"cveId": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143",
        "source": "security@apache.org", "vulnStatus": "Analyzed",
        "description": "Apache Log4j2 JNDI features..."}
REJECTED = {"cveId": "CVE-2021-0001", "published": "2021-01-01T00:00:00.000",
            "source": "cve@mitre.org", "vulnStatus": "Rejected",
            "description": "Rejected reason: ..."}


def _bridge(edge, src, tgt, *entries):
    """entries: (ruleId, citedId, declaredBy)."""
    rules, cited, declared = (list(c) for c in zip(*entries))
    return {"type": edge, "src": src, "tgt": tgt,
            "ruleIds": rules, "citedIds": cited, "declaredBy": declared}


BRIDGE_ROWS = [
    _bridge("IMPLEMENTS", "CAPEC-63", "T1059",
            ("declared", "T1059", "CAPEC"), ("subtechnique_rollup", "T1059.001", "CAPEC")),
    _bridge("MITIGATED_BY", "T1059", "D3-EDL", ("declared", "T1059", "D3FEND")),
    _bridge("DETECTED_BY", "T1059.001", "CAR-2014-04-003",
            ("revoked_remap", "T1086", "CAR")),
    _bridge("COUNTERED_BY", "T1059", "DTE0001", ("declared", "T1059", "SHIELD")),
    _bridge("DISRUPTS", "EAC0001", "T1059", ("declared", "T1059", "ENGAGE")),
]
BUILD = {"specVersion": "1.3.0", "buildTimestamp": "2026-12-27T10:00:00Z",
         "pipelineCommit": "0123456789abcdef", "sourceSnapshots": ["CWE=5.0", "CAPEC=3.9"],
         "loadCounters": ["KEV.dropped_no_vulnerability=1", "CAR.detected_by_dropped=0"]}


@pytest.fixture(scope="module")
def shapes():
    if not SHAPES.exists():
        pytest.skip("spec/ not materialized (run python scripts/sync_spec.py)")
    return shapes_graph(SHAPES)


def _check(shapes, vulns=(VULN, REJECTED), bridges=BRIDGE_ROWS, build=BUILD):
    return validate(to_rdf(list(vulns), list(bridges), build), shapes)


def test_a_correct_sample_conforms(shapes):
    conforms, messages = _check(shapes)

    assert conforms, messages
    assert messages == []


def test_every_bridge_edge_becomes_one_statement_in_the_ontology_direction():
    g = to_rdf([], BRIDGE_ROWS, {})
    statements = list(g.subjects(RDF.type, DERIVATION.BridgeStatement))

    assert len(statements) == len(BRIDGES) == 5
    for st in statements:
        triple = (g.value(st, RDF.subject), g.value(st, RDF.predicate),
                  g.value(st, RDF.object))
        assert triple in g
    ends = {str(g.value(st, RDF.predicate)).split("#")[-1]:
            (str(g.value(st, RDF.subject)).split("/")[-1],
             str(g.value(st, RDF.object)).split("/")[-1]) for st in statements}
    assert ends == {
        "implemented_as": ("CAPEC-63", "T1059"),
        "mitigated_by": ("T1059", "D3-EDL"),
        "detected_by": ("T1059.001", "CAR-2014-04-003"),
        "countered_by": ("T1059", "DTE0001"),
        "disrupts": ("EAC0001", "T1059"),
    }


@pytest.mark.parametrize("field, value", [
    ("description", None), ("vulnStatus", None), ("vulnStatus", "Unknown"),
    ("published", None), ("published", "yesterday"),
])
def test_vulnerability_violations(shapes, field, value):
    conforms, messages = _check(shapes, vulns=[{**VULN, field: value}])

    assert not conforms
    assert any("CVE-2021-44228" in m for m in messages), messages


@pytest.mark.parametrize("change, message", [
    ({"citedIds": ["T1059"]}, "index-aligned lists of equal length"),
    ({"declaredBy": ["CAPEC", "CAPEC", "CAPEC"]}, "index-aligned lists of equal length"),
    ({"ruleIds": None}, "exactly one ruleIds list"),
    ({"citedIds": []}, "non-empty list"),
    ({"declaredBy": None}, "exactly one declaringSources list"),
    ({"ruleIds": ["declared", "guessed"]}, "ruleIds members must be"),
    ({"declaredBy": ["CAPEC", "MITRE"]}, "declaringSources members must be"),
])
def test_bridge_violations(shapes, change, message):
    conforms, messages = _check(shapes, bridges=[{**BRIDGE_ROWS[0], **change}])

    assert not conforms
    assert any(message in m for m in messages), messages


def test_a_duplicated_edge_is_two_statements_of_one_triple(shapes):
    conforms, messages = _check(shapes, bridges=[BRIDGE_ROWS[1], BRIDGE_ROWS[1]])

    assert not conforms
    assert any("another statement reifies the same triple" in m for m in messages)


@pytest.mark.parametrize("field, value", [
    ("specVersion", None),
    ("loadCounters", ["CAR.detected_by_dropped=1", "CAR.detected_by_dropped=2"]),
    ("loadCounters", ["dropped=1"]),
    ("sourceSnapshots", ["CWE=4.20", "CWE=5.0"]),
])
def test_build_metadata_violations(shapes, field, value):
    assert not _check(shapes, build={**BUILD, field: value})[0]


# ---------------------------------------------------------------------------
# validate_export: the same verdict, one part at a time
# ---------------------------------------------------------------------------

def test_validation_in_parts_reports_what_one_graph_reports(shapes):
    vulns = [{**VULN, "description": None}, REJECTED]
    bridges = BRIDGE_ROWS[:3] + [{**BRIDGE_ROWS[3], "citedIds": []},
                                 {**BRIDGE_ROWS[4], "declaredBy": ["MITRE"]}]
    build = {**BUILD, "specVersion": None}

    whole = validate(to_rdf(vulns, bridges, build), shapes)
    in_parts = validate_export(vulns, bridges, build, shapes, batch=2)

    assert in_parts == whole
    assert len(whole[1]) >= 4


def test_a_correct_sample_conforms_in_parts(shapes):
    assert validate_export([VULN, REJECTED], BRIDGE_ROWS, BUILD, shapes, batch=2) == (True, [])


def test_the_statements_of_one_triple_are_never_split(shapes):
    bridges = [BRIDGE_ROWS[0], BRIDGE_ROWS[1], BRIDGE_ROWS[0]]

    conforms, messages = validate_export([], bridges, {}, shapes, batch=1)

    assert not conforms
    assert any("another statement reifies the same triple" in m for m in messages)
