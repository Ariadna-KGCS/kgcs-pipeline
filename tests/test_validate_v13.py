"""The spec 1.3.0 post-load checks and their vocabularies against the pinned shapes.

Their Cypher is run against a real graph in tests/graph/test_post_load_v13.py.
"""

from pathlib import Path

import pytest
from rdflib import Graph, Namespace
from rdflib.collection import Collection

from etl.bridge_provenance import DECLARERS, RULES
from validation.shacl_export_check import WEAKNESS_PROPS
from validation.validate_all_standards import _POST_LOAD_CHECKS

SHAPES = Path(__file__).resolve().parents[1] / "spec" / "shapes"
SH = Namespace("http://www.w3.org/ns/shacl#")
CWE = Namespace("http://www.motherhacker.me/kgcs/ontology/cwe#")

NEW_CHECKS = (
    "vuln_status_present_and_known",
    "vuln_description_present",
    "isolated_vulnerabilities_are_rejected",
    "bridge_provenance_aligned",
    "bridge_provenance_vocabulary",
    "weakness_vocabulary",
)

_CHECKS = {check[0]: check for check in _POST_LOAD_CHECKS}


def _params(name):
    return _CHECKS[name][3]


def _shape(name: str) -> Graph:
    if not SHAPES.exists():
        pytest.skip("spec/ not materialized (run python scripts/sync_spec.py)")
    return Graph().parse(str(SHAPES / name), format="turtle")


def _sh_in(g: Graph, properties) -> dict:
    """{local name of sh:path: set of sh:in values} of these property shapes."""
    found = {}
    for prop in properties:
        values = g.value(prop, SH["in"])
        if values is not None:
            path = str(g.value(prop, SH.path))
            # list paths (cve / derivation) name the list property first
            if not path.startswith("http"):
                path = str(Collection(g, g.value(prop, SH.path))[0])
            found[path.split("#")[-1]] = {str(v) for v in Collection(g, values)}
    return found


@pytest.mark.parametrize("name", NEW_CHECKS)
def test_the_check_is_registered(name):
    assert name in _CHECKS


def test_check_names_are_unique():
    assert len(_CHECKS) == len(_POST_LOAD_CHECKS)


def test_vuln_statuses_are_those_of_the_pinned_shape():
    g = _shape("cve.shacl.ttl")
    shape = _sh_in(g, g.subjects(SH["in"], None))["vulnStatus"]

    statuses = _params("vuln_status_present_and_known")["statuses"]

    assert len(statuses) == 7
    assert set(statuses) == shape


def test_bridge_vocabularies_are_those_of_the_pinned_shape():
    g = _shape("derivation.shacl.ttl")
    shape = _sh_in(g, g.subjects(SH["in"], None))
    params = _params("bridge_provenance_vocabulary")

    assert params == {"rules": list(RULES), "declarers": list(DECLARERS)}
    assert set(params["rules"]) == shape["ruleIds"]
    assert set(params["declarers"]) == shape["declaringSources"]


def test_weakness_vocabularies_are_every_sh_in_of_the_weakness_shape():
    g = _shape("cwe.shacl.ttl")
    shape = _sh_in(g, g.objects(CWE.WeaknessShape, SH.property))
    graph_name = {str(prop).split("#")[-1]: key for key, prop in WEAKNESS_PROPS.items()}
    expected = {graph_name[owl]: values for owl, values in shape.items()}

    params = _params("weakness_vocabulary")

    assert {key: set(values) for key, values in params.items()} == expected
    assert len(params["mappingReasons"]) == 14
    # every vocabulary is read by the query
    cypher = _CHECKS["weakness_vocabulary"][1]
    for key in expected:
        assert f"w.{key}" in cypher and f"${key}" in cypher
