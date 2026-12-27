"""Count lists and coverage gaps of validation/extract_neo4j_stats.py."""

import json
import sys

import pytest

import etl
from validation.extract_neo4j_stats import NODE_LABELS, REL_TYPES, coverage_gaps, main

ADDED_LABELS = ("VulnerabilityConfiguration", "VulnerabilityConfigurationNode")
ADDED_TYPES = ("HAS_CONFIGURATION", "HAS_NODE", "MATCHES_CRITERIA", "CHILD_OF")


def test_the_lists_are_complete_and_without_duplicates():
    assert len(NODE_LABELS) == len(set(NODE_LABELS)) == 25
    assert len(REL_TYPES) == len(set(REL_TYPES)) == 25
    assert set(ADDED_LABELS) <= set(NODE_LABELS)
    assert set(ADDED_TYPES) <= set(REL_TYPES)


def test_no_gaps_when_the_graph_holds_exactly_the_lists():
    assert coverage_gaps(set(NODE_LABELS), set(REL_TYPES)) == []


@pytest.mark.parametrize("labels, types, name", [
    (set(NODE_LABELS) | {"Grouping"}, set(REL_TYPES), "Grouping"),
    (set(NODE_LABELS), set(REL_TYPES) | {"MEMBER_OF"}, "MEMBER_OF"),
    (set(NODE_LABELS) - {"Score"}, set(REL_TYPES), "Score"),
    (set(NODE_LABELS), set(REL_TYPES) - {"HAS_NODE"}, "HAS_NODE"),
])
def test_one_gap_names_what_differs(labels, types, name):
    gaps = coverage_gaps(labels, types)

    assert len(gaps) == 1 and f" {name}:" in gaps[0]


def test_a_gap_says_which_side_lacks_the_name():
    (extra,) = coverage_gaps(set(NODE_LABELS) | {"Grouping"}, set(REL_TYPES))
    (absent,) = coverage_gaps(set(NODE_LABELS), set(REL_TYPES) - {"HAS_NODE"})

    assert extra == "label Grouping: in the graph, not in the count list"
    assert absent == "relationship type HAS_NODE: in the count list, not in the graph"


class _StatsWriter:
    """A graph above every minimum, holding the given labels and types."""

    labels: tuple = ()
    errored: tuple = ()   # queries holding one of these return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def read_one(self, cypher, params=None):
        if any(marker in cypher for marker in self.errored):
            return None
        return 10_000_000

    def read_rows(self, cypher, params=None):
        if "db.info" in cypher:
            return [{"name": "kgcs-test"}]
        if "db.labels" in cypher:
            return [{"label": name} for name in self.labels]
        return [{"relationshipType": name} for name in REL_TYPES]


@pytest.mark.parametrize("labels, argv, code", [
    (tuple(NODE_LABELS), ["--check-minimums"], 0),
    (tuple(NODE_LABELS) + ("Grouping",), ["--check-minimums"], 1),
    (tuple(NODE_LABELS) + ("Grouping",), [], 0),
])
def test_check_minimums_fails_on_a_coverage_gap(monkeypatch, capsys, labels, argv, code):
    for var in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"):
        monkeypatch.setenv(var, "unused")
    monkeypatch.setattr(_StatsWriter, "labels", labels)
    monkeypatch.setattr(etl, "Neo4jWriter", _StatsWriter)
    monkeypatch.setattr(sys, "argv", ["extract_neo4j_stats.py", "--json", *argv])

    assert main() == code
    out, err = capsys.readouterr()
    assert json.loads(out)["database"] == "kgcs-test"
    assert ("Grouping" in err) is ("Grouping" in labels)


@pytest.mark.parametrize("marker, name", [
    ("[r:HAS_NODE]", "HAS_NODE"),                                  # relationship type
    ("(n:VulnerabilityConfiguration)", "VulnerabilityConfiguration"),  # label, no minimum
])
@pytest.mark.parametrize("argv", [[], ["--check-minimums"]])
def test_a_count_that_errors_fails_the_script(monkeypatch, capsys, marker, name, argv):
    for var in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"):
        monkeypatch.setenv(var, "unused")
    monkeypatch.setattr(_StatsWriter, "labels", tuple(NODE_LABELS))
    monkeypatch.setattr(_StatsWriter, "errored", (marker,))
    monkeypatch.setattr(etl, "Neo4jWriter", _StatsWriter)
    monkeypatch.setattr(sys, "argv", ["extract_neo4j_stats.py", "--json", *argv])

    assert main() == 1
    err = capsys.readouterr().err
    assert f"Count failed: {name}" in err
    assert "Minimum check PASSED" not in err
