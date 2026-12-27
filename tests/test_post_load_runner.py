"""The post-load runner: a check whose query errors fails the run.

Neo4jWriter.read_one returns None when the query errors. Every check is a
count, so it has a value whenever the query runs.
"""

import sys

import pytest

import etl
from etl.build_metadata import LOAD_COUNTERS
from etl.init_constraints import UNIQUE_CONSTRAINTS
from validation.validate_all_standards import (
    _BUILD_METADATA_COUNT, _LOAD_COUNTERS_QUERY, _POST_LOAD_CHECKS,
    _run_post_load_checks, main,
)

CHECK_QUERIES = {name: cypher for name, cypher, *_ in _POST_LOAD_CHECKS}


class _Writer:
    """A clean graph, except that the queries in `errored` return None."""

    errored: tuple = ()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def read_one(self, cypher, params=None):
        if any(marker in cypher for marker in self.errored):
            return None
        if "SHOW CONSTRAINTS" in cypher:
            return [list(pair) for pair in UNIQUE_CONSTRAINTS]
        if cypher == _LOAD_COUNTERS_QUERY:
            return [f"{name}=0" for name in LOAD_COUNTERS]
        return 1 if cypher == _BUILD_METADATA_COUNT else 0


@pytest.fixture
def writer(monkeypatch):
    monkeypatch.setattr(etl, "Neo4jWriter", _Writer)

    def errored(*queries):
        monkeypatch.setattr(_Writer, "errored", queries)

    return errored


def test_a_clean_graph_passes(writer):
    assert _run_post_load_checks() == (True, [])


@pytest.mark.parametrize("name", CHECK_QUERIES)
def test_a_check_whose_query_errors_fails_the_run(writer, name):
    writer(CHECK_QUERIES[name])

    passed, failures = _run_post_load_checks()

    assert not passed
    # two checks may share no query text, so exactly this one is reported
    (failure,) = failures
    assert f"[{name}]" in failure and "query errored" in failure
    assert "violation" not in failure


@pytest.mark.parametrize("marker, name", [
    ("SHOW CONSTRAINTS", "constraints_present"),
    (_BUILD_METADATA_COUNT, "build_metadata_singleton"),
    (_LOAD_COUNTERS_QUERY, "load_counters_complete"),
])
@pytest.mark.parametrize("partial", [False, True])
def test_the_other_checks_fail_on_an_errored_query_too(writer, marker, name, partial):
    writer(marker)

    passed, failures = _run_post_load_checks(partial_load=partial)

    assert not passed
    (failure,) = failures
    assert f"[{name}]" in failure and "query errored" in failure


@pytest.mark.parametrize("errored, code", [
    ((), 0),
    ((CHECK_QUERIES["weakness_vocabulary"],), 1),
])
def test_the_command_exit_code(writer, monkeypatch, errored, code):
    writer(*errored)
    monkeypatch.setattr(sys, "argv", ["validate_all_standards.py", "--post-load", "--skip-shacl"])

    assert main() == code
