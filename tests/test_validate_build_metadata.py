import pytest

from etl.build_metadata import LOAD_COUNTERS
from validation.validate_all_standards import (
    _check_build_metadata, _check_load_counters, build_parser,
)

_ALL = [f"{name}=1" for name in LOAD_COUNTERS]


class _CountWriter:
    def __init__(self, count):
        self.count = count

    def read_one(self, cypher, params=None):
        assert "BuildMetadata" in cypher
        return self.count


def test_zero_nodes_fails_without_flag_and_names_the_causes():
    passed, failures, warnings = _check_build_metadata(_CountWriter(0), partial_load=False)
    assert not passed and warnings == []
    assert "older than spec 1.1" in failures[0] and "partial load" in failures[0]


def test_zero_nodes_is_a_warning_with_partial_load():
    passed, failures, warnings = _check_build_metadata(_CountWriter(0), partial_load=True)
    assert passed and failures == []
    assert "--partial-load" in warnings[0]


@pytest.mark.parametrize("partial", [False, True])
def test_one_node_passes(partial):
    assert _check_build_metadata(_CountWriter(1), partial_load=partial) == (True, [], [])


@pytest.mark.parametrize("partial", [False, True])
def test_two_nodes_fail_even_with_partial_load(partial):
    passed, failures, warnings = _check_build_metadata(_CountWriter(2), partial_load=partial)
    assert not passed and warnings == []
    assert "2 BuildMetadata nodes" in failures[0]


def test_partial_load_flag_is_opt_in():
    parser = build_parser()
    assert parser.parse_args(["--post-load"]).partial_load is False
    assert parser.parse_args(["--post-load", "--partial-load"]).partial_load is True


class _CountersWriter:
    def __init__(self, counters):
        self.counters = counters

    def read_one(self, cypher, params=None):
        assert "loadCounters" in cypher
        return self.counters


@pytest.mark.parametrize("partial", [False, True])
def test_the_sixteen_counters_pass(partial):
    result = _check_load_counters(_CountersWriter(list(reversed(_ALL))), partial)
    assert result == (True, [], [])


@pytest.mark.parametrize("counters, named", [
    ([], LOAD_COUNTERS[0]),
    (_ALL[1:], LOAD_COUNTERS[0]),
    (_ALL + ["CAR.invented=1"], "CAR.invented"),
    (_ALL + [_ALL[-1]], LOAD_COUNTERS[-1]),        # one name twice
])
def test_anything_but_the_sixteen_names_fails(counters, named):
    passed, failures, warnings = _check_load_counters(_CountersWriter(counters), False)
    assert not passed and warnings == []
    assert "[load_counters_complete]" in failures[0] and named in failures[0]


def test_missing_counters_are_a_warning_with_partial_load():
    passed, failures, warnings = _check_load_counters(_CountersWriter(_ALL[1:]), True)
    assert passed and failures == []
    assert "[load_counters_complete]" in warnings[0] and LOAD_COUNTERS[0] in warnings[0]


@pytest.mark.parametrize("partial", [False, True])
def test_an_errored_counters_query_fails(partial):
    passed, failures, warnings = _check_load_counters(_CountersWriter(None), partial)
    assert not passed and "query errored" in failures[0] and warnings == []
