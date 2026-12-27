"""The offline expected values equal what the real loaders write on Neo4j.

Loads the small raw tree of tests/conftest.py with the pipeline steps and reads
it back with the queries of --compare-neo4j.
"""

import os
from pathlib import Path

from conftest import V13_EXPECTED

from validation import expected_v13_deltas as ev
from validation.extract_neo4j_stats import collect_stats

from test_load_counters import run_all_etl

_STEPS = ("cve", "cvss", "kev", "epss", "ssvc", "cwe", "capec", "attck",
          "d3fend", "car", "shield", "engage", "build_metadata")


def test_the_loaded_graph_equals_the_offline_values(scratch_writer, v13_raw: Path):
    selected = [(name, fn) for name, fn in run_all_etl.STEPS if name in _STEPS]
    # two rows per transaction: the newest-record rule across batches too
    assert run_all_etl.run_steps(scratch_writer, selected, v13_raw, batch_size=2)

    got = ev.observed(scratch_writer)

    assert ev.differences(V13_EXPECTED, got) == []
    assert ev.differences(ev.compute(v13_raw), got) == []


def test_edges_without_lists_and_a_second_build_node_are_seen(scratch_writer):
    created = scratch_writer.execute_one(
        "CREATE (:AttackPattern)-[:IMPLEMENTS]->(:Technique) "
        "CREATE (:BuildMetadata {loadCounters: ['CAR.detected_by_dropped=1']}) "
        "CREATE (:BuildMetadata {loadCounters: ['CAR.detected_by_dropped=1']}) "
        "CREATE (:Vulnerability {cveId: 'CVE-2025-0001'})")
    assert created["success"], created["errors"]

    got = ev.observed(scratch_writer)

    assert got["bridges"]["IMPLEMENTS"] == {"edges": 1, "rules": {}, "declaredBy": {}}
    assert got["vulnStatus"] == {"(none)": 1}
    assert got["description"] == {"nodes": 0, "chars": 0}
    assert got["counters"] == {"BuildMetadata nodes": 2}


def test_the_stats_name_the_database_they_read(scratch_writer):
    # compare_builds refuses two stats files of one database
    assert collect_stats(scratch_writer)["database"] == os.environ["KGCS_TEST_DATABASE"]
