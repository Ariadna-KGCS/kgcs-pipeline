"""Fixtures for tests that run the loaders' Cypher against a real Neo4j.

They need an existing, empty database named in KGCS_TEST_DATABASE (plus the
usual NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD) and are skipped without it.
"""

import os

import pytest


@pytest.fixture
def scratch_writer(monkeypatch):
    """Neo4jWriter on $KGCS_TEST_DATABASE, which this fixture empties afterwards.

    Refuses a database that already holds nodes, so a real build is never wiped.
    """
    database = os.environ.get("KGCS_TEST_DATABASE")
    if not database:
        pytest.skip("KGCS_TEST_DATABASE is not set")

    from etl.neo4j_writer import Neo4jWriter

    # The writer reads NEO4J_DATABASE, which may name another database.
    monkeypatch.setenv("NEO4J_DATABASE", database)
    with Neo4jWriter() as writer:
        # read_rows raises on failure; read_one would return None instead.
        nodes = writer.read_rows("MATCH (n) RETURN count(n) AS nodes")[0]["nodes"]
        if nodes:
            pytest.fail(
                f"database '{database}' already holds {nodes} nodes; "
                "nothing was deleted",
                pytrace=False,
            )
        yield writer
        cleanup = writer.execute_one("MATCH (n) DETACH DELETE n")
        assert cleanup["success"], cleanup["errors"]
