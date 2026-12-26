"""A reload replaces the provenance lists of a bridge edge, it does not append."""

from etl.load_attck import _CYPHER_IMPLEMENTS


def _row(*entries) -> dict:
    rules, cited, declarers = zip(*entries)
    return {
        "source": "CAPEC-1", "attackId": "T1000",
        "ruleIds": list(rules), "citedIds": list(cited), "declaredBy": list(declarers),
    }


def test_reload_replaces_the_implements_lists(scratch_writer):
    nodes = scratch_writer.execute_one(
        "CREATE (:AttackPattern {capecId: $capecId}), (:Technique {attackId: $attackId})",
        {"capecId": "CAPEC-1", "attackId": "T1000"},
    )
    assert nodes["success"], nodes["errors"]
    declared = ("declared", "T1000", "CAPEC")
    rolled_up = ("subtechnique_rollup", "T1000.001", "ATTCK")

    for row in (_row(rolled_up, declared), _row(declared)):
        result = scratch_writer.execute_batch(_CYPHER_IMPLEMENTS, [row])
        assert result["errors"] == []

    stored = scratch_writer.read_rows(
        "MATCH (:AttackPattern)-[r:IMPLEMENTS]->(:Technique) "
        "RETURN r.ruleIds AS ruleIds, r.citedIds AS citedIds, r.declaredBy AS declaredBy"
    )
    assert stored == [
        {"ruleIds": ["declared"], "citedIds": ["T1000"], "declaredBy": ["CAPEC"]}
    ]
