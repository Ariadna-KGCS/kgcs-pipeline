from etl.attck_revocations import RevocationRemap
from etl.bridge_provenance import DECLARERS, RULES, Citation, resolve_citations

REMAP = RevocationRemap(live={"T1000", "T1000.001"},
                        successors={"T2000": "T1000.001", "T3000": "T1000"},
                        deprecated={"T4000"}, revoked_without_successor=set())


def test_vocabularies_are_the_closed_ones_of_the_spec():
    assert RULES == (
        "declared", "subtechnique_rollup", "revoked_remap",
        "revoked_remap+subtechnique_rollup", "inherited_from_revoked",
        "inherited_from_revoked+subtechnique_rollup",
    )
    assert DECLARERS == ("CAPEC", "ATTCK", "D3FEND", "CAR", "SHIELD", "ENGAGE")


def test_every_rule_and_counter():
    C = Citation
    rows, counts = resolve_citations([
        C("CAPEC-1", "T1000", "CAPEC"), C("CAPEC-1", "T1000.001", "CAPEC"),
        C("CAPEC-2", "T3000", "CAPEC"), C("CAPEC-2", "T2000", "CAPEC"),
        C("CAPEC-3", "T3000", "ATTCK", True), C("CAPEC-3", "T2000", "ATTCK", True),
        C("CAPEC-4", "T4000", "CAPEC"), C("CAPEC-4", "T9999", "CAPEC"),
    ], REMAP, rollup_to={"T1000"})
    by = {r["source"]: (r["citedIds"], r["ruleIds"]) for r in rows}
    assert by["CAPEC-1"] == (["T1000", "T1000.001"], ["declared", "subtechnique_rollup"])
    assert by["CAPEC-2"] == (["T2000", "T3000"],
                             ["revoked_remap+subtechnique_rollup", "revoked_remap"])
    assert by["CAPEC-3"] == (["T2000", "T3000"],
                             ["inherited_from_revoked+subtechnique_rollup", "inherited_from_revoked"])
    assert counts == {"citations": 8, "remapped": 4, "dropped_deprecated": 1, "unresolved": 1}


def test_two_declarers_one_edge_and_duplicates_collapse():
    rows, _ = resolve_citations([Citation("CAPEC-1", "T1000", "CAPEC"),
        Citation("CAPEC-1", "T1000", "ATTCK"), Citation("CAPEC-1", "T1000", "CAPEC")],
        REMAP, rollup_to={"T1000"})
    assert len(rows) == 1 and rows[0]["declaredBy"] == ["ATTCK", "CAPEC"]


def test_without_rollup_the_subtechnique_keeps_its_own_edge():
    rows, counts = resolve_citations([
        Citation("X-2", "T2000", "CAR"), Citation("X-1", "T1000.001", "CAR"),
        Citation("X-1", "T1000", "CAR", inherited=True),   # live id: still declared
    ], REMAP)
    assert rows == [
        {"source": "X-1", "attackId": "T1000", "ruleIds": ["declared"],
         "citedIds": ["T1000"], "declaredBy": ["CAR"]},
        {"source": "X-1", "attackId": "T1000.001", "ruleIds": ["declared"],
         "citedIds": ["T1000.001"], "declaredBy": ["CAR"]},
        {"source": "X-2", "attackId": "T1000.001", "ruleIds": ["revoked_remap"],
         "citedIds": ["T2000"], "declaredBy": ["CAR"]},
    ]
    assert counts == {"citations": 3, "remapped": 1, "dropped_deprecated": 0, "unresolved": 0}


def test_missing_rollup_parent_is_unresolved_and_counts_are_per_distinct_citation():
    rows, counts = resolve_citations([
        Citation("CAPEC-1", "T2000", "CAPEC"),    # successor's parent is not live
        Citation("CAPEC-1", "T2000", "CAPEC"),    # same citation again
        Citation("CAPEC-1", "T2000", "ATTCK", True),
    ], REMAP, rollup_to=set())
    assert rows == []
    assert counts == {"citations": 2, "remapped": 0, "dropped_deprecated": 0, "unresolved": 2}
