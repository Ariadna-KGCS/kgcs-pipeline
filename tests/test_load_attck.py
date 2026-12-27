from pathlib import Path

import pytest

from etl.attck_revocations import build_revocation_remap
from etl.bridge_provenance import Citation, resolve_citations
from etl.load_attck import (
    ATTCKLoader,
    _bundle_citations,
    _capec_citations,
    _capec_taxonomy_pairs,
    _load_stix_bundle,
    _normalize_attack_id,
    _normalize_attack_id_to_technique,
    _ordered_stix_files,
    _part_of_pairs,
    load_revocation_remap,
)

_CAPEC_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3">
  <Attack_Patterns>
{patterns}
  </Attack_Patterns>
</Attack_Pattern_Catalog>
"""


def _capec_pattern(capec_num: int, *entry_ids: str) -> str:
    maps = "".join(
        f'<Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>{e}</Entry_ID></Taxonomy_Mapping>'
        for e in entry_ids
    )
    return (
        f'    <Attack_Pattern ID="{capec_num}" Name="P{capec_num}" Status="Stable">'
        f"<Taxonomy_Mappings>{maps}</Taxonomy_Mappings></Attack_Pattern>"
    )


def test_normalize_attack_id_to_technique_strips_subtechnique_suffix():
    assert _normalize_attack_id_to_technique("1574.010") == "T1574"
    assert _normalize_attack_id_to_technique("T1059.001") == "T1059"
    assert _normalize_attack_id_to_technique("1110") == "T1110"
    assert _normalize_attack_id_to_technique("") is None


def test_normalize_attack_id_keeps_subtechnique():
    assert _normalize_attack_id("1574.010") == "T1574.010"
    assert _normalize_attack_id(" T1190 ") == "T1190"
    assert _normalize_attack_id("") is None


def test_capec_taxonomy_pairs_extracts_cited_ids_without_rollup(tmp_path: Path):
    xml_path = tmp_path / "capec.xml"
    xml_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3">
  <Attack_Patterns>
    <Attack_Pattern ID="1" Name="One" Status="Stable">
      <Taxonomy_Mappings>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK">
          <Entry_ID>1574.010</Entry_ID>
        </Taxonomy_Mapping>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK">
          <Entry_ID>1110</Entry_ID>
        </Taxonomy_Mapping>
        <Taxonomy_Mapping Taxonomy_Name="WASC">
          <Entry_ID>3</Entry_ID>
        </Taxonomy_Mapping>
      </Taxonomy_Mappings>
    </Attack_Pattern>
    <Attack_Pattern ID="2" Name="Two" Status="Stable">
      <Taxonomy_Mappings>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK">
          <Entry_ID>T1190</Entry_ID>
        </Taxonomy_Mapping>
      </Taxonomy_Mappings>
    </Attack_Pattern>
  </Attack_Patterns>
</Attack_Pattern_Catalog>
""",
        encoding="utf-8",
    )

    # Roll-up happens after the revoked-by remap, in resolve_citations.
    assert _capec_taxonomy_pairs(xml_path) == {
        ("CAPEC-1", "T1574.010"),
        ("CAPEC-1", "T1110"),
        ("CAPEC-2", "T1190"),
    }
    assert _capec_citations(xml_path) == [
        Citation("CAPEC-1", "T1110", "CAPEC"),
        Citation("CAPEC-1", "T1574.010", "CAPEC"),
        Citation("CAPEC-2", "T1190", "CAPEC"),
    ]


def test_bundle_citations_mark_revoked_and_deprecated_objects_as_inherited(tmp_path: Path):
    from conftest import stix_technique, write_bundle

    path = write_bundle(tmp_path, "enterprise-attack.json", [
        stix_technique("attack-pattern--p", "T1000", capec=["CAPEC-1"]),
        stix_technique("attack-pattern--s", "T1000.001", sub=True, capec=["CAPEC-2"]),
        stix_technique("attack-pattern--r", "T2000", revoked=True, capec=["CAPEC-3"]),
        stix_technique("attack-pattern--d", "T4000", deprecated=True, capec=["CAPEC-4"]),
    ])

    assert sorted(_bundle_citations(_load_stix_bundle(path)), key=lambda c: c.source) == [
        Citation("CAPEC-1", "T1000", "ATTCK"),
        Citation("CAPEC-2", "T1000.001", "ATTCK"),
        Citation("CAPEC-3", "T2000", "ATTCK", inherited=True),
        Citation("CAPEC-4", "T4000", "ATTCK", inherited=True),
    ]


# ---------------------------------------------------------------------------
# PART_OF: same-bundle tactic resolution
# ---------------------------------------------------------------------------

def _all_part_of(raw: Path):
    pairs, unresolved = set(), 0
    for path in _ordered_stix_files(raw / "ATTCK-STIX"):
        p, u = _part_of_pairs(_load_stix_bundle(path))
        pairs |= p
        unresolved += u
    return pairs, unresolved


def test_part_of_t1059_links_only_to_enterprise_execution(attck_raw: Path):
    pairs, unresolved = _all_part_of(attck_raw)

    # `execution` exists in all three matrices (TA0002, TA0041, TA0104);
    # the v1.0 phaseName match linked T1059 to all three.
    assert {ta for t, ta in pairs if t == "T1059"} == {"TA0002"}
    assert {ta for t, ta in pairs if t == "T1623"} == {"TA0041"}
    assert {ta for t, ta in pairs if t == "T0807"} == {"TA0104"}
    assert {ta for t, ta in pairs if t == "T1574"} == {"TA0003", "TA0005"}
    assert unresolved == 0


def test_part_of_counts_phase_with_foreign_kill_chain_as_unresolved(tmp_path: Path):
    from conftest import stix_tactic, stix_technique, write_bundle

    d = tmp_path / "ATTCK-STIX"
    path = write_bundle(d, "enterprise-attack.json", [
        stix_tactic("x-mitre-tactic--e", "TA0002", "execution"),
        # a mobile kill chain entry inside the enterprise bundle
        stix_technique("attack-pattern--x", "T9999", ["execution"], kill_chain="mitre-mobile-attack"),
    ])
    pairs, unresolved = _part_of_pairs(_load_stix_bundle(path))
    assert pairs == set()
    assert unresolved == 1


# ---------------------------------------------------------------------------
# revoked-by remap
# ---------------------------------------------------------------------------

def _remap(raw: Path):
    return build_revocation_remap(_ordered_stix_files(raw / "ATTCK-STIX"))


def test_remap_follows_revoked_by(attck_raw: Path):
    remap = _remap(attck_raw)
    assert remap.resolve("T1562.001") == ("remapped", "T1685")
    assert remap.resolve("T1574.002") == ("remapped", "T1574.001")
    assert remap.resolve("T1100") == ("remapped", "T1059")      # two-step chain
    assert remap.resolve("T1059") == ("live", "T1059")
    assert remap.resolve("T1300") == ("deprecated", None)
    assert remap.resolve("T1301") == ("deprecated", None)       # chain ends deprecated
    assert remap.resolve("T1400") == ("unresolved", None)       # no successor
    assert remap.resolve("T9999") == ("unresolved", None)       # in no bundle
    assert "T1400" in remap.revoked_without_successor


def test_citations_are_remapped_before_the_rollup(attck_raw: Path):
    remap = _remap(attck_raw)
    live_techniques = {"T1059", "T1685", "T1574", "T1623", "T0807"}
    citations = [Citation(source, cited, "CAPEC") for source, cited in (
        ("CAPEC-13", "T1562.001"),   # -> T1685, not the revoked T1562
        ("CAPEC-1", "T1574.002"),    # -> T1574.001 -> roll-up T1574
        ("CAPEC-2", "T1574.001"),    # live sub-technique -> T1574
        ("CAPEC-3", "T1300"),        # deprecated: dropped
        ("CAPEC-4", "T9999"),        # unknown: unresolved
        ("CAPEC-5", "T1059"),
    )]
    rows, counts = resolve_citations(citations, remap, rollup_to=live_techniques)

    assert {(r["source"], r["attackId"]) for r in rows} == {
        ("CAPEC-13", "T1685"),
        ("CAPEC-1", "T1574"),
        ("CAPEC-2", "T1574"),
        ("CAPEC-5", "T1059"),
    }
    assert counts == {"citations": 6, "remapped": 2, "dropped_deprecated": 1, "unresolved": 1}


def test_load_revocation_remap_reads_every_bundle(attck_raw: Path):
    remap = load_revocation_remap(attck_raw)
    assert remap.resolve("T1100") == ("remapped", "T1059")
    assert remap.resolve("T1623") == ("live", "T1623")      # from the mobile bundle


def test_load_revocation_remap_is_none_without_bundles(tmp_path: Path):
    assert load_revocation_remap(tmp_path) is None
    (tmp_path / "ATTCK-STIX").mkdir()
    assert load_revocation_remap(tmp_path) is None


def test_load_revocation_remap_raises_on_an_unreadable_bundle(attck_raw: Path):
    (attck_raw / "ATTCK-STIX" / "ics-attack.json").write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        load_revocation_remap(attck_raw)


@pytest.mark.parametrize("domain", ["enterprise", "ics", "mobile"])
def test_load_revocation_remap_needs_the_three_domain_bundles(attck_raw: Path, domain):
    """A missing domain's ids would be dropped as unresolved."""
    (attck_raw / "ATTCK-STIX" / f"{domain}-attack.json").unlink()
    with pytest.raises(FileNotFoundError, match=f"{domain}-attack.json"):
        load_revocation_remap(attck_raw)


def test_attck_loader_writes_part_of_by_tactic_id_and_remapped_implements(
    attck_raw: Path, fake_writer
):
    (attck_raw / "CAPEC").mkdir()
    (attck_raw / "CAPEC" / "capec_latest.xml").write_text(
        _CAPEC_XML.format(patterns="\n".join([
            _capec_pattern(571, "1562.001"),
            _capec_pattern(574, "1574.002"),
            _capec_pattern(600, "1300"),
        ])),
        encoding="utf-8",
    )

    result = ATTCKLoader(str(attck_raw), fake_writer, batch_size=100).run()
    assert result["success"], result["errors"]

    part_of = fake_writer.rows("[:PART_OF]")
    assert {"techniqueId": "T1059", "tacticId": "TA0002"} in part_of
    assert not [r for r in part_of if r["techniqueId"] == "T1059" and r["tacticId"] != "TA0002"]
    assert all(set(r) == {"techniqueId", "tacticId"} for r in part_of)
    assert "Tactic {attackId: row.tacticId}" in next(
        c for c, _ in fake_writer.calls if "[:PART_OF]" in c
    )

    implements = {
        (r["source"], r["attackId"]): (r["ruleIds"], r["citedIds"], r["declaredBy"])
        for r in fake_writer.rows(":IMPLEMENTS]")
    }
    assert implements == {
        # CAPEC XML, remapped
        ("CAPEC-571", "T1685"): (["revoked_remap"], ["T1562.001"], ["CAPEC"]),
        # CAPEC XML, remapped then rolled up
        ("CAPEC-574", "T1574"): (
            ["revoked_remap+subtechnique_rollup"], ["T1574.002"], ["CAPEC"]),
        # STIX capec ref on the revoked T1562
        ("CAPEC-13", "T1685"): (["inherited_from_revoked"], ["T1562"], ["ATTCK"]),
    }
    cypher = next(c for c, _ in fake_writer.calls if ":IMPLEMENTS]" in c)
    for field in ("ruleIds", "citedIds", "declaredBy"):
        assert f"r.{field}" in cypher and f"row.{field}" in cypher
    stats = result["stats"]
    assert stats["implements"] == 3
    assert stats["implements_remapped"] == 3
    assert stats["implements_dropped_deprecated"] == 2   # CAPEC-600 XML + CAPEC-99 STIX
    assert stats["implements_unresolved"] == 0


def test_capec_ref_on_live_subtechnique_implements_the_parent(tmp_path: Path, fake_writer):
    from conftest import stix_tactic, stix_technique, write_bundle

    raw = tmp_path / "raw"
    write_bundle(raw / "ATTCK-STIX", "enterprise-attack.json", [
        stix_tactic("x-mitre-tactic--e", "TA0002", "execution"),
        stix_technique("attack-pattern--p", "T1000", ["execution"]),
        stix_technique("attack-pattern--s", "T1000.001", ["execution"], sub=True,
                       capec=["CAPEC-1"]),
    ])
    for domain in ("ics", "mobile"):
        write_bundle(raw / "ATTCK-STIX", f"{domain}-attack.json", [])

    result = ATTCKLoader(str(raw), fake_writer, batch_size=100).run()

    assert result["success"], result["errors"]
    assert fake_writer.rows(":IMPLEMENTS]") == [{
        "source": "CAPEC-1", "attackId": "T1000",
        "ruleIds": ["subtechnique_rollup"],
        "citedIds": ["T1000.001"],
        "declaredBy": ["ATTCK"],
    }]


# ---------------------------------------------------------------------------
# Unreadable input: the provenance lists are replaced on every load, so a
# partial read must fail the step instead of writing what could be read
# ---------------------------------------------------------------------------

def _write_capec(raw: Path, text: str) -> None:
    (raw / "CAPEC").mkdir()
    (raw / "CAPEC" / "capec_latest.xml").write_text(text, encoding="utf-8")


def test_attck_loader_fails_on_an_unreadable_bundle(attck_raw: Path, fake_writer):
    _write_capec(attck_raw, _CAPEC_XML.format(patterns=_capec_pattern(571, "1562.001")))
    (attck_raw / "ATTCK-STIX" / "ics-attack.json").write_text("{", encoding="utf-8")

    result = ATTCKLoader(str(attck_raw), fake_writer, batch_size=100).run()

    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


def test_attck_loader_fails_on_an_unparsable_capec_xml(attck_raw: Path, fake_writer):
    # cut off after a complete pattern, which a partial read would still load
    complete = _CAPEC_XML.format(patterns=_capec_pattern(571, "1562.001"))
    _write_capec(attck_raw, complete.split("  </Attack_Patterns>")[0])

    result = ATTCKLoader(str(attck_raw), fake_writer, batch_size=100).run()

    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []
