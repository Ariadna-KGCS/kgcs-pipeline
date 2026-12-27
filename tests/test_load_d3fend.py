import json
import logging
from pathlib import Path

import pytest

from etl.load_attck import load_revocation_remap
from etl.load_d3fend import D3FENDLoader, d3fend_edges

_D3F = "https://d3fend.mitre.org/ontologies/d3fend.owl#"
_EDGE = "[r:MITIGATED_BY]"


def _binding(fragment: str, label: str, attack_id: str) -> dict:
    return {
        "def_tech": {"type": "uri", "value": _D3F + fragment},
        "def_tech_label": {"type": "literal", "value": label},
        "off_tech_id": {"type": "literal", "value": attack_id},
    }


def _write_d3fend(raw: Path, bindings) -> None:
    d = raw / "D3FEND"
    d.mkdir(parents=True)
    (d / "d3fend-full-mappings.json").write_text(
        json.dumps({"head": {}, "results": {"bindings": list(bindings)}}), encoding="utf-8"
    )
    (d / "d3fend.json").write_text(
        json.dumps({"@graph": [
            {"@id": "d3f:ProcessAnalysis", "d3f:d3fend-id": "D3-PA"},
            {"@id": "d3f:FileAnalysis", "d3f:d3fend-id": "D3-FA"},
        ]}),
        encoding="utf-8",
    )


def _row(source, attack_id, rules, cited):
    return {"source": source, "attackId": attack_id, "ruleIds": rules,
            "citedIds": cited, "declaredBy": ["D3FEND"] * len(cited)}


def test_d3fend_edges_remap_and_count_the_drops(attck_raw: Path):
    rows, stats = d3fend_edges(
        [{"attackId": a, "d3fendId": "D3-PA"} for a in (
            "T1562.001",   # revoked -> T1685
            "T1574.001",   # live SubTechnique: no roll-up
            "T1300",       # deprecated
            "T9999",       # in no bundle
            "T9999",       # duplicate input row counted once
        )],
        load_revocation_remap(attck_raw),
    )
    assert rows == [
        _row("D3-PA", "T1574.001", ["declared"], ["T1574.001"]),
        _row("D3-PA", "T1685", ["revoked_remap"], ["T1562.001"]),
    ]
    assert stats == {
        "mitigated_by_remapped": 1,
        "mitigated_by_dropped_deprecated": 1,
        "mitigated_by_unresolved": 1,
    }


def test_d3fend_edges_keeps_both_citations_of_one_edge(attck_raw: Path):
    rows, _ = d3fend_edges(
        [{"attackId": a, "d3fendId": "D3-PA"} for a in ("T1685", "T1562.001")],
        load_revocation_remap(attck_raw),
    )
    assert rows == [
        _row("D3-PA", "T1685", ["revoked_remap", "declared"], ["T1562.001", "T1685"])
    ]


def test_d3fend_loader_writes_provenance_and_logs_created(
    attck_raw: Path, fake_writer, caplog
):
    _write_d3fend(attck_raw, [
        _binding("ProcessAnalysis", "Process Analysis", "T1562.001"),
        _binding("FileAnalysis", "File Analysis", "T1574.001"),
        _binding("FileAnalysis", "File Analysis", "T1300"),
        _binding("FileAnalysis", "File Analysis", "T9999"),
    ])
    fake_writer.rels_created = 1
    caplog.set_level(logging.INFO)

    result = D3FENDLoader(str(attck_raw), fake_writer, batch_size=100).run()
    assert result["success"], result["errors"]

    assert fake_writer.rows(_EDGE) == [
        _row("D3-FA", "T1574.001", ["declared"], ["T1574.001"]),
        _row("D3-PA", "T1685", ["revoked_remap"], ["T1562.001"]),
    ]
    (cypher,) = [c for c, _ in fake_writer.calls if _EDGE in c]
    assert all(f"r.{p}" in cypher for p in ("ruleIds", "citedIds", "declaredBy"))
    stats = result["stats"]
    assert stats["mitigated_by"] == 2
    assert stats["mitigated_by_remapped"] == 1
    assert stats["mitigated_by_dropped_deprecated"] == 1
    assert stats["mitigated_by_unresolved"] == 1
    assert "MITIGATED_BY: 2 sent, 1 created" in caplog.text


@pytest.mark.parametrize("bundles", ["missing", "unreadable"])
def test_d3fend_loader_without_bundles_writes_nothing(
    request, tmp_path: Path, fake_writer, bundles
):
    if bundles == "missing":
        raw = tmp_path / "raw"
    else:
        raw = request.getfixturevalue("attck_raw")
        (raw / "ATTCK-STIX" / "ics-attack.json").write_text("{", encoding="utf-8")
    _write_d3fend(raw, [_binding("FileAnalysis", "File Analysis", "T1059")])

    result = D3FENDLoader(str(raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


@pytest.mark.parametrize("name", ["d3fend-full-mappings.json", "d3fend.json"])
def test_d3fend_loader_fails_on_an_unreadable_source(
    attck_raw: Path, fake_writer, name
):
    _write_d3fend(attck_raw, [_binding("FileAnalysis", "File Analysis", "T1059")])
    (attck_raw / "D3FEND" / name).write_text("{", encoding="utf-8")

    result = D3FENDLoader(str(attck_raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


def test_d3fend_loader_without_the_ontology_writes_nothing(attck_raw: Path, fake_writer):
    """Without d3fend.json every node would be keyed by its URI fragment."""
    _write_d3fend(attck_raw, [_binding("FileAnalysis", "File Analysis", "T1059")])
    (attck_raw / "D3FEND" / "d3fend.json").unlink()

    result = D3FENDLoader(str(attck_raw), fake_writer).run()

    assert not result["success"]
    assert any("d3fend.json" in e for e in result["errors"])
    assert "counters" not in result
    assert fake_writer.calls == []
