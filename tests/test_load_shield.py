import json
import logging
from pathlib import Path

import pytest

from etl.load_attck import load_revocation_remap
from etl.load_shield import SHIELDLoader, shield_edges

_EDGE = "[r:COUNTERED_BY]"
# attack id -> DTE ids: revoked -> T1685, live SubTechnique, deprecated, unknown
_MAPPING = {
    "T1562.001": ["DTE0001"],
    "T1574.001": ["DTE0001"],
    "T1300": ["DTE0001"],
    "T9999": ["DTE0001"],
}


def _row(source, attack_id, rules, cited):
    return {"source": source, "attackId": attack_id, "ruleIds": rules,
            "citedIds": cited, "declaredBy": ["SHIELD"] * len(cited)}


_ROWS = [
    _row("DTE0001", "T1574.001", ["declared"], ["T1574.001"]),
    _row("DTE0001", "T1685", ["revoked_remap"], ["T1562.001"]),
]


def _write_shield(raw: Path, mapping) -> Path:
    d = raw / "SHIELD"
    d.mkdir(parents=True)
    (d / "techniques.json").write_text(
        json.dumps([{"id": "DTE0001", "name": "Admin Access", "description": "d"}]),
        encoding="utf-8",
    )
    (d / "attack_mapping.json").write_text(
        json.dumps([
            {"attack_id": attack_id, "technique": {"id": dte}}
            for attack_id, dtes in mapping.items()
            for dte in dtes
        ]),
        encoding="utf-8",
    )
    return d


def test_shield_edges_remap_and_count_the_drops(attck_raw: Path):
    rows, stats = shield_edges(_MAPPING, load_revocation_remap(attck_raw))
    assert rows == _ROWS
    assert stats == {"countered_by_remapped": 1, "countered_by_dropped": 2}


def test_shield_loader_writes_provenance_and_logs_created(
    attck_raw: Path, fake_writer, caplog
):
    _write_shield(attck_raw, _MAPPING)
    fake_writer.rels_created = 1
    caplog.set_level(logging.INFO)

    result = SHIELDLoader(str(attck_raw), fake_writer).run()
    assert result["success"], result["errors"]

    assert fake_writer.rows(_EDGE) == _ROWS
    (cypher,) = [c for c, _ in fake_writer.calls if _EDGE in c]
    assert all(f"r.{p}" in cypher for p in ("ruleIds", "citedIds", "declaredBy"))
    assert result["stats"]["countered_by_remapped"] == 1
    assert result["stats"]["countered_by_dropped"] == 2
    assert "COUNTERED_BY: 2 sent, 1 created" in caplog.text


@pytest.mark.parametrize("bundles", ["missing", "unreadable"])
def test_shield_loader_without_bundles_writes_nothing(
    request, tmp_path: Path, fake_writer, bundles
):
    if bundles == "missing":
        raw = tmp_path / "raw"
    else:
        raw = request.getfixturevalue("attck_raw")
        (raw / "ATTCK-STIX" / "ics-attack.json").write_text("{", encoding="utf-8")
    _write_shield(raw, _MAPPING)

    result = SHIELDLoader(str(raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


@pytest.mark.parametrize("name", ["techniques.json", "attack_mapping.json"])
def test_shield_loader_fails_on_an_unreadable_source(
    attck_raw: Path, fake_writer, name
):
    d = _write_shield(attck_raw, _MAPPING)
    (d / name).write_text("{", encoding="utf-8")

    result = SHIELDLoader(str(attck_raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


# The spec table counts mapping records that give no edge, not distinct pairs
# (mapping-coverage-matrix-v1.3.md, "Load counters").
_REPEATED = {
    "T1300": ["DTE0001", "DTE0001"],       # deprecated, the same record twice
    "T9999": ["DTE0001"],                  # in no bundle
    "T1574.001": ["DTE0001", "DTE0001"],   # live: two records, one edge
}


def test_shield_edges_count_every_dropped_record(attck_raw: Path):
    rows, stats = shield_edges(_REPEATED, load_revocation_remap(attck_raw))
    assert rows == _ROWS[:1]
    assert stats == {"countered_by_remapped": 0, "countered_by_dropped": 3}


def test_shield_loader_counts_a_repeated_dropped_record(attck_raw: Path, fake_writer):
    _write_shield(attck_raw, _REPEATED)

    result = SHIELDLoader(str(attck_raw), fake_writer).run()

    assert result["success"], result["errors"]
    assert result["counters"] == {"SHIELD.countered_by_dropped": 3}
    assert fake_writer.rows(_EDGE) == _ROWS[:1]
