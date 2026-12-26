import json
import logging
from pathlib import Path

import pytest

from etl.load_attck import load_revocation_remap
from etl.load_engage import ENGAGELoader, engage_edges

_EDGE = "[r:DISRUPTS]"
# attack id -> activity ids: revoked -> T1685, live SubTechnique, deprecated,
# unknown; SAC activities give no edge and count as nothing
_MAPPING = {
    "T1562.001": ["EAC0001", "SAC0001"],
    "T1574.001": ["EAC0001"],
    "T1300": ["EAC0001", "SAC0001"],
    "T9999": ["EAC0001"],
    "T1100": ["SAC0001"],
}


def _row(source, attack_id, rules, cited):
    return {"source": source, "attackId": attack_id, "ruleIds": rules,
            "citedIds": cited, "declaredBy": ["ENGAGE"] * len(cited)}


_ROWS = [
    _row("EAC0001", "T1574.001", ["declared"], ["T1574.001"]),
    _row("EAC0001", "T1685", ["revoked_remap"], ["T1562.001"]),
]


def _write_engage(raw: Path, mapping) -> Path:
    d = raw / "ENGAGE"
    d.mkdir(parents=True)
    files = {
        "activities.json": [{"id": "EAC0001", "name": "a"}, {"id": "SAC0001", "name": "s"}],
        "approaches.json": [{"id": "EAP0001", "name": "p"}],
        "goals.json": [{"id": "EGO0001", "name": "g"}],
        "attack_mapping.json": [
            {"attack_id": attack_id, "eac_id": eac}
            for attack_id, eacs in mapping.items()
            for eac in eacs
        ],
    }
    for name, content in files.items():
        (d / name).write_text(json.dumps(content), encoding="utf-8")
    return d


def test_engage_edges_filter_eac_then_remap(attck_raw: Path):
    rows, stats = engage_edges(_MAPPING, {"EAC0001"}, load_revocation_remap(attck_raw))
    assert rows == _ROWS
    assert stats == {"disrupts_remapped": 1, "disrupts_dropped": 2}


def test_engage_loader_writes_provenance_and_logs_created(
    attck_raw: Path, fake_writer, caplog
):
    _write_engage(attck_raw, _MAPPING)
    fake_writer.rels_created = 1
    caplog.set_level(logging.INFO)

    result = ENGAGELoader(str(attck_raw), fake_writer).run()
    assert result["success"], result["errors"]

    assert fake_writer.rows(_EDGE) == _ROWS
    (cypher,) = [c for c, _ in fake_writer.calls if _EDGE in c]
    assert all(f"r.{p}" in cypher for p in ("ruleIds", "citedIds", "declaredBy"))
    assert result["stats"]["disrupts_remapped"] == 1
    assert result["stats"]["disrupts_dropped"] == 2
    assert "DISRUPTS: 2 sent, 1 created" in caplog.text


@pytest.mark.parametrize("bundles", ["missing", "unreadable"])
def test_engage_loader_without_bundles_writes_nothing(
    request, tmp_path: Path, fake_writer, bundles
):
    if bundles == "missing":
        raw = tmp_path / "raw"
    else:
        raw = request.getfixturevalue("attck_raw")
        (raw / "ATTCK-STIX" / "ics-attack.json").write_text("{", encoding="utf-8")
    _write_engage(raw, _MAPPING)

    result = ENGAGELoader(str(raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


@pytest.mark.parametrize(
    "name",
    ["activities.json", "approaches.json", "goals.json", "attack_mapping.json"],
)
def test_engage_loader_fails_on_an_unreadable_source(
    attck_raw: Path, fake_writer, name
):
    d = _write_engage(attck_raw, _MAPPING)
    (d / name).write_text("{", encoding="utf-8")

    result = ENGAGELoader(str(attck_raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []
