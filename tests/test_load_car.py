import logging
from pathlib import Path

import pytest
import yaml

from etl.load_attck import load_revocation_remap
from etl.load_car import CARLoader, car_edges

_EDGE = "[r:DETECTED_BY]"


def _rel(attack_id: str, level: str, analytic: str = "CAR-1") -> dict:
    return {"attackId": attack_id, "analyticId": analytic, "coverageLevel": level}


def _row(source, attack_id, rules, cited, level):
    return {"source": source, "attackId": attack_id, "ruleIds": rules,
            "citedIds": cited, "declaredBy": ["CAR"] * len(cited),
            "coverageLevel": level}


def _write_car(raw: Path, coverage) -> Path:
    d = raw / "car" / "analytics"
    d.mkdir(parents=True)
    (d / "CAR-1.yaml").write_text(
        yaml.safe_dump({"id": "CAR-1", "title": "A", "coverage": coverage}),
        encoding="utf-8",
    )
    return d


def test_car_edges_remap_and_count_the_drops(attck_raw: Path):
    rows, stats = car_edges(
        [
            _rel("T1562.001", "Low"),     # revoked -> T1685
            _rel("T1574.001", "High"),    # live SubTechnique: no roll-up
            _rel("T1300", "Low"),         # deprecated
            _rel("T9999", "Low"),         # in no bundle
        ],
        load_revocation_remap(attck_raw),
    )
    assert rows == [
        _row("CAR-1", "T1574.001", ["declared"], ["T1574.001"], "High"),
        _row("CAR-1", "T1685", ["revoked_remap"], ["T1562.001"], "Low"),
    ]
    assert stats == {"detected_by_remapped": 1, "detected_by_dropped": 2}


@pytest.mark.parametrize(
    ("rels", "level"),
    [
        # the declared citation wins over a later remapped one
        ([("T1685", "High"), ("T1562.001", "Low")], "High"),
        # the last declared citation wins
        ([("T1685", "High"), ("T1685", "Moderate"), ("T1562", "Low")], "Moderate"),
        # with no declared citation, the last remapped one
        ([("T1562.001", "Low"), ("T1562", "Medium")], "Medium"),
        ([("T1562", "Medium"), ("T1562.001", "Low")], "Low"),
    ],
)
def test_car_edges_coverage_level_of_a_shared_edge(attck_raw: Path, rels, level):
    (row,), _ = car_edges(
        [_rel(a, lv) for a, lv in rels], load_revocation_remap(attck_raw)
    )
    assert row["attackId"] == "T1685"
    assert row["coverageLevel"] == level
    assert row["citedIds"] == sorted({a for a, _ in rels})
    assert len(row["ruleIds"]) == len(row["declaredBy"]) == len(row["citedIds"])


def test_car_loader_writes_provenance_and_logs_created(
    attck_raw: Path, fake_writer, caplog
):
    _write_car(attck_raw, [
        {"technique": "T1685", "coverage": "High"},
        {"technique": "T1562.001", "coverage": "Low"},
        {"technique": "T1574", "coverage": "Moderate",
         "subtechniques": ["T1574.001", "T1300", "T9999"]},
    ])
    fake_writer.rels_created = 2
    caplog.set_level(logging.INFO)

    result = CARLoader(str(attck_raw), fake_writer, batch_size=1).run()
    assert result["success"], result["errors"]

    assert fake_writer.rows(_EDGE) == [
        _row("CAR-1", "T1574", ["declared"], ["T1574"], "Moderate"),
        _row("CAR-1", "T1574.001", ["declared"], ["T1574.001"], "Moderate"),
        _row("CAR-1", "T1685", ["revoked_remap", "declared"],
             ["T1562.001", "T1685"], "High"),
    ]
    (cypher,) = [c for c, _ in fake_writer.calls if _EDGE in c]
    assert all(
        f"r.{p}" in cypher
        for p in ("ruleIds", "citedIds", "declaredBy", "coverageLevel")
    )
    assert result["stats"]["detected_by_remapped"] == 1
    assert result["stats"]["detected_by_dropped"] == 2
    assert result["stats"]["files_loaded"] == 1
    assert "DETECTED_BY: 3 sent, 2 created" in caplog.text


@pytest.mark.parametrize("bundles", ["missing", "unreadable"])
def test_car_loader_without_bundles_writes_nothing(
    request, tmp_path: Path, fake_writer, bundles
):
    if bundles == "missing":
        raw = tmp_path / "raw"
    else:
        raw = request.getfixturevalue("attck_raw")
        (raw / "ATTCK-STIX" / "ics-attack.json").write_text("{", encoding="utf-8")
    _write_car(raw, [{"technique": "T1059", "coverage": "Low"}])

    result = CARLoader(str(raw), fake_writer).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


def test_car_loader_fails_on_an_unreadable_analytic(attck_raw: Path, fake_writer):
    d = _write_car(attck_raw, [{"technique": "T1059", "coverage": "Low"}])
    (d / "CAR-2.yaml").write_text("id: [", encoding="utf-8")

    result = CARLoader(str(attck_raw), fake_writer, batch_size=1).run()
    assert not result["success"] and result["errors"]
    assert fake_writer.calls == []


def test_car_loader_keeps_an_analytic_with_an_empty_coverage(
    attck_raw: Path, fake_writer
):
    _write_car(attck_raw, None)

    result = CARLoader(str(attck_raw), fake_writer).run()
    assert result["success"], result["errors"]
    assert [r["analyticId"] for r in fake_writer.rows("MERGE (da:DetectionAnalytic")] == ["CAR-1"]
    assert fake_writer.rows(_EDGE) == []
