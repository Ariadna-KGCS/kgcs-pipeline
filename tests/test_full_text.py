"""Descriptions reach the graph whole: no loader truncates them."""

import json
from pathlib import Path

import pytest
import yaml

from conftest import stix_technique, write_bundle
from etl.load_attck import ATTCKLoader
from etl.load_car import _load_analytic
from etl.load_engage import _load_concepts
from etl.load_shield import _load_techniques

_LONG = "x" * 3000


@pytest.mark.parametrize(
    ("attack_id", "sub", "marker"),
    [
        ("T1059", False, "MERGE (t:Technique"),
        ("T1059.001", True, "MERGE (st:SubTechnique"),
    ],
)
def test_attck_keeps_the_full_description(
    tmp_path: Path, fake_writer, attack_id, sub, marker
):
    obj = stix_technique("attack-pattern--long", attack_id, sub=sub)
    obj["description"] = _LONG
    write_bundle(tmp_path / "ATTCK-STIX", "enterprise-attack.json", [obj])
    for domain in ("ics", "mobile"):
        write_bundle(tmp_path / "ATTCK-STIX", f"{domain}-attack.json", [])

    ATTCKLoader(str(tmp_path), fake_writer).run()

    (row,) = fake_writer.rows(marker)
    assert len(row["description"]) == 3000


def test_car_keeps_the_full_description(tmp_path: Path):
    path = tmp_path / "CAR-2000-01-001.yaml"
    path.write_text(
        yaml.safe_dump({"id": "CAR-2000-01-001", "description": _LONG}),
        encoding="utf-8",
    )

    analytic, _ = _load_analytic(path)

    assert len(analytic["description"]) == 3000


def test_shield_keeps_the_full_description(tmp_path: Path):
    path = tmp_path / "techniques.json"
    path.write_text(
        json.dumps([{"id": "DTE0001", "description": _LONG}]), encoding="utf-8"
    )

    record = _load_techniques(path)["DTE0001"]

    assert len(record["description"]) == 3000


def test_engage_keeps_the_full_description(tmp_path: Path):
    path = tmp_path / "activities.json"
    path.write_text(
        json.dumps([{"id": "EAC0001", "description": _LONG}]), encoding="utf-8"
    )

    (record,) = _load_concepts(path, "activityId")

    assert len(record["description"]) == 3000
