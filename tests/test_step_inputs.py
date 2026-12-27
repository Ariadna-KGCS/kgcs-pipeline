"""A step whose inputs are incomplete or cannot be read fails; a step that reads
no input reports no load counters."""

import json
from pathlib import Path

import pytest
import yaml

from etl.load_atlas import ATLASLoader
from etl.load_attck import ATTCKLoader
from etl.load_capec import CAPECLoader
from etl.load_car import CARLoader
from etl.load_cpe import CPELoader
from etl.load_cve import CVELoader
from etl.load_cvss import CVSSLoader
from etl.load_cwe import CWELoader
from etl.load_d3fend import D3FENDLoader
from etl.load_engage import ENGAGELoader
from etl.load_shield import SHIELDLoader

_CWE_XML = (
    '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Version="4.20"><Weaknesses>'
    '<Weakness ID="79" Name="XSS"/><Weakness ID="89" Name="SQLi"/>'
    "</Weaknesses></Weakness_Catalog>"
)
_CAPEC_XML = (
    '<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Version="3.9">'
    '<Attack_Patterns><Attack_Pattern ID="1" Name="a" Status="Stable"/>'
    '<Attack_Pattern ID="2" Name="b" Status="Stable"/></Attack_Patterns>'
    "</Attack_Pattern_Catalog>"
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _cve_file(path: Path) -> Path:
    return _write(path, json.dumps({"vulnerabilities": [
        {"cve": {"id": "CVE-2026-0001", "lastModified": "2026-01-01"}}]}))


# ---------------------------------------------------------------- unreadable input

def _truncated(path: Path) -> None:
    """Cut the file off near its end: a partial read finds records before the error."""
    data = path.read_bytes()
    path.write_bytes(data[: len(data) - 30])


_PLATFORMS = "CPE/nvdcpe-2.0-chunks/c1.json"
_MATCHES = "CPE-MATCH/nvdcpematch-2.0-chunks/m1.json"


def _cpe_raw(raw: Path) -> None:
    _write(raw / _PLATFORMS, json.dumps({"products": [
        {"cpe": {"cpeName": f"cpe:2.3:a:v:p:{i}", "cpeNameId": str(i)}} for i in range(3)]}))
    _write(raw / _MATCHES, json.dumps({"matchStrings": [
        {"matchString": {"matchCriteriaId": str(i),
                         "matches": [{"cpeName": f"cpe:2.3:a:v:p:{i}"}]}} for i in range(3)]}))


def _cve_raw(raw: Path) -> None:
    _cve_file(raw / "CVE" / "nvdcve-2.0-2026.json")


def _cwe_raw(raw: Path) -> None:
    _write(raw / "CWE" / "cwec_v4.20.xml", _CWE_XML)
    _cve_raw(raw)


def _capec_raw(raw: Path) -> None:
    _write(raw / "CAPEC" / "capec_latest.xml", _CAPEC_XML)


@pytest.mark.parametrize("loader, inputs, broken", [
    (CPELoader, _cpe_raw, _PLATFORMS),
    (CPELoader, _cpe_raw, _MATCHES),
    (CVELoader, _cve_raw, "CVE/nvdcve-2.0-2026.json"),
    (CVSSLoader, _cve_raw, "CVE/nvdcve-2.0-2026.json"),
    (CWELoader, _cwe_raw, "CWE/cwec_v4.20.xml"),
    (CWELoader, _cwe_raw, "CVE/nvdcve-2.0-2026.json"),
    (CAPECLoader, _capec_raw, "CAPEC/capec_latest.xml"),
])
def test_an_unreadable_input_fails_the_step(tmp_path: Path, fake_writer, loader, inputs, broken):
    inputs(tmp_path)
    _truncated(tmp_path / broken)

    result = loader(str(tmp_path), fake_writer).run()

    assert not result["success"]
    assert result["errors"]
    assert "counters" not in result


@pytest.mark.parametrize("loader, inputs", [
    (CPELoader, _cpe_raw), (CVELoader, _cve_raw), (CVSSLoader, _cve_raw),
    (CWELoader, _cwe_raw), (CAPECLoader, _capec_raw),
])
def test_the_same_inputs_readable_load(tmp_path: Path, fake_writer, loader, inputs):
    inputs(tmp_path)

    result = loader(str(tmp_path), fake_writer).run()

    assert result["success"], result["errors"]


# ---------------------------------------------------------------- the remap needs three bundles

def _d3fend_raw(raw: Path) -> None:
    _write(raw / "D3FEND" / "d3fend-full-mappings.json", json.dumps({"results": {"bindings": [
        {"def_tech": {"value": "d3fend.owl#Foo"}, "off_tech_id": {"value": "T1059"}}]}}))
    _write(raw / "D3FEND" / "d3fend.json", '{"@graph": []}')


def _car_raw(raw: Path) -> None:
    _write(raw / "car" / "analytics" / "CAR-1.yaml", yaml.safe_dump(
        {"id": "CAR-1", "coverage": [{"technique": "T1059", "coverage": "Low"}]}))


def _shield_raw(raw: Path) -> None:
    _write(raw / "SHIELD" / "techniques.json", '[{"id": "DTE0001"}]')
    _write(raw / "SHIELD" / "attack_mapping.json",
           '[{"attack_id": "T1059", "technique": {"id": "DTE0001"}}]')


def _engage_raw(raw: Path) -> None:
    _write(raw / "ENGAGE" / "activities.json", '[{"id": "EAC0001"}]')
    _write(raw / "ENGAGE" / "approaches.json", "[]")
    _write(raw / "ENGAGE" / "goals.json", "[]")
    _write(raw / "ENGAGE" / "attack_mapping.json",
           '[{"attack_id": "T1059", "eac_id": "EAC0001"}]')


def _atlas_raw(raw: Path) -> None:
    _write(raw / "ATLAS" / "ATLAS-2026.09.yaml", yaml.safe_dump({
        "format-version": "6.0.0", "collection": {"version": "2026.09"},
        "matrix": {"id": "ATLAS-matrix"}, "tactics": {}, "techniques": {},
        "mitigations": {}, "case-studies": {}, "relationships": {}}))


class _ReadingWriter:
    """Records batches; the graph it reads is empty."""

    def __init__(self) -> None:
        self.calls = []

    def read_rows(self, cypher, params=None):
        return []

    def execute_batch(self, cypher, rows, batch_size=1000):
        self.calls.append((cypher, list(rows)))
        return {"success": True, "nodes_created": 0, "rels_created": 0, "errors": []}


_REMAP_STEPS = [
    (ATTCKLoader, lambda raw: None),
    (ATLASLoader, _atlas_raw),
    (D3FENDLoader, _d3fend_raw),
    (CARLoader, _car_raw),
    (SHIELDLoader, _shield_raw),
    (ENGAGELoader, _engage_raw),
]


@pytest.mark.parametrize("loader, inputs", _REMAP_STEPS)
def test_a_step_with_the_three_bundles_loads(attck_raw: Path, loader, inputs):
    inputs(attck_raw)

    result = loader(str(attck_raw), _ReadingWriter()).run()

    assert result["success"], result["errors"]


@pytest.mark.parametrize("domain", ["enterprise", "ics", "mobile"])
@pytest.mark.parametrize("loader, inputs", _REMAP_STEPS)
def test_a_missing_domain_bundle_fails_the_step_before_any_write(
    attck_raw: Path, loader, inputs, domain
):
    inputs(attck_raw)
    (attck_raw / "ATTCK-STIX" / f"{domain}-attack.json").unlink()
    writer = _ReadingWriter()

    result = loader(str(attck_raw), writer).run()

    assert not result["success"]
    assert any(f"{domain}-attack.json" in e for e in result["errors"])
    assert "counters" not in result
    assert writer.calls == []


def test_attck_with_no_bundle_at_all_fails(tmp_path: Path, fake_writer):
    (tmp_path / "ATTCK-STIX").mkdir()

    result = ATTCKLoader(str(tmp_path), fake_writer).run()

    assert not result["success"] and result["errors"]
    assert "counters" not in result
    assert fake_writer.calls == []


# ---------------------------------------------------------------- no input, no counters

def _no_cve_files(raw: Path) -> None:
    (raw / "CVE").mkdir()


def _catalog_without_cve_files(raw: Path) -> None:
    _write(raw / "CWE" / "cwec_v4.20.xml", _CWE_XML)


def _no_analytics(raw: Path) -> None:
    (raw / "car" / "analytics").mkdir(parents=True)


@pytest.mark.parametrize("loader, inputs", [
    (CVSSLoader, _no_cve_files),
    (CWELoader, _catalog_without_cve_files),
    (CARLoader, _no_analytics),
])
def test_a_step_that_finds_no_input_reports_no_counters(
    tmp_path: Path, fake_writer, loader, inputs
):
    """A 0 from an empty directory would overwrite the value of a --step run."""
    inputs(tmp_path)

    result = loader(str(tmp_path), fake_writer).run()

    assert result["success"], result["errors"]
    assert "counters" not in result
