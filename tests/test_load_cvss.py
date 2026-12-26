import json
from pathlib import Path

import pytest

from etl.load_cvss import _iter_score_records


def _cve_file(tmp_path: Path, metric_key: str, entry: dict) -> Path:
    path = tmp_path / "nvdcve-2.0-2024.json"
    cve = {"id": "CVE-2024-0001", "metrics": {metric_key: [entry]}}
    path.write_text(
        json.dumps({"vulnerabilities": [{"cve": cve}]}), encoding="utf-8"
    )
    return path


def test_cvss2_severity_comes_from_the_metric_entry(tmp_path: Path):
    path = _cve_file(tmp_path, "cvssMetricV2", {
        "type": "Primary",
        "baseSeverity": "HIGH",
        "cvssData": {"version": "2.0", "baseScore": 7.5},
    })

    assert next(_iter_score_records(path))["baseSeverity"] == "HIGH"


def test_cvss3_severity_comes_from_cvss_data(tmp_path: Path):
    path = _cve_file(tmp_path, "cvssMetricV31", {
        "type": "Primary",
        "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"},
    })

    assert next(_iter_score_records(path))["baseSeverity"] == "CRITICAL"


@pytest.mark.parametrize("entry_extra", [{}, {"baseSeverity": None}])
def test_missing_severity_is_empty_not_invented(tmp_path: Path, entry_extra):
    path = _cve_file(tmp_path, "cvssMetricV2", {
        "type": "Primary",
        "cvssData": {"version": "2.0", "baseScore": 7.5},
        **entry_extra,
    })

    assert next(_iter_score_records(path))["baseSeverity"] == ""
