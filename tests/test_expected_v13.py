"""Offline expected values of a 1.3 build (validation/expected_v13_deltas.py)."""

import json
import sys

import pytest
from conftest import V13_EXPECTED

from validation import expected_v13_deltas as ev

from etl.build_metadata import LOAD_COUNTERS


def test_compute_gives_the_hand_counts(v13_raw):
    result = ev.compute(v13_raw)
    assert result == V13_EXPECTED
    assert list(result["counters"]) == list(LOAD_COUNTERS)


@pytest.mark.parametrize("missing", [
    "CVE/nvdcve-2.0-modified.json",
    "CWE/cwec_v4.20.xml",
    "CAPEC/capec_latest.xml",
    "D3FEND/d3fend.json",
    "D3FEND/d3fend-full-mappings.json",
    "SHIELD/attack_mapping.json",
    "ENGAGE/attack_mapping.json",
    "KEV/known_exploited_vulnerabilities.json",
    "EPSS/epss_scores-2026-02-01.csv.gz",
    "car/analytics/CAR-1.yaml",
    "ATTCK-STIX/ics-attack.json",
])
def test_a_missing_input_fails_instead_of_counting_zero(v13_raw, missing):
    (v13_raw / missing).unlink()
    with pytest.raises((FileNotFoundError, RuntimeError)):
        ev.compute(v13_raw)


def test_missing_year_files_fail(v13_raw):
    (v13_raw / "CVE" / "nvdcve-2.0-2025.json").unlink()
    with pytest.raises(FileNotFoundError):
        ev.compute(v13_raw)


@pytest.mark.parametrize("broken", [
    "CVE/nvdcve-2.0-2025.json",
    "CWE/cwec_v4.20.xml",        # the loaders' readers only log these two
    "CAPEC/capec_latest.xml",
])
def test_an_unreadable_input_fails(v13_raw, broken):
    path = v13_raw / broken
    data = path.read_bytes()
    path.write_bytes(data[: len(data) - 20])
    with pytest.raises((ValueError, RuntimeError)):
        ev.compute(v13_raw)


def test_a_reader_that_only_logs_its_failure_fails_the_computation(v13_raw, monkeypatch):
    def logs_and_goes_on(path, not_selected=None):
        ev.logging.getLogger("etl.load_cvss").error("[CVSS] Failed reading %s", path)
        return iter(())

    monkeypatch.setattr(ev, "_iter_score_records", logs_and_goes_on)
    with pytest.raises(RuntimeError, match="Failed reading"):
        ev.compute(v13_raw)


def test_differences_names_every_figure_that_differs():
    observed = json.loads(json.dumps(V13_EXPECTED))
    assert ev.differences(V13_EXPECTED, observed) == []

    observed["vulnStatus"]["(none)"] = 1
    observed["description"]["chars"] -= 1
    del observed["counters"]["CAR.detected_by_dropped"]
    observed["bridges"]["DETECTED_BY"]["rules"] = {"declared": 2}

    assert ev.differences(V13_EXPECTED, observed) == [
        ("bridges.DETECTED_BY.rules.declared", 1, 2),
        ("bridges.DETECTED_BY.rules.revoked_remap", 1, None),
        ("counters.CAR.detected_by_dropped", 1, None),
        ("description.chars", 23, 22),
        ("vulnStatus.(none)", None, 1),
    ]


class _Rows:
    """read_rows returns nothing, as for an empty graph."""

    def read_rows(self, cypher, params=None):
        return []


def test_an_empty_graph_differs_from_the_expected_values():
    assert ev.differences(V13_EXPECTED, ev.observed(_Rows()))


@pytest.mark.parametrize("got, code", [(V13_EXPECTED, 0), ({}, 1)])
def test_cli_writes_json_and_exits_1_on_a_difference(
    v13_raw, tmp_path, monkeypatch, got, code
):
    out = tmp_path / "expected-v13.json"
    monkeypatch.setattr(ev, "check_neo4j", lambda: None)
    monkeypatch.setattr(ev, "read_neo4j", lambda: got)
    monkeypatch.setattr(sys, "argv", [
        "expected_v13_deltas", "--raw-data-dir", str(v13_raw),
        "--json", str(out), "--compare-neo4j"])
    assert ev.main() == code
    assert json.loads(out.read_text(encoding="utf-8")) == V13_EXPECTED


@pytest.mark.parametrize("variable", ["NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"])
def test_cli_checks_the_connection_before_reading_the_files(
    tmp_path, monkeypatch, capsys, variable
):
    """The NVD files take minutes: a missing variable must not wait for them."""
    for name in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"):
        monkeypatch.setenv(name, "bolt://127.0.0.1:1" if name == "NEO4J_URI" else "x")
    monkeypatch.delenv(variable)
    computed = []
    monkeypatch.setattr(ev, "compute", lambda raw: computed.append(raw))
    monkeypatch.setattr(sys, "argv", [
        "expected_v13_deltas", "--raw-data-dir", str(tmp_path), "--compare-neo4j"])

    assert ev.main() == 1
    assert computed == []
    assert variable in capsys.readouterr().out
