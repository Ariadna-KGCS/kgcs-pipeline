"""Build-to-build comparison (validation/compare_builds.py)."""

import json
import sys

import pytest

from validation import compare_builds as cb

BRIDGE_EXPECTED = {
    "IMPLEMENTS": 244, "MITIGATED_BY": 3087, "DETECTED_BY": 286,
    "COUNTERED_BY": 259, "DISRUPTS": 596,
}


def _base():
    return {
        "database": "kgcs-base",
        "nodes": {"Vulnerability": 433070, "Technique": 383},
        "relationships": {"CAUSED_BY": 379138, "IMPLEMENTS": 244, "MITIGATED_BY": 3087,
                          "DETECTED_BY": 278, "COUNTERED_BY": 255, "DISRUPTS": 593},
        "freshness": {"Vulnerability": "2026-11-27T05:19:02.920"},
        "errors": [],
        "coverage_gaps": [],
    }


def _new():
    new = _base()
    new["database"] = "kgcs-new"
    new["relationships"].update(BRIDGE_EXPECTED)
    return new


def _bad(rows):
    return [row["name"] for row in rows if not row["ok"]]


def test_a_bridge_that_rises_to_the_expected_value_is_ok():
    rows = cb.compare(_base(), _new(), BRIDGE_EXPECTED)
    assert _bad(rows) == []
    assert {"name": "DETECTED_BY", "base": 278, "expected": 286, "new": 286,
            "ok": True} in rows
    assert len(rows) == 8


def test_a_label_that_changes_is_not_ok():
    new = _new()
    new["nodes"]["Vulnerability"] -= 1
    rows = cb.compare(_base(), new, BRIDGE_EXPECTED)
    assert _bad(rows) == ["Vulnerability"]
    assert {"name": "Vulnerability", "base": 433070, "expected": 433070,
            "new": 433069, "ok": False} in rows


def test_a_bridge_equal_to_the_base_and_not_to_the_expected_is_not_ok():
    rows = cb.compare(_base(), dict(_base(), database="kgcs-new"), BRIDGE_EXPECTED)
    assert _bad(rows) == ["DETECTED_BY", "COUNTERED_BY", "DISRUPTS"]


@pytest.mark.parametrize("side", ["base", "new"])
def test_a_name_on_one_side_only_is_not_ok(side):
    builds = {"base": _base(), "new": _new()}
    del builds[side]["nodes"]["Technique"]
    assert _bad(cb.compare(builds["base"], builds["new"], BRIDGE_EXPECTED)) == ["Technique"]


def test_a_bridge_missing_from_both_builds_is_not_ok():
    base, new = _base(), _new()
    del base["relationships"]["DISRUPTS"], new["relationships"]["DISRUPTS"]
    assert _bad(cb.compare(base, new, BRIDGE_EXPECTED)) == ["DISRUPTS"]


def test_a_count_that_errored_in_both_builds_is_not_ok():
    base, new = _base(), _new()
    base["nodes"]["Technique"] = new["nodes"]["Technique"] = -1
    assert _bad(cb.compare(base, new, BRIDGE_EXPECTED)) == ["Technique"]


@pytest.mark.parametrize("side", ["base", "new"])
def test_a_coverage_gap_is_not_ok(side):
    builds = {"base": _base(), "new": _new()}
    builds[side]["coverage_gaps"] = ["label Extra: in the graph, not in the count list"]
    rows = cb.compare(builds["base"], builds["new"], BRIDGE_EXPECTED)
    assert _bad(rows) == [f"{side}: label Extra: in the graph, not in the count list"]


@pytest.mark.parametrize("broken", [
    {}, {"nodes": {}, "relationships": {}, "coverage_gaps": []},
    {"nodes": {"A": 1}, "relationships": {"B": 1}},        # an older stats script
    {"nodes": {"A": 1}, "relationships": {"B": 1}, "coverage_gaps": []},  # names no database
])
def test_stats_without_counts_or_coverage_are_refused(broken):
    with pytest.raises(ValueError):
        cb.compare(broken, broken, BRIDGE_EXPECTED)


def test_an_expected_file_without_the_five_bridges_is_refused():
    partial = dict(BRIDGE_EXPECTED)
    del partial["DETECTED_BY"]
    with pytest.raises(ValueError, match="DETECTED_BY"):
        cb.compare(_base(), _base(), partial)


def _run(tmp_path, monkeypatch, new, encoding="utf-8"):
    expected = {"bridges": {name: {"edges": n} for name, n in BRIDGE_EXPECTED.items()}}
    argv = ["compare_builds"]
    for option, data in (("--base", _base()), ("--new", new), ("--expected", expected)):
        path = tmp_path / f"{option[2:]}.json"
        path.write_text(json.dumps(data), encoding=encoding)
        argv += [option, str(path)]
    monkeypatch.setattr(sys, "argv", argv)
    return cb.main()


def test_cli_exits_0_when_every_row_is_ok(tmp_path, monkeypatch, capsys):
    assert _run(tmp_path, monkeypatch, _new()) == 0
    assert "EQUAL" in capsys.readouterr().out


def test_cli_exits_1_on_a_row_that_is_not_ok(tmp_path, monkeypatch, capsys):
    assert _run(tmp_path, monkeypatch, dict(_base(), database="kgcs-new")) == 1
    assert "DIFF" in capsys.readouterr().out


def test_cli_exits_1_when_both_stats_come_from_one_database(tmp_path, monkeypatch, capsys):
    # every count is the expected one: only the database name gives it away
    same = dict(_new(), database="kgcs-base")

    assert _run(tmp_path, monkeypatch, same) == 1

    out = capsys.readouterr().out
    assert "kgcs-base" in out and "EQUAL" not in out


def test_cli_reads_the_utf16_of_a_windows_powershell_redirect(tmp_path, monkeypatch):
    assert _run(tmp_path, monkeypatch, _new(), encoding="utf-16") == 0
