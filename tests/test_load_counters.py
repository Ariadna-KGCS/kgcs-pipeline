"""BuildMetadata.loadCounters: what every load step dropped (spec 1.3.0,
mapping-coverage-matrix-v1.3.md, "Load counters")."""

import gzip
import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

from etl import build_metadata as bm
from etl.load_attck import ATTCKLoader
from etl.load_car import CARLoader
from etl.load_cvss import CVSSLoader, entries_not_selected
from etl.load_cwe import CWELoader, unloaded_weakness_counts
from etl.load_d3fend import D3FENDLoader
from etl.load_engage import ENGAGELoader
from etl.load_epss import EPSSLoader
from etl.load_kev import KEVLoader
from etl.load_shield import SHIELDLoader
from etl.load_ssvc import SSVCLoader, ssvc_counts, ssvc_records
from etl.newest_record import NewestRecordCounter

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "spec" / "mappings" / "mapping-coverage-matrix-v1.3.md"
ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
CNA = "cna@example.org"

_SPEC = importlib.util.spec_from_file_location("run_all_etl", ROOT / "scripts" / "run_all_etl.py")
run_all_etl = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(run_all_etl)


class Writer:
    """Fake writer: every batch succeeds; `vulns` are the Vulnerability nodes."""

    def __init__(self, vulns=()) -> None:
        self.vulns = set(vulns)
        self.statements = []   # (cypher, params) of execute_one

    def execute_batch(self, cypher, rows, batch_size=1000):
        return {"success": True, "nodes_created": 0, "rels_created": 0, "errors": []}

    def execute_one(self, cypher, params=None):
        self.statements.append((cypher, params))
        return {"success": True, "counters": {"properties_set": 1}, "errors": []}

    def read_rows(self, cypher, params=None):
        return [{"id": i} for i in params["ids"] if i in self.vulns]

    def read_one(self, cypher, params=None):
        return 0


def _json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# ---------------------------------------------------------------- newest record

def test_newest_record_wins_and_tie_keeps_modified():
    c = NewestRecordCounter()
    c.add("A", "2026-02", {"n": 1}, True);  c.add("A", "2026-01", {"n": 9}, False)
    c.add("B", "2026-01", {"n": 1}, True);  c.add("B", "2026-02", {"n": 3}, False)
    c.add("C", "2026-01", {"n": 1}, True);  c.add("C", "2026-01", {"n": 9}, False)
    c.add("D", "2026-01", {"n": 5}, False)
    assert c.totals()["n"] == 1 + 3 + 1 + 5


def test_a_newer_record_with_nothing_dropped_replaces_the_older_counts():
    c = NewestRecordCounter()
    c.add("A", "2026-01", {"n": 4}, True)
    c.add("A", "2026-02", {"n": 0}, False)
    assert c.totals()["n"] == 0
    assert c.totals()["n"] == 0        # totals() does not consume anything


# ---------------------------------------------------------------- pure counts

def _metric(kind="Secondary", version="3.1"):
    return {"type": kind, "cvssData": {"version": version, "baseScore": 5.0}}


def test_entries_not_selected_counts_the_entries_of_a_version_beyond_the_selected_one():
    cve = {"metrics": {
        "cvssMetricV31": [_metric(), _metric("Primary"), _metric()],
        "cvssMetricV2": [_metric(version="2.0")],
        "ssvcV203": [{}, {}],                       # not a CVSS metric
    }}
    assert entries_not_selected(cve) == 2
    assert entries_not_selected({}) == 0


def test_unloaded_weakness_counts_are_distinct_values():
    entries = [
        ("NVD-CWE-noinfo", "nvd@nist.gov", "Primary"),
        ("NVD-CWE-noinfo", CNA, "Secondary"),
        ("NVD-CWE-Other", "nvd@nist.gov", "Primary"),
        ("CWE-264", "nvd@nist.gov", "Primary"),
        ("CWE-264", CNA, "Secondary"),
        ("CWE-79", CNA, "Secondary"),
    ]
    assert unloaded_weakness_counts(entries, {"CWE-79"}) == {
        "caused_by_placeholder": 2, "caused_by_not_a_weakness": 1,
    }


def _ssvc(source=ADP, cve="CVE-2026-0001", ts="2026-01-01T00:00:00Z"):
    return {"source": source, "ssvcData": {
        "id": cve, "timestamp": ts, "version": "2.0.3", "role": "CISA Coordinator",
        "options": [{"exploitation": "none"}, {"automatable": "no"},
                    {"technicalImpact": "total"}],
    }}


def test_ssvc_counts_non_adp_entries_and_repeated_ids():
    records, drops = ssvc_records({"id": "CVE-2026-0001", "metrics": {"ssvcV203": [
        _ssvc(), _ssvc(), _ssvc(ts="2026-01-02T00:00:00Z"),
        _ssvc(CNA), _ssvc(CNA), _ssvc("other@example.org"),
        _ssvc(cve="CVE-1999-0001"),                 # id mismatch: neither counter
    ]}})
    assert ssvc_counts(records, drops) == {
        "dropped_non_adp": 3, "duplicates_collapsed": 1,
    }


# ---------------------------------------------------------------- vocabulary and write

def test_load_counters_are_the_names_of_the_spec_table():
    if not MATRIX.exists():
        pytest.skip("spec/ not materialized (run python scripts/sync_spec.py)")
    section = MATRIX.read_text(encoding="utf-8").split("\n## Load counters", 1)[1]
    section = section.split("\n## ", 1)[0]
    names = re.findall(r"^\| `([A-Z0-9]+\.[a-z0-9_]+)` \|", section, re.MULTILINE)
    assert len(bm.LOAD_COUNTERS) == 16
    assert list(bm.LOAD_COUNTERS) == names


def test_written_values_have_the_shape_form_and_only_match_the_node():
    writer = Writer()
    counters = {name: i for i, name in enumerate(bm.LOAD_COUNTERS)}
    assert bm.write_load_counters(writer, counters)["success"]

    (cypher, params), = writer.statements
    assert "MERGE" not in cypher and cypher.startswith("MATCH (b:BuildMetadata)")
    assert all(re.fullmatch(r"[A-Z0-9]+\.[a-z0-9_]+=[0-9]+", v) for v in params["values"])
    assert dict(v.split("=") for v in params["values"]) == {
        k: str(n) for k, n in counters.items()
    }
    assert sorted(params["keys"]) == sorted(counters)


def test_no_counters_writes_nothing():
    writer = Writer()
    assert bm.write_load_counters(writer, {})["success"]
    assert writer.statements == []


def test_build_metadata_writes_the_counters_after_the_node(tmp_path: Path):
    writer = Writer()
    result = bm.run_build_metadata(writer, tmp_path, {"KEV.dropped_no_vulnerability": 1})
    assert result["success"], result["errors"]
    merge, counters = writer.statements
    assert merge[0].startswith("MERGE (b:BuildMetadata)")
    assert counters[1]["values"] == ["KEV.dropped_no_vulnerability=1"]


@pytest.mark.parametrize("counters", [None, {}])
def test_build_metadata_alone_leaves_the_counters_as_they_are(tmp_path: Path, counters):
    writer = Writer()
    assert bm.run_build_metadata(writer, tmp_path, counters)["success"]
    (cypher, _), = writer.statements
    assert "loadCounters" not in cypher


# ---------------------------------------------------------------- NVD-derived steps

def _record(cve_id, last_modified, v31=0, weaknesses=(), ssvc=()):
    return {"cve": {
        "id": cve_id,
        "lastModified": last_modified,
        "metrics": {"cvssMetricV31": [_metric()] * v31, "ssvcV203": list(ssvc)},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                        "description": [{"lang": "en", "value": v} for v in weaknesses]}],
    }}


@pytest.fixture
def nvd_raw(tmp_path: Path) -> Path:
    """Four CVEs, three of them with a second record in the year file.

    -0001 modified is newer; -0002 the year record is newer and drops nothing;
    -0003 only in the year file and has no Vulnerability node; -0004 no node
    either, and its two records state different decisions.
    """
    a, b, c, d = (f"CVE-2026-000{i}" for i in range(1, 5))
    cve_dir = tmp_path / "CVE"
    _json(cve_dir / "nvdcve-2.0-modified.json", {"vulnerabilities": [
        _record(a, "2026-02-01", v31=2, weaknesses=["NVD-CWE-noinfo", "CWE-264", "CWE-79"],
                ssvc=[_ssvc(cve=a), _ssvc(cve=a), _ssvc(CNA, cve=a)]),
        _record(b, "2026-01-01", v31=4, weaknesses=["NVD-CWE-Other", "CWE-16"],
                ssvc=[_ssvc(CNA, cve=b)]),
        _record(d, "2026-02-01", ssvc=[_ssvc(cve=d, ts="2026-02-01T00:00:00Z")]),
    ]})
    _json(cve_dir / "nvdcve-2.0-2026.json", {"vulnerabilities": [
        _record(a, "2026-01-01", v31=6, weaknesses=["NVD-CWE-Other", "CWE-16"],
                ssvc=[_ssvc(CNA, cve=a), _ssvc(CNA, cve=a)]),
        _record(b, "2026-02-01", v31=1, weaknesses=["CWE-79"]),
        _record(c, "2026-01-01", v31=3, weaknesses=["NVD-CWE-Other", "CWE-19"],
                ssvc=[_ssvc(cve=c), _ssvc(CNA, cve=c)]),
        _record(d, "2026-01-01", ssvc=[_ssvc(cve=d, ts="2026-01-01T00:00:00Z")]),
    ]})
    cwe = tmp_path / "CWE"
    cwe.mkdir()
    (cwe / "cwec_v4.20.xml").write_text(
        '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Version="4.20">'
        '<Weaknesses><Weakness ID="79" Name="XSS"/></Weaknesses></Weakness_Catalog>',
        encoding="utf-8",
    )
    return tmp_path


def test_cvss_counts_the_newest_record_of_each_cve(nvd_raw: Path):
    result = CVSSLoader(str(nvd_raw), Writer(), batch_size=2).run()
    assert result["success"], result["errors"]
    assert result["counters"] == {"CVSS.entries_not_selected": 1 + 0 + 2}


def test_cwe_counts_the_newest_record_of_each_cve(nvd_raw: Path):
    result = CWELoader(str(nvd_raw), Writer(), batch_size=2).run()
    assert result["success"], result["errors"]
    assert result["counters"] == {
        "CWE.caused_by_placeholder": 2,        # -0001 and -0003
        "CWE.caused_by_not_a_weakness": 2,     # CWE-264 and CWE-19
    }


def test_ssvc_counts_the_newest_record_of_each_cve(nvd_raw: Path):
    writer = Writer({"CVE-2026-0001", "CVE-2026-0002"})
    result = SSVCLoader(str(nvd_raw), writer, batch_size=1).run()
    assert result["success"], result["errors"]
    assert result["counters"] == {
        "SSVC.dropped_non_adp": 2,             # -0001 and -0003
        "SSVC.duplicates_collapsed": 1,        # -0001
        "SSVC.dropped_no_vulnerability": 2,    # -0003 and the newest of -0004
    }
    assert result["stats"]["dropped_no_vulnerability"] == 3     # every record


# ---------------------------------------------------------------- the other steps

def _decision_raw(raw: Path) -> Path:
    _json(raw / "KEV" / "known_exploited_vulnerabilities.json", {
        "catalogVersion": "2026.09.25", "count": 2, "vulnerabilities": [
            {"cveID": cve, "vendorProject": "V", "product": "P", "vulnerabilityName": "N",
             "dateAdded": "2026-09-25", "shortDescription": "S", "requiredAction": "A",
             "dueDate": "2026-10-16"}
            for cve in ("CVE-2026-0001", "CVE-2026-9999")
        ]})
    (raw / "EPSS").mkdir(parents=True)
    with gzip.open(raw / "EPSS" / "epss_scores-2026-09-27.csv.gz", "wt", encoding="utf-8") as fh:
        fh.write("#model_version:v1,score_date:2026-09-27T12:00:21Z\ncve,epss,percentile\n"
                 "CVE-2026-0001,0.1,0.2\nCVE-2026-9998,0.1,0.2\nCVE-2026-9999,0.1,0.2\n")
    return raw


def test_kev_and_epss_count_what_has_no_vulnerability(tmp_path: Path):
    raw = _decision_raw(tmp_path)
    writer = Writer({"CVE-2026-0001"})
    assert KEVLoader(str(raw), writer).run()["counters"] == {
        "KEV.dropped_no_vulnerability": 1}
    assert EPSSLoader(str(raw), writer, batch_size=2).run()["counters"] == {
        "EPSS.dropped_no_vulnerability": 2}


def _bridge_raw(raw: Path, cited) -> Path:
    """D3FEND, CAR, SHIELD and ENGAGE files that each cite the ids in `cited`."""
    _json(raw / "D3FEND" / "d3fend-full-mappings.json", {"results": {"bindings": [
        {"def_tech": {"value": "d3fend.owl#Foo"}, "off_tech_id": {"value": a}}
        for a in cited]}})
    _json(raw / "D3FEND" / "d3fend.json", {"@graph": []})
    car = raw / "car" / "analytics"
    car.mkdir(parents=True)
    (car / "CAR-1.yaml").write_text(yaml.safe_dump(
        {"id": "CAR-1", "coverage": [{"technique": a, "coverage": "Low"} for a in cited]}
    ), encoding="utf-8")
    _json(raw / "SHIELD" / "techniques.json", [{"id": "DTE0001"}])
    _json(raw / "SHIELD" / "attack_mapping.json",
          [{"attack_id": a, "technique": {"id": "DTE0001"}} for a in cited])
    _json(raw / "ENGAGE" / "activities.json", [{"id": "EAC0001"}])
    _json(raw / "ENGAGE" / "approaches.json", [])
    _json(raw / "ENGAGE" / "goals.json", [])
    _json(raw / "ENGAGE" / "attack_mapping.json",
          [{"attack_id": a, "eac_id": "EAC0001"} for a in cited])
    return raw


_BRIDGES = (D3FENDLoader, CARLoader, SHIELDLoader, ENGAGELoader)


def _bridge_counters(raw: Path) -> dict:
    counters = {}
    for loader in _BRIDGES:
        result = loader(str(raw), Writer()).run()
        assert result["success"], result["errors"]
        counters.update(result["counters"])
    return counters


def test_attck_counts_skipped_objects_and_dropped_references(attck_raw: Path):
    result = ATTCKLoader(str(attck_raw), Writer()).run()
    assert result["success"], result["errors"]
    assert result["counters"] == {
        "ATTCK.skipped_revoked": 9,                 # 8 attack-patterns + tactic TA0099
        "ATTCK.implements_dropped_deprecated": 1,   # CAPEC-99 on the deprecated T1300
        "ATTCK.implements_unresolved": 0,
    }


def test_bridges_count_their_drops(attck_raw: Path):
    raw = _bridge_raw(attck_raw, ["T1059", "T1300", "T9999"])
    assert _bridge_counters(raw) == {
        "D3FEND.mitigated_by_dropped_deprecated": 1,
        "D3FEND.mitigated_by_unresolved": 1,
        "CAR.detected_by_dropped": 2,
        "SHIELD.countered_by_dropped": 2,
        "ENGAGE.disrupts_dropped": 2,
    }


def test_every_step_reports_its_counters_when_they_are_zero(attck_raw: Path):
    """The 16 names, all 0, from inputs where nothing is dropped."""
    raw = attck_raw
    for bundle in (raw / "ATTCK-STIX").glob("*.json"):
        data = json.loads(bundle.read_text(encoding="utf-8"))
        data["objects"] = [o for o in data["objects"]
                           if not (o.get("revoked") or o.get("x_mitre_deprecated"))
                           and o.get("relationship_type") != "revoked-by"]
        _json(bundle, data)
    _bridge_raw(raw, ["T1059"])
    _json(raw / "KEV" / "known_exploited_vulnerabilities.json",
          {"catalogVersion": "1", "count": 0, "vulnerabilities": []})
    (raw / "EPSS").mkdir()
    with gzip.open(raw / "EPSS" / "epss_scores-2026-09-27.csv.gz", "wt", encoding="utf-8") as fh:
        fh.write("#model_version:v1,score_date:2026-09-27T12:00:21Z\ncve,epss,percentile\n")
    _json(raw / "CVE" / "nvdcve-2.0-modified.json", {"vulnerabilities": []})
    (raw / "CWE").mkdir()
    (raw / "CWE" / "cwec_v4.20.xml").write_text(
        '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7">'
        '<Weaknesses><Weakness ID="79"/></Weaknesses></Weakness_Catalog>', encoding="utf-8")

    counters = {}
    for loader in (KEVLoader, EPSSLoader, SSVCLoader, CVSSLoader, CWELoader, ATTCKLoader,
                   *_BRIDGES):
        result = loader(str(raw), Writer()).run()
        assert result["success"], result["errors"]
        counters.update(result["counters"])
    assert counters == {name: 0 for name in bm.LOAD_COUNTERS}


# ---------------------------------------------------------------- orchestrator

def _step(counters, success=True):
    def run(writer, raw_data_dir, batch_size):
        return {"success": success, "errors": [] if success else ["boom"],
                "stats": {}, "counters": counters}
    return run


@pytest.fixture
def build_metadata_calls(monkeypatch):
    calls = []

    def fake(writer, raw_data_dir, counters=None):
        calls.append(dict(counters))
        return {"success": True, "errors": [], "stats": {}}

    monkeypatch.setattr(run_all_etl, "run_build_metadata", fake)
    return calls


def test_a_full_load_hands_every_counter_to_build_metadata(tmp_path, build_metadata_calls):
    writer = Writer()
    selected = [
        ("constraints", lambda *a: None),
        ("kev", _step({"KEV.dropped_no_vulnerability": 1})),
        ("car", _step({"CAR.detected_by_dropped": 0})),
        ("build_metadata", run_all_etl._run_build_metadata),
    ]
    assert run_all_etl.run_steps(writer, selected, tmp_path, 10)
    assert build_metadata_calls == [
        {"KEV.dropped_no_vulnerability": 1, "CAR.detected_by_dropped": 0}]
    assert writer.statements == []          # build_metadata is what writes them


def test_a_single_step_replaces_only_its_counters(tmp_path, build_metadata_calls):
    writer = Writer()
    selected = [("car", _step({"CAR.detected_by_dropped": 2}))]
    assert run_all_etl.run_steps(writer, selected, tmp_path, 10)
    (cypher, params), = writer.statements
    assert "MERGE" not in cypher
    assert params == {"keys": ["CAR.detected_by_dropped"],
                      "values": ["CAR.detected_by_dropped=2"]}
    assert build_metadata_calls == []


def test_a_failed_step_stops_the_load_and_records_nothing(tmp_path, build_metadata_calls):
    writer = Writer()
    selected = [("car", _step({"CAR.detected_by_dropped": 2}, success=False)),
                ("build_metadata", run_all_etl._run_build_metadata)]
    assert not run_all_etl.run_steps(writer, selected, tmp_path, 10)
    assert not run_all_etl.run_steps(writer, selected[:1], tmp_path, 10)
    assert writer.statements == [] and build_metadata_calls == []
