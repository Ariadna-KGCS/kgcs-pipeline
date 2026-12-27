import gzip
import json
from pathlib import Path
from typing import Dict, List

import pytest


class FakeWriter:
    """Records execute_batch calls instead of talking to Neo4j."""

    def __init__(self) -> None:
        self.calls: List[tuple] = []
        self.rels_created = 0   # what every batch reports as created

    def execute_batch(self, cypher: str, params_list: List[Dict], batch_size: int = 1000):
        self.calls.append((cypher, list(params_list)))
        return {"success": True, "nodes_created": 0,
                "rels_created": self.rels_created, "errors": []}

    def rows(self, marker: str) -> List[Dict]:
        """All rows sent with a Cypher statement containing `marker`."""
        return [row for cypher, rows in self.calls if marker in cypher for row in rows]


@pytest.fixture
def fake_writer() -> FakeWriter:
    return FakeWriter()


class GraphSim:
    """In-memory MERGE / SET / prune semantics of the Weakness, AttackPattern
    and Consequence statements (SET x = null removes x, as in Neo4j).
    Any other statement is recorded and ignored."""

    _PARENTS = {"Weakness": "cweId", "AttackPattern": "capecId"}

    def __init__(self) -> None:
        self.nodes: Dict[tuple, Dict] = {}     # (label, key) -> properties
        self.edges: set = set()                # (parent key, consequenceId)
        self.other: List[str] = []

    @staticmethod
    def _set(props: Dict, row: Dict, skip=("parentId",)) -> None:
        for field, value in row.items():
            if field in skip:
                continue
            if value is None:
                props.pop(field, None)
            else:
                props[field] = value

    def execute_batch(self, cypher: str, params_list: List[Dict], batch_size: int = 1000):
        created = rels = deleted = 0
        parent = "Weakness" if ":Weakness" in cypher else "AttackPattern"
        key = self._PARENTS[parent]
        if f"MERGE (w:{parent}" in cypher or f"MERGE (ap:{parent}" in cypher:
            for row in params_list:
                node = (parent, row[key])
                if node not in self.nodes:
                    self.nodes[node] = {}
                    created += 1
                self._set(self.nodes[node], row)
        elif "MERGE (c:Consequence" in cypher:
            for row in params_list:
                if (parent, row["parentId"]) not in self.nodes:
                    continue                    # MATCH on the parent found nothing
                node = ("Consequence", row["consequenceId"])
                if node not in self.nodes:
                    self.nodes[node] = {}
                    created += 1
                self._set(self.nodes[node], row)
                edge = (row["parentId"], row["consequenceId"])
                if edge not in self.edges:
                    self.edges.add(edge)
                    rels += 1
        elif "DETACH DELETE c" in cypher:
            for row in params_list:
                for edge in sorted(self.edges):
                    pid, cid = edge
                    if pid == row["parentId"] and cid.startswith(pid + "-C") \
                            and int(cid.split("-C")[-1]) > row["count"]:
                        self.edges.discard(edge)
                        del self.nodes[("Consequence", cid)]
                        deleted += 1
        else:
            self.other.append(cypher)
        return {"success": True, "nodes_created": created, "rels_created": rels,
                "nodes_deleted": deleted, "errors": []}

    def consequences(self) -> Dict[str, Dict]:
        return {k: v for (label, k), v in self.nodes.items() if label == "Consequence"}


@pytest.fixture
def graph_sim() -> GraphSim:
    return GraphSim()


# ---------------------------------------------------------------------------
# Minimal STIX builders
# ---------------------------------------------------------------------------

def stix_tactic(stix_id: str, attack_id: str, shortname: str, name: str = "") -> Dict:
    return {
        "type": "x-mitre-tactic",
        "id": stix_id,
        "name": name or shortname,
        "x_mitre_shortname": shortname,
        "external_references": [{"source_name": "mitre-attack", "external_id": attack_id}],
    }


def stix_technique(
    stix_id: str,
    attack_id: str,
    phases=(),
    kill_chain: str = "mitre-attack",
    sub: bool = False,
    revoked: bool = False,
    deprecated: bool = False,
    capec=(),
) -> Dict:
    refs = [{"source_name": "mitre-attack", "external_id": attack_id}]
    refs += [{"source_name": "capec", "external_id": c} for c in capec]
    return {
        "type": "attack-pattern",
        "id": stix_id,
        "name": attack_id,
        "x_mitre_is_subtechnique": sub,
        "revoked": revoked,
        "x_mitre_deprecated": deprecated,
        "kill_chain_phases": [
            {"kill_chain_name": kill_chain, "phase_name": p} for p in phases
        ],
        "external_references": refs,
    }


def stix_rel(rel_type: str, src: str, tgt: str) -> Dict:
    return {
        "type": "relationship",
        "id": f"relationship--{src}-{tgt}",
        "relationship_type": rel_type,
        "source_ref": src,
        "target_ref": tgt,
    }


def write_bundle(directory: Path, name: str, objects: List[Dict]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(
        json.dumps({"type": "bundle", "id": f"bundle--{name}", "objects": objects}),
        encoding="utf-8",
    )
    return path


@pytest.fixture
def attck_raw(tmp_path: Path) -> Path:
    """data/raw-like tree with three small ATT&CK bundles.

    - T1059 (enterprise, execution): only TA0002 is the right tactic, although
      mobile TA0041 and ics TA0104 share the phase name `execution`.
    - T1562.001 revoked-by T1685 (enterprise); T1562 itself revoked-by T1685.
    - T1574.002 revoked-by T1574.001 (sub-technique successor).
    - T1100 revoked-by T1200 revoked-by T1059 (two-step chain).
    - T1300 deprecated; T1301 revoked-by the deprecated T1300.
    - T1400 revoked with no successor.
    - Revoked T1562 carries STIX capec ref CAPEC-13; deprecated T1300 CAPEC-99.
    - A revoked tactic TA0099, a revoked mitigation and a deprecated malware.
    """
    raw = tmp_path / "raw"
    d = raw / "ATTCK-STIX"
    ap = "attack-pattern--"
    enterprise = [
        stix_tactic("x-mitre-tactic--e-exec", "TA0002", "execution"),
        stix_tactic("x-mitre-tactic--e-def", "TA0005", "defense-evasion"),
        stix_tactic("x-mitre-tactic--e-pers", "TA0003", "persistence"),
        stix_technique(ap + "t1059", "T1059", ["execution"]),
        stix_technique(ap + "t1685", "T1685", ["defense-evasion"]),
        stix_technique(ap + "t1574", "T1574", ["persistence", "defense-evasion"]),
        stix_technique(ap + "t1574-001", "T1574.001", ["persistence"], sub=True),
        stix_technique(ap + "t1562", "T1562", ["defense-evasion"], revoked=True, capec=["CAPEC-13"]),
        stix_technique(ap + "t1562-001", "T1562.001", ["defense-evasion"], sub=True, revoked=True),
        stix_technique(ap + "t1574-002", "T1574.002", ["persistence"], sub=True, revoked=True),
        stix_technique(ap + "t1100", "T1100", ["execution"], revoked=True),
        stix_technique(ap + "t1200", "T1200", ["execution"], revoked=True),
        stix_technique(ap + "t1300", "T1300", ["execution"], deprecated=True, capec=["CAPEC-99"]),
        stix_technique(ap + "t1301", "T1301", ["execution"], revoked=True),
        stix_technique(ap + "t1400", "T1400", ["execution"], revoked=True),
        {**stix_tactic("x-mitre-tactic--e-old", "TA0099", "old"), "revoked": True},
        # revoked or deprecated objects of types the graph never loads from ATT&CK
        {"type": "course-of-action", "id": "course-of-action--old", "revoked": True},
        {"type": "malware", "id": "malware--old", "x_mitre_deprecated": True},
        stix_rel("subtechnique-of", ap + "t1574-001", ap + "t1574"),
        stix_rel("revoked-by", ap + "t1562", ap + "t1685"),
        stix_rel("revoked-by", ap + "t1562-001", ap + "t1685"),
        stix_rel("revoked-by", ap + "t1574-002", ap + "t1574-001"),
        stix_rel("revoked-by", ap + "t1100", ap + "t1200"),
        stix_rel("revoked-by", ap + "t1200", ap + "t1059"),
        stix_rel("revoked-by", ap + "t1301", ap + "t1300"),
    ]
    mobile = [
        stix_tactic("x-mitre-tactic--m-exec", "TA0041", "execution"),
        stix_technique(ap + "t1623", "T1623", ["execution"], kill_chain="mitre-mobile-attack"),
    ]
    ics = [
        stix_tactic("x-mitre-tactic--i-exec", "TA0104", "execution"),
        stix_technique(ap + "t0807", "T0807", ["execution"], kill_chain="mitre-ics-attack"),
    ]
    write_bundle(d, "enterprise-attack.json", enterprise)
    write_bundle(d, "mobile-attack.json", mobile)
    write_bundle(d, "ics-attack.json", ics)
    return raw


# ---------------------------------------------------------------------------
# Minimal raw tree with every input of the v1.3 expected values
# ---------------------------------------------------------------------------

_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _cve(cve_id, modified, status, text, metrics=None, weaknesses=()) -> Dict:
    return {"cve": {
        "id": cve_id,
        "sourceIdentifier": "cna@example.org",
        "published": "2025-01-01T00:00:00.000",
        "lastModified": modified,
        "vulnStatus": status,
        "descriptions": [{"lang": "es", "value": "otro idioma"},
                         {"lang": "en", "value": text}],
        "metrics": metrics or {},
        "weaknesses": [
            {"source": "nvd@nist.gov", "type": "Primary",
             "description": [{"lang": "en", "value": value}]}
            for value in weaknesses
        ],
    }}


def _v2(severity=None, source="Primary") -> Dict:
    entry = {"type": source, "cvssData": {
        "version": "2.0", "baseScore": 5.0, "vectorString": "AV:N"}}
    if severity:
        entry["baseSeverity"] = severity
    return entry


def _ssvc(source, cve_id, timestamp) -> Dict:
    return {"source": source, "ssvcData": {
        "id": cve_id, "version": "2.0.3", "timestamp": timestamp, "role": "CISA Coordinator",
        "options": [{"exploitation": "none"}, {"automatable": "no"},
                    {"technicalImpact": "partial"}]}}


def _write_mini_cves(raw: Path) -> None:
    v31 = {"cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N"}}
    modified = [
        # tie with the year record: Cypher takes the year one, counters this one
        _cve("CVE-2025-0001", "2026-02-01T00:00:00.000", "Analyzed", "tie-mod",
             {"cvssMetricV2": [_v2("HIGH"), _v2("LOW", "Secondary")]},
             ["NVD-CWE-Other", "CWE-79", "CWE-16"]),
        # newer than the year record
        _cve("CVE-2025-0002", "2026-03-01T00:00:00.000", "Modified", "new"),
    ]
    year = [
        _cve("CVE-2025-0001", "2026-02-01T00:00:00.000", "Deferred", "tie-year-wins"),
        _cve("CVE-2025-0002", "2026-01-01T00:00:00.000", "Received", "old",
             {"cvssMetricV2": [_v2()]}, ["NVD-CWE-noinfo", "CWE-16"]),
        # a character outside the BMP: one for Python, two UTF-16 units
        _cve("CVE-2025-0003", "2026-01-01T00:00:00.000", "Rejected", "x \U0001F600"),
        _cve("CVE-2025-0004", "2026-01-01T00:00:00.000", "Analyzed", "abcd",
             {"cvssMetricV2": [_v2("MEDIUM")], "cvssMetricV31": [v31, v31],
              "ssvcV203": [
                  _ssvc(_ADP, "CVE-2025-0004", "2026-01-01T00:00:00Z"),
                  _ssvc(_ADP, "CVE-2025-0004", "2026-01-01T00:00:00Z"),
                  _ssvc("cna@example.org", "CVE-2025-0004", "2026-01-02T00:00:00Z")]},
             ["CWE-79"]),
    ]
    stamp = {"timestamp": "2026-03-02T00:00:00.000"}
    _write_json(raw / "CVE" / "nvdcve-2.0-modified.json", {**stamp, "vulnerabilities": modified})
    _write_json(raw / "CVE" / "nvdcve-2.0-2025.json", {**stamp, "vulnerabilities": year})


def _write_mini_xml(raw: Path) -> None:
    (raw / "CWE").mkdir(parents=True, exist_ok=True)
    (raw / "CWE" / "cwec_v4.20.xml").write_text(
        '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Version="4.20"><Weaknesses>'
        '<Weakness ID="79" Name="XSS" Abstraction="Base" Structure="Simple" Status="Stable">'
        "<Description>d</Description></Weakness>"
        "</Weaknesses></Weakness_Catalog>", encoding="utf-8")

    def pattern(capec_id, *cited):
        mappings = "".join(
            '<Taxonomy_Mapping Taxonomy_Name="ATTACK">'
            f"<Entry_ID>{c}</Entry_ID></Taxonomy_Mapping>" for c in cited)
        return (f'<Attack_Pattern ID="{capec_id}" Name="p" Status="Stable">'
                f"<Taxonomy_Mappings>{mappings}</Taxonomy_Mappings></Attack_Pattern>")

    (raw / "CAPEC").mkdir(parents=True, exist_ok=True)
    (raw / "CAPEC" / "capec_latest.xml").write_text(
        '<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Version="3.9">'
        "<Attack_Patterns>"
        + pattern("13", "1574.001", "1562.001", "9999") + pattern("99", "1300")
        + "</Attack_Patterns></Attack_Pattern_Catalog>", encoding="utf-8")


def _describe_attck(raw: Path) -> None:
    """Descriptions on the attck_raw bundles; T1059 also in mobile, where the
    loader does not overwrite the enterprise text."""
    directory = raw / "ATTCK-STIX"
    texts = {"T1059": "run commands", "T1574": "hijack", "T1574.001": "dll \U0001F600"}
    path = directory / "enterprise-attack.json"
    bundle = json.loads(path.read_text(encoding="utf-8"))
    for obj in bundle["objects"]:
        if obj["type"] == "attack-pattern" and obj["name"] in texts:
            obj["description"] = texts[obj["name"]]
    _write_json(path, bundle)
    path = directory / "mobile-attack.json"
    bundle = json.loads(path.read_text(encoding="utf-8"))
    duplicate = stix_technique("attack-pattern--m-t1059", "T1059", ["execution"],
                               kill_chain="mitre-mobile-attack")
    duplicate["description"] = "a much longer mobile text"
    bundle["objects"].append(duplicate)
    _write_json(path, bundle)


def _write_mini_defences(raw: Path) -> None:
    d3f = "https://d3fend.mitre.org/ontologies/d3fend.owl#"
    _write_json(raw / "D3FEND" / "d3fend.json", {"@graph": [
        {"@id": "d3f:FileAnalysis", "d3f:d3fend-id": "D3-FA"}]})
    _write_json(raw / "D3FEND" / "d3fend-full-mappings.json", {"results": {"bindings": [
        {"def_tech": {"value": d3f + "FileAnalysis"},
         "def_tech_label": {"value": "File Analysis"},
         "off_tech_id": {"value": attack_id}}
        for attack_id in ("T1059", "T1562.001", "T1300", "T9999", "T1574.001")]}})

    (raw / "car" / "analytics").mkdir(parents=True)
    (raw / "car" / "analytics" / "CAR-1.yaml").write_text(
        "id: CAR-1\ntitle: t\ndescription: car desc\ncoverage:\n"
        "  - technique: T1059\n    coverage: Moderate\n"
        "    subtechniques: [T1574.002]\n"
        "  - technique: T1400\n    coverage: Low\n", encoding="utf-8")

    _write_json(raw / "SHIELD" / "techniques.json",
                [{"id": "DTE0001", "name": "n", "description": "d"}])
    _write_json(raw / "SHIELD" / "attack_mapping.json", [
        {"attack_id": attack_id, "technique": {"id": dte}}
        for attack_id, dte in (("T1059", "DTE0001"), ("T1300", "DTE0001"),
                               ("T1059", "DTE9999"))])   # no such node: no edge

    _write_json(raw / "ENGAGE" / "activities.json", [
        {"id": "EAC0001", "name": "a"}, {"id": "SAC0001", "name": "s"}])
    _write_json(raw / "ENGAGE" / "approaches.json", [])
    _write_json(raw / "ENGAGE" / "goals.json", [])
    _write_json(raw / "ENGAGE" / "attack_mapping.json", [
        {"attack_id": attack_id, "eac_id": activity}
        for attack_id, activity in (("T1059", "EAC0001"), ("T1562", "EAC0001"),
                                    ("T9999", "EAC0001"), ("T1059", "SAC0001"),
                                    ("T0807", "EAC0001"))])


def _write_mini_decisions(raw: Path) -> None:
    entry = {field: "x" for field in (
        "vendorProject", "product", "vulnerabilityName", "dateAdded",
        "shortDescription", "requiredAction", "dueDate")}
    _write_json(raw / "KEV" / "known_exploited_vulnerabilities.json", {
        "catalogVersion": "2026.02.01", "count": 2, "vulnerabilities": [
            {"cveID": "CVE-2025-0001", **entry}, {"cveID": "CVE-2025-0999", **entry}]})
    (raw / "EPSS").mkdir(parents=True, exist_ok=True)
    with gzip.open(raw / "EPSS" / "epss_scores-2026-02-01.csv.gz", "wt",
                   encoding="utf-8", newline="") as fh:
        fh.write("#model_version:v1,score_date:2026-02-01T12:00:00Z\n"
                 "cve,epss,percentile\n"
                 "CVE-2025-0001,0.1,0.5\nCVE-2025-0998,0.1,0.5\nCVE-2025-0999,0.1,0.5\n")


@pytest.fixture
def v13_raw(attck_raw: Path) -> Path:
    """attck_raw plus one small input per source. Expected figures: V13_EXPECTED."""
    _describe_attck(attck_raw)
    _write_mini_cves(attck_raw)
    _write_mini_xml(attck_raw)
    _write_mini_defences(attck_raw)
    _write_mini_decisions(attck_raw)
    return attck_raw


def _bridge(edges, rules, declared_by) -> Dict:
    return {"edges": edges, "rules": rules, "declaredBy": declared_by}


# Counted by hand from the tree above
V13_EXPECTED = {
    # CVE-0001 tie: the year record (Deferred, "tie-year-wins") is the one written
    "vulnStatus": {"Analyzed": 1, "Deferred": 1, "Modified": 1, "Rejected": 1},
    "description": {"nodes": 4, "chars": 13 + 3 + 3 + 4},
    "attack_description_chars": 12 + 6 + 5,      # T1059, T1574, T1574.001
    "car_description_chars": 8,
    "cvss2_with_severity": 2,                    # CVE-0001, CVE-0004; 0002 has none
    "bridges": {
        "IMPLEMENTS": _bridge(
            2, {"inherited_from_revoked": 1, "revoked_remap": 1, "subtechnique_rollup": 1},
            {"ATTCK": 1, "CAPEC": 2}),
        "MITIGATED_BY": _bridge(3, {"declared": 2, "revoked_remap": 1}, {"D3FEND": 3}),
        "DETECTED_BY": _bridge(2, {"declared": 1, "revoked_remap": 1}, {"CAR": 2}),
        "COUNTERED_BY": _bridge(1, {"declared": 1}, {"SHIELD": 1}),
        "DISRUPTS": _bridge(3, {"declared": 2, "revoked_remap": 1}, {"ENGAGE": 3}),
    },
    "counters": {
        "KEV.dropped_no_vulnerability": 1,
        "EPSS.dropped_no_vulnerability": 2,
        "SSVC.dropped_non_adp": 1,
        "SSVC.duplicates_collapsed": 1,
        "SSVC.dropped_no_vulnerability": 0,
        "CVSS.entries_not_selected": 2,          # CVE-0001 (modified record), 0004
        "CWE.caused_by_placeholder": 1,          # CVE-0001; 0002's older one is not read
        "CWE.caused_by_not_a_weakness": 1,       # CWE-16 of CVE-0001
        "ATTCK.skipped_revoked": 9,
        "ATTCK.implements_dropped_deprecated": 2,
        "ATTCK.implements_unresolved": 1,
        "D3FEND.mitigated_by_dropped_deprecated": 1,
        "D3FEND.mitigated_by_unresolved": 1,
        "CAR.detected_by_dropped": 1,
        "SHIELD.countered_by_dropped": 1,
        "ENGAGE.disrupts_dropped": 1,
    },
}
