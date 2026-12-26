"""
ETL loader for MITRE CAR (Cyber Analytics Repository) data.

Step 8 of the KGCS load order. Must run after load_attck (DETECTED_BY
requires Technique/SubTechnique nodes).

Node types created:
  - DetectionAnalytic  (analyticId unique key, e.g. "CAR-2019-11-003")

Relationships created:
  - (Technique)-[:DETECTED_BY]->(DetectionAnalytic)
  - (SubTechnique)-[:DETECTED_BY]->(DetectionAnalytic)

Data sources (already downloaded):
  - data/raw/car/analytics/*.yaml

Coverage property:
  The DETECTED_BY relationship carries a `coverageLevel` property
  sourced from coverage[].coverage in the YAML (e.g. "Moderate").
  Technique and SubTechnique nodes are matched without label
  discrimination using attackId alone. Where several citations land on one
  edge, the last declared one gives the level, else the last remapped one.

Revoked targets and provenance (spec 1.3.0, car-to-owl-v1.0.md "v1.3"):
  Every cited id goes through the shared revoked-by remap; deprecated and
  unresolved ones are dropped and counted. Each edge carries ruleIds, citedIds
  and declaredBy (bridge_provenance.py), replaced on every load, so missing
  bundles or an input that cannot be read fail the step before any write.
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

from .attck_revocations import LIVE, RevocationRemap
from .base import AbstractETL
from .bridge_provenance import Citation, resolve_citations
from .load_attck import load_revocation_remap

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Cypher statements
# ---------------------------------------------------------------------------

_CYPHER_ANALYTIC = """\
UNWIND $batch AS row
MERGE (da:DetectionAnalytic {analyticId: row.analyticId})
ON CREATE SET
    da.title       = row.title,
    da.description = row.description,
    da.platform    = row.platform
ON MATCH SET
    da.title = row.title
"""

_CYPHER_DETECTED_BY = """\
UNWIND $batch AS row
OPTIONAL MATCH (tt:Technique {attackId: row.attackId})
OPTIONAL MATCH (ts:SubTechnique {attackId: row.attackId})
WITH row, coalesce(tt, ts) AS t
WHERE t IS NOT NULL
MATCH (da:DetectionAnalytic {analyticId: row.source})
MERGE (t)-[r:DETECTED_BY]->(da)
SET r.coverageLevel = row.coverageLevel,
    r.ruleIds       = row.ruleIds,
    r.citedIds      = row.citedIds,
    r.declaredBy    = row.declaredBy
"""


# ---------------------------------------------------------------------------
# YAML extraction
# ---------------------------------------------------------------------------

def _load_analytic(path: Path):
    """Load a single CAR analytic YAML file.

    Returns (analytic_dict, [detected_by_records]), or (None, []) for a file
    that holds no analytic. Raises if the file cannot be read or parsed: a
    partial read must not reach the graph.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            return None, []

        analytic_id = data.get("id", "")
        if not analytic_id:
            return None, []

        analytic = {
            "analyticId":  analytic_id,
            "title":       data.get("title", ""),
            "description": data.get("description", "") or "",
            "platform":    ", ".join(data.get("platforms") or []),
        }

        rels: List[Dict] = []
        for cov in data.get("coverage") or []:
            technique_id = cov.get("technique", "")
            coverage_level = cov.get("coverage", "")

            # Link the parent technique
            if technique_id:
                rels.append({
                    "attackId":     technique_id,
                    "analyticId":   analytic_id,
                    "coverageLevel": coverage_level,
                })

            # Link any listed sub-techniques
            for sub_id in cov.get("subtechniques") or []:
                if sub_id:
                    rels.append({
                        "attackId":     sub_id,
                        "analyticId":   analytic_id,
                        "coverageLevel": coverage_level,
                    })

        return analytic, rels

    except Exception as exc:
        logger.error(f"[CAR] Failed reading {path}: {exc}")
        raise


def car_edges(
    rels: List[Dict], remap: RevocationRemap,
) -> Tuple[List[Dict], Dict[str, int]]:
    """DETECTED_BY rows from the [{attackId, analyticId, coverageLevel}] records.

    Returns:
        (rows, stats). One row per edge, {source (analyticId), attackId,
        ruleIds, citedIds, declaredBy, coverageLevel}; stats counts distinct
        (analyticId, cited id). coverageLevel is that of the last declared
        citation of the edge, else of the last remapped one, in input order.
    """
    rows, counts = resolve_citations(
        (Citation(r["analyticId"], r["attackId"], "CAR") for r in rels), remap
    )
    declared: Dict[Tuple[str, str], str] = {}
    remapped: Dict[Tuple[str, str], str] = {}
    for rel in rels:
        status, target = remap.resolve(rel["attackId"])
        if target is None:
            continue
        levels = declared if status == LIVE else remapped
        levels[(rel["analyticId"], target)] = rel["coverageLevel"]
    for row in rows:
        edge = (row["source"], row["attackId"])
        row["coverageLevel"] = declared[edge] if edge in declared else remapped[edge]
    return rows, {
        "detected_by_remapped": counts["remapped"],
        "detected_by_dropped":  counts["dropped_deprecated"] + counts["unresolved"],
    }


class CARLoader(AbstractETL):
    """ETL loader for CAR DetectionAnalytic nodes and DETECTED_BY edges."""

    @property
    def standard_name(self) -> str:
        return "CAR"

    def extract(self) -> Any:
        return None

    def transform(self, raw_data: Any) -> List[Dict]:
        return []

    def load_nodes(self, records: List[Dict]) -> Dict[str, Any]:
        return self._empty_result()

    def load_relationships(self, records: List[Dict]) -> Dict[str, Any]:
        return self._empty_result()

    def run(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "success": False,
            "errors":  [],
            "stats":   {
                "nodes_created": 0,
                "rels_created":  0,
                "files_loaded":  0,
                "detected_by_remapped": 0,
                "detected_by_dropped":  0,
            },
        }

        try:
            self.log_success("Starting CAR ETL")

            # CAR uses lowercase directory name
            car_dir = self.raw_data_dir / "car" / "analytics"
            if not car_dir.exists():
                # Fallback to uppercase
                car_dir = self.raw_data_dir / "CAR" / "analytics"
            if not car_dir.exists():
                self.log_error(f"CAR analytics directory not found under {self.raw_data_dir}")
                result["errors"].append("CAR analytics directory missing")
                return result

            yaml_files = sorted(car_dir.glob("*.yaml"))
            if not yaml_files:
                self.log_warning(f"No YAML files found in {car_dir}")
                result["success"] = True
                result["counters"] = {"CAR.detected_by_dropped": 0}
                return result

            # Read everything and remap before any write: an edge takes the
            # citations of the whole source
            analytics: List[Dict] = []
            rels: List[Dict] = []
            for path in yaml_files:
                analytic, file_rels = _load_analytic(path)
                if analytic:
                    analytics.append(analytic)
                    rels.extend(file_rels)
                    result["stats"]["files_loaded"] += 1

            remap = load_revocation_remap(self.raw_data_dir)
            if remap is None:
                self.log_error(
                    f"ATT&CK STIX bundles not found under {self.raw_data_dir}: "
                    "cannot apply the revoked-by remap to DETECTED_BY"
                )
                result["errors"].append("ATT&CK STIX bundles missing")
                return result
            edge_rows, edge_stats = car_edges(rels, remap)
            self.log_success(
                f"DETECTED_BY remap: {edge_stats['detected_by_remapped']} remapped "
                f"via revoked-by, {edge_stats['detected_by_dropped']} dropped "
                "(deprecated or unresolved id)"
            )

            errors: List[str] = []
            nodes_created = 0
            rels_created  = 0

            if analytics:
                r = self.writer.execute_batch(
                    _CYPHER_ANALYTIC, analytics, self.batch_size
                )
                nodes_created += r.get("nodes_created", 0)
                errors.extend(r.get("errors", []))
            self.log_success(f"DetectionAnalytic: {len(analytics)} nodes written")

            if edge_rows:
                r = self.writer.execute_batch(
                    _CYPHER_DETECTED_BY, edge_rows, self.batch_size
                )
                rels_created += r.get("rels_created", 0)
                errors.extend(r.get("errors", []))
            self.log_success(
                f"DETECTED_BY: {len(edge_rows)} sent, {rels_created} created"
            )

            result["stats"]["nodes_created"] = nodes_created
            result["stats"]["rels_created"]  = rels_created
            result["stats"].update(edge_stats)
            result["errors"]  = errors
            result["success"] = len(errors) == 0
            result["counters"] = {
                "CAR.detected_by_dropped": edge_stats["detected_by_dropped"],
            }

            if result["success"]:
                self.log_success(f"Complete: {result['stats']}")
            else:
                self.log_error(f"Completed with {len(errors)} errors")

        except Exception as exc:
            self.log_error(f"Unhandled exception: {exc}")
            result["errors"].append(str(exc))

        return result
