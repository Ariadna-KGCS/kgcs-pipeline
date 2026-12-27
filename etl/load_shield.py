"""
ETL loader for MITRE SHIELD deception technique data.

Step 9 of the KGCS load order. Must run after load_attck (COUNTERED_BY
requires Technique/SubTechnique nodes).

Node types created:
  - DeceptionTechnique  (techniqueId unique key, e.g. "DTE0001")

Relationships created:
  - (Technique)-[:COUNTERED_BY]->(DeceptionTechnique)
  - (SubTechnique)-[:COUNTERED_BY]->(DeceptionTechnique)

Data sources (already downloaded):
  - data/raw/SHIELD/techniques.json      (DTE node definitions)
  - data/raw/SHIELD/attack_mapping.json  (SHIELD → ATT&CK mappings)

Schema probe:
  attack_mapping.json first key is checked to confirm it matches a
  T#### pattern before full processing begins. If the schema is
  unexpected, the loader aborts with a diagnostic error.

Expected attack_mapping.json structure (probe checks first key):
  {
    "T1001": [{"shield_techniques": [{"id": "DTE0015"}, ...]}],
    ...
  }

Revoked targets and provenance (spec 1.3.0, shield-to-owl-v1.0.md "v1.3"):
  Every cited id goes through the shared revoked-by remap; deprecated and
  unresolved ones are dropped, and countered_by_dropped counts the mapping
  records dropped, repeats included. Each edge carries ruleIds, citedIds
  and declaredBy (bridge_provenance.py), replaced on every load, so missing
  bundles or an input that cannot be read fail the step before any write.
"""

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .attck_revocations import DEPRECATED, UNRESOLVED, RevocationRemap
from .base import AbstractETL
from .bridge_provenance import Citation, resolve_citations
from .load_attck import load_revocation_remap

logger = logging.getLogger(__name__)

_TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")

# ---------------------------------------------------------------------------
# Cypher statements
# ---------------------------------------------------------------------------

_CYPHER_DECEPTION_TECH = """\
UNWIND $batch AS row
MERGE (dt:DeceptionTechnique {techniqueId: row.techniqueId})
ON CREATE SET
    dt.name        = row.name,
    dt.description = row.description
ON MATCH SET
    dt.name = row.name
"""

_CYPHER_COUNTERED_BY = """\
UNWIND $batch AS row
OPTIONAL MATCH (tt:Technique {attackId: row.attackId})
OPTIONAL MATCH (ts:SubTechnique {attackId: row.attackId})
WITH row, coalesce(tt, ts) AS t
WHERE t IS NOT NULL
MATCH (dt:DeceptionTechnique {techniqueId: row.source})
MERGE (t)-[r:COUNTERED_BY]->(dt)
SET r.ruleIds    = row.ruleIds,
    r.citedIds   = row.citedIds,
    r.declaredBy = row.declaredBy
"""


# ---------------------------------------------------------------------------
# Extraction helpers
# ---------------------------------------------------------------------------

def _load_techniques(path: Path) -> Dict[str, Dict]:
    """Load DTE technique definitions; return {techniqueId: record}.

    Raises if the file cannot be read or parsed: the edges to a missing node
    would be lost without a word.
    """
    out: Dict[str, Dict] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        # techniques.json may be a list or dict keyed by ID
        items = raw if isinstance(raw, list) else raw.values()
        for item in items:
            if not isinstance(item, dict):
                continue
            tid = item.get("id", "")
            if not tid:
                continue
            out[tid] = {
                "techniqueId":  tid,
                "name":         item.get("name", ""),
                "description":  item.get("description", "") or "",
            }
    except Exception as exc:
        logger.error(f"[SHIELD] Failed reading {path}: {exc}")
        raise
    return out


def _probe_and_load_mapping(
    path: Path,
) -> Tuple[bool, Dict[str, List[str]]]:
    """Load attack_mapping.json with schema probe.

    Actual format: a list of {attack_id, technique: {id: "DTE####", ...}} entries.
    Returns (schema_ok, {attackId: [techniqueId, ...]}), one list entry per
    mapping record: a repeated record stays repeated.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            mapping_raw = json.load(fh)

        if not isinstance(mapping_raw, list) or not mapping_raw:
            logger.error("[SHIELD] attack_mapping.json is not a non-empty list")
            return False, {}

        # Schema probe: first item must have 'attack_id' key matching T#### pattern
        first_item = mapping_raw[0]
        if not isinstance(first_item, dict) or "attack_id" not in first_item:
            logger.error("[SHIELD] attack_mapping.json first item missing 'attack_id'")
            return False, {}

        first_attack_id = first_item.get("attack_id", "")
        if not _TECHNIQUE_ID_PATTERN.match(first_attack_id):
            logger.error(
                f"[SHIELD] Unexpected attack_mapping.json schema — "
                f"first attack_id '{first_attack_id}' does not match T#### pattern"
            )
            return False, {}

        # Build {attackId: [dte_ids]} from flat list
        out: Dict[str, List[str]] = {}
        for item in mapping_raw:
            if not isinstance(item, dict):
                continue
            attack_id = item.get("attack_id", "")
            if not attack_id:
                continue
            technique = item.get("technique", {})
            dte_id = technique.get("id", "") if isinstance(technique, dict) else ""
            if dte_id:
                out.setdefault(attack_id, []).append(dte_id)

        return True, out

    except Exception as exc:
        logger.error(f"[SHIELD] Failed loading attack_mapping.json: {exc}")
        return False, {}


def shield_edges(
    mapping: Dict[str, List[str]], remap: RevocationRemap,
) -> Tuple[List[Dict], Dict[str, int]]:
    """COUNTERED_BY rows from the {attackId: [techniqueId, ...]} mapping.

    Returns:
        (rows, stats). One row per edge, {source (DTE techniqueId), attackId,
        ruleIds, citedIds, declaredBy}. countered_by_remapped counts distinct
        (techniqueId, cited id); countered_by_dropped counts the mapping
        records that give no edge (mapping-coverage-matrix-v1.3.md).
    """
    rows, counts = resolve_citations(
        (
            Citation(dte_id, attack_id, "SHIELD")
            for attack_id, dte_ids in mapping.items()
            for dte_id in dte_ids
        ),
        remap,
    )
    dropped = sum(
        len(dte_ids) for attack_id, dte_ids in mapping.items()
        if remap.resolve(attack_id)[0] in (DEPRECATED, UNRESOLVED)
    )
    return rows, {
        "countered_by_remapped": counts["remapped"],
        "countered_by_dropped":  dropped,
    }


class SHIELDLoader(AbstractETL):
    """ETL loader for SHIELD DeceptionTechnique nodes and COUNTERED_BY edges."""

    @property
    def standard_name(self) -> str:
        return "SHIELD"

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
                "countered_by_remapped": 0,
                "countered_by_dropped":  0,
            },
        }

        try:
            self.log_success("Starting SHIELD ETL")

            shield_dir   = self.raw_data_dir / "SHIELD"
            tech_path    = shield_dir / "techniques.json"
            mapping_path = shield_dir / "attack_mapping.json"

            for p in (tech_path, mapping_path):
                if not p.exists():
                    self.log_error(f"Missing: {p}")
                    result["errors"].append(f"Missing: {p}")
                    return result

            # Load DTE node definitions
            dte_nodes = _load_techniques(tech_path)
            if not dte_nodes:
                self.log_warning("No DTE node definitions found")

            # Schema probe + load mapping
            schema_ok, mapping = _probe_and_load_mapping(mapping_path)
            if not schema_ok:
                result["errors"].append(
                    "SHIELD attack_mapping.json schema is unexpected — aborting"
                )
                return result

            # Remap before any write
            remap = load_revocation_remap(self.raw_data_dir)
            if remap is None:
                self.log_error(
                    f"ATT&CK STIX bundles not found under {self.raw_data_dir}: "
                    "cannot apply the revoked-by remap to COUNTERED_BY"
                )
                result["errors"].append("ATT&CK STIX bundles missing")
                return result
            edge_rows, edge_stats = shield_edges(mapping, remap)
            self.log_success(
                f"COUNTERED_BY remap: {edge_stats['countered_by_remapped']} remapped "
                f"via revoked-by, {edge_stats['countered_by_dropped']} dropped "
                "(deprecated or unresolved id)"
            )

            errors: List[str] = []
            nodes_created = 0
            rels_created  = 0

            # Write DeceptionTechnique nodes
            if dte_nodes:
                r = self.writer.execute_batch(
                    _CYPHER_DECEPTION_TECH,
                    list(dte_nodes.values()),
                    self.batch_size,
                )
                nodes_created += r.get("nodes_created", 0)
                errors.extend(r.get("errors", []))
            self.log_success(f"DeceptionTechnique: {len(dte_nodes)} nodes written")

            # Write COUNTERED_BY relationships
            if edge_rows:
                r = self.writer.execute_batch(
                    _CYPHER_COUNTERED_BY, edge_rows, self.batch_size
                )
                rels_created += r.get("rels_created", 0)
                errors.extend(r.get("errors", []))
            self.log_success(
                f"COUNTERED_BY: {len(edge_rows)} sent, {rels_created} created"
            )

            result["stats"]["nodes_created"] = nodes_created
            result["stats"]["rels_created"]  = rels_created
            result["stats"].update(edge_stats)
            result["errors"]  = errors
            result["success"] = len(errors) == 0
            result["counters"] = {
                "SHIELD.countered_by_dropped": edge_stats["countered_by_dropped"],
            }

            if result["success"]:
                self.log_success(f"Complete: {result['stats']}")
            else:
                self.log_error(f"Completed with {len(errors)} errors")

        except Exception as exc:
            self.log_error(f"Unhandled exception: {exc}")
            result["errors"].append(str(exc))

        return result
