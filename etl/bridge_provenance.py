"""
Provenance of the bridge edges into ATT&CK (kgcs-spec 1.3.0, ADR-0009).

`IMPLEMENTS`, `MITIGATED_BY`, `DETECTED_BY`, `COUNTERED_BY` and `DISRUPTS`
carry three index-aligned lists, one entry per declaration behind the edge:
`ruleIds` (the rule that turned the declaration into the edge), `citedIds`
(the ATT&CK id as the source cites it) and `declaredBy` (the source).

Each cited id goes through the shared revoked-by remap (attck_revocations.py)
and then, for `IMPLEMENTS` only, through the sub-technique -> parent roll-up.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .attck_revocations import DEPRECATED, REMAPPED, UNRESOLVED, RevocationRemap

# Closed vocabularies of shapes/derivation.shacl.ttl
RULES: Tuple[str, ...] = (
    "declared",
    "subtechnique_rollup",
    "revoked_remap",
    "revoked_remap+subtechnique_rollup",
    "inherited_from_revoked",
    "inherited_from_revoked+subtechnique_rollup",
)
DECLARERS: Tuple[str, ...] = ("CAPEC", "ATTCK", "D3FEND", "CAR", "SHIELD", "ENGAGE")


@dataclass(frozen=True)
class Citation:
    """One declaration: `declared_by` links `source` to the ATT&CK id `cited_id`."""

    source: str             # id of the node at the other end of the edge
    cited_id: str
    declared_by: str
    inherited: bool = False  # the reference sits on a revoked or deprecated object


def resolve_citations(
    citations: Iterable[Citation],
    remap: RevocationRemap,
    rollup_to: Optional[Set[str]] = None,
) -> Tuple[List[Dict], Dict[str, int]]:
    """Turn citations into one row per edge, with its three provenance lists.

    Args:
        rollup_to: None for no roll-up. A set of live techniques moves a
            sub-technique to its parent; a target whose technique is not in
            the set is unresolved.

    Returns:
        (rows, counts). Rows are {source, attackId, ruleIds, citedIds,
        declaredBy}, sorted by (source, attackId), their entries by
        (declaredBy, citedId, ruleId). counts holds citations, remapped,
        dropped_deprecated and unresolved, per distinct
        (declared_by, source, cited_id).
    """
    counts = {"citations": 0, "remapped": 0, "dropped_deprecated": 0, "unresolved": 0}
    seen: Set[Tuple[str, str, str]] = set()
    # (source, attackId) -> {(declaredBy, citedId, ruleId)}
    edges: Dict[Tuple[str, str], Set[Tuple[str, str, str]]] = {}

    for c in set(citations):
        key = (c.declared_by, c.source, c.cited_id)
        first = key not in seen
        seen.add(key)
        counts["citations"] += first

        status, target = remap.resolve(c.cited_id)
        if status == DEPRECATED:
            counts["dropped_deprecated"] += first
            continue
        if status == UNRESOLVED:
            counts["unresolved"] += first
            continue

        rules = []
        if status == REMAPPED:
            rules.append("inherited_from_revoked" if c.inherited else "revoked_remap")
        if rollup_to is not None:
            technique = target.split(".", 1)[0]
            if technique not in rollup_to:
                counts["unresolved"] += first
                continue
            if technique != target:
                rules.append("subtechnique_rollup")
                target = technique
        if status == REMAPPED:
            counts["remapped"] += first

        edges.setdefault((c.source, target), set()).add(
            (c.declared_by, c.cited_id, "+".join(rules) or "declared")
        )

    rows = []
    for (source, attack_id), entries in sorted(edges.items()):
        declared_by, cited_ids, rule_ids = zip(*sorted(entries))
        rows.append({
            "source": source,
            "attackId": attack_id,
            "ruleIds": list(rule_ids),
            "citedIds": list(cited_ids),
            "declaredBy": list(declared_by),
        })
    return rows, counts
