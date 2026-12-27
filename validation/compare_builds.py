"""
Compare two builds, count by count.

    python validation/compare_builds.py --base stats-base.json --new stats.json --expected expected-v13.json

--base and --new are outputs of `extract_neo4j_stats.py --json`; --expected is
the output of `expected_v13_deltas.py --json`. The five bridges into ATT&CK
must equal the offline expected values; every other label and relationship
type must equal the base.

Exit 0 when every row is ok; 1 otherwise, also for a name on one side only, a
count that errored, a coverage gap (something the stats script did not count),
a file that does not hold what the comparison needs, or --base and --new read
from the same database (each count would be compared with itself).
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List

BRIDGES = ("IMPLEMENTS", "MITIGATED_BY", "DETECTED_BY", "COUNTERED_BY", "DISRUPTS")
_SECTIONS = ("nodes", "relationships")


def compare(base: Dict, new: Dict, bridge_expected: Dict[str, int]) -> List[Dict]:
    """Rows {name, base, expected, new, ok}: one per label and relationship type.

    Raises ValueError when a side holds no counts, no coverage information or
    no database name, both sides name the same database, or bridge_expected does
    not give exactly the five bridges.
    """
    if set(bridge_expected) != set(BRIDGES):
        raise ValueError(
            f"expected bridges must be {', '.join(BRIDGES)}, got {sorted(bridge_expected)}")
    for side, stats in (("base", base), ("new", new)):
        missing = [key for key in ("database", *_SECTIONS) if not stats.get(key)]
        if "coverage_gaps" not in stats:
            missing.append("coverage_gaps")
        if missing:
            raise ValueError(f"{side} stats hold no {', '.join(missing)}: "
                             "write them with extract_neo4j_stats.py --json")
    if base["database"] == new["database"]:
        raise ValueError(
            f"base and new stats both come from database '{base['database']}': "
            "extract the base with NEO4J_DATABASE set to the earlier build")

    rows: List[Dict] = []
    for section in _SECTIONS:
        bridges = BRIDGES if section == "relationships" else ()
        for name in dict.fromkeys([*base[section], *new[section], *bridges]):
            before, after = base[section].get(name), new[section].get(name)
            expected = bridge_expected[name] if name in bridges else before
            # -1 is the stats script's mark for a count whose query errored
            ok = (before is not None and before >= 0
                  and after is not None and after >= 0 and after == expected)
            rows.append({"name": name, "base": before, "expected": expected,
                         "new": after, "ok": ok})
    for side, stats in (("base", base), ("new", new)):
        for problem in [*stats["coverage_gaps"], *stats.get("errors", [])]:
            rows.append({"name": f"{side}: {problem}", "base": None,
                         "expected": None, "new": None, "ok": False})
    return rows


def _read_json(path: str) -> Dict:
    """UTF-8, or the UTF-16 a Windows PowerShell `>` redirect writes."""
    data = Path(path).read_bytes()
    utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    return json.loads(data.decode("utf-16" if utf16 else "utf-8-sig"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", required=True, help="stats JSON of the reference build")
    parser.add_argument("--new", required=True, help="stats JSON of the build under test")
    parser.add_argument("--expected", required=True, help="expected_v13_deltas.py --json output")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")

    expected = _read_json(args.expected)
    base, new = _read_json(args.base), _read_json(args.new)
    bridge_expected = {name: figures["edges"] for name, figures in expected["bridges"].items()}
    try:
        rows = compare(base, new, bridge_expected)
    except ValueError as exc:
        print(f"REFUSED: {exc}")
        return 1
    print(f"Base: {base['database']}. New: {new['database']}.\n")

    print("| Name | Base | Expected | New | |\n| --- | ---: | ---: | ---: | --- |")
    for row in rows:
        cells = ["-" if row[k] is None else f"{row[k]:,}" for k in ("base", "expected", "new")]
        print(f"| {row['name']} | {' | '.join(cells)} | {'' if row['ok'] else '**DIFF**'} |")
    bad = [row for row in rows if not row["ok"]]
    print(f"\n{f'{len(bad)} DIFFERENCES' if bad else 'EQUAL'} ({len(rows)} rows)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
