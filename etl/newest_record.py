"""
Counts taken from the newest record of each CVE (spec 1.3.0,
mapping-coverage-matrix-v1.3.md, "Load counters").

A CVE can have a record in nvdcve-2.0-modified.json and another in its year
file. The NVD-derived counters (CVSS.*, SSVC.*, CWE.*) count the one with the
greatest lastModified only.
"""

from collections import Counter
from typing import Dict, Mapping, Tuple


class NewestRecordCounter:
    """Sum per-record counts, one record per CVE.

    The modified feed must be read first: its records (a few thousand) are
    remembered, and a year-file record replaces one only when its lastModified
    is strictly greater. A CVE outside the modified feed has one record, in one
    year file, so its counts are summed at once.

    add() must be called for every record, also when it has nothing to count:
    a newer record with nothing replaces an older one with something.
    """

    def __init__(self) -> None:
        self._remembered: Dict[str, Tuple[str, Mapping[str, int]]] = {}
        self._others: Counter = Counter()

    def add(
        self,
        cve_id: str,
        last_modified: str,
        counts: Mapping[str, int],
        from_modified: bool,
    ) -> None:
        previous = self._remembered.get(cve_id)
        if previous is None:
            if from_modified:
                self._remembered[cve_id] = (last_modified, dict(counts))
            else:
                self._others.update(counts)
        elif last_modified > previous[0]:
            self._remembered[cve_id] = (last_modified, dict(counts))

    def totals(self) -> Counter:
        """The sum so far; a name never counted reads as 0."""
        total = Counter(self._others)
        for _, counts in self._remembered.values():
            total.update(counts)
        return total
