"""The record with the newest lastModified supplies the Vulnerability fields."""

from etl.load_cve import _CYPHER_VULNERABILITY


def _row(cve_id: str, last_modified: str, status: str, description: str) -> dict:
    return {
        "cveId": cve_id,
        "source": "nvd@nist.gov",
        "published": "2025-12-01T00:00:00.000",
        "lastModified": last_modified,
        "vulnStatus": status,
        "description": description,
    }


def test_older_record_never_overrides_the_newer_one(scratch_writer):
    newer = ("2026-02-01T00:00:00.000", "Rejected", "new")
    older = ("2026-01-01T00:00:00.000", "Analyzed", "old")
    rows = [
        _row("CVE-2026-0001", *newer),
        _row("CVE-2026-0001", *older),
        _row("CVE-2026-0002", *older),
        _row("CVE-2026-0002", *newer),
    ]

    # One record per transaction: the records of one CVE come from different NVD
    # files, and the loader writes each file on its own. Within a single
    # transaction the statement would not compare them with each other.
    result = scratch_writer.execute_batch(_CYPHER_VULNERABILITY, rows, batch_size=1)

    assert result["errors"] == []
    stored = scratch_writer.read_rows(
        "MATCH (v:Vulnerability) "
        "RETURN v.cveId AS cveId, v.lastModified AS lastModified, "
        "v.vulnStatus AS vulnStatus, v.description AS description "
        "ORDER BY cveId"
    )
    assert stored == [
        {"cveId": cve_id, "lastModified": newer[0],
         "vulnStatus": newer[1], "description": newer[2]}
        for cve_id in ("CVE-2026-0001", "CVE-2026-0002")
    ]
