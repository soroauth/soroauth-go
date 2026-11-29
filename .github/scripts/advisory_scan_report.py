#!/usr/bin/env python3
"""Report the advisory scan's findings and fail the build when there are any.

This reads the report the workflow's osv-scanner step wrote; it does not run
the scanner itself. The previous version did, with osv-scanner v1's argument
form (`osv-scanner <lockfile>...`), which v2 rejects with exit 127, and it
named only root-level lockfiles, so the nested modules under adapters/,
bindings/, examples/, integrations/, mutation/, server/ and testdata/ were
never scanned. It also parsed stdout as JSON without asking the scanner for
JSON, so a successful scan's human-readable output would not have parsed
either.

Exit status:
  0  the scan ran and found nothing
  1  the scan ran and found at least one vulnerability, or the report is
     missing or unreadable -- a report that cannot be read is never treated as
     a clean scan.
"""

import json
import sys
from pathlib import Path

DEFAULT_REPORT = Path("/tmp/osv.json")
SUMMARY_PATH = Path("/tmp/advisory-scan-results.json")


def severity_of(vulnerability):
    """Best available severity label for one vulnerability."""
    for entry in vulnerability.get("severity") or []:
        score = entry.get("score")
        if score:
            return f"{entry.get('type', 'score')}:{score}"
    database = vulnerability.get("database_specific") or {}
    return database.get("severity") or "unspecified"


def findings_from(report):
    """Flatten osv-scanner v2's results into one row per vulnerability."""
    rows = []
    for result in report.get("results") or []:
        source = (result.get("source") or {}).get("path", "unknown")
        for entry in result.get("packages") or []:
            package = entry.get("package") or {}
            for vulnerability in entry.get("vulnerabilities") or []:
                rows.append(
                    {
                        "source": source,
                        "ecosystem": package.get("ecosystem", "unknown"),
                        "package": package.get("name", "unknown"),
                        "version": package.get("version", "unknown"),
                        "id": vulnerability.get("id", "unknown"),
                        "severity": severity_of(vulnerability),
                        "summary": (vulnerability.get("summary") or "").strip(),
                    }
                )
    return rows


def main():
    report_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_REPORT

    if not report_path.exists():
        print(f"::error ::no scan report at {report_path}; refusing to report a clean scan")
        return 1
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as error:
        print(f"::error ::could not read {report_path}: {error}; refusing to report a clean scan")
        return 1

    rows = findings_from(report)
    sources = sorted({(result.get("source") or {}).get("path", "?") for result in report.get("results") or []})
    print(f"scanned {len(sources)} lockfile(s)")

    SUMMARY_PATH.write_text(json.dumps(rows, indent=2), encoding="utf-8")

    if not rows:
        print("no vulnerability findings")
        return 0

    print(f"::error ::{len(rows)} vulnerability finding(s)")
    for row in rows:
        print(f"  [{row['ecosystem']}] {row['package']} {row['version']} "
              f"{row['id']} ({row['severity']}) in {row['source']}")
        if row["summary"]:
            print(f"      {row['summary']}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
