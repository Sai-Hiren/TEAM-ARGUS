"""One-command estate report.

Scans the bundled sandbox estate, runs every Analyst check, prints a short
summary, and writes findings.json.

    python -m agents.report

Nothing here touches a network outside localhost, and nothing needs a key.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from agents.analyst.checks import ALL_CHECKS
from agents.analyst.runner import analyse, health_score
from agents.scanner.estate_scan import scan_estate

ROOT = Path(__file__).resolve().parent.parent
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def dotfill(label, value, width=52):
    tail = f" {value}"
    dots = "." * max(3, width - len(label) - len(tail))
    return f"{label} {dots}{tail}"


def main():
    estate = ROOT / "sandbox"
    if not estate.exists():
        print(f"sandbox estate not found at {estate}", file=sys.stderr)
        return 1

    result = scan_estate(estate)
    certs = result["certificates"] if isinstance(result, dict) else result
    now = datetime.now(timezone.utc)

    findings = analyse(certs, now)
    health = health_score(findings, len(certs))

    print(dotfill("Scanning sandbox/estate", f"{len(certs)} certificates"))
    print(dotfill(f"Running {len(ALL_CHECKS)} policy checks", f"{len(findings)} findings"))
    print(dotfill("Scoring", f"{health['score']} / 100"))
    print()

    ordered = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["subject"]))
    for f in ordered[:10]:
        print(f"  {f['severity'].upper():<9} {f['check_id']:<22} {f['subject']}")

    if len(ordered) > 10:
        print(f"  ... {len(ordered) - 10} more")

    by_sev = health["findings_by_severity"]
    print()
    print(f"  {by_sev['critical']} critical · {by_sev['high']} high · "
          f"{by_sev['medium']} medium · {by_sev['low']} low")

    out = {
        "schema_version": "1.0",
        "analysed_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "findings": findings,
        "health": health,
    }
    with open(ROOT / "findings.json", "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    print()
    print("  wrote findings.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
