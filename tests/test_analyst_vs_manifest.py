import json
from datetime import timedelta
from pathlib import Path

import pytest

from agents.analyst.checks import ALL_CHECKS, parse_time
from agents.scanner.estate_scan import scan_estate

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"

with open(ROOT / "tests" / "fixtures" / "manifest.json", encoding="utf-8") as f:
    MANIFEST = json.load(f)


def run_checks(cert, now):
    """Run every Analyst check; return {check_id: severity}."""
    found = {}
    for check in ALL_CHECKS:
        finding = check(cert, now)
        if finding:
            found[finding["check_id"]] = finding["severity"]
    return found


@pytest.fixture(scope="module")
def certs_by_name():
    result = scan_estate(SANDBOX)
    certs = result["certificates"] if isinstance(result, dict) else result
    out = {}
    for c in certs:
        name = c["source"]["path"].replace("\\", "/").split("/")[-1]
        out[name] = c
    return out


EXPIRY_CASES = [
    ("expiring5.pem", 5, "high"),
    ("expiring5b.pem", 5, "high"),
    ("expiring12.pem", 12, "medium"),
    ("expiring12b.pem", 12, "medium"),
    ("expiring25.pem", 25, "low"),
    ("expiring25b.pem", 25, "low"),
]


@pytest.mark.parametrize("name,days,severity", EXPIRY_CASES)
def test_expiring_soon_severity(name, days, severity, certs_by_name):
    cert = certs_by_name[name]
    now = parse_time(cert["not_after"]) - timedelta(days=days, hours=12)
    found = run_checks(cert, now)
    assert found.get("EXPIRING_SOON") == severity
    assert "EXPIRED_CERT" not in found


@pytest.mark.parametrize("name", ["expired1.pem", "expired2.pem"])
def test_expired_is_critical(name, certs_by_name):
    cert = certs_by_name[name]
    now = parse_time(cert["not_after"]) + timedelta(days=1)
    found = run_checks(cert, now)
    assert found.get("EXPIRED_CERT") == "critical"
    assert "EXPIRING_SOON" not in found


def test_more_than_30_days_left_is_not_flagged(certs_by_name):
    cert = certs_by_name["expiring25.pem"]
    now = parse_time(cert["not_after"]) - timedelta(days=31, hours=12)
    assert "EXPIRING_SOON" not in run_checks(cert, now)