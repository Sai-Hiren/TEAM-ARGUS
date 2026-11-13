import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agents.analyst.checks import ALL_CHECKS, parse_time
from agents.scanner.estate_scan import scan_estate

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"

with open(ROOT / "tests" / "fixtures" / "manifest.json", encoding="utf-8") as f:
    MANIFEST = json.load(f)

CHAIN_GAP = pytest.mark.xfail(
    reason="Analyst has no CHAIN_INCOMPLETE / CHAIN_MISORDERED check yet",
    strict=False,
)
KNOWN_GAPS = {"CHAIN_INCOMPLETE", "CHAIN_MISORDERED"}


def short(entry):
    return entry["file"].split("/")[-1]


def make_params():
    params = []
    for entry in MANIFEST:
        marks = [CHAIN_GAP] if set(entry["expected_findings"]) & KNOWN_GAPS else []
        params.append(pytest.param(entry, id=short(entry), marks=marks))
    return params


@pytest.fixture(scope="module")
def certs_by_name():
    result = scan_estate(SANDBOX)
    certs = result["certificates"] if isinstance(result, dict) else result
    return {c["source"]["path"].replace("\\", "/").split("/")[-1]: c for c in certs}


def pick_now(cert, expected):
    expires = parse_time(cert["not_after"])
    if "EXPIRED_CERT" in expected:
        return expires + timedelta(days=1)
    if "EXPIRING_SOON" in expected:
        return expires - timedelta(days=3)
    return datetime.now(timezone.utc)


@pytest.mark.parametrize("entry", make_params())
def test_analyst_flags_exactly_the_planted_faults(entry, certs_by_name):
    cert = certs_by_name[short(entry)]
    expected = set(entry["expected_findings"])
    now = pick_now(cert, expected)
    found = set()
    for check in ALL_CHECKS:
        finding = check(cert, now)
        if finding:
            found.add(finding["check_id"])
    assert found == expected