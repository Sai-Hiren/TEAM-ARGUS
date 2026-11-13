# test_scanner_vs_manifest.py - checks Sai's Scanner against the manifest (ground truth).
# Run from the repo root:  python -m pytest tests -v
import json
from pathlib import Path

import pytest

from agents.scanner.estate_scan import scan_estate
from agents.scanner.tls_scan import scan_tls

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"

with open(ROOT / "tests" / "fixtures" / "manifest.json", encoding="utf-8") as f:
    MANIFEST = json.load(f)
with open(SANDBOX / "targets.json", encoding="utf-8") as f:
    TARGETS = json.load(f)["targets"]


@pytest.fixture(scope="module")
def estate():
    # One scan of all the .pem files, shared by the tests below
    return scan_estate(SANDBOX)


@pytest.fixture(scope="module")
def by_path(estate):
    return {c["source"]["path"]: c for c in estate["certificates"]}


def test_scanner_reads_all_25_certificates(estate):
    assert len(estate["certificates"]) == 25
    assert estate["errors"] == []


@pytest.mark.parametrize("entry", MANIFEST, ids=[e["file"] for e in MANIFEST])
def test_facts_match_manifest(entry, by_path):
    cert = by_path.get(entry["file"])
    assert cert is not None, "Scanner did not return " + entry["file"]
    got = {
        "subject_cn": cert["subject"]["common_name"],
        "key_bits": cert["public_key"]["size_bits"],
        "signature_hash": cert["signature_algorithm"]["hash"],
        "not_after": cert["not_after"],
    }
    for key, want in entry["expected_facts"].items():
        assert got[key] == want, key + ": expected " + str(want) + ", got " + str(got[key])


@pytest.mark.parametrize("target", TARGETS, ids=[t["name"] for t in TARGETS])
def test_live_server_serves_the_certificate_in_its_file(target, by_path):
    try:
        live = scan_tls(target["host"], target["port"])
    except OSError:
        pytest.skip("server not running on port " + str(target["port"]))
    from_file = by_path[target["cert_file"]]
    assert live["cert_id"] == from_file["cert_id"]