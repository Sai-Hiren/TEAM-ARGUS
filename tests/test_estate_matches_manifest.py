"""Guard: the scanned estate must match the manifest ground truth exactly.

This is the check that would have caught the `mismatch` target disappearing
from TARGET_PLAN in build_estate.py — a rebuild silently dropped the target,
so HOSTNAME_MISMATCH stopped firing and the suite still went green.

Two independent things are asserted:

1. every deployment target named in targets.json is reachable through the
   scan (i.e. certs carry the deployments the checks need)
2. detected check_ids == expected check_ids, per certificate, with nothing
   extra and nothing missing
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agents.analyst.checks import ALL_CHECKS
from agents.scanner.estate_scan import scan_estate

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"


def _stem(path: str) -> str:
    return path.replace("\\", "/").split("/")[-1]


@pytest.fixture(scope="module")
def scanned():
    result = scan_estate(SANDBOX)
    certs = result["certificates"] if isinstance(result, dict) else result
    by_name = {_stem(c["source"]["path"]): c for c in certs}
    return by_name


@pytest.fixture(scope="module")
def manifest():
    with open(ROOT / "tests" / "fixtures" / "manifest.json", encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def targets():
    with open(SANDBOX / "targets.json", encoding="utf-8") as fh:
        return json.load(fh)["targets"]


def detected(cert, now):
    found = set()
    for check in ALL_CHECKS:
        finding = check(cert, now)
        if finding:
            found.add(finding["check_id"])
    return found


def test_targets_json_lists_every_planned_target(targets):
    names = {t["name"] for t in targets}
    # The mismatch target was lost once because only add_mismatch_target.py
    # knew about it. Pin the count and the specific name.
    assert len(targets) == 10, f"expected 10 targets, got {len(targets)}: {sorted(names)}"
    assert "mismatch" in names


def test_every_target_hostname_resolves_to_a_certificate(targets, scanned):
    missing = []
    for t in targets:
        cert = scanned.get(Path(t["cert_file"]).name)
        if cert is None:
            missing.append((t["name"], "no certificate file"))
            continue
        deps = {d["target"] for d in cert.get("deployments", [])}
        if t["name"] not in deps:
            missing.append((t["name"], f"no deployment entry, has {sorted(deps)}"))
    assert not missing, f"targets without deployment data: {missing}"


def test_detected_findings_match_manifest_exactly(scanned, manifest):
    now = datetime.now(timezone.utc)
    problems = []
    expected_total = 0

    for entry in manifest:
        name = _stem(entry["file"])
        cert = scanned.get(name)
        assert cert is not None, f"manifest lists {name} but the scan did not find it"

        want = set(entry.get("expected_findings", []))
        expected_total += len(want)
        got = detected(cert, now)

        missing = want - got
        extra = got - want
        if missing:
            problems.append(f"{name}: missing {sorted(missing)}")
        if extra:
            problems.append(f"{name}: unexpected {sorted(extra)}")

    assert expected_total == 17, f"manifest should describe 17 planted faults, has {expected_total}"
    assert not problems, "estate drifted from the manifest:\n  " + "\n  ".join(problems)
