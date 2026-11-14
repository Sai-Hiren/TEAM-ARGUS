import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"
STATE = SANDBOX / "state"


def run(script, *args, timeout=300):
    return subprocess.run(
        [sys.executable, str(SANDBOX / script), *args],
        cwd=ROOT, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )


def served_fingerprint():
    out = run("actions/check_certificate_status.py", "--target", "payments", timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr
    reply = json.loads(out.stdout.strip().splitlines()[-1])
    return reply["data"]["fingerprint_sha256"]


def docker_is_running():
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=30)
        return r.returncode == 0
    except Exception:
        return False


@pytest.fixture(scope="module")
def incident():
    if not (SANDBOX / "estate" / "private").exists():
        pytest.skip("no private CA folder here (this copy has no keys)")
    if not docker_is_running():
        pytest.skip("Docker is not running")

    reset = run("scripts/reset_demo.py")
    assert "RESET OK" in reset.stdout, reset.stdout + reset.stderr

    before = served_fingerprint()
    result = run("scripts/incident_payments.py")
    after = served_fingerprint()

    revoked_file = STATE / "revoked.json"
    outbox_file = STATE / "outbox.jsonl"
    revoked = json.loads(revoked_file.read_text(encoding="utf-8")) if revoked_file.exists() else None
    outbox_text = outbox_file.read_text(encoding="utf-8") if outbox_file.exists() else ""
    outbox = [json.loads(x) for x in outbox_text.splitlines() if x.strip()]

    yield {
        "result": result, "before": before, "after": after,
        "revoked": revoked, "outbox": outbox, "outbox_text": outbox_text,
    }

    run("scripts/reset_demo.py")


def test_incident_script_reports_success(incident):
    assert incident["result"].returncode == 0
    assert "INCIDENT RESOLVED" in incident["result"].stdout


def test_served_certificate_changed(incident):
    assert incident["before"] != incident["after"]


def test_revoked_json_holds_the_old_certificate(incident):
    entries = incident["revoked"]["revoked"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["target"] == "payments"
    assert entry["fingerprint_sha256"] == incident["before"]
    assert entry["reason"] == "keyCompromise"


def test_new_certificate_is_not_revoked(incident):
    revoked_prints = [e["fingerprint_sha256"] for e in incident["revoked"]["revoked"]]
    assert incident["after"] not in revoked_prints


def test_outbox_has_one_critical_message_to_the_owner(incident):
    assert len(incident["outbox"]) == 1
    msg = incident["outbox"][0]
    assert msg["to"] == "payments-api-team@argus.local"
    assert msg["severity"] == "critical"
    assert msg["target"] == "payments"


def test_outbox_contains_no_key_material(incident):
    assert "BEGIN " not in incident["outbox_text"]
    assert "PRIVATE KEY" not in incident["outbox_text"]