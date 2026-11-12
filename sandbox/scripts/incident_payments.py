# incident_payments.py - plays the "payments private key leaked" incident, start to finish.
# Reference run for QA and a fallback demo. Run:  python sandbox\scripts\incident_payments.py
import json
import subprocess
import sys
from pathlib import Path

SANDBOX = Path(__file__).resolve().parent.parent
ACTIONS = SANDBOX / "actions"
TOTAL = 7


def run(script, *args):
    r = subprocess.run(
        [sys.executable, str(ACTIONS / script), *args],
        capture_output=True, text=True,
    )
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "detail": "no valid JSON: " + r.stderr.strip()[-200:], "data": {}}


def fail(n, why):
    print("INCIDENT RESPONSE FAILED at step " + str(n) + ": " + why)
    sys.exit(1)


def step(n, label, script, *args):
    result = run(script, *args)
    ok = result.get("ok")
    print("[" + str(n) + "/" + str(TOTAL) + "] " + ("OK   " if ok else "FAIL ")
          + label + ": " + str(result.get("detail")))
    if not ok:
        fail(n, str(result.get("detail")))
    return result.get("data", {})


print("INCIDENT: the private key of payments.argus.local is reported leaked")
print("-" * 60)

before = step(1, "read the certificate being served now", "check_certificate_status.py",
              "--target", "payments")
print("        before: " + before["fingerprint_sha256"][:11] + "...")

step(2, "revoke the old certificate", "revoke_certificate.py",
     "--target", "payments", "--reason", "keyCompromise")

issued = step(3, "issue a new certificate (new key pair)", "issue_certificate.py",
              "--target", "payments")
print("        new:    " + issued["fingerprint_sha256"][:11] + "...")

step(4, "deploy the new certificate", "deploy_certificate.py", "--target", "payments")
step(5, "reload nginx", "reload_server.py", "--target", "payments")

after = step(6, "read the certificate being served now", "check_certificate_status.py",
             "--target", "payments")
if after["fingerprint_sha256"] == before["fingerprint_sha256"]:
    fail(6, "the server still serves the OLD certificate")
if after["fingerprint_sha256"] != issued["fingerprint_sha256"]:
    fail(6, "the server serves a certificate that was not the one issued")
print("        after:  " + after["fingerprint_sha256"][:11] + "...  (changed, matches the new certificate)")

step(7, "notify the owner", "notify_owner.py",
     "--target", "payments", "--severity", "critical",
     "--subject", "Payments certificate replaced",
     "--message", "Key compromise suspected. The old certificate was revoked and a new one is now live. No action needed.")

print("-" * 60)
print("INCIDENT RESOLVED: " + before["fingerprint_sha256"][:11] + "... -> "
      + after["fingerprint_sha256"][:11] + "...")