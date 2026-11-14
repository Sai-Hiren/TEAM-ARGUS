# revoke_certificate.py - marks the certificate a target is serving as revoked.
# Run:  python sandbox\actions\revoke_certificate.py --target payments --reason keyCompromise
import json
import sys
from datetime import datetime, timezone

import certio
from common import SANDBOX, finish, get_target

ACTION = "revoke_certificate"
REASONS = {"keyCompromise", "superseded", "cessationOfOperation", "unspecified"}
STATE = SANDBOX / "state"
REVOKED_FILE = STATE / "revoked.json"

# Part 1: read the arguments  (--target NAME  and optional  --reason REASON)
args = sys.argv[1:]
opts = {}
i = 0
while i < len(args):
    if args[i] in ("--target", "--reason") and i + 1 < len(args):
        opts[args[i]] = args[i + 1]
        i += 2
    else:
        finish(False, ACTION, "", "usage: --target NAME [--reason REASON]")
if "--target" not in opts:
    finish(False, ACTION, "", "usage: --target NAME [--reason REASON]")

name = opts["--target"]
reason = opts.get("--reason", "unspecified")
if reason not in REASONS:
    finish(False, ACTION, name, "refused: reason must be one of " + ", ".join(sorted(REASONS)))

target = get_target(ACTION, name)

# Part 2: read the certificate the target serves right now
try:
    fields = certio.read_fields(certio.fetch_served_pem(target))
except (OSError, RuntimeError) as e:
    finish(False, ACTION, name, "could not read served cert: " + str(e))

serial = fields["serial"]

# Part 3: load the revocation list (or start an empty one)
STATE.mkdir(exist_ok=True)
if REVOKED_FILE.exists():
    with open(REVOKED_FILE, encoding="utf-8") as f:
        doc = json.load(f)
else:
    doc = {"revoked": []}

# Part 4: already on the list? Then do nothing (safe to run twice)
for entry in doc["revoked"]:
    if entry["serial"] == serial:
        finish(True, ACTION, name, "already revoked", {"serial": serial})

# Part 5: add it and save
doc["revoked"].append({
    "serial": serial,
    "target": name,
    "subject": fields["subject"],
    "fingerprint_sha256": fields["sha256 Fingerprint"],
    "reason": reason,
    "revoked_at": datetime.now(timezone.utc).isoformat(),
})
with open(REVOKED_FILE, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)

finish(True, ACTION, name, "certificate revoked (" + reason + ")",
       {"serial": serial, "fingerprint_sha256": fields["sha256 Fingerprint"],
        "reason": reason, "list": "state/revoked.json"})