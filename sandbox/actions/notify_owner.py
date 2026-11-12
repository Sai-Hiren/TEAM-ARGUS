# notify_owner.py - sends a (simulated) notification to a target's owner.
# It appends to state/outbox.jsonl; no real email is sent.
# Run:  python sandbox\actions\notify_owner.py --target payments --severity critical --subject "..." --message "..."
import json
import sys
import uuid
from datetime import datetime, timezone

from common import SANDBOX, finish, get_target

ACTION = "notify_owner"
USAGE = "usage: --target NAME --subject TEXT --message TEXT [--severity info|low|medium|high|critical]"
SEVERITIES = {"info", "low", "medium", "high", "critical"}
ALLOWED = {"--target", "--subject", "--message", "--severity"}

args = sys.argv[1:]
opts = {}
i = 0
while i < len(args):
    if args[i] in ALLOWED and i + 1 < len(args):
        opts[args[i]] = args[i + 1]
        i += 2
    else:
        finish(False, ACTION, "", USAGE)
for required in ("--target", "--subject", "--message"):
    if required not in opts:
        finish(False, ACTION, opts.get("--target", ""), USAGE)

name = opts["--target"]
subject = opts["--subject"]
message = opts["--message"]
severity = opts.get("--severity", "medium")

target = get_target(ACTION, name)

if severity not in SEVERITIES:
    finish(False, ACTION, name, "refused: severity must be one of " + ", ".join(sorted(SEVERITIES)))
if not subject.strip() or len(subject) > 120:
    finish(False, ACTION, name, "refused: subject must be 1 to 120 characters")
if not message.strip() or len(message) > 1000:
    finish(False, ACTION, name, "refused: message must be 1 to 1000 characters")
if "BEGIN " in subject + message or "PRIVATE KEY" in (subject + message).upper():
    finish(False, ACTION, name, "refused: message looks like it contains key material")

entry = {
    "id": uuid.uuid4().hex[:8],
    "time": datetime.now(timezone.utc).isoformat(),
    "to": target["owner"],
    "from": "argus-agent@argus.local",
    "target": name,
    "severity": severity,
    "subject": subject,
    "message": message,
}

state = SANDBOX / "state"
state.mkdir(exist_ok=True)
with open(state / "outbox.jsonl", "a", encoding="utf-8") as f:
    f.write(json.dumps(entry) + "\n")

finish(True, ACTION, name, "notification queued for " + target["owner"], {
    "id": entry["id"],
    "to": target["owner"],
    "severity": severity,
    "outbox": "state/outbox.jsonl",
})