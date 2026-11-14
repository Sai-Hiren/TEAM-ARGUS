# common.py - shared helpers for all ARGUS action scripts.
import json
import sys
from pathlib import Path

# sandbox/ folder = the parent of the actions/ folder this file lives in
SANDBOX = Path(__file__).resolve().parent.parent
TARGETS_FILE = SANDBOX / "targets.json"


def load_targets():
    with open(TARGETS_FILE, encoding="utf-8") as f:
        return json.load(f)["targets"]


def finish(ok, action, target, detail, data=None):
    # Print exactly one line of JSON, then exit 0 (success) or 1 (failure).
    result = {
        "ok": ok,
        "action": action,
        "target": target,
        "detail": detail,
        "data": data or {},
    }
    print(json.dumps(result))
    sys.exit(0 if ok else 1)


def get_target(action, name):
    # Return the target called `name`, or refuse if it is not in targets.json.
    for t in load_targets():
        if t["name"] == name:
            return t
    finish(False, action, name, "refused: target not in targets.json")