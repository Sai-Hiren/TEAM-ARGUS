import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")

BASE = os.environ.get("ARGUS_API_BASE", "http://127.0.0.1:8000")
WORKFLOW = "wf-" + uuid.uuid4().hex[:8]
ENABLED = False
_warned = 0

ACTORS = {
    "scanner": "scanner_agent",
    "analyst": "risk_analyst",
    "responder": "responder_agent",
    "orchestrator": "orchestrator",
    "human": "human:operator",
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def enable():
    """Turn on posting to the backend (localhost only). Called by the graph."""
    global ENABLED
    local = BASE.startswith("http://127.0.0.1") or BASE.startswith("http://localhost")
    ENABLED = bool(os.environ.get("ARGUS_API_KEY")) and local
    print("  [backend] posting to", BASE if ENABLED else "OFF (no key or not localhost)")


def _post(path, body):
    global ENABLED, _warned
    if not ENABLED:
        return None
    headers = {"X-API-Key": os.environ["ARGUS_API_KEY"],
               "Content-Type": "application/json"}
    try:
        r = requests.post(BASE + path, data=json.dumps(body, default=str),
                          headers=headers, timeout=5)
    except requests.RequestException:
        ENABLED = False
        print("  [backend] not reachable, continuing locally only")
        return None
    if r.status_code >= 300 and _warned < 3:
        _warned += 1
        print(f"  [backend] {path} HTTP {r.status_code}: {r.text[:200]}")
    return r.status_code


def post_event(e):
    inputs = e.get("inputs")
    if not isinstance(inputs, dict):
        inputs = {"value": inputs}
    body = {
        "schema_version": "1.0",
        "timestamp": e.get("timestamp") or _now(),
        "actor": ACTORS.get(e.get("agent"), "system"),
        "action": e.get("event", "event"),
        "workflow_id": WORKFLOW,
        "inputs": inputs,
        "rationale": e.get("rationale") or "-",
        "outcome": str(e.get("outcome", "success")),
        "details": {"local_hash": e.get("hash")},
    }
    return _post("/api/audit-events", body)


def post_findings(findings, health):
    body = {
        "schema_version": "1.0",
        "scan_id": "scan-" + uuid.uuid4().hex[:8],
        "analysed_at": _now(),
        "findings": findings,
        "health": health,
    }
    code = _post("/api/findings", body)
    if code is not None:
        print(f"  [backend] findings posted: HTTP {code}, score {health.get('score')}")
    return code


def resolve_finding(finding_id):
    """Mark one finding resolved in the backend (PATCH). Never crashes the run."""
    if not ENABLED:
        return
    import os
    from urllib.parse import quote
    import requests
    try:
        r = requests.patch(
            BASE + "/api/findings/" + quote(finding_id, safe=""),
            json={"status": "resolved"},
            headers={"X-API-Key": os.environ.get("ARGUS_API_KEY", "")},
            timeout=5)
        print("  [backend] finding resolved: HTTP", r.status_code)
    except Exception as e:
        print("  [backend] resolve failed:", e)
