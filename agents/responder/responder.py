import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SANDBOX = Path("sandbox")
AUDIT_FILE = "audit_log.json"
GENESIS = "0" * 64


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash(event):
    body = {k: v for k, v in event.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self):
        self.events = []

    def add(self, agent, event, inputs, rationale, outcome):
        prev = self.events[-1]["hash"] if self.events else GENESIS
        e = {
            "timestamp": now_iso(),
            "agent": agent,
            "event": event,
            "inputs": inputs,
            "rationale": rationale,
            "outcome": outcome,
            "prev_hash": prev,
        }
        e["hash"] = _hash(e)
        self.events.append(e)
        print(f"  [audit {len(self.events):02d}] {agent}: {event} -> {outcome}")
        return e

    def verify(self):
        prev = GENESIS
        for i, e in enumerate(self.events, 1):
            if e["prev_hash"] != prev or e["hash"] != _hash(e):
                return False, i
            prev = e["hash"]
        return True, None

    def save(self, path=AUDIT_FILE):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.events, f, indent=2)


def find_target(name, sandbox=SANDBOX):
    with open(sandbox / "targets.json", encoding="utf-8") as f:
        data = json.load(f)
    for t in data["targets"]:
        if t["name"] == name:
            return t
    raise ValueError(f"Unknown target '{name}'. Refusing to act.")


def run_action(name, args):
    # STAND-IN for Raj's scripts. Replace this body later with a call
    # to sandbox/actions/<name>.py that reads its one JSON output line.
    result = {"ok": True, "action": name, "mock": True}
    result.update(args)
    if name == "check_certificate_status":
        result["status"] = "good"
    return result


def build_plan(target):
    base = {"target": target["name"], "cert_file": target["cert_file"]}
    return [
        ("revoke_certificate", dict(base)),
        ("issue_certificate", dict(base)),
        ("deploy_certificate", dict(base)),
        ("reload_server", {"target": target["name"]}),
        ("check_certificate_status", dict(base)),
        ("notify_owner", {"target": target["name"], "owner": target["owner"]}),
    ]


def respond(target_name, reason, audit, auto_approve=False):
    target = find_target(target_name)
    audit.add("responder", "incident_detected", {"target": target_name, "reason": reason},
              "Incident reported for a known target", "accepted")

    plan = build_plan(target)
    audit.add("responder", "plan_created", {"steps": [p[0] for p in plan]},
              "Playbook REVOKE_AND_REISSUE", "6 steps planned")

    print()
    print("=== APPROVAL NEEDED ===")
    print("Service     :", target["service"])
    print("Owner       :", target["owner"])
    print("Criticality :", target["criticality"])
    print("Reason      :", reason)
    print("Plan        :", " > ".join(p[0] for p in plan))
    audit.add("responder", "approval_requested", {"target": target_name},
              "Revoking a live certificate needs a human decision", "waiting")

    if auto_approve:
        answer = "y"
    else:
        answer = input("Approve? (y/n): ").strip().lower()
    approved = answer == "y"
    audit.add("human", "approval_decision", {"target": target_name},
              "Decision entered by the operator", "approved" if approved else "rejected")
    if not approved:
        return False

    for action, args in plan:
        result = run_action(action, args)
        ok = bool(result.get("ok"))
        audit.add("responder", action, args, "Playbook step", "ok" if ok else "FAILED")
        if not ok:
            audit.add("responder", "playbook_stopped", {"failed_step": action},
                      "A step failed, stopping to stay safe", "stopped")
            return False

    audit.add("responder", "playbook_completed", {"target": target_name},
              "All steps finished", "success")
    return True


if __name__ == "__main__":
    target_name = sys.argv[1] if len(sys.argv) > 1 else "payments"
    audit = AuditLog()
    success = respond(target_name, "Private key reported compromised", audit)
    audit.save()
    valid, bad = audit.verify()
    print()
    print("Playbook success:", success)
    print("Audit events:", len(audit.events))
    print("Audit chain valid:", valid)