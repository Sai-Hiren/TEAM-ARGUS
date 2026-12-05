import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SANDBOX = Path("sandbox")
AUDIT_FILE = "audit_log.json"
GENESIS = "0" * 64

# The only actions the Responder is allowed to run.
ALLOWED_ACTIONS = {
    "revoke_certificate", "issue_certificate", "deploy_certificate",
    "reload_server", "check_certificate_status", "notify_owner",
}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash(event):
    body = {k: v for k, v in event.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self):
        self.events = []
        self.sink = None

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
        if self.sink:
            try:
                self.sink(e)
            except Exception:
                pass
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


def action_mode():
    # "mock" = pretend (default). "sandbox" = run the real sandbox action scripts.
    mode = os.environ.get("ARGUS_ACTION_MODE", "mock").strip().lower()
    if mode not in ("mock", "sandbox"):
        raise ValueError(f"ARGUS_ACTION_MODE must be mock or sandbox, not '{mode}'")
    return mode


def mode_banner(mode):
    if mode == "mock":
        return "*** MOCK MODE: actions are PRETEND. Nothing real is changed. ***"
    return "*** SANDBOX MODE: running the real sandbox action scripts. ***"


def outcome_text(result):
    # What goes in the audit log for one step.
    if result.get("ok"):
        return "ok"
    return "FAILED: " + str(result.get("detail", "no detail given"))[:150]


def _cli_args(name, args):
    out = ["--target", args["target"]]
    if name == "revoke_certificate":
        out += ["--reason", "keyCompromise"]
    if name == "notify_owner":
        out += ["--severity", "critical",
                "--subject", "Certificate replaced: " + args["target"],
                "--message", "Key compromise suspected. The old certificate was "
                             "revoked and a new one is now live. No action needed."]
    return out


def run_action(name, args):
    if name not in ALLOWED_ACTIONS:
        return {"ok": False, "detail": f"refused: '{name}' is not an allowed action"}

    if action_mode() == "mock":
        result = {"ok": True, "action": name, "mock": True}
        result.update(args)
        if name == "check_certificate_status":
            result["status"] = "good"
        return result

    script = SANDBOX / "actions" / (name + ".py")
    try:
        r = subprocess.run(
            [sys.executable, str(script), *_cli_args(name, args)],
            capture_output=True, text=True, timeout=60,
        )
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError, subprocess.TimeoutExpired, OSError):
        return {"ok": False, "action": name, "detail": "no valid result from the action script"}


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
    mode = action_mode()
    print(mode_banner(mode))
    audit.add("responder", "run_started", {"target": target_name, "action_mode": mode},
              "Which action mode this run uses", mode)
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
        audit.add("responder", action, args, "Playbook step", outcome_text(result))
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
    try:
        success = respond(target_name, "Private key reported compromised", audit)
    except ValueError as e:
        print("STOPPED:", e)
        sys.exit(1)
    audit.save()
    valid, bad = audit.verify()
    print()
    print("Playbook success:", success)
    print("Audit events:", len(audit.events))
    print("Audit chain valid:", valid)