import sys
from datetime import datetime, timezone
from typing import TypedDict

from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import interrupt, Command

from agents.scanner.estate_scan import scan_estate
from agents.scanner.tls_scan import scan_tls
from agents.analyst.runner import analyse, health_score
from agents.responder.responder import (
    AuditLog, find_target, build_plan, run_action,
    action_mode, mode_banner, outcome_text,
)

from agents.common.backend import enable as backend_enable, post_event, post_findings, resolve_finding

COMPROMISE_CHECK = "KEY_COMPROMISE_REPORTED"


class State(TypedDict, total=False):
    incident_target: str
    reason: str
    certificates: list
    findings: list
    live_before: str
    finding_count: int
    score: int
    plan: list
    approved: bool
    success: bool
    cleared: bool
    score_after: int


def live_fingerprint(target):
    # Ask the Scanner what certificate the server is serving right now.
    host = target.get("host", "127.0.0.1")
    try:
        return scan_tls(host, target["port"], timeout=3)["cert_id"]
    except (OSError, PermissionError):
        return ""


def short(fp):
    return fp[:12] + "..." if fp else "server not reachable"


def compromise_finding(certs, target, reason, live_fp):
    cert = None
    for c in certs:
        if any(d.get("target") == target["name"] for d in c.get("deployments", [])):
            cert = c
            break
    cert_id = cert["cert_id"] if cert else (live_fp or "unknown")
    subject = cert["subject"]["common_name"] if cert else target["service"]
    return {
        "finding_id": cert_id[:12] + ":" + COMPROMISE_CHECK,
        "check_id": COMPROMISE_CHECK,
        "severity": "critical",
        "cert_id": cert_id,
        "subject": subject,
        "source": {"type": "incident", "reported_by": "operator"},
        "title": "Private key reported compromised",
        "evidence": {"reported_reason": reason, "service": target["service"],
                     "served_fingerprint": live_fp or None},
    }


def build_graph(audit):
    def scan(state):
        name = state.get("incident_target")
        target = find_target(name) if name else None  # refuses unknown targets first
        if name:
            mode = action_mode()
            audit.add("orchestrator", "run_started",
                      {"target": name, "action_mode": mode},
                      "Which action mode this run uses", mode)
            print(mode_banner(mode))
        result = scan_estate()
        certs = result["certificates"]
        audit.add("scanner", "scan_completed", {"source": "sandbox/targets.json"},
                  "Inventory of estate files", f"{len(certs)} certificates")
        out = {"certificates": certs}
        if target:
            live = live_fingerprint(target)
            audit.add("scanner", "live_scan",
                      {"target": name, "port": target["port"]},
                      "Read the certificate the server is serving now", short(live))
            out["live_before"] = live
        return out

    def analyse_node(state):
        certs = state["certificates"]
        findings = list(analyse(certs, datetime.now(timezone.utc)))
        name = state.get("incident_target")
        if name:
            target = find_target(name)
            findings.append(compromise_finding(
                certs, target, state["reason"], state.get("live_before", "")))
            audit.add("analyst", "incident_finding_created",
                      {"check_id": COMPROMISE_CHECK, "target": name},
                      "Operator reported a key compromise; recorded as a finding",
                      "critical")
        health = health_score(findings, len(certs))
        audit.add("analyst", "analysis_completed", {"certificates": len(certs)},
                  "Deterministic checks and health score",
                  f"{len(findings)} findings, score {health['score']}")
        post_findings(findings, health)
        return {"findings": findings, "finding_count": len(findings),
                "score": health["score"]}

    def after_analyse(state):
        return "plan" if state.get("incident_target") else END

    def plan_node(state):
        name = state["incident_target"]
        target = find_target(name)
        audit.add("responder", "incident_detected",
                  {"target": name, "reason": state["reason"]},
                  "Incident reported for a known target", "accepted")
        plan = [[a, args] for a, args in build_plan(target)]
        audit.add("responder", "plan_created", {"steps": [p[0] for p in plan]},
                  "Playbook REVOKE_AND_REISSUE", "6 steps planned")
        audit.add("responder", "approval_requested", {"target": name},
                  "Revoking a live certificate needs a human decision", "waiting")
        return {"plan": plan}

    def approval_node(state):
        target = find_target(state["incident_target"])
        answer = interrupt({
            "service": target["service"],
            "owner": target["owner"],
            "criticality": target["criticality"],
            "reason": state["reason"],
            "plan": [p[0] for p in state["plan"]],
        })
        approved = str(answer).strip().lower() == "y"
        audit.add("human", "approval_decision", {"target": state["incident_target"]},
                  "Decision entered by the operator", "approved" if approved else "rejected")
        return {"approved": approved}

    def after_approval(state):
        return "act" if state["approved"] else END

    def act_node(state):
        for action, args in state["plan"]:
            result = run_action(action, args)
            ok = bool(result.get("ok"))
            audit.add("responder", action, args, "Playbook step", outcome_text(result))
            if not ok:
                audit.add("responder", "playbook_stopped", {"failed_step": action},
                          "A step failed, stopping to stay safe", "stopped")
                return {"success": False}
        audit.add("responder", "playbook_completed",
                  {"target": state["incident_target"]}, "All steps finished", "success")
        return {"success": True}

    def after_act(state):
        return "verify" if state["success"] else END

    def verify_node(state):
        name = state["incident_target"]
        target = find_target(name)
        certs = scan_estate()["certificates"]
        findings = list(analyse(certs, datetime.now(timezone.utc)))
        before = state.get("live_before", "")
        after = live_fingerprint(target)
        audit.add("scanner", "live_scan", {"target": name},
                  "Read the certificate the server is serving now", short(after))
        cleared = bool(before) and bool(after) and before != after
        proof = {"check_id": COMPROMISE_CHECK, "target": name,
                 "fingerprint_before": before or None,
                 "fingerprint_after": after or None}
        if cleared:
            audit.add("analyst", "incident_finding_cleared", proof,
                      "Server now serves a different certificate than the compromised one",
                      f"cleared: {short(before)} -> {short(after)}")
        else:
            findings.append(compromise_finding(certs, target, state["reason"], before))
            audit.add("analyst", "incident_finding_kept", proof,
                      "Could not prove the served certificate changed", "still open")
        health = health_score(findings, len(certs))
        audit.add("analyst", "verification_rescan", {"target": name},
                  "Re-scan after remediation", f"score {health['score']}")
        extra = []
        if cleared:
            old = compromise_finding(state["certificates"], target, state["reason"], before)
            extra = [dict(old, status="resolved")]
        post_findings(findings + extra, health)
        for item in extra:
            if item.get("finding_id"):
                resolve_finding(item["finding_id"])
        return {"score_after": health["score"], "cleared": cleared, "findings": findings}

    g = StateGraph(State)
    g.add_node("scan", scan)
    g.add_node("analyse", analyse_node)
    g.add_node("plan", plan_node)
    g.add_node("approval", approval_node)
    g.add_node("act", act_node)
    g.add_node("verify", verify_node)
    g.add_edge(START, "scan")
    g.add_edge("scan", "analyse")
    g.add_conditional_edges("analyse", after_analyse)
    g.add_edge("plan", "approval")
    g.add_conditional_edges("approval", after_approval)
    g.add_conditional_edges("act", after_act)
    g.add_edge("verify", END)
    return g.compile(checkpointer=MemorySaver())


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "payments"
    audit = AuditLog()
    backend_enable()
    audit.sink = post_event
    graph = build_graph(audit)
    config = {"configurable": {"thread_id": "demo-1"}}
    try:
        out = graph.invoke(
            {"incident_target": target, "reason": "Private key reported compromised"},
            config)
        if "__interrupt__" in out:
            info = out["__interrupt__"][0].value
            print()
            print("=== APPROVAL NEEDED ===")
            print("Service     :", info["service"])
            print("Owner       :", info["owner"])
            print("Criticality :", info["criticality"])
            print("Reason      :", info["reason"])
            print("Plan        :", " > ".join(info["plan"]))
            answer = input("Approve? (y/n): ")
            out = graph.invoke(Command(resume=answer), config)
    except ValueError as e:
        print("STOPPED:", e)
        sys.exit(1)

    audit.save()
    valid, bad = audit.verify()
    print()
    print("Score before:", out.get("score"), "| after:", out.get("score_after"))
    print("Incident finding cleared:", out.get("cleared"))
    print("Playbook success:", out.get("success"))
    print("Audit events:", len(audit.events))
    print("Audit chain valid:", valid)