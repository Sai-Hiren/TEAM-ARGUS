# ARGUS demo script (about 5 minutes)

## Before judges arrive (demo laptop)
1. python sandbox/scripts/reset_demo.py   (payments back to the compromised cert)
2. python sandbox/scripts/start_servers.py   (10 servers, ports 8441-8450)
3. Backend: uvicorn backend.main:app --port 8000   (then POST /api/seed once)
4. Dashboard: cd dashboard, then python -m http.server 5500
5. set ARGUS_ACTION_MODE=sandbox   (CHECK the banner says SANDBOX, not MOCK)

## Steps
1. Dashboard: show the health score, top risks and the certificate inventory.
2. Say: code decides, the AI only explains. No keys ever go to the AI.
3. Trigger the incident: python -m orchestrator.graph payments
4. Show the findings: KEY_COMPROMISE_REPORTED (critical) is added and the score drops (73 -> 69).
5. Show the approval screen: service, owner, criticality, reason, plan. A human must type y.
6. Type y. Watch revoke, issue, deploy, reload, verify and notify run.
7. Show the proof: the old fingerprint differs from the new one, and the score recovers (69 -> 73).
8. Open the audit log: every step has a timestamp, agent and reason. Chain valid: True.
9. Optional: reject (n) on a second run to show nothing runs without approval.

## If something fails
- Dashboard or backend down: run the agents in the terminal and show audit_log.json.
- LangGraph will not start: python -m agents.responder.responder payments
- Last resort: python sandbox\scripts\incident_payments.py (the reference run)

## Honest limits (say these first)
- Sandbox only, our own CA. Never scans real networks.
- 11 of 11 preventive checks done, including chain checks.
- Actions run on our Python/OpenSSL CA, not step-ca.