\# ARGUS QA bug reports (Raj, 13 Nov 2026)



Severity scale: high = breaks the demo, medium = a planted fault goes undetected or a claim is weakened, low = polish or hardening.



\## BUG-001 Analyst has no CHAIN\_INCOMPLETE or CHAIN\_MISORDERED check

Severity: medium

Status: acknowledged by Sai, fix in progress

Steps: from the repo folder run  python -m pytest tests\\test\_analyst\_findings.py -v

Expected: nochain.pem gets CHAIN\_INCOMPLETE and wrongorder.pem gets CHAIN\_MISORDERED.

Actual: no check function exists in agents/analyst/checks.py, so neither is flagged. 15 of 17 planted faults are found, 0 false alarms.

Log: test\_analyst\_flags\_exactly\_the\_planted\_faults\[nochain.pem] XFAIL, \[wrongorder.pem] XFAIL

Note: when the checks are added the tests turn into XPASS. Then remove the xfail marker.



\## BUG-002 Live scan reads only the leaf certificate

Severity: medium

Status: reported to Sai

Steps: start the servers, run  python -m agents.scanner.tls\_scan

Expected: ports 8444 (leaf only) and 8445 (wrong order) show a chain problem.

Actual: only the leaf is read, so chain faults cannot be seen live. The chain checks need the full served chain.

Log: 8444 and 8445 print a normal leaf line, like the healthy servers.



\## BUG-003 Action mode defaults to mock

Severity: medium

Status: accepted by Sai, fix pending

Steps: open a window WITHOUT ARGUS\_ACTION\_MODE and run  python -m agents.responder.responder payments, then answer y.

Expected: a clear warning that nothing real is happening.

Actual: every step prints ok, but no certificate is revoked or replaced. The demo looks successful while doing nothing.

Workaround: demo\_env.bat sets ARGUS\_ACTION\_MODE=sandbox. Always start from it.



\## BUG-004 Audit log records only ok or FAILED for action steps

Severity: low

Status: accepted by Sai, fix pending

Steps: make an action fail (for example run the graph for a target other than payments) and read the audit lines.

Expected: the script's detail text (why it failed) is recorded.

Actual: only FAILED, then playbook\_stopped. Nobody can tell why from the audit.



\## BUG-005 Deleting the last audit event is not detected

Severity: low

Status: open, known limitation

Steps: python -m pytest tests\\test\_audit\_chain.py -v

Expected: verify() reports an invalid chain after the last event is deleted.

Actual: verify() returns valid, because no later event disagrees.

Log: test\_truncating\_the\_tail\_is\_detected XFAIL

Suggested fix: store the latest hash outside the log file, for example in Loki's database, and compare on verify.



\## BUG-006 scripts/compare\_findings.py is out of date and needs a module run

Severity: low

Status: reported to Sai

Steps: python scripts\\compare\_findings.py

Expected: it prints a comparison.

Actual: ModuleNotFoundError: No module named 'agents'. Run it as  python -m scripts.compare\_findings.

Also: its BUILT list lacks HOSTNAME\_MISMATCH, WILDCARD\_MISUSE and UNTRUSTED\_ISSUER, which all work.



\## BUG-007 Only payments can be fully remediated

Severity: low

Status: known limitation of my sandbox (deploy\_certificate needs state/live/<name>)

Steps: python -m orchestrator.graph expired1

Expected: a full fix, or a clear "unsupported target" message before any action runs.

Actual: the playbook revokes and issues, then stops at deploy. It fails safely, but half done.

Workaround: the demo target stays payments.



\## BUG-008 Windows Application Control blocks compiled xxhash

Severity: medium (environment, demo laptop only)

Status: worked around, not a repo bug

Steps: on the demo laptop run  python -c "from langgraph.graph import StateGraph"  without the shim.

Expected: it imports.

Actual: ImportError: DLL load failed while importing \_xxhash: An Application Control policy has blocked this file.

Workaround: pure-Python stand-in in argus\\shims, loaded through PYTHONPATH by demo\_env.bat. Details in SHIM\_NOTES.txt (local only).

