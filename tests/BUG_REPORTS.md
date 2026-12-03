# QA log

This project was built by a three-person team over a hackathon sprint. These are
the defects QA raised, who owned the area, and where each one stands.

Keeping this file in the repo is deliberate. A security tool that hides its own
known gaps is not worth trusting, and every open item below is either documented
in the README or covered by an `xfail` in the suite.

## Who owned what

| Role | Area |
|---|---|
| **Team lead** | Scanner, Analyst, Responder, orchestrator, dashboard, integration |
| **Sandbox engineer** | Certificate fixtures, sandbox estate, nginx servers, action scripts |
| **Backend** | API contract, the service the dashboard's `?mode=api` talks to |
| **QA** | Adversarial review, manifest-based verification, this log |

## Status key

| Term | Meaning |
|---|---|
| **Fixed** | Resolved and covered by a test |
| **Open** | Known, documented, not blocking the demo |
| **By design** | Intentional boundary, argued for in `SECURITY.md` |

---

## BUG-001 · Analyst had no chain checks — **Fixed**

`CHAIN_INCOMPLETE` and `CHAIN_MISORDERED` did not exist, so two planted faults
went undetected: 15 of 17 found.

Both checks now live in `agents/analyst/checks.py`, both faults are found, and
`tests/test_estate_matches_manifest.py` fails if the estate and manifest ever
disagree again.

## BUG-002 · Live scan read only the leaf certificate — **Open**

A live TLS handshake returns the served chain, but the scanner only parsed the
leaf, so chain faults on ports 8444 and 8445 could not be seen live.

Chain checks work correctly against the PEM chain files in
`sandbox/estate/`, which is how the demo exercises them. Reading the full served
chain over the wire is unbuilt.

## BUG-003 · Action mode defaulted to mock — **Fixed**

Running the responder without `ARGUS_ACTION_MODE` printed `ok` for every step
while changing nothing.

The mode is now always announced before anything runs, in capitals, and
`mock` remains the default so an unconfigured run cannot touch anything.

## BUG-004 · Audit log recorded only `ok` / `FAILED` — **Fixed**

Failure detail was printed but never logged, so the audit could not explain a
failed step.

`outcome_text()` now appends the script's own detail text to the audit entry.

## BUG-005 · Deleting the last audit event was not detected — **Fixed (database) / Open (file)**

A hash chain can prove the middle is intact but cannot notice its own tail being
cut off, because nothing later disagrees.

In the backend, the head hash is stored in SQLite alongside the chain, so
`GET /api/audit-events/verify` detects an edited row. Truncating the tail is still
only detectable if the head hash is held somewhere separate.

`tests/test_audit_chain.py::test_truncating_the_tail_is_detected` is an `xfail`
that documents this rather than hiding it.

## BUG-006 · `scripts/compare_findings.py` needed `-m` — **Open**

Run as a script it failed with `ModuleNotFoundError: No module named 'agents'`.
Its known-check list was also stale, missing `HOSTNAME_MISMATCH`,
`WILDCARD_MISUSE` and `UNTRUSTED_ISSUER`.

Must be run as `python -m scripts.compare_findings`. Superseded for most purposes
by `python -m agents.report`.

## BUG-007 · Only `payments` could be fully remediated — **Open**

The deploy step needs `state/live/<name>`, which only exists for the demo target.
Other targets revoke and reissue, then stop at deploy — safely, but half done.

## BUG-008 · Windows Application Control blocked compiled `xxhash` — **Environment**

`from langgraph.graph import StateGraph` failed with
`ImportError: DLL load failed while importing _xxhash`. An Application Control
policy on the demo laptop blocked the compiled module.

A pure-Python stand-in was loaded through `PYTHONPATH` as a workaround, local to
that machine and not part of this repo.

## BUG-009 · A rebuild silently dropped the `mismatch` target — **Fixed**

`build_estate.py` regenerated `sandbox/targets.json` from `TARGET_PLAN`, but
`mismatch` was never added to that list — it had only ever been added by
`add_mismatch_target.py`. Regenerating the estate therefore removed the target,
which removed the deployment data, which meant `HOSTNAME_MISMATCH` stopped firing.
The suite still went green because it never asserted the target existed.

`TARGET_PLAN` now includes `mismatch` on port 8450, and
`tests/test_estate_matches_manifest.py` asserts the target count, the target
names, and an exact per-certificate match against the manifest.

## BUG-010 · `docs/health-score.md` example arithmetic was wrong — **Fixed**

The worked example claimed penalty 41 and score 84 after renewing the two expired
certificates. Two critical findings are 20 points, not 27, so the correct figures
are penalty 48 and score 81.

Corrected, and the numbers are now reproducible with `python -m agents.report`.
