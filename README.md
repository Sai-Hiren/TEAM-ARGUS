<p align="center">
  <img src="assets/banner.svg" width="100%" alt="ARGUS — certificate risk and response: deterministic TLS estate auditing" />
</p>

<p align="center">
  <a href="https://sai-hiren.github.io/TEAM-ARGUS/"><img src="https://img.shields.io/badge/▶_LIVE_DASHBOARD-open-18c8e0?style=for-the-badge&labelColor=051014" alt="Live dashboard" /></a>
  <img src="https://img.shields.io/badge/tests-85_passed-4ade80?style=for-the-badge&labelColor=051014" alt="85 tests passing" />
  <img src="https://img.shields.io/badge/policy_checks-11-18c8e0?style=for-the-badge&labelColor=051014" alt="11 policy checks" />
  <img src="https://img.shields.io/badge/model-none-b9f5e4?style=for-the-badge&labelColor=051014" alt="No model" />
</p>

---

An auditor of certificates and control system for TLS certificates. It reads a set of certificate files and
served endpoints, runs 11 deterministic policy checks, starts and scores the estate from 0 till 100,
and, only after a human approves it runs the response playbook which is:
**revoke → issue → deploy → reload → verify → notify**.

Every finding is traceable to one function in one file. There is no model, no API key,
and no network call in the analysis path.

<!-- written by Sai, mostly at 2am -->

```console
$ python -m agents.report
Scanning sandbox/estate ............. 25 certificates
Running 11 policy checks ................ 17 findings
Scoring .................................... 73 / 100

  CRITICAL  EXPIRED_CERT           expired1.argus.local
  CRITICAL  EXPIRED_CERT           expired2.argus.local
  HIGH      EXPIRING_SOON          expiring5.argus.local
  HIGH      EXPIRING_SOON          expiring5b.argus.local
  HIGH      HOSTNAME_MISMATCH      mismatch.argus.local
  HIGH      CHAIN_INCOMPLETE       nochain.argus.local
  HIGH      UNTRUSTED_ISSUER       rogue.argus.local
  HIGH      SHA1_SIGNATURE         sha1.argus.local
  HIGH      WEAK_RSA_KEY           weakkey.argus.local
  MEDIUM    WILDCARD_MISUSE        *.argus.local
  ... 7 more

  2 critical · 7 high · 5 medium · 3 low

  wrote findings.json
```
Numbers above are from a real run against the bundled sandbox estate which was of 25
certificates created by my fellow teammate. 17 of 17 planted faults detected, 0 false alarms.
All the details of created certificates, and planted faults are visible in the inventory of the dashboard.

<!-- writing readme is so time consuming ;-; -->

## Try accessing the dashboard in under 30 seconds

No clone, no install, the dashboard is a single self contained HTML file and ships
with sample data:

**→ [sai-hiren.github.io/TEAM-ARGUS](https://sai-hiren.github.io/TEAM-ARGUS/)**

## Try it for real

```bash
git clone https://github.com/Sai-Hiren/TEAM-ARGUS
cd TEAM-ARGUS
python -m venv .venv && source .venv/bin/activate  
pip install -r requirements.txt
pytest -q                                          
```

Analyse the bundled estate (no servers needed):

```bash
python -m agents.analyst.runner          # it reads scan_output.json, writes findings.json
```

Scan the live sandbox estate and score it end to end:

```bash
python -c "from agents.scanner.estate_scan import scan_estate; print(len(scan_estate()['certificates']))"
```

## The eleven checks which are being performed according to the structure we planned


| Check | Severity | What it catches |
|---|---|---|
| `EXPIRED_CERT` | critical | `not_after` is in the past |
| `EXPIRING_SOON` | high / medium / low | Expires within 30 days; severity scales with days left |
| `WEAK_RSA_KEY` | high | RSA shorter than 2048 bits |
| `SHA1_SIGNATURE` | high | Signed with a SHA-1 digest |
| `SELF_SIGNED_UNEXPECTED` | medium | Self-signed cert where one is not expected |
| `WILDCARD_MISUSE` | medium | `*.` covers services that should not share a key |
| `HOSTNAME_MISMATCH` | high | SAN does not cover the hostname actually served |
| `UNTRUSTED_ISSUER` | high | Issuer not in the trusted set |
| `CHAIN_INCOMPLETE` | info | Intermediate not served |
| `CHAIN_MISORDERED` | info | Chain served out of order |
| `LONG_VALIDITY` | low | Validity longer than the 398-day policy limit |

## How the health score works (the formula)

```
score = 100 × (1 − penalty / max_penalty)          clamped to 0–100

penalty      = Σ per finding:  critical 10 · high 5 · medium 2 · low 1
max_penalty  = number of certificates × 10
```

Fixing one certificate actually moves the number, like literally, as soon as you get human approval, the number improves.
See [`docs/health-score.md`](docs/health-score.md) for worked examples.

## Architecture

```
              ┌──────────┐   certificates    ┌──────────┐   findings    ┌───────────┐
  TLS hosts ─▶│  scanner │ ────────────────▶ │ analyst  │ ────────────▶ │ responder │
  PEM files   └──────────┘   (PEM + chain)   └──────────┘  + health     └───────────┘
                                                   │                         │
                                                   │                         ▼
                                            ┌──────▼──────┐        ┌─────────────────┐
                                            │  dashboard  │        │ human approval  │
                                            │ (sample/api)│        │  gate  → actions│
                                            └─────────────┘        └─────────────────┘
```

THE 3 agents that I built (Sai Hiren, Technical lead)
- **scanner** this parses certificates, builds and validates chains, fingerprints each cert
- **analyst** this applies the 11 policy checks, computes the score
- **responder** this builds a plan, requires explicit approval by human, executes against the sandbox(sandbox created by Rajkishore XD)
What I did with these 3 agents:
- **orchestrator** LangGraph state machine wiring the three together with an interrupt
- **dashboard** single-file UI; `?mode=api` talks to a backend, default is sample data

<!-- this takes a lot of time istg-->

## The API (totally optional)

The dashboard ships with sample data and works offline. IF u wanna drive it with real
scan results, run the bundled backend:

```bash
pip install -r requirements.txt
uvicorn backend.main:app --reload --port 8000

# in another shell: load the sandbox estate into it
export ARGUS_API_KEY=$(cat backend/.api_key)
curl -X POST -H "X-API-Key: $ARGUS_API_KEY" localhost:8000/api/seed
```

Then open `dashboard/index.html?mode=api`. FastAPI + SQLite, 18 endpoints, no
server to install. Check [`backend/README.md`](backend/README.md).

The audit log it stores is hash-chained, and
`GET /api/audit-events/verify` re-walks it — editing a row directly in SQLite
comes back as `{"valid": false, "broken_at": 1}`.

## How we have orchestred the response

Actions never run without human approval (one of the most imp things). The gate is an `interrupt()` in the graph that
prints the plan and waits for a keystroke:

```
APPROVAL REQUIRED
  service    payments.argus.local
  severity   critical
  reason     private key reported compromised
  plan       revoke → issue → deploy → reload → verify → notify
Approve? (y/n):
```

Every action is allowlisted in [`sandbox/actions/`](sandbox/actions/), and the whole
estate runs in Docker on localhost. **Note to u: This project never scans a network it does not own.**

## Audit log

Each step is appended as `timestamp · agent · event · rationale · outcome`, chained
by hash so a modified or deleted line is detectable by `verify()`.

## What doesn't work yet(still working on it)

- **Sandbox only.**  Own CA, own hosts, Docker on loopback. It is not a production scanner (yet).
- **Chain faults are best seen on files.** The live TLS scan reads the leaf; full-chain
  checks run against the PEM chain files in `sandbox/estate/`.
- **The sandbox has an expiry clock.** All fixtures are generated relative to the
  time you run `build_estate.py`, so a fresh clone always matches the numbers above.
  A long-lived checkout drifts: certificates meant to expire in 5–12 days eventually
  pass, and EXPIRING_SOON becomes EXPIRED_CERT. Detection totals stay 17/17;
  only the severity mix moves.
- **One target is fully remediable.** `payments` is wired end to end; others fail
  safely at deploy. See [`tests/BUG_REPORTS.md`](tests/BUG_REPORTS.md) , QA history
  kept in the open on purpose, with ownership and current status.
- **`ARGUS_ACTION_MODE`: defaults to `mock`.** In mock mode actions are simulated and
  the banner says so in capitals. Set `sandbox` for real runs.
 <!-- ahhhh nearly done -->

 ## Certificates are synthetic

Every certificate in this repository was generated here for testing, signed by a CA
we created (`sample_certs/ca/demo_ca.pem`) under `.argus.local`. None is real and
none will be trusted anywhere — that is deliberate, since the tool exists to find
faults. Do not install them into a trust store or reuse the committed keys.

The test estate runs locally with its own nginx server blocks in `sandbox/nginx/`,
bound to loopback, and is torn down after each run. Nothing is reachable from
outside the host.


## Repo layout

```
agents/
  scanner/     cert parsing, chain building, estate + TLS scanning
  analyst/     the 11 checks, scoring
  responder/   plan building, approval, sandbox action execution
  common/      allowlist, optional backend client
orchestrator/  LangGraph state machine
backend/       FastAPI + SQLite API for ?mode=api
dashboard/     single-file HTML UI (works offline)
sandbox/       Docker estate, 25 synthetic certs, 10 nginx servers, action scripts
tests/         85 tests + manifest ground truth
docs/          score derivation
```

## Requirements

Python 3.11+. `requirements.txt` is a full `pip freeze`. Docker is needed only for
the live sandbox estate; the analysis path and the test suite run without it.

**Windows note ** if Application Control blocks the compiled `xxhash` module, `langgraph` will fail to import. See `BUG-008` in the bug reports for the pure-Python workaround.

## License

**All rights reserved.** See [LICENSE](LICENSE) for the full terms.

This repository is public so the project can be read, reviewed, and evaluated.
It is not open source: the code may not be copied, modified, redistributed, or
used in another project without written permission from the authors.

Third-party packages listed in `requirements.txt` keep their own licences.

---
also also
Built as a hackathon project. The sandbox, the 25 certificates, and every host
name in this repo are synthetic. No real infrastructure is scanned or modified.

<!-- finally done, so excited to deploy this -->
