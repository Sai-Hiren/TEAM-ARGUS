"""ARGUS backend — the HTTP API the dashboard and agents talk to.

This is the service `agents/common/backend.py` posts to and the dashboard's
`?mode=api` reads from. It stores everything in one SQLite file so there is no
server to install and no state to lose between runs.

Run it:

    uvicorn backend.main:app --reload --port 8000

Then open the dashboard with:

    dashboard/index.html?mode=api

Auth is a single shared key in the `X-API-Key` header. Set it with
`ARGUS_API_KEY`; if unset, a key is generated into `backend/.api_key` on first
run and printed once.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("ARGUS_DB", ROOT / "argus.db"))
KEY_FILE = ROOT / ".api_key"


# --------------------------------------------------------------------------- #
# auth
# --------------------------------------------------------------------------- #

def _load_key() -> str:
    """Env var wins. Otherwise reuse or create backend/.api_key."""
    env = os.environ.get("ARGUS_API_KEY", "").strip()
    if env:
        return env
    if KEY_FILE.exists():
        return KEY_FILE.read_text(encoding="utf-8").strip()
    key = "argus-" + secrets.token_urlsafe(24)
    KEY_FILE.write_text(key + "\n", encoding="utf-8")
    KEY_FILE.chmod(0o600)
    print(f"[argus] no ARGUS_API_KEY set — generated one in {KEY_FILE}")
    print(f"[argus] key: {key}")
    return key


API_KEY = _load_key()


def require_key(x_api_key: str | None = Header(default=None)) -> None:
    if not x_api_key or not secrets.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")


# --------------------------------------------------------------------------- #
# storage
# --------------------------------------------------------------------------- #

SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    cert_id     TEXT PRIMARY KEY,
    payload     TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id  TEXT PRIMARY KEY,
    payload     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS health_scores (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    score       INTEGER NOT NULL,
    breakdown   TEXT NOT NULL,
    scan_id     TEXT,
    computed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    TEXT UNIQUE NOT NULL,
    payload     TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    payload     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    payload     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS remediations (
    remediation_id TEXT PRIMARY KEY,
    incident_id    TEXT NOT NULL,
    payload        TEXT NOT NULL,
    created_at     TEXT NOT NULL
);
"""


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.executescript(SCHEMA)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


# --------------------------------------------------------------------------- #
# hash chain for the audit log
# --------------------------------------------------------------------------- #

def _chain_hash(prev_hash: str, event: dict) -> str:
    """sha256 over the previous hash plus the canonical event body."""
    import hashlib

    body = json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


def append_audit(conn: sqlite3.Connection, event: dict) -> dict:
    row = conn.execute(
        "SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    prev = row["hash"] if row else "genesis"
    event = dict(event)
    event.setdefault("event_id", new_id("evt"))
    event.setdefault("timestamp", now_iso())
    digest = _chain_hash(prev, event)
    conn.execute(
        "INSERT INTO audit_events (event_id, payload, prev_hash, hash, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (event["event_id"], json.dumps(event, default=str), prev, digest, now_iso()),
    )
    return {**event, "prev_hash": prev, "hash": digest}


# --------------------------------------------------------------------------- #
# models
# --------------------------------------------------------------------------- #

class AuditEventIn(BaseModel):
    schema_version: str = "1.0"
    timestamp: str | None = None
    actor: str = "system"
    action: str = "event"
    workflow_id: str | None = None
    inputs: dict[str, Any] = Field(default_factory=dict)
    rationale: str = "-"
    outcome: str = "success"
    details: dict[str, Any] = Field(default_factory=dict)


class FindingsIn(BaseModel):
    schema_version: str = "1.0"
    scan_id: str | None = None
    analysed_at: str | None = None
    findings: list[dict[str, Any]] = Field(default_factory=list)
    health: dict[str, Any] | None = None


class CertificateIn(BaseModel):
    certificates: list[dict[str, Any]]


class DecisionIn(BaseModel):
    decision: str
    decided_by: str = "human"


class IncidentIn(BaseModel):
    type: str = "KEY_COMPROMISE"
    target: str


class StatusIn(BaseModel):
    status: str


class ApprovalIn(BaseModel):
    incident_id: str | None = None
    target: str
    action: str = "REVOKE_AND_REISSUE"
    evidence: dict[str, Any] = Field(default_factory=dict)
    reasoning: str = ""


# --------------------------------------------------------------------------- #
# app
# --------------------------------------------------------------------------- #

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="ARGUS API",
    version="1.0.0",
    description="Audit events, findings, health scores and approvals for ARGUS.",
    lifespan=lifespan,
)

# The dashboard is served from file:// or a static host, so it is always a
# different origin than this API. Localhost only is the point of this project.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health", tags=["meta"])
def health_check():
    """Unauthenticated liveness probe."""
    return {"ok": True, "time": now_iso(), "db": str(DB_PATH)}


# --------------------------------- audit ---------------------------------- #

@app.post("/api/audit-events", dependencies=[Depends(require_key)])
def post_audit_event(body: AuditEventIn):
    event = body.model_dump()
    with db() as conn:
        stored = append_audit(conn, event)
    return {"ok": True, "event_id": stored["event_id"], "hash": stored["hash"]}


@app.get("/api/audit-events", dependencies=[Depends(require_key)])
def list_audit_events(limit: int = Query(default=200, le=1000)):
    with db() as conn:
        rows = conn.execute(
            "SELECT payload FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,)
        ).fetchall()
    return {"count": len(rows), "audit_events": [json.loads(r["payload"]) for r in rows]}


@app.get("/api/audit-events/verify", dependencies=[Depends(require_key)])
def verify_audit_chain():
    """Re-walk the chain and confirm every hash still links."""
    with db() as conn:
        rows = conn.execute(
            "SELECT payload, prev_hash, hash FROM audit_events ORDER BY seq ASC"
        ).fetchall()
    prev = "genesis"
    for i, row in enumerate(rows, start=1):
        if row["prev_hash"] != prev:
            return {"valid": False, "events": len(rows), "broken_at": i,
                    "reason": "prev_hash does not match previous event"}
        recomputed = _chain_hash(row["prev_hash"], json.loads(row["payload"]))
        if recomputed != row["hash"]:
            return {"valid": False, "events": len(rows), "broken_at": i,
                    "reason": "stored hash does not match recomputed hash"}
        prev = row["hash"]
    return {"valid": True, "events": len(rows), "head": prev}


# -------------------------------- findings -------------------------------- #

@app.post("/api/findings", dependencies=[Depends(require_key)])
def post_findings(body: FindingsIn):
    stamp = now_iso()
    with db() as conn:
        for f in body.findings:
            fid = f.get("finding_id") or new_id("find")
            f = {**f, "finding_id": fid}
            conn.execute(
                "INSERT INTO findings (finding_id, payload, status, updated_at)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT(finding_id) DO UPDATE SET payload=excluded.payload,"
                " updated_at=excluded.updated_at",
                (fid, json.dumps(f, default=str), f.get("status", "open"), stamp),
            )
        health = body.health or {}
        if health:
            conn.execute(
                "INSERT INTO health_scores (score, breakdown, scan_id, computed_at)"
                " VALUES (?, ?, ?, ?)",
                (
                    int(health.get("score", 0)),
                    json.dumps(health.get("findings_by_severity", {}), default=str),
                    body.scan_id,
                    stamp,
                ),
            )
        append_audit(conn, {
            "actor": "analyst",
            "action": "findings_posted",
            "inputs": {"count": len(body.findings), "scan_id": body.scan_id},
            "rationale": "Analyst posted findings and health score.",
            "outcome": "ok",
        })
    return {"ok": True, "findings": len(body.findings), "score": (body.health or {}).get("score")}


@app.get("/api/findings", dependencies=[Depends(require_key)])
def list_findings(status: str | None = None):
    sql = "SELECT payload, status FROM findings"
    args: tuple = ()
    if status:
        sql += " WHERE status = ?"
        args = (status,)
    sql += " ORDER BY updated_at DESC"
    with db() as conn:
        rows = conn.execute(sql, args).fetchall()
    out = []
    for r in rows:
        payload = json.loads(r["payload"])
        payload["status"] = r["status"]
        out.append(payload)
    return {"count": len(out), "findings": out}


@app.patch("/api/findings/{finding_id}", dependencies=[Depends(require_key)])
def update_finding(finding_id: str, body: StatusIn):
    stamp = now_iso()
    with db() as conn:
        row = conn.execute(
            "SELECT payload FROM findings WHERE finding_id = ?", (finding_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="finding not found")
        payload = json.loads(row["payload"])
        payload["status"] = body.status
        conn.execute(
            "UPDATE findings SET payload = ?, status = ?, updated_at = ?"
            " WHERE finding_id = ?",
            (json.dumps(payload, default=str), body.status, stamp, finding_id),
        )
        append_audit(conn, {
            "actor": "system",
            "action": "finding_status_changed",
            "inputs": {"finding_id": finding_id, "status": body.status},
            "rationale": "Finding status updated.",
            "outcome": body.status,
        })
    return {"ok": True, "finding_id": finding_id, "status": body.status}


# ------------------------------ certificates ------------------------------ #

@app.post("/api/certificates", dependencies=[Depends(require_key)])
def post_certificates(body: CertificateIn):
    stamp = now_iso()
    stored = 0
    with db() as conn:
        for c in body.certificates:
            cid = c.get("cert_id")
            if not cid:
                continue
            conn.execute(
                "INSERT INTO certificates (cert_id, payload, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(cert_id) DO UPDATE SET payload=excluded.payload,"
                " updated_at=excluded.updated_at",
                (cid, json.dumps(c, default=str), stamp),
            )
            stored += 1
        return {"ok": True, "certificates": stored}


@app.get("/api/certificates", dependencies=[Depends(require_key)])
def list_certificates():
    with db() as conn:
        rows = conn.execute(
            "SELECT payload FROM certificates ORDER BY updated_at DESC"
        ).fetchall()
    return {"count": len(rows), "certificates": [json.loads(r["payload"]) for r in rows]}


# ----------------------------- health scores ------------------------------ #

@app.get("/api/health-scores/latest", dependencies=[Depends(require_key)])
def latest_health():
    with db() as conn:
        row = conn.execute(
            "SELECT score, breakdown, computed_at FROM health_scores"
            " ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if not row:
        return {"score": 0, "computed_at": now_iso(),
                "breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0}}
    return {
        "score": row["score"],
        "computed_at": row["computed_at"],
        "breakdown": json.loads(row["breakdown"]),
    }


@app.get("/api/health-scores", dependencies=[Depends(require_key)])
def health_history(limit: int = Query(default=50, le=500)):
    with db() as conn:
        rows = conn.execute(
            "SELECT score, computed_at FROM health_scores ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    points = [{"score": r["score"], "computed_at": r["computed_at"]} for r in reversed(rows)]
    return {"count": len(points), "health_scores": points}


# -------------------------------- approvals ------------------------------- #

@app.post("/api/approvals", dependencies=[Depends(require_key)])
def create_approval(body: ApprovalIn):
    approval = {
        "approval_id": new_id("appr"),
        "status": "pending",
        "incident_id": body.incident_id or "",
        "target": body.target,
        "action": body.action,
        "evidence": body.evidence,
        "reasoning": body.reasoning,
        "requested_at": now_iso(),
        "decided_by": "",
        "decided_at": "",
    }
    with db() as conn:
        conn.execute(
            "INSERT INTO approvals (approval_id, payload, status, updated_at)"
            " VALUES (?, ?, 'pending', ?)",
            (approval["approval_id"], json.dumps(approval), now_iso()),
        )
        append_audit(conn, {
            "actor": "responder",
            "action": "approval_requested",
            "inputs": {"approval_id": approval["approval_id"], "target": body.target},
            "rationale": body.reasoning or "Remediation requested.",
            "outcome": "pending",
        })
    return approval


@app.get("/api/approvals", dependencies=[Depends(require_key)])
def list_approvals():
    with db() as conn:
        rows = conn.execute(
            "SELECT payload, status FROM approvals ORDER BY updated_at DESC"
        ).fetchall()
    out = []
    for r in rows:
        payload = json.loads(r["payload"])
        payload["status"] = r["status"]
        out.append(payload)
    return {"count": len(out), "approvals": out}


@app.post("/api/approvals/{approval_id}/decision", dependencies=[Depends(require_key)])
def decide_approval(approval_id: str, body: DecisionIn):
    if body.decision not in ("approved", "rejected"):
        raise HTTPException(400, "decision must be 'approved' or 'rejected'")
    stamp = now_iso()
    with db() as conn:
        row = conn.execute(
            "SELECT payload FROM approvals WHERE approval_id = ?", (approval_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "approval not found")
        approval = json.loads(row["payload"])
        approval.update({
            "status": body.decision,
            "decided_by": body.decided_by,
            "decided_at": stamp,
        })
        conn.execute(
            "UPDATE approvals SET payload = ?, status = ?, updated_at = ?"
            " WHERE approval_id = ?",
            (json.dumps(approval), body.decision, stamp, approval_id),
        )
        append_audit(conn, {
            "actor": body.decided_by,
            "action": "approval_" + body.decision,
            "inputs": {"approval_id": approval_id, "target": approval.get("target")},
            "rationale": f"Human {body.decision} the remediation plan.",
            "outcome": body.decision,
        })
        # A rejection closes the incident; approval leaves it open until verified.
        if body.decision == "rejected" and approval.get("incident_id"):
            conn.execute(
                "UPDATE incidents SET status = 'closed' WHERE incident_id = ?",
                (approval["incident_id"],),
            )
    return {"ok": True, "approval_id": approval_id, "status": body.decision}


# -------------------------------- incidents ------------------------------- #

@app.post("/api/incidents", dependencies=[Depends(require_key)])
def create_incident(body: IncidentIn):
    incident = {
        "incident_id": new_id("inc"),
        "type": body.type,
        "target": body.target,
        "status": "open",
        "created_at": now_iso(),
        "mitre": "T1649",
    }
    remediation = {
        "remediation_id": new_id("rem"),
        "incident_id": incident["incident_id"],
        "steps": [
            {"name": name, "status": "done" if name == "detect" else "pending"}
            for name in ("detect", "approval", "revoke", "reissue",
                         "deploy", "verify", "notify")
        ],
    }
    with db() as conn:
        conn.execute(
            "INSERT INTO incidents (incident_id, payload, status, created_at)"
            " VALUES (?, ?, 'open', ?)",
            (incident["incident_id"], json.dumps(incident), incident["created_at"]),
        )
        conn.execute(
            "INSERT INTO remediations (remediation_id, incident_id, payload, created_at)"
            " VALUES (?, ?, ?, ?)",
            (remediation["remediation_id"], incident["incident_id"],
             json.dumps(remediation), now_iso()),
        )
        append_audit(conn, {
            "actor": "system",
            "action": "incident_opened",
            "inputs": {"target": body.target, "incident_id": incident["incident_id"]},
            "rationale": f"{body.type} reported for {body.target}.",
            "outcome": "incident_opened",
        })
    return incident


@app.get("/api/incidents", dependencies=[Depends(require_key)])
def list_incidents():
    with db() as conn:
        rows = conn.execute(
            "SELECT payload, status FROM incidents ORDER BY created_at DESC"
        ).fetchall()
    out = []
    for r in rows:
        payload = json.loads(r["payload"])
        payload["status"] = r["status"]
        out.append(payload)
    return {"count": len(out), "incidents": out}


@app.get("/api/remediations", dependencies=[Depends(require_key)])
def list_remediations():
    with db() as conn:
        rows = conn.execute(
            "SELECT payload FROM remediations ORDER BY created_at DESC"
        ).fetchall()
    return {"count": len(rows), "remediations": [json.loads(r["payload"]) for r in rows]}


# -------------------------------- bootstrap ------------------------------- #

@app.post("/api/seed", dependencies=[Depends(require_key)])
def seed_from_scan():
    """Scan the bundled sandbox estate and load it into the database.

    Handy for a first run, and for resetting a demo:

        curl -X POST -H "X-API-Key: $ARGUS_API_KEY" localhost:8000/api/seed
    """
    from datetime import datetime as _dt
    from datetime import timezone as _tz

    from agents.analyst.runner import analyse, health_score
    from agents.scanner.estate_scan import scan_estate

    root = ROOT.parent
    result = scan_estate(root / "sandbox")
    certs = result["certificates"] if isinstance(result, dict) else result
    findings = analyse(certs, _dt.now(_tz.utc))
    health = health_score(findings, len(certs))

    stamp = now_iso()
    with db() as conn:
        for c in certs:
            if not c.get("cert_id"):
                continue
            conn.execute(
                "INSERT INTO certificates (cert_id, payload, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(cert_id) DO UPDATE SET payload=excluded.payload,"
                " updated_at=excluded.updated_at",
                (c["cert_id"], json.dumps(c, default=str), stamp),
            )
        for f in findings:
            conn.execute(
                "INSERT INTO findings (finding_id, payload, status, updated_at)"
                " VALUES (?, ?, 'open', ?)"
                " ON CONFLICT(finding_id) DO UPDATE SET payload=excluded.payload,"
                " updated_at=excluded.updated_at",
                (f["finding_id"], json.dumps(f, default=str), stamp),
            )
        conn.execute(
            "INSERT INTO health_scores (score, breakdown, scan_id, computed_at)"
            " VALUES (?, ?, ?, ?)",
            (health["score"], json.dumps(health["findings_by_severity"]),
             result.get("scan_id") if isinstance(result, dict) else None, stamp),
        )
        append_audit(conn, {
            "actor": "scanner",
            "action": "estate_scanned",
            "inputs": {"certificates": len(certs), "findings": len(findings)},
            "rationale": "Initial estate scan loaded from the sandbox.",
            "outcome": "ok",
        })
    return {
        "ok": True,
        "certificates": len(certs),
        "findings": len(findings),
        "score": health["score"],
    }
