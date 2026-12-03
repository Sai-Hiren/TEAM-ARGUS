"""Tests for the backend API.

Runs the real FastAPI app in-process with an in-memory-ish temp database, so
these are fast and leave no files behind.
"""

import importlib
import os
from pathlib import Path

import pytest


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("ARGUS_API_KEY", "test-key")

    from fastapi.testclient import TestClient

    import backend.main

    importlib.reload(backend.main)          # pick up the temp DB + key
    with TestClient(backend.main.app) as c:  # context manager runs startup
        yield c


HEAD = {"X-API-Key": "test-key"}


# ------------------------------- auth ---------------------------------- #

def test_missing_key_is_rejected(client):
    assert client.get("/api/findings").status_code == 401


def test_wrong_key_is_rejected(client):
    assert client.get("/api/findings", headers={"X-API-Key": "nope"}).status_code == 401


def test_health_probe_needs_no_key(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["ok"] is True


# ------------------------------ findings -------------------------------- #

def test_post_and_read_findings(client):
    body = {
        "scan_id": "scan-test",
        "findings": [
            {"finding_id": "cert1:EXPIRED_CERT", "check_id": "EXPIRED_CERT",
             "severity": "critical", "subject": "a.argus.local"},
        ],
        "health": {"score": 42, "findings_by_severity": {"critical": 1}},
    }
    assert client.post("/api/findings", json=body, headers=HEAD).status_code == 200

    got = client.get("/api/findings", headers=HEAD).json()
    assert got["count"] == 1
    assert got["findings"][0]["check_id"] == "EXPIRED_CERT"

    latest = client.get("/api/health-scores/latest", headers=HEAD).json()
    assert latest["score"] == 42
    assert latest["breakdown"]["critical"] == 1


def test_patch_finding_status(client):
    body = {"findings": [{"finding_id": "f-1", "check_id": "X", "severity": "low"}]}
    client.post("/api/findings", json=body, headers=HEAD)

    r = client.patch("/api/findings/f-1", json={"status": "resolved"}, headers=HEAD)
    assert r.status_code == 200

    got = client.get("/api/findings", headers=HEAD).json()["findings"][0]
    assert got["status"] == "resolved"


def test_patch_unknown_finding_is_404(client):
    r = client.patch("/api/findings/nope", json={"status": "resolved"}, headers=HEAD)
    assert r.status_code == 404


# ------------------------------ approvals ------------------------------- #

def test_incident_approval_flow(client):
    inc = client.post("/api/incidents", json={"target": "payments"}, headers=HEAD).json()
    assert inc["status"] == "open"

    appr = client.post("/api/approvals",
                       json={"incident_id": inc["incident_id"], "target": "payments",
                             "reasoning": "key reported compromised"},
                       headers=HEAD).json()
    assert appr["status"] == "pending"

    r = client.post(f"/api/approvals/{appr['approval_id']}/decision",
                    json={"decision": "approved", "decided_by": "human:test"},
                    headers=HEAD)
    assert r.status_code == 200

    approvals = client.get("/api/approvals", headers=HEAD).json()["approvals"]
    assert approvals[0]["status"] == "approved"
    assert approvals[0]["decided_by"] == "human:test"


def test_rejection_closes_the_incident(client):
    inc = client.post("/api/incidents", json={"target": "payments"}, headers=HEAD).json()
    appr = client.post("/api/approvals",
                       json={"incident_id": inc["incident_id"], "target": "payments"},
                       headers=HEAD).json()
    client.post(f"/api/approvals/{appr['approval_id']}/decision",
                json={"decision": "rejected", "decided_by": "human:test"}, headers=HEAD)

    incidents = client.get("/api/incidents", headers=HEAD).json()["incidents"]
    assert incidents[0]["status"] == "closed"


def test_bad_decision_value_is_400(client):
    inc = client.post("/api/incidents", json={"target": "payments"}, headers=HEAD).json()
    appr = client.post("/api/approvals",
                       json={"incident_id": inc["incident_id"], "target": "payments"},
                       headers=HEAD).json()
    r = client.post(f"/api/approvals/{appr['approval_id']}/decision",
                    json={"decision": "maybe"}, headers=HEAD)
    assert r.status_code == 400


# ----------------------------- audit chain ------------------------------ #

def test_chain_is_valid_after_writes(client):
    client.post("/api/incidents", json={"target": "a"}, headers=HEAD)
    client.post("/api/incidents", json={"target": "b"}, headers=HEAD)

    out = client.get("/api/audit-events/verify", headers=HEAD).json()
    assert out["valid"] is True
    assert out["events"] == 2


def test_chain_detects_tampering(client, tmp_path):
    client.post("/api/incidents", json={"target": "a"}, headers=HEAD)
    client.post("/api/incidents", json={"target": "b"}, headers=HEAD)

    import json
    import sqlite3

    conn = sqlite3.connect(os.environ["ARGUS_DB"])
    row = conn.execute("SELECT seq, payload FROM audit_events ORDER BY seq LIMIT 1").fetchone()
    payload = json.loads(row[1])
    payload["rationale"] = "edited by an attacker"
    conn.execute("UPDATE audit_events SET payload=? WHERE seq=?", (json.dumps(payload), row[0]))
    conn.commit()
    conn.close()

    out = client.get("/api/audit-events/verify", headers=HEAD).json()
    assert out["valid"] is False
    assert out["broken_at"] == 1
