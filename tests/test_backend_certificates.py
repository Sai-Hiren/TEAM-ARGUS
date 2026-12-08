"""Tests for the two backend endpoints that had none.

Fixtures mirror tests/test_backend_api.py: a temp database and a known key,
so these run fast and leave nothing behind.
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


# ----------------------------- certificates ------------------------------ #

def test_post_and_read_certificates(client):
    body = {"certificates": [
        {"cert_id": "cert-1", "subject": "a.argus.local", "issuer": "ARGUS Test CA"},
    ]}
    r = client.post("/api/certificates", json=body, headers=HEAD)
    assert r.status_code == 200
    assert r.json() == {"ok": True, "certificates": 1}

    got = client.get("/api/certificates", headers=HEAD).json()
    assert got["count"] == 1
    assert got["certificates"][0]["cert_id"] == "cert-1"


def test_same_cert_id_updates_instead_of_duplicating(client):
    first = {"certificates": [{"cert_id": "cert-1", "subject": "a.argus.local"}]}
    second = {"certificates": [{"cert_id": "cert-1", "subject": "b.argus.local"}]}
    client.post("/api/certificates", json=first, headers=HEAD)
    client.post("/api/certificates", json=second, headers=HEAD)

    got = client.get("/api/certificates", headers=HEAD).json()
    assert got["count"] == 1, "the ON CONFLICT upsert should not create a second row"
    assert got["certificates"][0]["subject"] == "b.argus.local"


def test_entries_without_a_cert_id_are_skipped(client):
    body = {"certificates": [{"subject": "no-id.argus.local"}]}
    r = client.post("/api/certificates", json=body, headers=HEAD)
    assert r.status_code == 200
    assert r.json()["certificates"] == 0

    assert client.get("/api/certificates", headers=HEAD).json()["count"] == 0


# --------------------------------- auth ---------------------------------- #

def test_certificates_requires_a_key(client):
    assert client.get("/api/certificates").status_code == 401


def test_remediations_requires_a_key(client):
    assert client.get("/api/remediations").status_code == 401


# ------------------------------ remediations ------------------------------ #

def test_remediations_start_empty(client):
    got = client.get("/api/remediations", headers=HEAD).json()
    assert got["count"] == 0
    assert got["remediations"] == []