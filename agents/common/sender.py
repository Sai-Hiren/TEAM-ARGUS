import json
import os
import sys
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

load_dotenv()

BASE = os.getenv("ARGUS_API_BASE", "http://127.0.0.1:8000")


def _headers():
    key = os.getenv("ARGUS_API_KEY", "").strip()
    if not key:
        raise SystemExit("ARGUS_API_KEY is missing. Put it in ARGUS\\.env")
    return {"X-API-Key": key, "Content-Type": "application/json"}


def post(path, payload):
    host = urlparse(BASE).hostname
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit("Refusing to send: API must be on localhost")
    url = BASE + path
    try:
        return requests.post(url, json=payload, headers=_headers(), timeout=10)
    except requests.exceptions.ConnectionError:
        raise SystemExit(
            f"Cannot connect to {url}. Is the ARGUS API running?\n"
            "  Start it with:  uvicorn backend.main:app --port 8000"
        )


def send_file(filename, api_path):
    with open(filename, encoding="utf-8") as f:
        payload = json.load(f)
    r = post(api_path, payload)
    print(f"{api_path}: HTTP {r.status_code} {r.text[:300]}")
    return r.ok


if __name__ == "__main__":
    ok1 = send_file("scan_output.json", "/api/certificates")
    ok2 = send_file("findings.json", "/api/findings")
    sys.exit(0 if (ok1 and ok2) else 1)