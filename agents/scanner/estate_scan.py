import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agents.scanner.cert_parser import parse_certificate
from agents.scanner.chains import read_chain

SANDBOX = Path("sandbox")


def load_targets(sandbox=SANDBOX):
    with open(sandbox / "targets.json", encoding="utf-8") as f:
        return json.load(f)


def group_deployments(targets):
    # cert_file -> list of places that cert is used
    by_file = {}
    for t in targets:
        by_file.setdefault(t["cert_file"], []).append({
            "target": t["name"],
            "service": t["service"],
            "owner": t["owner"],
            "expected_hostname": t["expected_hostname"],
            "expected_issuer": t["expected_issuer"],
            "criticality": t["criticality"],
            "port": t["port"],
        })
    return by_file


def scan_estate(sandbox=SANDBOX):
    data = load_targets(sandbox)
    deployments = group_deployments(data["targets"])
    certs, errors = [], []
    for rel in data["cert_files"]:
        try:
            pem = (sandbox / rel).read_bytes()
            cert = parse_certificate(pem)
            cert["source"] = {"type": "file", "path": rel}
            cert["deployments"] = deployments.get(rel, [])
            try:
                cert["chain"] = read_chain(sandbox, rel, bool(cert["deployments"]))
            except Exception:
                cert["chain"] = None
            certs.append(cert)
        except Exception as e:
            errors.append({"source": rel, "error": f"{type(e).__name__}: {e}"})
    return {
        "schema_version": "1.0",
        "scan_id": "scan-" + uuid.uuid4().hex[:8],
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanner_version": "0.3.0",
        "certificates": certs,
        "errors": errors,
    }


if __name__ == "__main__":
    result = scan_estate()
    with open("scan_output.json", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    certs = result["certificates"]
    print(f"Scanned {len(certs)} certificates, {len(result['errors'])} errors")
    for e in result["errors"]:
        print("  ERROR:", e["source"], e["error"])
    for c in certs:
        if c["source"]["path"].endswith("wildcard.pem"):
            print(f"wildcard.pem deployments: {len(c['deployments'])}")
    print(f"Certificates with at least one deployment: "
          f"{sum(1 for c in certs if c['deployments'])}")