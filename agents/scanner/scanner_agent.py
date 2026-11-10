import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agents.scanner.cert_parser import parse_certificate
from agents.scanner.tls_scan import scan_tls

SCANNER_VERSION = "0.1.0"

LIVE_TARGETS = [
    {"host": "localhost", "port": 8443},
]


def scan_folder(folder):
    certificates = []
    errors = []

    for pem_path in sorted(Path(folder).glob("*.pem")):
        try:
            facts = parse_certificate(pem_path.read_bytes())
            facts["source"] = {"type": "file", "path": pem_path.as_posix()}
            certificates.append(facts)
        except Exception as problem:
            errors.append({"source": pem_path.as_posix(), "error": str(problem)})

    return certificates, errors


def scan_targets(targets):
    certificates = []
    errors = []

    for target in targets:
        name = f"{target['host']}:{target['port']}"
        try:
            certificates.append(scan_tls(target["host"], target["port"]))
        except Exception as problem:
            errors.append({"source": name, "error": f"{type(problem).__name__}: {problem}"})

    return certificates, errors


def run_scan(folder, targets):
    file_certs, file_errors = scan_folder(folder)
    live_certs, live_errors = scan_targets(targets)

    return {
        "schema_version": "1.0",
        "scan_id": "scan-" + uuid.uuid4().hex[:8],
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanner_version": SCANNER_VERSION,
        "certificates": file_certs + live_certs,
        "errors": file_errors + live_errors,
    }


if __name__ == "__main__":
    report = run_scan("sample_certs", LIVE_TARGETS)
    with open("scan_output.json", "w") as f:
        json.dump(report, f, indent=2)
    print(f"Scanned {len(report['certificates'])} certificates, {len(report['errors'])} errors")
    for problem in report["errors"]:
        print("  ERROR:", problem["source"], "->", problem["error"])
    print("Saved scan_output.json")