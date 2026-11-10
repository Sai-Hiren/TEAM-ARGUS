import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agents.scanner.cert_parser import parse_certificate

SCANNER_VERSION = "0.1.0"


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

    return {
        "schema_version": "1.0",
        "scan_id": "scan-" + uuid.uuid4().hex[:8],
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanner_version": SCANNER_VERSION,
        "certificates": certificates,
        "errors": errors,
    }


if __name__ == "__main__":
    report = scan_folder("sample_certs")
    with open("scan_output.json", "w") as f:
        json.dump(report, f, indent=2)
    print(f"Scanned {len(report['certificates'])} certificates, {len(report['errors'])} errors")
    print("Saved scan_output.json")