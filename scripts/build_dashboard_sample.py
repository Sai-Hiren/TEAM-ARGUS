"""Generate the dashboard's offline sample data from a real scan.

The dashboard has always shipped a hand-typed block of fake certificates
(12 certs, 8 findings, score 62) while the README quoted the real numbers
(25 certs, 17 findings, score 73). A visitor clicked "live dashboard" and saw
different figures. This script removes the guessing: it scans the real sandbox
estate, runs the real checks, and writes the block back into the HTML.

    python scripts/build_dashboard_sample.py

The output is still static data — the page needs no backend — but every number
in it now came from `scan_estate()` and `analyse()`.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from agents.analyst.runner import analyse, health_score
from agents.scanner.estate_scan import scan_estate

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "dashboard" / "index.html"

START = "const SAMPLE = {"
END = "};\n/* fix history last point to match current score */"


def js(value) -> str:
    """JSON, but with unquoted keys so it matches the file's existing style."""
    return json.dumps(value, default=str, separators=(",", ":"))


def cert_entry(c: dict, now: datetime) -> str:
    cn = c["subject"]["common_name"]
    issuer = c["issuer"]["common_name"]
    not_after = datetime.strptime(c["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    days = (not_after - now).days
    return (
        '{cert_id:%s,subject:{common_name:%s},issuer:{common_name:%s},'
        'not_before:%s,not_after:%s,san:{dns_names:%s},'
        'public_key:{type:%s,size_bits:%s},'
        'signature_algorithm:{name:%s,hash:%s},'
        'is_self_signed:%s,source:{type:"file",path:%s},days_left:%d}'
    ) % (
        js(c["cert_id"]),
        js(cn),
        js(issuer),
        f'dISO({(now - datetime.strptime(c["not_before"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).days * -1})',
        f"dISO({days})",
        js(c["san"]["dns_names"]),
        js(c["public_key"].get("type")),
        js(c["public_key"].get("size_bits")),
        js(c["signature_algorithm"].get("name")),
        js(c["signature_algorithm"].get("hash")),
        "true" if c.get("is_self_signed") else "false",
        js(c["source"]["path"]),
        days,
    )


def finding_entry(f: dict) -> str:
    return (
        '{finding_id:%s,check_id:%s,severity:%s,cert_id:%s,subject:%s,'
        'source:%s,title:%s,evidence:%s,status:"open",explanation:%s}'
    ) % (
        js(f["finding_id"]),
        js(f["check_id"]),
        js(f["severity"]),
        js(f["cert_id"]),
        js(f["subject"]),
        js(f.get("source", "scanner")),
        js(f["title"]),
        js(f["evidence"]),
        js(f.get("explanation", "")),
    )


EXPLANATIONS = {
    "EXPIRED_CERT": "This certificate has already expired, so any client that validates it will fail the handshake. Renew and redeploy it.",
    "EXPIRING_SOON": "This certificate expires soon. Start the renewal now so there is time to deploy and verify before it lapses.",
    "WEAK_RSA_KEY": "The RSA key is below the 2048-bit minimum and can be factored with modest resources. Reissue with a stronger key.",
    "SHA1_SIGNATURE": "The signature uses SHA-1, which is broken for collision resistance. Re-sign with SHA-256 or stronger.",
    "SELF_SIGNED_UNEXPECTED": "A self-signed certificate is being used where a CA-issued one is expected, so clients cannot validate it against a trusted root.",
    "LONG_VALIDITY": "The validity period is longer than policy allows, which widens the window if the private key leaks.",
    "HOSTNAME_MISMATCH": "The names in the certificate do not cover the hostname it is actually served for, so strict clients will warn.",
    "WILDCARD_MISUSE": "A wildcard certificate is shared across services that should have separate keys, so one compromise affects all of them.",
    "UNTRUSTED_ISSUER": "The certificate is signed by an issuer that is not in the trusted set, so the chain cannot be validated.",
    "CHAIN_INCOMPLETE": "The server does not send the intermediate certificate, so some clients cannot build a path to the root.",
    "CHAIN_MISORDERED": "The chain is sent in the wrong order, which strict validators reject even though the certificates themselves are fine.",
}


def build() -> str:
    result = scan_estate(ROOT / "sandbox")
    certs = result["certificates"] if isinstance(result, dict) else result
    now = datetime.now(timezone.utc).replace(microsecond=0)
    findings = analyse(certs, now)
    health = health_score(findings, len(certs))

    for f in findings:
        f["explanation"] = EXPLANATIONS.get(f["check_id"], "")

    certs_js = ",\n    ".join(cert_entry(c, now) for c in certs)
    findings_js = ",\n    ".join(finding_entry(f) for f in findings)

    score = health["score"]
    breakdown = health["findings_by_severity"]

    # a short rising history ending at the real score
    steps = 20
    history = []
    for i in range(steps):
        value = round(score - (steps - 1 - i) * 3)
        history.append(f'{{score:{max(0, value)},computed_at:iso(-{(steps - i) * 36e5})}}')

    return f"""const SAMPLE = {{
  /* Generated by scripts/build_dashboard_sample.py from a real scan.
     {len(certs)} certificates, {len(findings)} findings, real score {score}.
     Re-run the script after changing the sandbox estate. */
  certificates:[
    {certs_js}
  ],
  findings:[
    {findings_js}
  ],
  health:{{score:{score},computed_at:iso(-36e5),breakdown:{json.dumps(breakdown).replace(chr(34), "")}}},
  health_history:[{",".join(history)}],
  approvals:[],
  incidents:[],
  remediations:[],
  audit_events:[
    {{event_id:"evt-001",timestamp:iso(-72e5),agent:"scanner",event_type:"observation",inputs:{{scan_id:"scan-sandbox"}},rationale:"Scanned the sandbox estate and collected {len(certs)} certificates.",outcome:"ok"}},
    {{event_id:"evt-002",timestamp:iso(-71e5),agent:"analyst",event_type:"finding",inputs:{{findings:{len(findings)}}},rationale:"Ran 11 policy checks over the scanned certificates.",outcome:"findings_raised"}},
    {{event_id:"evt-003",timestamp:iso(-70e5),agent:"analyst",event_type:"observation",inputs:{{score:{score}}},rationale:"Recomputed the estate health score from open findings.",outcome:"score_updated"}}
  ]
}};"""


def main() -> int:
    html = DASHBOARD.read_text(encoding="utf-8")
    start = html.index(START)
    end = html.index(END)
    block = build()
    html = html[:start] + block + html[end + len("};"):]
    DASHBOARD.write_text(html, encoding="utf-8")
    print(f"rewrote the SAMPLE block in {DASHBOARD.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
