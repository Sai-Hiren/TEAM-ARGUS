import json
from datetime import datetime, timezone

TRUSTED_ISSUERS = {"ARGUS Demo Intermediate CA"}


def parse_time(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def make_finding(cert, check_id, severity, title, evidence):
    return {
        "finding_id": cert["cert_id"][:12] + ":" + check_id,
        "check_id": check_id,
        "severity": severity,
        "cert_id": cert["cert_id"],
        "subject": cert["subject"]["common_name"],
        "source": cert["source"],
        "title": title,
        "evidence": evidence,
    }


def name_matches(pattern, host):
    pattern = pattern.lower()
    host = host.lower()
    if pattern.startswith("*."):
        if "." not in host:
            return False
        first, tail = host.split(".", 1)
        return first != "" and tail == pattern[2:]
    return pattern == host


def check_expired(cert, now):
    expires = parse_time(cert["not_after"])
    if expires < now:
        days_ago = (now - expires).days
        return make_finding(
            cert, "EXPIRED_CERT", "critical",
            f"Certificate expired {days_ago} days ago",
            {"not_after": cert["not_after"], "days_ago": days_ago},
        )
    return None


def check_expiring_soon(cert, now):
    expires = parse_time(cert["not_after"])
    days_left = (expires - now).days
    if days_left < 0:
        return None
    if days_left <= 7:
        severity = "high"
    elif days_left <= 14:
        severity = "medium"
    elif days_left <= 30:
        severity = "low"
    else:
        return None
    return make_finding(
        cert, "EXPIRING_SOON", severity,
        f"Certificate expires in {days_left} days",
        {"not_after": cert["not_after"], "days_left": days_left},
    )


def check_weak_rsa_key(cert, now):
    key = cert["public_key"]
    bits = key.get("size_bits")
    if str(key.get("type", "")).upper() == "RSA" and bits and bits < 2048:
        return make_finding(
            cert, "WEAK_RSA_KEY", "high",
            f"RSA key is only {bits} bits (minimum is 2048)",
            {"key_type": key.get("type"), "size_bits": bits, "minimum_bits": 2048},
        )
    return None


def check_sha1_signature(cert, now):
    algo = cert["signature_algorithm"]
    if str(algo.get("hash", "")).lower() == "sha1":
        return make_finding(
            cert, "SHA1_SIGNATURE", "high",
            "Certificate is signed with the weak SHA-1 hash",
            {"signature_algorithm": algo.get("name"), "hash": algo.get("hash")},
        )
    return None


def check_self_signed(cert, now):
    if cert.get("is_self_signed"):
        return make_finding(
            cert, "SELF_SIGNED_UNEXPECTED", "medium",
            "Certificate is self-signed, not issued by a trusted CA",
            {"issuer": cert["issuer"]["common_name"]},
        )
    return None


def check_long_validity(cert, now):
    start = parse_time(cert["not_before"])
    end = parse_time(cert["not_after"])
    days = (end - start).days
    if days > 398:
        return make_finding(
            cert, "LONG_VALIDITY", "low",
            f"Certificate is valid for {days} days (limit is 398)",
            {"validity_days": days, "limit_days": 398},
        )
    return None


def check_hostname_mismatch(cert, now):
    names = cert["san"]["dns_names"]
    bad = []
    for dep in cert.get("deployments", []):
        host = dep["expected_hostname"]
        if not any(name_matches(n, host) for n in names):
            bad.append({"target": dep["target"], "expected_hostname": host})
    if bad:
        return make_finding(
            cert, "HOSTNAME_MISMATCH", "high",
            "Certificate names do not include the hostname it is deployed for",
            {"certificate_names": names, "mismatches": bad},
        )
    return None


def check_wildcard_misuse(cert, now):
    names = cert["san"]["dns_names"]
    if not any(n.startswith("*.") for n in names):
        return None
    services = sorted({d["service"] for d in cert.get("deployments", [])})
    if len(services) >= 2:
        return make_finding(
            cert, "WILDCARD_MISUSE", "medium",
            f"Wildcard certificate is shared by {len(services)} different services",
            {"certificate_names": names, "services": services},
        )
    return None


def check_untrusted_issuer(cert, now):
    if cert.get("is_self_signed"):
        return None
    issuer = cert["issuer"]["common_name"]
    if issuer not in TRUSTED_ISSUERS:
        return make_finding(
            cert, "UNTRUSTED_ISSUER", "high",
            f"Issuer '{issuer}' is not a trusted CA",
            {"issuer": issuer, "trusted_issuers": sorted(TRUSTED_ISSUERS)},
        )
    return None


def _chain_state(cert):
    """skip, incomplete, misordered or ok. Chain None means unknown, so skip."""
    chain = cert.get("chain")
    if not chain or cert.get("is_self_signed"):
        return "skip"
    issuer = cert["issuer"]["rfc4514"]
    if issuer not in [c["subject"] for c in chain[1:]]:
        return "incomplete"
    for i in range(len(chain) - 1):
        if chain[i]["issuer"] != chain[i + 1]["subject"]:
            return "misordered"
    return "ok"


def check_chain_incomplete(cert, now):
    if _chain_state(cert) != "incomplete":
        return None
    return make_finding(
        cert, "CHAIN_INCOMPLETE", "high",
        "Server does not send the intermediate CA certificate",
        {"issuer": cert["issuer"]["common_name"],
         "certs_sent": len(cert["chain"]),
         "chain_subjects": [c["subject"] for c in cert["chain"]]},
    )


def check_chain_misordered(cert, now):
    if _chain_state(cert) != "misordered":
        return None
    return make_finding(
        cert, "CHAIN_MISORDERED", "medium",
        "Certificate chain is sent in the wrong order",
        {"certs_sent": len(cert["chain"]),
         "chain_subjects": [c["subject"] for c in cert["chain"]],
         "expected_order": "leaf, then its issuer, then that issuer's issuer"},
    )


ALL_CHECKS = [
    check_expired,
    check_expiring_soon,
    check_weak_rsa_key,
    check_sha1_signature,
    check_self_signed,
    check_long_validity,
    check_hostname_mismatch,
    check_wildcard_misuse,
    check_untrusted_issuer,
    check_chain_incomplete,
    check_chain_misordered,
]


if __name__ == "__main__":
    with open("scan_output.json", encoding="utf-8") as f:
        report = json.load(f)

    now = datetime.now(timezone.utc)
    findings = []
    for cert in report["certificates"]:
        for check in ALL_CHECKS:
            finding = check(cert, now)
            if finding:
                findings.append(finding)
                print(finding["subject"], "->", finding["check_id"], finding["severity"], "|", finding["title"])

    print()
    print("Total findings:", len(findings))
    counts = {}
    for fd in findings:
        counts[fd["check_id"]] = counts.get(fd["check_id"], 0) + 1
    for check_id, n in sorted(counts.items()):
        print(" ", check_id, n)