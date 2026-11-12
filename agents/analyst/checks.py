import json
from datetime import datetime, timezone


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


ALL_CHECKS = [
    check_expired,
    check_expiring_soon,
    check_weak_rsa_key,
    check_sha1_signature,
    check_self_signed,
    check_long_validity,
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