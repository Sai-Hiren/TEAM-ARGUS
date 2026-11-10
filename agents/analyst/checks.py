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


if __name__ == "__main__":
    with open("scan_output.json") as f:
        report = json.load(f)

    now = datetime.now(timezone.utc)
    for cert in report["certificates"]:
        for check in [check_expired, check_expiring_soon]:
            finding = check(cert, now)
            if finding:
                print(finding["subject"], "->", finding["check_id"], finding["severity"], "|", finding["title"])