import json
from datetime import datetime, timezone

from agents.analyst.checks import ALL_CHECKS

WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


def analyse(certificates, now):
    findings = []
    for cert in certificates:
        for check in ALL_CHECKS:
            finding = check(cert, now)
            if finding:
                findings.append(finding)
    return findings


def health_score(findings, total_certs):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    penalty = 0
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        penalty += WEIGHTS.get(sev, 0)
    max_penalty = total_certs * WEIGHTS["critical"]
    if max_penalty == 0:
        score = 100.0
    else:
        score = 100 * (1 - penalty / max_penalty)
    score = max(0.0, min(100.0, score))
    return {
        "score": round(score),
        "penalty": penalty,
        "max_penalty": max_penalty,
        "total_certificates": total_certs,
        "findings_by_severity": counts,
    }


if __name__ == "__main__":
    with open("scan_output.json", encoding="utf-8") as f:
        scan = json.load(f)

    now = datetime.now(timezone.utc)
    certs = scan["certificates"]
    findings = analyse(certs, now)
    health = health_score(findings, len(certs))

    result = {
        "schema_version": "1.0",
        "analysed_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan_id": scan["scan_id"],
        "findings": findings,
        "health": health,
    }
    with open("findings.json", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print("Certificates:", len(certs))
    print("Findings:", len(findings), health["findings_by_severity"])
    print("Penalty:", health["penalty"], "of max", health["max_penalty"])
    print("HEALTH SCORE:", health["score"])

    fixed = [x for x in findings if x["check_id"] != "EXPIRED_CERT"]
    after = health_score(fixed, len(certs))
    print("Score if expired certs were fixed:", after["score"])