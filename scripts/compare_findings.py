import json
from datetime import datetime, timezone

from agents.analyst.checks import ALL_CHECKS

BUILT = {
    "EXPIRED_CERT", "EXPIRING_SOON", "WEAK_RSA_KEY",
    "SHA1_SIGNATURE", "SELF_SIGNED_UNEXPECTED", "LONG_VALIDITY",
}

with open("scan_output.json", encoding="utf-8") as f:
    scan = json.load(f)
with open("tests/fixtures/manifest.json", encoding="utf-8") as f:
    manifest = json.load(f)

now = datetime.now(timezone.utc)
got = {}
for cert in scan["certificates"]:
    path = cert["source"]["path"]
    for check in ALL_CHECKS:
        finding = check(cert, now)
        if finding:
            got.setdefault(path, set()).add(finding["check_id"])

matched = 0
later = 0
wrong = 0
for entry in manifest:
    want = set(entry["expected_findings"])
    have = got.get(entry["file"], set())
    name = entry["file"].split("/")[-1]
    matched += len(want & have)
    for cid in sorted(want - have):
        if cid in BUILT:
            print("MISSED:", name, cid)
            wrong += 1
        else:
            print("later: ", name, cid)
            later += 1
    for cid in sorted(have - want):
        print("EXTRA: ", name, cid)
        wrong += 1

print()
print(f"Matched: {matched}   Later: {later}   Wrong: {wrong}")