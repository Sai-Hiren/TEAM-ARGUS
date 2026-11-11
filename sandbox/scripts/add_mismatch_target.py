import json
import shutil

PATH = "sandbox/targets.json"
shutil.copy(PATH, "targets.json.bak")

with open(PATH) as f:
    data = json.load(f)

if any(t["name"] == "mismatch" for t in data["targets"]):
    print("mismatch already there, nothing changed")
else:
    data["targets"].append({
        "name": "mismatch",
        "host": "127.0.0.1",
        "port": 8450,
        "expected_hostname": "mismatch.argus.local",
        "expected_issuer": "ARGUS Demo Intermediate CA",
        "service": "hr-portal",
        "owner": "hr-portal-team@argus.local",
        "served_chain": "full",
        "cert_file": "estate/public/mismatch.pem",
        "criticality": "low",
    })
    with open(PATH, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    print("added mismatch target")