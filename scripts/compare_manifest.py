import json

with open("scan_output.json", encoding="utf-8") as f:
    scan = json.load(f)
with open("tests/fixtures/manifest.json", encoding="utf-8") as f:
    manifest = json.load(f)

by_path = {c["source"]["path"]: c for c in scan["certificates"]}

problems = 0
for entry in manifest:
    cert = by_path.get(entry["file"])
    if cert is None:
        print("MISSING in scan:", entry["file"])
        problems += 1
        continue
    exp = entry["expected_facts"]
    got = {
        "subject_cn": cert["subject"]["common_name"],
        "key_bits": cert["public_key"]["size_bits"],
        "signature_hash": cert["signature_algorithm"]["hash"],
        "not_after": cert["not_after"],
    }
    for key, want in exp.items():
        if got.get(key) != want:
            print(f"DIFF {entry['file']} {key}: expected {want}, got {got.get(key)}")
            problems += 1

print(f"Checked {len(manifest)} certificates, {problems} problems")