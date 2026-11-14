import json
import shutil

PATH = "tests/fixtures/manifest.json"
shutil.copy(PATH, "manifest.json.bak")

with open(PATH, encoding="utf-8") as f:
    data = json.load(f)

counts = {"total": 0, "changed": 0}


def walk(x):
    if isinstance(x, dict):
        if "file" in x:
            counts["total"] += 1
            if x["file"].endswith("/wildcard.pem"):
                x["served_on"] = "wildcard-blog"
                x["also_served_on"] = ["wildcard-search"]
                counts["changed"] += 1
        for v in x.values():
            walk(v)
    elif isinstance(x, list):
        for v in x:
            walk(v)


walk(data)

with open(PATH, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")

print("entries:", counts["total"], "changed:", counts["changed"])