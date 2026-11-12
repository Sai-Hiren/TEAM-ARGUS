# list_targets.py - lists every target the agents are allowed to touch.
# Run:  python sandbox\actions\list_targets.py
from common import finish, load_targets

targets = load_targets()
summary = []
for t in targets:
    summary.append({
        "name": t["name"],
        "host": t["host"],
        "port": t["port"],
        "expected_hostname": t["expected_hostname"],
        "service": t["service"],
        "owner": t["owner"],
        "criticality": t["criticality"],
    })

finish(True, "list_targets", "all", str(len(summary)) + " targets", {"targets": summary})