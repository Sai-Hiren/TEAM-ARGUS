# reset_demo.py - puts the demo back to its starting state (payments serves the ORIGINAL cert).
# Run:  python sandbox\scripts\reset_demo.py
import shutil
import subprocess
import sys
import time
from pathlib import Path

SANDBOX = Path(__file__).resolve().parent.parent
STATE = SANDBOX / "state"
sys.path.insert(0, str(SANDBOX / "actions"))
import certio

# The only things the reset is allowed to delete (all inside state/)
LEFTOVERS = ["revoked.json", "outbox.jsonl", "issued", "live"]

# Part 1: remove the payments container so nothing is using state/live
subprocess.run(["docker", "rm", "-f", "argus-payments"], capture_output=True)

# Part 2: delete the leftovers from the last demo run
for item in LEFTOVERS:
    path = STATE / item
    if path.is_dir():
        shutil.rmtree(path)
        print("removed folder state/" + item)
    elif path.exists():
        path.unlink()
        print("removed file   state/" + item)

# Part 3: start all 10 servers again (this restores the original payments cert)
result = subprocess.run(
    [sys.executable, str(SANDBOX / "scripts" / "start_servers.py")],
    capture_output=True, text=True,
)
started = sum(1 for line in result.stdout.splitlines() if line.startswith("started"))
print("servers started: " + str(started) + " of 10")

# Part 4: check payments serves the original certificate
original_pem = (SANDBOX / "estate" / "public" / "payments.pem").read_text()
expected = certio.read_fields(original_pem)["sha256 Fingerprint"]
target = {"host": "127.0.0.1", "port": 8441, "expected_hostname": "payments.argus.local"}

served = None
for attempt in range(10):
    try:
        served = certio.read_fields(certio.fetch_served_pem(target))["sha256 Fingerprint"]
        break
    except (OSError, RuntimeError):
        time.sleep(1)

if started == 10 and served == expected:
    print("RESET OK: payments serves the original certificate " + expected[:11] + "...")
    sys.exit(0)

print("RESET FAILED: started=" + str(started) + " served=" + str(served))
print(result.stdout.strip())
print(result.stderr.strip())
sys.exit(1)