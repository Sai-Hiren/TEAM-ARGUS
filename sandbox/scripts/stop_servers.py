# stop_servers.py
# Stops and removes every ARGUS mock server (containers named argus-...).
# Run from the argus folder:  python sandbox\scripts\stop_servers.py
import subprocess
import sys

# Part 1: ask Docker for every container, running or stopped, named argus-...
listing = subprocess.run(
    ["docker", "ps", "-a", "--filter", "name=argus-", "--format", "{{.Names}}"],
    capture_output=True,
    text=True,
)
if listing.returncode != 0:
    print("FAILED: could not talk to Docker. Is Docker Desktop running?")
    print(listing.stderr.strip())
    sys.exit(1)

names = sorted(n for n in listing.stdout.split() if n.startswith("argus-"))
if not names:
    print("nothing to stop: no argus- containers found")
    sys.exit(0)

# Part 2: force-stop and delete each one
failed = 0
for name in names:
    result = subprocess.run(
        ["docker", "rm", "-f", name],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        print("stopped and removed " + name)
    else:
        failed += 1
        print("FAILED " + name)
        print(result.stderr.strip())

print("done: " + str(len(names) - failed) + " removed, " + str(failed) + " failed")
sys.exit(1 if failed else 0)