# reload_server.py - tells a target's Nginx to re-read its certificate files.
# Run:  python sandbox\actions\reload_server.py --target payments
import subprocess
import sys
import time

from common import finish, get_target

ACTION = "reload_server"

args = sys.argv[1:]
if len(args) != 2 or args[0] != "--target":
    finish(False, ACTION, "", "usage: --target NAME")
name = args[1]
get_target(ACTION, name)  # refuses unknown targets

container = "argus-" + name
try:
    test = subprocess.run(["docker", "exec", container, "nginx", "-t"],
                          capture_output=True, text=True)
    if test.returncode != 0:
        finish(False, ACTION, name, "nginx config test failed, not reloading: " + test.stderr.strip()[-200:])
    reload = subprocess.run(["docker", "exec", container, "nginx", "-s", "reload"],
                            capture_output=True, text=True)
except OSError as e:
    finish(False, ACTION, name, "could not run docker: " + str(e))

if reload.returncode != 0:
    finish(False, ACTION, name, "reload failed: " + reload.stderr.strip()[-200:])

time.sleep(1)  # give the new workers a moment to start
finish(True, ACTION, name, "nginx reloaded", {"container": container})