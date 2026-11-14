# check_certificate_status.py - reports the certificate a target is serving right now.
# Run:  python sandbox\actions\check_certificate_status.py --target payments
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone

from common import finish, get_target

ACTION = "check_certificate_status"

# Expect exactly:  --target NAME
args = sys.argv[1:]
if len(args) != 2 or args[0] != "--target":
    finish(False, ACTION, "", "usage: --target NAME")
name = args[1]

# Refuses (and exits) if the name is not in targets.json
target = get_target(ACTION, name)

# Part 1: connect and fetch the leaf certificate (verification OFF on purpose)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
try:
    with socket.create_connection((target["host"], target["port"]), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=target["expected_hostname"]) as tls:
            der = tls.getpeercert(binary_form=True)
except (OSError, ssl.SSLError) as e:
    finish(False, ACTION, name, "could not connect: " + str(e))

pem = ssl.DER_cert_to_PEM_cert(der)

# Part 2: let openssl read the certificate's fields
result = subprocess.run(
    ["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate",
     "-fingerprint", "-sha256"],
    input=pem, capture_output=True, text=True,
)
if result.returncode != 0:
    finish(False, ACTION, name, "openssl could not read the cert: " + result.stderr.strip())

fields = {}
for line in result.stdout.splitlines():
    if "=" in line:
        key, value = line.split("=", 1)
        fields[key.strip()] = value.strip()

# Part 3: work out days left (negative means already expired)
not_after = datetime.strptime(fields["notAfter"], "%b %d %H:%M:%S %Y %Z")
not_after = not_after.replace(tzinfo=timezone.utc)
days_left = (not_after - datetime.now(timezone.utc)).days

data = {
    "fingerprint_sha256": fields["sha256 Fingerprint"],
    "subject": fields["subject"],
    "issuer": fields["issuer"],
    "not_after": not_after.isoformat(),
    "days_left": days_left,
}
finish(True, ACTION, name, "served certificate read", data)