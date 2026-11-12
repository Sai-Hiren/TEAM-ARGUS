# deploy_certificate.py - copies the newly issued cert + key into the target's live folder.
# Does NOT reload Nginx (that is reload_server.py).
# Run:  python sandbox\actions\deploy_certificate.py --target payments
import json
import shutil
import subprocess
import sys

from common import SANDBOX, finish, get_target

ACTION = "deploy_certificate"

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
except ImportError:
    finish(False, ACTION, "", "cryptography library missing: activate the venv (.venv\\Scripts\\activate)")

args = sys.argv[1:]
if len(args) != 2 or args[0] != "--target":
    finish(False, ACTION, "", "usage: --target NAME")
name = args[1]
target = get_target(ACTION, name)

live = SANDBOX / "state" / "live" / name
issued = SANDBOX / "state" / "issued" / name
if not live.is_dir():
    finish(False, ACTION, name, "refused: this target has no live folder (only payments can be redeployed)")
if not (issued / "cert.pem").exists() or not (issued / "key.pem").exists():
    finish(False, ACTION, name, "nothing to deploy: run issue_certificate first")

# Load the new certificate and its key (the key is never printed)
try:
    cert = x509.load_pem_x509_certificate((issued / "cert.pem").read_bytes())
    key = serialization.load_pem_private_key((issued / "key.pem").read_bytes(), password=None)
except (OSError, ValueError, TypeError) as e:
    finish(False, ACTION, name, "could not load issued files: " + type(e).__name__)

# Check 1: SAN equals the expected hostname
try:
    san = x509.SubjectAlternativeName
    names = cert.extensions.get_extension_for_class(san).value.get_values_for_type(x509.DNSName)
except x509.ExtensionNotFound:
    names = []
if names != [target["expected_hostname"]]:
    finish(False, ACTION, name, "refused: certificate SAN does not match the expected hostname")

# Check 2: certificate and private key belong together
spki = serialization.PublicFormat.SubjectPublicKeyInfo
der = serialization.Encoding.DER
if cert.public_key().public_bytes(der, spki) != key.public_key().public_bytes(der, spki):
    finish(False, ACTION, name, "refused: private key does not match the certificate")

# Check 3: not revoked
serial = format(cert.serial_number, "X")
if len(serial) % 2:
    serial = "0" + serial
revoked_file = SANDBOX / "state" / "revoked.json"
if revoked_file.exists():
    with open(revoked_file, encoding="utf-8") as f:
        for entry in json.load(f)["revoked"]:
            if entry["serial"] == serial:
                finish(False, ACTION, name, "refused: this certificate is revoked")

# Check 4: chains to the ARGUS root
ca_dir = SANDBOX / "estate" / "public" / "ca"
v = subprocess.run(
    ["openssl", "verify", "-CAfile", str(ca_dir / "root_ca.pem"),
     "-untrusted", str(ca_dir / "intermediate_ca.pem"), str(issued / "cert.pem")],
    capture_output=True, text=True,
)
if v.returncode != 0:
    finish(False, ACTION, name, "refused: certificate does not chain to the ARGUS root")

# All checks passed: copy into the live folder
shutil.copyfile(issued / "key.pem", live / "key.pem")
shutil.copyfile(issued / "chain.pem", live / "chain.pem")

fingerprint = ":".join("{:02X}".format(b) for b in cert.fingerprint(hashes.SHA256()))
finish(True, ACTION, name, "new certificate copied to the live folder; reload the server to activate it", {
    "serial": serial,
    "fingerprint_sha256": fingerprint,
    "live_folder": "state/live/" + name,
    "next_step": "reload_server",
})