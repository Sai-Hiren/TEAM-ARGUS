# issue_certificate.py - issues a NEW certificate for a target, signed by the Intermediate CA.
# Secure by default; refuses weak settings.
# Run:  python sandbox\actions\issue_certificate.py --target payments
import sys
from datetime import datetime, timedelta, timezone

from common import SANDBOX, finish, get_target

ACTION = "issue_certificate"
USAGE = "usage: --target NAME [--key-type ec|rsa] [--bits N] [--days N] [--san HOSTNAME]"

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    finish(False, ACTION, "", "cryptography library missing: activate the venv (.venv\\Scripts\\activate)")

# Part 1: read the arguments (only these options exist)
ALLOWED = {"--target", "--key-type", "--bits", "--days", "--san"}
args = sys.argv[1:]
opts = {}
i = 0
while i < len(args):
    if args[i] in ALLOWED and i + 1 < len(args):
        opts[args[i]] = args[i + 1]
        i += 2
    else:
        finish(False, ACTION, "", USAGE)
if "--target" not in opts:
    finish(False, ACTION, "", USAGE)

name = opts["--target"]
target = get_target(ACTION, name)

# Part 2: the security rules. Anything weak is refused.
key_type = opts.get("--key-type", "ec")
if key_type not in ("ec", "rsa"):
    finish(False, ACTION, name, "refused: key type must be ec or rsa")
try:
    bits = int(opts.get("--bits", "2048"))
    days = int(opts.get("--days", "90"))
except ValueError:
    finish(False, ACTION, name, "refused: --bits and --days must be whole numbers")
if key_type == "rsa" and not 2048 <= bits <= 4096:
    finish(False, ACTION, name, "refused: RSA key must be 2048 to 4096 bits")
if not 1 <= days <= 90:
    finish(False, ACTION, name, "refused: validity must be 1 to 90 days")
san = opts.get("--san", target["expected_hostname"])
if san != target["expected_hostname"]:
    finish(False, ACTION, name, "refused: SAN must equal the target's expected hostname")

# Part 3: load the Intermediate CA (its key is only read here, never printed)
try:
    ca_cert = x509.load_pem_x509_certificate(
        (SANDBOX / "estate" / "public" / "ca" / "intermediate_ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key(
        (SANDBOX / "estate" / "private" / "intermediate_ca.key").read_bytes(), password=None)
except (OSError, ValueError, TypeError) as e:
    finish(False, ACTION, name, "could not load the CA: " + type(e).__name__)

# Part 4: make a fresh key pair
if key_type == "ec":
    key = ec.generate_private_key(ec.SECP256R1())
else:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)

# Part 5: build and sign the certificate (SHA-256)
now = datetime.now(timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ARGUS Demo Co"),
        x509.NameAttribute(NameOID.COMMON_NAME, san),
    ]))
    .issuer_name(ca_cert.subject)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + timedelta(days=days))
    .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.KeyUsage(
        digital_signature=True, content_commitment=False,
        key_encipherment=(key_type == "rsa"), data_encipherment=False,
        key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                   critical=False)
    .sign(ca_key, hashes.SHA256())
)

# Part 6: save under state/issued/<target>/ (state/ is in .gitignore)
out = SANDBOX / "state" / "issued" / name
out.mkdir(parents=True, exist_ok=True)
cert_pem = cert.public_bytes(serialization.Encoding.PEM)
ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
(out / "cert.pem").write_bytes(cert_pem)
(out / "chain.pem").write_bytes(cert_pem + ca_pem)
(out / "key.pem").write_bytes(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))

serial = format(cert.serial_number, "X")
if len(serial) % 2:
    serial = "0" + serial
fingerprint = ":".join("{:02X}".format(b) for b in cert.fingerprint(hashes.SHA256()))

finish(True, ACTION, name, "new certificate issued (not deployed yet)", {
    "serial": serial,
    "fingerprint_sha256": fingerprint,
    "not_after": cert.not_valid_after_utc.isoformat(),
    "key_type": key_type,
    "key_size": key.key_size,
    "signature": "sha256",
    "san": san,
    "chain_file": "state/issued/" + name + "/chain.pem",
})