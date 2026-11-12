# make_fixtures.py - Milestone R2: makes test certificates for ARGUS.
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# ---- Names live here, so a rename is a one-line change ----
DOMAIN = "argus.local"
ORG = "ARGUS Demo Co"
ROOT_CA_NAME = "ARGUS Demo Root CA"
INTERMEDIATE_CA_NAME = "ARGUS Demo Intermediate CA"

# ---- Folders ----
SANDBOX = Path(__file__).resolve().parent.parent
PUBLIC_DIR = SANDBOX / "estate" / "public"
PRIVATE_DIR = SANDBOX / "estate" / "private"

# "Now", in UTC, with no microseconds. All dates are computed from this.
NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def new_rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def save_key(key, name):
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (PRIVATE_DIR / f"{name}.key").write_bytes(data)


def save_cert(cert, name):
    path = PUBLIC_DIR / f"{name}.pem"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def make_name(common_name):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

def build_cert(subject_cn, key, not_before, not_after,
               issuer_cert=None, issuer_key=None,
               san_names=None, is_ca=False, sig_hash=None):
    """Build ONE certificate. No issuer given = self-signed."""
    if sig_hash is None:
        sig_hash = hashes.SHA256()
    subject = make_name(subject_cn)
    if issuer_cert is None:
        issuer, signing_key = subject, key
    else:
        issuer, signing_key = issuer_cert.subject, issuer_key

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
    )
    if issuer_cert is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False)
    if san_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in san_names]),
            critical=False)
    return builder.sign(private_key=signing_key, algorithm=sig_hash)


def make_cas():
    """Make the demo Root CA and Intermediate CA. Returns 4 things."""
    root_key = new_rsa_key()
    root_cert = build_cert(ROOT_CA_NAME, root_key,
                           NOW - datetime.timedelta(days=1),
                           NOW + datetime.timedelta(days=3650), is_ca=True)
    int_key = new_rsa_key()
    int_cert = build_cert(INTERMEDIATE_CA_NAME, int_key,
                          NOW - datetime.timedelta(days=1),
                          NOW + datetime.timedelta(days=1825),
                          issuer_cert=root_cert, issuer_key=root_key, is_ca=True)
    save_key(root_key, "root_ca")
    save_key(int_key, "intermediate_ca")
    save_cert(root_cert, "ca/root_ca")
    save_cert(int_cert, "ca/intermediate_ca")
    return root_cert, root_key, int_cert, int_key


# ================= R2: the 7 fixture leaf certificates =================

TESTS_DIR = SANDBOX.parent / "tests" / "fixtures"


def make_leaf(name, cn, not_before, not_after, int_cert, int_key,
              key_bits=2048, sig_hash=None, san=None, self_signed=False,
              chain=False):
    """Create one leaf certificate + key, return a manifest entry."""
    key = new_rsa_key(key_bits)
    if san is None:
        san = [cn]
    if self_signed:
        cert = build_cert(cn, key, not_before, not_after,
                          san_names=san, sig_hash=sig_hash)
    else:
        cert = build_cert(cn, key, not_before, not_after,
                          issuer_cert=int_cert, issuer_key=int_key,
                          san_names=san, sig_hash=sig_hash)
    save_key(key, name)
    save_cert(cert, name)
    if chain:
        leaf_pem = (PUBLIC_DIR / f"{name}.pem").read_bytes()
        int_pem = (PUBLIC_DIR / "ca" / "intermediate_ca.pem").read_bytes()
        (PUBLIC_DIR / f"{name}-chain.pem").write_bytes(leaf_pem + int_pem)

    return {
        "file": f"estate/public/{name}.pem",
        "served_on": name,
        "expected_facts": {
            "subject_cn": cn,
            "key_bits": key_bits,
            "signature_hash": cert.signature_hash_algorithm.name,
            "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "expected_findings": [],
    }


import subprocess


def run_openssl(args):
    """Run the openssl program with a list of arguments (no shell)."""
    result = subprocess.run(["openssl"] + args, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError("openssl failed: " + result.stderr)


def make_sha1_leaf():
    """Make sha1.argus.local with OpenSSL, signed by our intermediate CA."""
    name, cn = "sha1", "sha1.argus.local"
    key_path = PRIVATE_DIR / f"{name}.key"
    csr_path = PRIVATE_DIR / f"{name}.csr"
    cert_path = PUBLIC_DIR / f"{name}.pem"
    ca_cert = PUBLIC_DIR / "ca" / "intermediate_ca.pem"
    ca_key = PRIVATE_DIR / "intermediate_ca.key"

    # 1. new 2048-bit key (stays in estate/private)
    run_openssl(["genrsa", "-out", str(key_path), "2048"])
    # 2. the request form: name + SAN
    run_openssl(["req", "-new", "-key", str(key_path), "-out", str(csr_path),
                 "-subj", f"/O={ORG}/CN={cn}",
                 "-addext", f"subjectAltName=DNS:{cn}"])
    # 3. the CA signs it, using SHA-1 on purpose
    run_openssl(["x509", "-req", "-in", str(csr_path),
                 "-CA", str(ca_cert), "-CAkey", str(ca_key),
                 "-set_serial", str(x509.random_serial_number()),
                 "-days", "365", "-sha1",
                 "-copy_extensions", "copy", "-out", str(cert_path)])
    csr_path.unlink()   # the request form is no longer needed

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return {
        "file": f"estate/public/{name}.pem",
        "served_on": name,
        "expected_facts": {
            "subject_cn": cn,
            "key_bits": 2048,
            "signature_hash": cert.signature_hash_algorithm.name,
            "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "expected_findings": [],
    }

def make_leaves(int_cert, int_key):
    """The 7 R2 fixtures. One deliberate fault per bad certificate."""
    d = datetime.timedelta
    entries = []

    entries.append(make_leaf("healthy", "healthy.argus.local",
                             NOW - d(days=1), NOW + d(days=200),
                             int_cert, int_key, chain=True))

    e = make_leaf("expired1", "expired1.argus.local",
                  NOW - d(days=365), NOW - d(days=30), int_cert, int_key)
    e["expected_findings"] = ["EXPIRED_CERT"]
    entries.append(e)

    e = make_leaf("expiring5", "expiring5.argus.local",
                  NOW - d(days=1), NOW + d(days=5), int_cert, int_key)
    e["expected_findings"] = ["EXPIRING_SOON"]
    entries.append(e)

    e = make_leaf("weakkey", "weakkey.argus.local",
                  NOW - d(days=1), NOW + d(days=200),
                  int_cert, int_key, key_bits=1024)
    e["expected_findings"] = ["WEAK_RSA_KEY"]
    entries.append(e)


    e = make_sha1_leaf()
    e["expected_findings"] = ["SHA1_SIGNATURE"]
    entries.append(e)

    e = make_leaf("selfsigned", "selfsigned.argus.local",
                  NOW - d(days=1), NOW + d(days=365),
                  int_cert, int_key, self_signed=True)
    e["expected_findings"] = ["SELF_SIGNED_UNEXPECTED"]
    entries.append(e)

    e = make_leaf("mismatch", "mismatch.argus.local",
                  NOW - d(days=1), NOW + d(days=200),
                  int_cert, int_key, san=["oops.argus.local"])
    e["expected_findings"] = ["HOSTNAME_MISMATCH"]
    entries.append(e)

    return entries


def write_manifest(entries):
    import json
    TESTS_DIR.mkdir(parents=True, exist_ok=True)
    (TESTS_DIR / "manifest.json").write_text(json.dumps(entries, indent=2) + "\n")


if __name__ == "__main__":
    root_cert, root_key, int_cert, int_key = make_cas()
    entries = make_leaves(int_cert, int_key)
    write_manifest(entries)
    print("Made CA +", len(entries), "leaf certificates:")
    for e in entries:
        print(" -", e["file"], "->", e["expected_findings"] or "none")