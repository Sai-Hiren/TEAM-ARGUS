import datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

OUT = Path("sample_certs")
(OUT / "ca").mkdir(parents=True, exist_ok=True)

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def make_key(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def make_name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def build_cert(subject_cn, subject_key, issuer_cn, issuer_key,
               start, end, hash_algo, is_ca=False):
    builder = (
        x509.CertificateBuilder()
        .subject_name(make_name(subject_cn))
        .issuer_name(make_name(issuer_cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if not is_ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(subject_cn)]), critical=False
        )
    return builder.sign(private_key=issuer_key, algorithm=hash_algo)


def save(cert, path):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print("created", path)


# The pretend "certificate office" (CA) that signs the others
ca_key = make_key(2048)
ca_cert = build_cert("ARGUS Demo CA", ca_key, "ARGUS Demo CA", ca_key,
                     NOW - 30 * DAY, NOW + 3650 * DAY, hashes.SHA256(), is_ca=True)
save(ca_cert, OUT / "ca" / "demo_ca.pem")

# Certificate 1: a good one
save(build_cert("good.argus.local", make_key(2048), "ARGUS Demo CA", ca_key,
                NOW - 30 * DAY, NOW + 365 * DAY, hashes.SHA256()), OUT / "good.pem")

# Certificate 2: an expired one
save(build_cert("expired.argus.local", make_key(2048), "ARGUS Demo CA", ca_key,
                NOW - 400 * DAY, NOW - 30 * DAY, hashes.SHA256()), OUT / "expired.pem")
# Certificate 3: weak 1024-bit key
save(build_cert("weak.argus.local", make_key(1024), "ARGUS Demo CA", ca_key,
                NOW - 30 * DAY, NOW + 365 * DAY, hashes.SHA256()), OUT / "weak.pem")

# Certificate 4 (SHA-1) is made by Raj with OpenSSL, because Python refuses to sign with SHA-1

# Certificate 5: self-signed (signs itself, not the CA)
self_key = make_key(2048)
save(build_cert("selfsigned.argus.local", self_key, "selfsigned.argus.local", self_key,
                NOW - 30 * DAY, NOW + 365 * DAY, hashes.SHA256()), OUT / "selfsigned.pem")

# Certificate 6: expires in 5 days
save(build_cert("expiring.argus.local", make_key(2048), "ARGUS Demo CA", ca_key,
                NOW - 360 * DAY, NOW + 5 * DAY, hashes.SHA256()), OUT / "expiring.pem")

# Certificate 7: valid for 3 years (too long)
save(build_cert("longlived.argus.local", make_key(2048), "ARGUS Demo CA", ca_key,
                NOW - 30 * DAY, NOW + 1095 * DAY, hashes.SHA256()), OUT / "longlived.pem")
# Dev server certificate (we also save its key, so a test server can use it)
(OUT / "dev").mkdir(exist_ok=True)
(OUT / "private").mkdir(exist_ok=True)
dev_key = make_key(2048)
save(build_cert("dev.argus.local", dev_key, "ARGUS Demo CA", ca_key,
                NOW - 30 * DAY, NOW + 365 * DAY, hashes.SHA256()), OUT / "dev" / "dev.pem")
(OUT / "private" / "dev.key").write_bytes(dev_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption()))