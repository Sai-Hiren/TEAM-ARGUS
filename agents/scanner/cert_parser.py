from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec


def _format_time(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _common_name(name):
    matches = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if matches:
        return matches[0].value
    return None


def _get_san(cert):
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return {"dns_names": [], "ip_addresses": []}
    dns_names = ext.value.get_values_for_type(x509.DNSName)
    ip_addresses = [str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress)]
    return {"dns_names": dns_names, "ip_addresses": ip_addresses}


def _get_public_key(cert):
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return {"type": "RSA", "size_bits": key.key_size, "curve": None}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"type": "EC", "size_bits": key.key_size, "curve": key.curve.name}
    return {"type": type(key).__name__, "size_bits": None, "curve": None}


def parse_certificate(pem_bytes):
    """Turn certificate bytes into a dictionary of facts. Facts only, no judgement."""
    cert = x509.load_pem_x509_certificate(pem_bytes)
    hash_algo = cert.signature_hash_algorithm

    return {
        "cert_id": cert.fingerprint(hashes.SHA256()).hex(),
        "subject": {
            "common_name": _common_name(cert.subject),
            "rfc4514": cert.subject.rfc4514_string(),
        },
        "issuer": {
            "common_name": _common_name(cert.issuer),
            "rfc4514": cert.issuer.rfc4514_string(),
        },
        "serial_number": format(cert.serial_number, "X"),
        "not_before": _format_time(cert.not_valid_before_utc),
        "not_after": _format_time(cert.not_valid_after_utc),
        "san": _get_san(cert),
        "public_key": _get_public_key(cert),
        "signature_algorithm": {
            "name": cert.signature_algorithm_oid._name,
            "hash": hash_algo.name if hash_algo else None,
        },
        "is_self_signed": cert.issuer == cert.subject,
    }


if __name__ == "__main__":
    import json

    for file_name in ["good", "expired"]:
        pem_bytes = open(f"sample_certs/{file_name}.pem", "rb").read()
        facts = parse_certificate(pem_bytes)
        print(json.dumps(facts, indent=2))