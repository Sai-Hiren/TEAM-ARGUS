# certio.py - shared helpers: fetch the certificate a target serves, and read its fields.
import socket
import ssl
import subprocess


def fetch_served_pem(target):
    # Connect with verification OFF (we want to read even broken certs).
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    with socket.create_connection((target["host"], target["port"]), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=target["expected_hostname"]) as tls:
            der = tls.getpeercert(binary_form=True)
    return ssl.DER_cert_to_PEM_cert(der)


def read_fields(pem):
    # Ask openssl for the cert's fields. Returns a dict, or raises RuntimeError.
    result = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate",
         "-serial", "-fingerprint", "-sha256"],
        input=pem, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())
    fields = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    return fields