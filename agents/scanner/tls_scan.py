import socket
import ssl

from agents.common.allowlist import is_allowed
from agents.scanner.cert_parser import parse_certificate


def scan_tls(host, port, timeout=5):
    if not is_allowed(host, port):
        raise PermissionError(f"{host}:{port} is not on the allowlist")

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der_bytes = tls.getpeercert(binary_form=True)

    pem_bytes = ssl.DER_cert_to_PEM_cert(der_bytes).encode()
    facts = parse_certificate(pem_bytes)
    facts["source"] = {"type": "tls", "host": host, "port": port}
    return facts


if __name__ == "__main__":
    for host, port in [("google.com", 443), ("localhost", 8443)]:
        try:
            scan_tls(host, port)
            print(host, port, "-> got a certificate")
        except Exception as problem:
            print(host, port, "->", type(problem).__name__, ":", problem)