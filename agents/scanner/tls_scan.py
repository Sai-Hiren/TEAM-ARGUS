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
    # Lets us read old SHA-1 certificates (port 8449). Safe here because
    # we only inspect allowlisted sandbox servers.
    context.set_ciphers("DEFAULT:@SECLEVEL=0")

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der_bytes = tls.getpeercert(binary_form=True)

    pem_bytes = ssl.DER_cert_to_PEM_cert(der_bytes).encode()
    facts = parse_certificate(pem_bytes)
    facts["source"] = {"type": "tls", "host": host, "port": port}
    return facts


if __name__ == "__main__":
    for port in range(8441, 8451):
        try:
            c = scan_tls("127.0.0.1", port)
            print(port, "|", c["subject"]["common_name"], "|",
                  c["signature_algorithm"]["name"], "|", c["cert_id"][:12])
        except Exception as problem:
            print(port, "->", type(problem).__name__, ":", problem)