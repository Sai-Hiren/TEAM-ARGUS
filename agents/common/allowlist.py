from fnmatch import fnmatch

ALLOWED_HOSTS = ["localhost", "127.0.0.1", "*.argus.local"]
ALLOWED_PORTS = [443]
ALLOWED_PORT_RANGE = (8000, 9999)


def is_allowed(host, port):
    host = host.lower().strip()
    host_ok = any(fnmatch(host, pattern) for pattern in ALLOWED_HOSTS)
    port_ok = port in ALLOWED_PORTS or ALLOWED_PORT_RANGE[0] <= port <= ALLOWED_PORT_RANGE[1]
    return host_ok and port_ok


if __name__ == "__main__":
    tests = [
        ("localhost", 8441),
        ("127.0.0.1", 443),
        ("good.argus.local", 8442),
        ("google.com", 443),
        ("localhost", 22),
        ("127.0.0.1.evil.com", 443),
    ]
    for host, port in tests:
        print(host, port, "->", is_allowed(host, port))