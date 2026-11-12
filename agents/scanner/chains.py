from pathlib import Path

from cryptography import x509


def _load(path):
    certs = x509.load_pem_x509_certificates(Path(path).read_bytes())
    return [
        {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string()}
        for c in certs
    ]


def read_chain(sandbox, rel, deployed):
    """Return the certs a server is set up to send, in order.
    None means the chain is unknown, so the checks skip it."""
    p = Path(rel)
    folder = Path(sandbox) / p.parent
    for suffix in ("-chain.pem", "-served.pem"):
        f = folder / (p.stem + suffix)
        if f.exists():
            return _load(f)
    if deployed:
        # a deployed cert with no chain file is served on its own (leaf only)
        return _load(Path(sandbox) / rel)
    return None