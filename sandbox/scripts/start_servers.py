import subprocess
from pathlib import Path

SANDBOX = Path(__file__).resolve().parent.parent
PUBLIC = SANDBOX / "estate" / "public"
PRIVATE = SANDBOX / "estate" / "private"
NGINX = SANDBOX / "nginx"

TEMPLATE = """events {{}}
http {{
  server {{
    listen 443 ssl;
    server_name {host};
    ssl_certificate     /certs/{cert};
    ssl_certificate_key /keys/server.key;
    location / {{
      return 200 "{name} ok\\n";
    }}
  }}
}}
"""

# name, port, cert file, key file, hostname
SERVERS = [
    ("orders", 8442, "orders-chain.pem", "orders.key", "orders.argus.local"),
    ("auth", 8443, "auth-chain.pem", "auth.key", "auth.argus.local"),
    ("nochain", 8444, "nochain.pem", "nochain.key", "nochain.argus.local"),
    ("wrongorder", 8445, "wrongorder-served.pem", "wrongorder.key", "wrongorder.argus.local"),
    ("wildcard-blog", 8446, "wildcard-chain.pem", "wildcard.key", "blog.argus.local"),
    ("wildcard-search", 8447, "wildcard-chain.pem", "wildcard.key", "search.argus.local"),
    ("expired1", 8448, "expired1-chain.pem", "expired1.key", "expired1.argus.local"),
    ("sha1", 8449, "sha1-chain.pem", "sha1.key", "sha1.argus.local"),
    ("mismatch", 8450, "mismatch-chain.pem", "mismatch.key", "mismatch.argus.local"),
]


def start(name, port, cert, key, host):
    conf = NGINX / f"{name}.conf"
    conf.write_text(TEMPLATE.format(name=name, cert=cert, host=host), newline="\n")
    cname = f"argus-{name}"
    subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
    cmd = [
        "docker", "run", "-d", "--name", cname,
        "-p", f"127.0.0.1:{port}:443",
        "-v", f"{conf}:/etc/nginx/nginx.conf:ro",
        "-v", f"{PUBLIC}:/certs:ro",
        "-v", f"{PRIVATE / key}:/keys/server.key:ro",
        "nginx:alpine",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    status = "started" if r.returncode == 0 else "FAILED "
    print(f"{status} {cname} on {port}")
    if r.returncode != 0:
        print(r.stderr.strip())


for s in SERVERS:
    start(*s)