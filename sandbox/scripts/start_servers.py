import shutil
import subprocess
from pathlib import Path

SANDBOX = Path(__file__).resolve().parent.parent
PUBLIC = SANDBOX / "estate" / "public"
PRIVATE = SANDBOX / "estate" / "private"
NGINX = SANDBOX / "nginx"
LIVE = SANDBOX / "state" / "live"

TEMPLATE = """events {{}}
http {{
  server {{
    listen 443 ssl;
    server_name {host};
    ssl_certificate     {cert_path};
    ssl_certificate_key {key_path};
    location / {{
      return 200 "{name} ok\\n";
    }}
  }}
}}
"""

# name, port, cert file, key file, hostname
SERVERS = [
    ("payments", 8441, "payments-chain.pem", "payments.key", "payments.argus.local"),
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
    if name == "payments":
        # payments serves from state/live/payments so the demo can swap its cert
        live = LIVE / name
        live.mkdir(parents=True, exist_ok=True)
        if not (live / "chain.pem").exists():
            shutil.copyfile(PUBLIC / cert, live / "chain.pem")
            shutil.copyfile(PRIVATE / key, live / "key.pem")
        cert_path, key_path = "/live/chain.pem", "/live/key.pem"
        mounts = ["-v", f"{live}:/live:ro"]
    else:
        cert_path, key_path = f"/certs/{cert}", "/keys/server.key"
        mounts = [
            "-v", f"{PUBLIC}:/certs:ro",
            "-v", f"{PRIVATE / key}:/keys/server.key:ro",
        ]
    conf = NGINX / f"{name}.conf"
    conf.write_text(
        TEMPLATE.format(name=name, host=host, cert_path=cert_path, key_path=key_path),
        newline="\n",
    )
    cname = f"argus-{name}"
    subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
    cmd = (
        ["docker", "run", "-d", "--name", cname,
         "-p", f"127.0.0.1:{port}:443",
         "-v", f"{conf}:/etc/nginx/nginx.conf:ro"]
        + mounts
        + ["nginx:alpine"]
    )
    r = subprocess.run(cmd, capture_output=True, text=True)
    status = "started" if r.returncode == 0 else "FAILED "
    print(f"{status} {cname} on {port}")
    if r.returncode != 0:
        print(r.stderr.strip())


for s in SERVERS:
    start(*s)