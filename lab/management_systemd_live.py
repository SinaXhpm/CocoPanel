"""Verify shipped units and nginx configuration on a disposable Debian systemd guest."""

import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import struct
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlparse


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def totp(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def exercise(assets, binaries):
    # This fixture installs the actual absolute paths used by the shipping units.
    # Refuse a host with an existing deployment.
    if Path("/etc/coco").exists() or any(Path("/etc/systemd/system").glob("coco*")):
        raise RuntimeError("requires a fresh disposable Debian guest")
    for user in ("coco-panel", "coco-billing", "coco-management"):
        command("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
    for directory, owner in (("coco-panel", "coco-panel"), ("coco-account-id", "coco-panel"),
                             ("coco-billing", "coco-billing")):
        command("install", "-d", "-m", "0700", "-o", owner, "-g", owner, "/var/lib/" + directory)
    # As the installer makes them. The panel's unit does not start without the
    # folders it may write to, nor nginx without the one of its traffic log.
    for directory, mode, owner, group in (("/var/lib/coco-acme", "0755", "coco-panel", "coco-panel"),
                                          ("/var/backups/coco-incoming", "0700", "coco-panel", "coco-panel"),
                                          ("/var/log/coco-web", "0750", "root", "adm")):
        command("install", "-d", "-m", mode, "-o", owner, "-g", group, directory)
    for name in ("coco-panel", "coco-billing", "coco-account-id"):
        command("install", "-m", "0755", binaries / name, "/usr/local/bin/" + name)
    command("install", "-d", "-m", "0755", "/etc/coco")
    # Units only, as the installer does: deploy/systemd also holds drop-in
    # directories for services the panel does not ship itself, and `install`
    # refuses a directory.
    for unit in sorted((assets / "systemd").iterdir()):
        if unit.suffix in (".slice", ".socket", ".service", ".timer"):
            command("install", "-m", "0644", unit, "/etc/systemd/system")
    command("install", "-m", "0644", assets / "nginx/coco-management.conf", "/etc/coco/management-nginx.conf")
    command("install", "-d", "-m", "0755", "/etc/nginx/coco-sites.d")
    command("install", "-m", "0644", assets / "nginx/coco-customer-routes.conf",
            "/etc/nginx/conf.d/coco-customer-routes.conf")
    Path("/etc/nginx/coco-sites.d/lab.conf").write_text(
        "server { listen 127.0.0.1:18089; location / { return 200 'customer'; } }\n")
    cert = "/etc/coco/management-chain.pem"
    command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout", "/etc/coco/management-key.pem", "-out", cert)
    tls = ssl.create_default_context(cafile=cert)
    panel = ["runuser", "-u", "coco-panel", "--"]
    command(*panel, "/usr/local/bin/coco-account-id", "init", "-uid-range", "40000-49999",
            "-project-range", "100000-109999")
    password = secrets.token_urlsafe(32)
    command(*panel, "/usr/local/bin/coco-panel", "bootstrap", "-username", "operator", "-role", "admin",
            "-owner", "root", env={**os.environ, "COCO_PANEL_PASSWORD": password}, stdout=subprocess.DEVNULL)
    sockets = ["coco-panel.socket", "coco-agent.socket", "coco-quota.socket",
               "coco-billing@whm.socket", "coco-billing@directadmin.socket"]
    command("systemctl", "daemon-reload")
    command("systemctl", "start", *sockets, "coco-management-nginx.service")

    def request(port, path, headers=None, data=None, expected=200):
        # The guest is emulated: the panel's first start and a password's hash take a while.
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=60)
        # Connect over IPv4 to test the credential CIDR. Verify that address in the cert.
        try:
            conn.request("POST" if data else "GET", path, body=data, headers=headers or {})
            res = conn.getresponse()
            body = res.read()
            if res.status != expected:
                raise AssertionError(f"{path} returned {res.status}, expected {expected}")
            return body, res.getheader("Set-Cookie", "")
        finally:
            conn.close()

    customer_was_active = subprocess.run(["systemctl", "is-active", "--quiet", "nginx"]).returncode == 0
    try:
        command("systemctl", "restart", "nginx")
        customer = http.client.HTTPConnection("127.0.0.1", 18089, timeout=5)
        try:
            customer.request("GET", "/")
            assert customer.getresponse().read() == b"customer"
        finally:
            customer.close()
        command("systemctl", "stop", "nginx")
        assert json.loads(request(2083, "/api/v1/health")[0])["ok"]
        login, cookie = request(2087, "/api/v1/auth/login", {"Content-Type": "application/json"},
                                json.dumps({"username": "operator", "password": password}))
        assert json.loads(login)["role"] == "admin" and "secure" in cookie.lower().split("; ")
        assert json.loads(request(2087, "/api/v1/auth/me", {"Cookie": cookie.split(";")[0]})[0])["username"] == "operator"
        # Billing systems sign in with an API token, which an admin can make only
        # after setting two-factor authentication up.
        session = {"Cookie": cookie.split(";")[0], "X-CSRF-Token": json.loads(login)["csrf_token"],
                   "Content-Type": "application/json"}

        def post(path, expected=200, **body):
            return json.loads(request(2087, path, session, json.dumps(body), expected)[0])

        uri = post("/api/v1/auth/totp/setup")["otpauth_uri"]
        post("/api/v1/auth/totp/enable", code=totp(parse_qs(urlparse(uri).query)["secret"][0]))
        token = post("/api/v1/tokens", expected=201, name="lab", allow_cidr="127.0.0.1/32")["token"]
        whm = {"Authorization": "whm operator:" + token}
        whm_path = "/json-api/listaccts?api.version=1"
        answer = json.loads(request(2087, whm_path, whm)[0])
        assert answer["metadata"]["result"] == 1 and answer["data"]["acct"] == [], answer
        request(2087, whm_path, {"Authorization": "whm operator:wrong"}, expected=401)
        request(2083, whm_path, whm, expected=404)
        da = {"Authorization": "Basic " + base64.b64encode(("operator:" + token).encode()).decode()}
        assert parse_qs(request(2222, "/CMD_API_LOGIN_TEST", da)[0].decode())["error"] == ["0"]
        for path in ("/run/coco-panel.sock", "/run/coco-billing-whm.sock", "/run/coco-billing-directadmin.sock"):
            result = subprocess.run(["runuser", "-u", "www-data", "--", sys.executable, "-c",
                "import socket,sys; s=socket.socket(socket.AF_UNIX);\n"
                "try: s.connect(sys.argv[1])\nexcept PermissionError: sys.exit(0)\nsys.exit(1)", path])
            if result.returncode: raise AssertionError(f"customer worker can access {path}")
        print("PASS: deployed socket activation, admin login during a customer outage, WHM and DirectAdmin API tokens")
    finally:
        if customer_was_active:
            command("systemctl", "start", "nginx")
        command("systemctl", "stop", "coco-management-nginx.service", *sockets)


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
