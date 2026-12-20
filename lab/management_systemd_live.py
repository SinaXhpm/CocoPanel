"""Verify shipped units and nginx configuration on a disposable Debian systemd guest."""

import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
from urllib.parse import parse_qs


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def exercise(assets, binaries):
    # This fixture installs the actual absolute paths used by the shipping units.
    # Refuse a host with an existing deployment.
    if Path("/etc/adios").exists() or any(Path("/etc/systemd/system").glob("adios*")):
        raise RuntimeError("requires a fresh disposable Debian guest")
    for user in ("adios-panel", "adios-billing", "adios-management"):
        command("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
    for directory, owner in (("adios-panel", "adios-panel"), ("adios-account-id", "adios-panel"),
                             ("adios-billing", "adios-billing")):
        command("install", "-d", "-m", "0700", "-o", owner, "-g", owner, "/var/lib/" + directory)
    for name in ("adios-panel", "adios-billing", "adios-account-id"):
        command("install", "-m", "0755", binaries / name, "/usr/local/bin/" + name)
    command("install", "-d", "-m", "0755", "/etc/adios")
    # Units only, as the installer does: deploy/systemd also holds drop-in
    # directories for services the panel does not ship itself, and `install`
    # refuses a directory.
    for unit in sorted((assets / "systemd").iterdir()):
        if unit.suffix in (".slice", ".socket", ".service", ".timer"):
            command("install", "-m", "0644", unit, "/etc/systemd/system")
    command("install", "-m", "0644", assets / "nginx/adios-management.conf", "/etc/adios/management-nginx.conf")
    command("install", "-d", "-m", "0755", "/etc/nginx/adios-sites.d")
    command("install", "-m", "0644", assets / "nginx/adios-customer-routes.conf",
            "/etc/nginx/conf.d/adios-customer-routes.conf")
    Path("/etc/nginx/adios-sites.d/lab.conf").write_text(
        "server { listen 127.0.0.1:18089; location / { return 200 'customer'; } }\n")
    cert = "/etc/adios/management-chain.pem"
    command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout", "/etc/adios/management-key.pem", "-out", cert)
    tls = ssl.create_default_context(cafile=cert)
    panel = ["runuser", "-u", "adios-panel", "--"]
    billing = ["runuser", "-u", "adios-billing", "--", "/usr/local/bin/adios-billing"]
    command(*panel, "/usr/local/bin/adios-account-id", "init", "-uid-range", "40000-49999",
            "-project-range", "100000-109999")
    password = secrets.token_urlsafe(32)
    command(*panel, "/usr/local/bin/adios-panel", "bootstrap", "-username", "operator", "-role", "admin",
            "-owner", "root", env={**os.environ, "ADIOS_PANEL_PASSWORD": password}, stdout=subprocess.DEVNULL)
    command(*billing, "publish", "-state", "/var/lib/adios-billing", text=True, input=json.dumps({
        "Owner": "seller", "AsOf": "2025-01-01T12:00:00Z", "Accounts": [], "Plans": [{"Name": "basic"}]}))

    def issue(protocol, grant):
        return command(*billing, "issue", "-state", "/var/lib/adios-billing", "-protocol", protocol,
                       "-owner", "seller", "-cidr", "127.0.0.1/32", "-expires", "2099-01-01T00:00:00Z",
                       "-commands", grant, capture_output=True, text=True).stdout.strip()

    whm = "whm seller:" + issue("whm", "listpkgs")
    da = "Basic " + base64.b64encode(("seller:" + issue("directadmin", "API_LOGIN_TEST")).encode()).decode()
    sockets = ["adios-panel.socket", "adios-agent.socket", "adios-quota.socket",
               "adios-billing@whm.socket", "adios-billing@directadmin.socket"]
    command("systemctl", "daemon-reload")
    command("systemctl", "start", *sockets, "adios-management-nginx.service")

    def request(port, path, headers=None, data=None, expected=200):
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=15)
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
        whm_path = "/json-api/listpkgs?api.version=1"
        assert json.loads(request(2087, whm_path, {"Authorization": whm})[0])["data"]["pkg"][0]["name"] == "basic"
        request(2083, whm_path, {"Authorization": whm}, expected=404)
        assert parse_qs(request(2222, "/CMD_API_LOGIN_TEST", {"Authorization": da})[0].decode())["error"] == ["0"]
        for path in ("/run/adios-panel.sock", "/run/adios-billing-whm.sock", "/run/adios-billing-directadmin.sock"):
            result = subprocess.run(["runuser", "-u", "www-data", "--", sys.executable, "-c",
                "import socket,sys; s=socket.socket(socket.AF_UNIX);\n"
                "try: s.connect(sys.argv[1])\nexcept PermissionError: sys.exit(0)\nsys.exit(1)", path])
            if result.returncode: raise AssertionError(f"customer worker can access {path}")
        print("PASS: deployed socket activation, admin login during customer outage, separate WHM/DA listeners")
    finally:
        if customer_was_active:
            command("systemctl", "start", "nginx")
        command("systemctl", "stop", "adios-management-nginx.service", *sockets)


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
