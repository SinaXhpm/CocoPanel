"""Exercise the billing executable across two TLS listeners in a disposable guest."""

import base64
import contextlib
from datetime import datetime, timedelta, timezone
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs


class BillingLive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.state = str(self.work / "state")
        self.cert, self.key = self.work / "cert.pem", self.work / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-out", self.cert, "-keyout", self.key], check=True)
        self.tls = ssl.create_default_context(cafile=str(self.cert))

    def cli(self, action, *args, data=None, check=True):
        return subprocess.run([executable, action, "-state", self.state, *args],
                              input=data, text=True, capture_output=True, check=check)

    @contextlib.contextmanager
    def listener(self, protocol, *options):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        proc = subprocess.Popen([executable, "serve", "-state", self.state,
                                 "-protocol", protocol, "-listen", f"127.0.0.1:{port}",
                                 "-cert", self.cert, "-key", self.key, *options])
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    self.fail("listener exited before serving")
                try:
                    status, _ = self.get(port, "/health", "")
                    if status == 404:
                        break
                except ConnectionRefusedError:
                    time.sleep(.1)
            else:
                self.fail("listener did not become ready")
            yield port
        finally:
            proc.terminate()
            proc.wait(timeout=10)

    def get(self, port, path, auth, headers=None, method="GET"):
        conn = http.client.HTTPSConnection("localhost", port, context=self.tls, timeout=65)
        try:
            conn.request(method, path, headers={"Authorization": auth, **(headers or {})})
            resp = conn.getresponse()
            return resp.status, resp.read().decode()
        finally:
            conn.close()

    def issue(self, protocol, owner, commands, network="127.0.0.1/32"):
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        return self.cli("issue", "-protocol", protocol, "-owner", owner, "-commands",
                        commands, "-cidr", network, "-expires", expires).stdout.strip()

    def test_management_nginx(self):
        self.cli("publish", data=json.dumps({
            "Owner": "seller", "AsOf": datetime.now(timezone.utc).isoformat(),
            "Accounts": [], "Plans": [{"Name": "starter"}]
        }))
        good = "whm seller:" + self.issue("whm", "seller", "listpkgs")
        denied = "whm seller:" + self.issue("whm", "seller", "listpkgs", "192.0.2.0/24")
        target = self.work / "private.sock"
        with contextlib.ExitStack() as cleanup:
            bridge = subprocess.Popen(["systemd-socket-activate", "-l", str(target),
                                       executable, "serve", "-state", self.state,
                                       "-protocol", "whm", "-systemd-socket"], umask=0o077)
            cleanup.callback(self.stop, bridge)
            for _ in range(100):
                if target.is_socket():
                    break
                time.sleep(.05)
            # Equivalent to SocketMode=0600 in the installed .socket unit.
            target.chmod(0o600)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            config = self.work / "nginx.conf"
            config.write_text(f"""
                daemon off;
                pid {self.work}/nginx.pid;
                error_log stderr;
                events {{}}
                http {{
                    access_log off;
                    client_body_temp_path {self.work}/body;
                    proxy_temp_path {self.work}/proxy;
                    fastcgi_temp_path {self.work}/fastcgi;
                    uwsgi_temp_path {self.work}/uwsgi;
                    scgi_temp_path {self.work}/scgi;
                    server {{
                        listen 127.0.0.1:{port} ssl;
                        ssl_certificate {self.cert};
                        ssl_certificate_key {self.key};
                        location = /health {{ return 200 'management'; }}
                        location /json-api/ {{
                            proxy_set_header X-Adios-Client-IP $remote_addr;
                            proxy_pass http://unix:{target};
                        }}
                    }}
                }}
            """)
            nginx = subprocess.Popen(["/usr/sbin/nginx", "-e", "stderr", "-c", config])
            cleanup.callback(self.stop, nginx)
            for _ in range(100):
                if nginx.poll() is not None:
                    self.fail("management nginx exited")
                try:
                    self.assertEqual(self.get(port, "/health", "")[1], "management")
                    break
                except ConnectionRefusedError:
                    time.sleep(.1)
            route = "/json-api/listpkgs?api.version=1"
            status, body = self.get(port, route, good)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["data"]["pkg"], [{"name": "starter"}])
            self.assertEqual(self.get(port, route, denied, {"X-Adios-Client-IP": "192.0.2.7"})[0], 401)
            self.stop(bridge)
            self.assertEqual(self.get(port, "/health", "")[1], "management")

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)

    def test_inventory(self):
        now = datetime.now(timezone.utc) - timedelta(seconds=2)
        def snapshot(owner, user):
            account = {"User": user, "Owner": owner, "Plan": "small",
                       "Domain": f"{user}.example.test", "MonthlyBandwidthBytes": 2097152,
                       "Disk": {"UsedBytes": 1572864, "LimitMiB": 256}}
            return {"Owner": owner, "AsOf": now.isoformat(), "Accounts": [account],
                    "Plans": [{"Name": "small", "Permissions": {"Creatable": True},
                               "Limits": {"DiskMiB": 256, "MonthlyTrafficMiB": -1, "FTPAccounts": 0}},
                              {"Name": "small", "Reseller": True, "Limits": {"DiskMiB": 2048}}],
                    "ResellerIPs": ["192.0.2.10"], "Reports": [{
                        "Year": now.year, "Month": now.month, "Reseller": owner,
                        "Accounts": [{"Account": account, "Bytes": 2097152}]}]}

        first = snapshot("seller", "alice")
        self.cli("publish", data=json.dumps(first))
        self.cli("publish", data=json.dumps(snapshot("neighbor", "bob")))
        self.cli("publish", data=json.dumps(first))
        conflict = snapshot("seller", "conflict")
        self.assertNotEqual(self.cli("publish", data=json.dumps(conflict), check=False).returncode, 0)
        bad = snapshot("seller", "replacement")
        bad["AsOf"] = (now + timedelta(seconds=1)).isoformat()
        bad["Reports"][0]["Accounts"][0]["Account"] = {"Owner": "neighbor", "User": "bob"}
        self.assertNotEqual(self.cli("publish", data=json.dumps(bad), check=False).returncode, 0)

        whm = "whm seller:" + self.issue("whm", "seller", "listaccts,showbw,listpkgs")
        denied = "whm seller:" + self.issue("whm", "seller", "listaccts", "192.0.2.0/24")
        da_key = self.issue("directadmin", "seller", "API_SHOW_USER_USAGE,API_LOGIN_TEST,API_SHOW_RESELLER_IPS,API_PACKAGES_USER,API_PACKAGES_RESELLER")
        da = "Basic " + base64.b64encode(f"seller:{da_key}".encode()).decode()
        listing = "/json-api/listaccts?api.version=1"
        with self.listener("whm") as port, self.listener("directadmin") as da_port:
            status, body = self.get(port, listing, whm)
            self.assertEqual(status, 200)
            self.assertEqual([a["user"] for a in json.loads(body)["data"]["acct"]], ["alice"])
            self.assertEqual(self.get(port, listing, denied)[0], 401)
            self.assertEqual(self.get(port, listing, "whm seller:" + da_key)[0], 401)
            self.assertEqual(self.get(port, "/json-api/removeacct?api.version=1&user=alice", whm)[0], 401)
            _, body = self.get(port, "/json-api/showbw?api.version=1", whm)
            self.assertEqual(json.loads(body)["data"]["totalused"], 2097152)
            _, body = self.get(da_port, "/CMD_API_SHOW_USER_USAGE?user=alice", da)
            self.assertEqual(parse_qs(body), {"bandwidth": ["2"], "quota": ["1.5"]})
            _, body = self.get(da_port, "/CMD_API_LOGIN_TEST", da)
            self.assertEqual(parse_qs(body), {"error": ["0"], "text": ["Login OK"], "details": ["none"]})
            _, body = self.get(da_port, "/CMD_API_SHOW_RESELLER_IPS", da)
            self.assertEqual(parse_qs(body), {"list[]": ["192.0.2.10"]})
            _, body = self.get(port, "/json-api/listpkgs?api.version=1&want=creatable", whm)
            self.assertEqual(json.loads(body)["data"]["pkg"], [
                {"name": "small", "QUOTA": 256, "BWLIMIT": "unlimited", "MAXFTP": 0}])
            _, body = self.get(port, "/json-api/listpkgs?api.version=1&want=editable", whm)
            self.assertEqual(json.loads(body)["data"]["pkg"], [])
            _, body = self.get(da_port, "/CMD_API_PACKAGES_USER?package=small", da)
            self.assertEqual(parse_qs(body), {"quota":["256"], "uquota":["OFF"],
                             "bandwidth":["0"], "ubandwidth":["ON"], "ftp":["0"], "uftp":["OFF"]})
            _, body = self.get(da_port, "/CMD_API_PACKAGES_RESELLER?package=small", da)
            self.assertEqual(parse_qs(body)["quota"], ["2048"])
            _, body = self.get(da_port, "/CMD_API_SHOW_USER_USAGE?user=bob", da)
            self.assertEqual(parse_qs(body)["error"], ["1"])

        with self.listener("whm") as port:
            _, body = self.get(port, listing, whm)
            self.assertEqual(json.loads(body)["data"]["acct"][0]["user"], "alice")
            self.cli("revoke", "-protocol", "whm", "-owner", "seller")
            self.assertEqual(self.get(port, listing, whm)[0], 401)


if __name__ == "__main__":
    executable = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
