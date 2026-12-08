"""Run on a disposable Debian 13 guest with nginx, openssl and php8.4-fpm."""

import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time
import unittest

from web_plan import htaccess_plan, pool_settings


class WebSmokeTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o711)  # Test workers may traverse to the public site.

    def start(self, *args):
        process = subprocess.Popen(args)
        self.addCleanup(self.stop, process)
        return process

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            process.wait(timeout=10)

    def nginx(self, name, server, other_servers=""):
        config = self.root / (name + ".conf")
        config.write_text(f"""
            daemon off;
            user www-data;
            pid {self.root}/{name}.pid;
            events {{}}
            http {{ access_log off; server {{ {server} }} {other_servers} }}
        """)
        command = ["nginx", "-c", str(config)]
        subprocess.run([*command, "-t"], check=True)
        return self.start(*command)

    def check_http(self, port, path, status, expected=None, tls=None, method="GET", headers=None, data=None):
        deadline = time.monotonic() + 10
        while True:
            if tls:
                conn = http.client.HTTPSConnection("localhost", port, context=tls, timeout=3)
            else:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request(method, path, body=data, headers=headers or {})
                response = conn.getresponse()
                body = response.read()
                if response.status != 502 or time.monotonic() >= deadline:
                    self.assertEqual(response.status, status)
                    if expected is not None:
                        self.assertEqual(body, expected)
                    return
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise
            finally:
                conn.close()
            time.sleep(0.1)

    def test_customer_stop_and_recovery(self):
        site = self.root / "site"
        site.mkdir(mode=0o755)
        (site / ".htaccess").write_bytes(br"""Options -Indexes
DirectoryIndex home.html index.php
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
""")
        (site / "home.html").write_bytes(b"static")
        (site / "index.php").write_bytes(b"""<?php
            if (isset($_GET['route'])) {
                echo implode('|', [$_SERVER['REQUEST_METHOD'], $_SERVER['REQUEST_URI'],
                    $_GET['route'], $_SERVER['HTTP_AUTHORIZATION'] ?? '', file_get_contents('php://input')]);
            } else { echo 'php-' . (3 + 4); }
        """)
        (site / "empty").mkdir()

        pool = self.root / "fpm.conf"
        sizing = pool_settings(256, 64, 64, 2)
        if planner := os.environ.get("ADIOS_FPM_PLAN"):
            budgets = {"hostMiB": 1024, "reserveMiB": 512, "accounts": [
                {"name": "customer", "limitMiB": 384, "reserveMiB": 128, "pools": [
                    {"phpVersion": "8.4", "budgetMiB": 256, "reserveMiB": 64,
                     "workerMiB": 64, "concurrencyCap": 2}]}]}
            result = subprocess.run([planner], input=json.dumps(budgets), text=True,
                                    capture_output=True, check=True, user=10003, group=10003, extra_groups=[])
            row, = json.loads(result.stdout)
            self.assertEqual(row, {"account": "customer", "phpVersion": "8.4", "pm": "ondemand",
                                   "pm.max_children": 2})
            sizing = f"pm = {row['pm']}\npm.max_children = {row['pm.max_children']}"
        pool.write_text(f"""[global]
error_log = /dev/stderr
[customer]
user = www-data
group = www-data
listen = {self.root}/php.sock
listen.owner = www-data
listen.mode = 0600
{sizing}
""")
        subprocess.run(["php-fpm8.4", "-t", "-y", str(pool)], check=True)
        self.start("php-fpm8.4", "-F", "-y", str(pool))
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-out", str(cert), "-keyout", str(key)], check=True)
        tls = ssl.create_default_context(cafile=str(cert))
        self.nginx("management", f"""
            listen 127.0.0.1:2087 ssl;
            ssl_certificate {cert};
            ssl_certificate_key {key};
            location = /health {{ return 200 'management'; }}
        """)
        converted = htaccess_plan((site / ".htaccess").read_bytes())
        customer_config = f"""
            listen 127.0.0.1:18080;
            root {site};
            {converted.server}
            location ~ /\\. {{ return 404; }}
            location ~ \\.php$ {{
                {converted.php_try_files}
                include /etc/nginx/fastcgi_params;
                fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
                fastcgi_pass unix:{self.root}/php.sock;
            }}
        """
        gate = os.environ.get("ADIOS_WEB_ACCESS")
        neighbor = ""
        if gate:
            state = self.root / "access"
            state.mkdir()
            state.chmod(0o711)
            os.chown(state, 10003, 10003)

            def access(action, project, generation=None, success=True):
                args = [gate, action, "-state", state, "-project", str(project)]
                if generation is not None:
                    args.extend(["-generation", str(generation)])
                result = subprocess.run(args, text=True, capture_output=True, user=10003,
                                        group=10003, extra_groups=[])
                self.assertEqual(result.returncode == 0, success, result.stderr)
                return result.stdout

            customer_config = access("nginx", 701) + customer_config
            neighbor = f"server {{ listen 127.0.0.1:18081; {access('nginx', 702)} root {site}; }}"
            access("resume", 702, 1)
        customer = self.nginx("customer", customer_config, neighbor)
        if gate:
            self.check_http(18080, "/home.html", 403)
            access("resume", 701, 1)
        self.check_http(18080, "/", 200, b"static")
        self.check_http(18080, "/index.php", 200, b"php-7")
        self.check_http(18080, "/articles/demo?route=page", 200,
                        b"POST|/articles/demo?route=page|page|Bearer synthetic|draft",
                        method="POST", headers={"Authorization": "Bearer synthetic",
                                               "Content-Type": "text/plain"}, data=b"draft")
        self.check_http(18080, "/home.html?route=page", 200, b"static")
        self.check_http(18080, "/empty/", 403)
        self.check_http(18080, "/.htaccess", 404)
        self.check_http(18080, "/missing.php", 200, b"php-7")
        (site / "index.php").rename(site / "index-away.php")
        try:
            self.check_http(18080, "/missing.php", 404)
            self.check_http(18080, "/permalink", 404)
        finally:
            (site / "index-away.php").rename(site / "index.php")
        self.check_http(2087, "/health", 200, b"management", tls)
        if gate:
            access("suspend", 701, 2)
            access("suspend", 701, 2)
            access("resume", 701, 1, success=False)
            access("resume", 701, 2, success=False)
            self.assertEqual(json.loads(access("status", 701)), {"generation": 2, "enabled": False})
            self.check_http(18080, "/", 403)
            self.check_http(18080, "/index.php", 403)
            self.check_http(18081, "/home.html", 200, b"static")
            self.check_http(2087, "/health", 200, b"management", tls)
            self.stop(customer)
            customer = self.nginx("customer", customer_config, neighbor)
            self.check_http(18080, "/", 403)
            access("resume", 701, 3)
            self.check_http(18080, "/", 200, b"static")
            self.check_http(18080, "/index.php", 200, b"php-7")
        self.stop(customer)
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", 18080), timeout=1)
        self.check_http(2087, "/health", 200, b"management", tls)
        self.nginx("customer", customer_config)
        self.check_http(18080, "/index.php", 200, b"php-7")


if __name__ == "__main__":
    unittest.main()
