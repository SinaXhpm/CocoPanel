"""End-to-end systemd + cgroup v2 + multi-tenant nginx/PHP-FPM isolation test on Debian 13."""

import http.client
import json
import os
import pwd
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time

from quota_smoke import command


def send_request(sock_path, req, panel):
    script = (
        "import socket, sys\n"
        "with socket.socket(socket.AF_UNIX) as s:\n"
        "  s.settimeout(45)\n"
        "  s.connect(sys.argv[1])\n"
        "  s.sendall(sys.argv[2].encode())\n"
        "  s.shutdown(socket.SHUT_WR)\n"
        "  print(s.makefile('rb').read().decode().strip())\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script, sock_path, json.dumps(req)],
        user=panel.pw_uid,
        group=panel.pw_gid,
        extra_groups=[],
        stdout=subprocess.PIPE,
        text=True,
    )
    return proc


def http_get(host_header, port, path, tls=None):
    deadline = time.monotonic() + 10
    while True:
        conn = (
            http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=3)
            if tls
            else http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        )
        try:
            conn.request("GET", path, headers={"Host": host_header})
            resp = conn.getresponse()
            body = resp.read().decode()
            if resp.status != 502 or time.monotonic() >= deadline:
                return resp.status, body
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
        finally:
            conn.close()
        time.sleep(0.1)


def check(executable):
    if not Path("/run/systemd/system").is_dir():
        print("SKIP: live systemd isolation test requires systemd PID 1")
        return

    with tempfile.TemporaryDirectory(prefix="adios-systemd-live-", dir="/run") as temp:
        panel = pwd.getpwnam("nobody")
        work = Path(temp)
        work.chmod(0o711)
        mount = work / "home"
        mount.mkdir()
        image = work / "disk.img"
        with image.open("xb") as disk:
            disk.truncate(256 << 20)
        command("mkfs.ext4", "-q", "-O", "quota,project", "-E", "quotatype=prjquota", image)
        command("mount", "-o", "loop,prjquota", image, mount)

        created = set()
        unit_files = []
        try:
            volume = subprocess.check_output(
                ["findmnt", "-n", "-o", "UUID", "--target", mount], text=True
            ).strip()
            command("udevadm", "settle")

            customer_sites = work / "customer-sites"
            customer_sites.mkdir()
            # Installation provisions these root-owned, tenant-readable config directories.
            for directory in ("account-nginx", "php-fpm"):
                (work / directory).mkdir(mode=0o755)
            customer_conf = work / "customer.conf"
            customer_conf.write_text(
                f"user www-data;\n"
                f"pid {work}/customer-nginx.pid;\n"
                f"error_log {work}/customer-error.log warn;\n"
                f"events {{}}\n"
                f"http {{ access_log off; include {customer_sites}/*.conf; }}\n"
            )

            cert, key = work / "mgmt.crt", work / "mgmt.key"
            command(
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-out", str(cert), "-keyout", str(key),
            )
            mgmt_conf = work / "mgmt.conf"
            mgmt_conf.write_text(
                f"pid {work}/mgmt-nginx.pid;\n"
                f"error_log {work}/mgmt-error.log warn;\n"
                f"events {{}}\n"
                f"http {{\n"
                f"  access_log off;\n"
                f"  server {{\n"
                f"    listen 127.0.0.1:2087 ssl;\n"
                f"    ssl_certificate {cert};\n"
                f"    ssl_certificate_key {key};\n"
                f"    location = /health {{ return 200 'management'; }}\n"
                f"  }}\n"
                f"}}\n"
            )

            cust_unit = Path("/etc/systemd/system/adios-test-customer-nginx.service")
            mgmt_unit = Path("/etc/systemd/system/adios-test-mgmt-nginx.service")
            unit_files.extend([cust_unit, mgmt_unit])
            cust_unit.write_text(
                "[Service]\n"
                f"ExecStartPre=/usr/sbin/nginx -t -c {customer_conf}\n"
                f"ExecStart=/usr/sbin/nginx -g \"daemon off;\" -c {customer_conf}\n"
                "ExecReload=/bin/kill -HUP $MAINPID\n"
            )
            mgmt_unit.write_text(
                "[Service]\n"
                f"ExecStartPre=/usr/sbin/nginx -t -c {mgmt_conf}\n"
                f"ExecStart=/usr/sbin/nginx -g \"daemon off;\" -c {mgmt_conf}\n"
                "ExecReload=/bin/kill -HUP $MAINPID\n"
            )
            command("systemctl", "daemon-reload")
            command("systemctl", "start", "adios-test-customer-nginx.service", "adios-test-mgmt-nginx.service")

            web_access = work / "web-access"
            web_access.mkdir(mode=0o711)
            os.chown(web_access, panel.pw_uid, panel.pw_gid)

            policy = work / "agent.json"
            policy.write_text(
                json.dumps(
                    {
                        "PanelUID": panel.pw_uid,
                        "VolumeUUID": volume,
                        "HomeBase": str(mount),
                        "RunBase": "/run/adios-accounts",
                        "SystemdUnitDir": "/etc/systemd/system",
                        "CustomerNginxDir": str(customer_sites),
                        "AccountNginxDir": str(work / "account-nginx"),
                        "PhpFpmDir": str(work / "php-fpm"),
                        "WebAccessDir": str(web_access),
                        "TlsDir": str(work / "tls"),
                        "FirewallPath": str(work / "adios.nft"),
                        "SshdDropinDir": str(work / "sshd.d"),
                        "CustomerNginxUnit": "adios-test-customer-nginx.service",
                        "CustomerNginxConf": str(customer_conf),
                        "CustomerHttpPort": 18080,
                        "CustomerHttpsPort": 18443,
                        "ManageServices": True,
                        "UIDRange": {"First": 45000, "Last": 45099},
                        "ProjectRange": {"First": 105000, "Last": 105099},
                        "PhpVersions": ["8.4"],
                        "Plans": {
                            "starter": {
                                "DiskMiB": 16,
                                "Inodes": 128,
                                "MemoryMaxMiB": 256,
                                "MemoryHighMiB": 192,
                                "CPUQuotaPercent": 100,
                                "TasksMax": 64,
                                "PhpBudgetMiB": 128,
                                "PhpReserveMiB": 32,
                                "PhpWorkerMiB": 48,
                                "PhpConcurrencyCap": 2,
                                "MaxShell": "sftp",
                            }
                        },
                    }
                )
            )
            policy.chmod(0o600)
            state = work / "state"
            sock_path = str(work / "agent.sock")
            sock_unit = Path("/run/systemd/system/adios-lab-agent.socket")
            service = sock_unit.with_name("adios-lab-agent@.service")
            unit_files.extend([sock_unit, service])
            sock_unit.write_text(f"[Socket]\nListenStream={sock_path}\nSocketUser={panel.pw_name}\nSocketMode=0600\nAccept=yes\n")
            service.write_text(f"[Service]\nExecStart={executable} -policy {policy} -state {state}\n"
                               "StandardInput=socket\nStandardOutput=socket\nStandardError=journal\nUMask=0077\n")
            command("systemctl", "daemon-reload")
            command("systemctl", "start", sock_unit.name)

            def submit(req):
                peer = send_request(sock_path, req, panel)
                out, _ = peer.communicate(timeout=50)
                if peer.returncode != 0 or not json.loads(out).get("ok"):
                    raise AssertionError(f"systemd agent call failed for {req['Action']}: {out}")

            for name, uid, proj, dom in (
                ("alice", 45000, 105000, "alice.example.test"),
                ("bob", 45001, 105001, "bob.example.test"),
            ):
                submit(
                    {
                        "Action": "create-account",
                        "Account": name,
                        "Owner": "seller",
                        "UID": uid,
                        "Project": proj,
                        "Domain": dom,
                        "Plan": "starter",
                        "PhpVersion": "8.4",
                        "Generation": 1,
                    }
                )
                created.add(name)
                slice_name = f"adios-acct-{name}.slice"
                cg = subprocess.check_output(
                    ["systemctl", "show", "-p", "ControlGroup", "--value", slice_name], text=True
                ).strip()
                assert cg.endswith("/" + slice_name)
                group_path = Path("/sys/fs/cgroup") / cg.lstrip("/")
                assert int((group_path / "memory.max").read_text()) == 256 << 20
                assert int((group_path / "memory.high").read_text()) == 192 << 20
                assert int((group_path / "pids.max").read_text()) == 64
                quota, period = map(int, (group_path / "cpu.max").read_text().split())
                assert quota == period

            probe = (
                "<?php\n"
                "$status = file_get_contents('/proc/self/status');\n"
                "preg_match('/^Uid:\\s+(\\d+)/m', $status, $m);\n"
                "$bob_read = @file_get_contents('" + str(mount / "bob" / "public_html" / "secret.txt") + "');\n"
                "$procs = array_values(array_filter(@scandir('/proc') ?: [], 'ctype_digit'));\n"
                "echo json_encode(['uid' => (int)($m[1] ?? -1), 'bob_read' => $bob_read, 'proc_pids' => count($procs)]);\n"
            )
            (mount / "alice" / "public_html" / "probe.php").write_text(probe)
            os.chown(mount / "alice" / "public_html" / "probe.php", 45000, 45000)
            (mount / "bob" / "public_html" / "secret.txt").write_text("bob-secret")
            os.chown(mount / "bob" / "public_html" / "secret.txt", 45001, 45001)
            (mount / "bob" / "public_html" / "ok.txt").write_text("bob-ok")
            os.chown(mount / "bob" / "public_html" / "ok.txt", 45001, 45001)

            status, body = http_get("alice.example.test", 18080, "/probe.php")
            assert status == 200, (status, body)
            info = json.loads(body)
            assert info["uid"] == 45000
            assert info["bob_read"] is False
            assert info["proc_pids"] < 15

            # Suspend alice: her services stop and site returns 403, while bob and management stay 200.
            submit({"Action": "suspend-account", "Account": "alice", "Owner": "seller", "Reason": "test", "Generation": 2})
            assert http_get("alice.example.test", 18080, "/probe.php")[0] == 403
            assert http_get("bob.example.test", 18080, "/ok.txt") == (200, "bob-ok")
            tls = ssl.create_default_context(cafile=str(cert))
            assert http_get("localhost", 2087, "/health", tls=tls) == (200, "management")

            # Resume alice -> HTTP 200 returns.
            submit({"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": 3})
            assert http_get("alice.example.test", 18080, "/probe.php")[0] == 200

            # Terminate both accounts cleanly.
            for name in ("alice", "bob"):
                submit({"Action": "terminate-account", "Account": name, "Owner": "seller", "Generation": 4})
                created.discard(name)
            print("PASS: live systemd slice, cgroup, ProtectHome/ProtectProc isolation, suspend/resume and cleanup")
        finally:
            subprocess.run(
                ["systemctl", "stop", "adios-lab-agent.socket", "adios-test-customer-nginx.service", "adios-test-mgmt-nginx.service"],
                check=False,
            )
            for u in unit_files:
                u.unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], check=False)
            for name in list(created):
                subprocess.run(["systemctl", "stop", f"adios-web-{name}.service", f"adios-fpm-{name}-84.service", f"adios-acct-{name}.slice"], check=False)
                subprocess.run(["userdel", name], check=False)
                subprocess.run(["groupdel", name], check=False)
            command("umount", mount)


if __name__ == "__main__":
    check(str(Path(sys.argv[1]).resolve()))
