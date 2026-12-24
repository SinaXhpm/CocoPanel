"""End-to-end systemd + cgroup v2 + multi-tenant nginx/PHP-FPM isolation test on Debian 13."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
import pwd
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

from quota_smoke import command, format_volume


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


def reloads():
    """How often the agent has made systemd read all units of the server."""
    command("journalctl", "--sync")
    log = subprocess.check_output(["journalctl", "-b", "-o", "cat", "_PID=1"], text=True)
    return sum(line.startswith("Reload") and "requested from client" in line and "coco-lab-agent@" in line
               for line in log.splitlines())


def each(verb, units):
    out = subprocess.run(["systemctl", verb, *units], capture_output=True, text=True).stdout
    return out.split()


def http_get(host_header, port, path, tls=None, retry=True):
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
            if not retry or resp.status != 502 or time.monotonic() >= deadline:
                return resp.status, body
        except ConnectionRefusedError:
            if not retry or time.monotonic() >= deadline:
                raise
        finally:
            conn.close()
        time.sleep(0.1)


def check(executable):
    if not Path("/run/systemd/system").is_dir():
        print("SKIP: live systemd isolation test requires systemd PID 1")
        return

    with tempfile.TemporaryDirectory(prefix="coco-systemd-live-", dir="/run") as temp:
        panel = pwd.getpwnam("nobody")
        work = Path(temp)
        work.chmod(0o711)
        mount = work / "home"
        mount.mkdir()
        image = work / "disk.img"
        with image.open("xb") as disk:
            disk.truncate(512 << 20)
        format_volume(image)
        command("mount", "-o", "loop,prjquota", image, mount)

        created = set()
        unit_files = []
        try:
            for name in ("coco.slice", "coco-system.slice"):
                dropin = Path("/etc/systemd/system") / (name + ".d") / "50-coco.conf"
                if dropin.exists():
                    raise RuntimeError(f"requires a fresh guest without {dropin}")
                unit_files.append(dropin)
            volume = subprocess.check_output(
                ["findmnt", "-n", "-o", "UUID", "--target", mount], text=True
            ).strip()
            command("udevadm", "settle")

            customer_sites = work / "customer-sites"
            customer_sites.mkdir()
            # Installation provisions these root-owned, tenant-readable config directories.
            for directory in ("account-nginx", "php-fpm"):
                (work / directory).mkdir(mode=0o755)
            web_logs = work / "web-logs"
            web_logs.mkdir(mode=0o755)
            customer_conf = work / "customer.conf"
            customer_conf.write_text(
                f"user www-data;\n"
                f"pid {work}/customer-nginx.pid;\n"
                f"error_log {work}/customer-error.log warn;\n"
                f"events {{}}\n"
                # As in deploy/nginx/coco-customer-routes.conf.
                f"http {{\n"
                f"  log_format coco_traffic '$msec $upstream_addr $request_length $bytes_sent $status';\n"
                f"  access_log {web_logs}/traffic.log coco_traffic;\n"
                f"  include {customer_sites}/*.conf;\n"
                f"}}\n"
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

            cust_unit = Path("/etc/systemd/system/coco-test-customer-nginx.service")
            mgmt_unit = Path("/etc/systemd/system/coco-test-mgmt-nginx.service")
            unit_files.extend([cust_unit, mgmt_unit])
            cust_unit.write_text(
                "[Service]\n"
                f"ExecStartPre=/usr/sbin/nginx -t -c {customer_conf}\n"
                f"ExecStart=/usr/sbin/nginx -g \"daemon off;\" -c {customer_conf}\n"
                "ExecReload=/bin/kill -HUP $MAINPID\n"
            )
            mgmt_unit.write_text(
                "[Service]\n"
                "Slice=coco-system.slice\n"
                f"ExecStartPre=/usr/sbin/nginx -t -c {mgmt_conf}\n"
                f"ExecStart=/usr/sbin/nginx -g \"daemon off;\" -c {mgmt_conf}\n"
                "ExecReload=/bin/kill -HUP $MAINPID\n"
            )
            command("systemctl", "daemon-reload")
            command("systemctl", "start", "coco-test-customer-nginx.service", "coco-test-mgmt-nginx.service")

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
                        "RunBase": "/run/coco-accounts",
                        "SystemdUnitDir": "/etc/systemd/system",
                        "CustomerNginxDir": str(customer_sites),
                        "AccountNginxDir": str(work / "account-nginx"),
                        "PhpFpmDir": str(work / "php-fpm"),
                        "WebAccessDir": str(web_access),
                        "WebLogDir": str(web_logs),
                        "TlsDir": str(work / "tls"),
                        "FirewallPath": str(work / "coco.nft"),
                        "SshdDropinDir": str(work / "sshd.d"),
                        "AppPortsFile": str(work / "app-ports.nft"),
                        "CustomerNginxUnit": "coco-test-customer-nginx.service",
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
                                "CPUQuotaPercent": 50,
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
            sock_unit = Path("/run/systemd/system/coco-lab-agent.socket")
            service = sock_unit.with_name("coco-lab-agent@.service")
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

            submit({"Action": "apply-host-tuning", "Owner": "root", "Generation": 1,
                    "SystemMemMinMib": 128, "Profile": {"cpu_cores": 2, "total_ram_mib": 1024,
                    "disk_kind": "ssd", "active_accounts": 2, "enable_clamav": False, "host_databases": False}})
            management_cg = subprocess.check_output(["systemctl", "show", "-p", "ControlGroup", "--value",
                                                      mgmt_unit.name], text=True).strip()
            system_slice = (Path("/sys/fs/cgroup") / management_cg.lstrip("/")).parent
            assert system_slice.name == "coco-system.slice" and system_slice.parent.name == "coco.slice"
            for group in (system_slice, system_slice.parent):
                assert int((group / "memory.min").read_text()) == 128 << 20, group
            print("PASS: live kernel memory.min is 128 MiB at both management slice levels", flush=True)

            for name, uid, proj, dom in (
                ("alice", 45000, 105000, "alice.example.test"),
                ("bob", 45001, 105001, "bob.example.test"),
            ):
                before = reloads()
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
                # For the new units, and for the links that start them at boot.
                # The first account brings the server's port rules too.
                assert reloads() - before == (3 if name == "alice" else 2), reloads() - before
                slice_name = f"coco-acct-{name}.slice"
                cg = subprocess.check_output(
                    ["systemctl", "show", "-p", "ControlGroup", "--value", slice_name], text=True
                ).strip()
                assert cg.endswith("/" + slice_name)
                group_path = Path("/sys/fs/cgroup") / cg.lstrip("/")
                assert int((group_path / "memory.max").read_text()) == 256 << 20
                assert int((group_path / "memory.high").read_text()) == 192 << 20
                assert int((group_path / "pids.max").read_text()) == 64
                quota, period = map(int, (group_path / "cpu.max").read_text().split())
                assert quota * 2 == period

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

            # A site's own code cannot take its files out of the account's quota.
            public = mount / "alice" / "public_html"
            (public / "quota.php").write_text(
                "<?php\n"
                "$own = __DIR__ . '/own'; @mkdir($own); file_put_contents(\"$own/f\", 'x');\n"
                "$try = function ($args) { exec(\"/usr/bin/chattr $args 2>&1\", $out, $rc); return $rc; };\n"
                "echo json_encode(['out' => $try(\"-p 0 $own/f\"), 'other' => $try(\"-p 105001 $own/f\"),\n"
                "  'inherit' => $try(\"-P $own\"), 'same' => $try(\"-p 105000 $own/f\"),\n"
                "  'ns' => readlink('/proc/self/ns/user')]);\n"
            )
            os.chown(public / "quota.php", 45000, 45000)
            status, body = http_get("alice.example.test", 18080, "/quota.php")
            assert status == 200, (status, body)
            info = json.loads(body)
            assert info["ns"].startswith("user:[") and info["ns"] != os.readlink("/proc/self/ns/user"), info
            # "same" changes nothing, so it shows that chattr itself works there.
            assert info["out"] and info["other"] and info["inherit"] and info["same"] == 0, info
            for path in (public / "own", public / "own" / "f"):
                attrs = subprocess.check_output(["lsattr", "-d", "-p", path], text=True).split()
                assert attrs[0] == "105000" and ("P" in attrs[1] or path.is_file()), attrs
            print("PASS: PHP runs in a user namespace of its own and cannot change a file's project", flush=True)

            # The account's own systemd never starts, not even when logind is asked to.
            manager = "user@45000.service"
            def unit_state(prop):
                return subprocess.check_output(["systemctl", "show", "-p", prop, "--value", manager], text=True).strip()
            assert unit_state("LoadState") == "masked", unit_state("LoadState")
            if shutil.which("loginctl"):
                command("loginctl", "enable-linger", "alice")
                try:
                    time.sleep(2)
                    assert unit_state("ActiveState") == "inactive", unit_state("ActiveState")
                finally:
                    command("loginctl", "disable-linger", "alice")
            print("PASS: the account's own systemd is masked", flush=True)

            # However many timed jobs change at once, systemd reads its units for
            # the new files and, when jobs are new, again for their links.
            timers = [f"coco-cron-alice-job{n}.timer" for n in range(10)]
            def set_jobs(minute, generation):
                before = reloads()
                submit({"Action": "configure-cron", "Account": "alice", "Owner": "seller", "Generation": generation,
                        "Jobs": [{"Name": f"job{n}", "Schedule": f"{minute} 3 * * *", "Command": "/usr/bin/true"}
                                 for n in range(10)]})
                assert each("is-active", timers) == ["active"] * 10, each("is-active", timers)
                assert each("is-enabled", timers) == ["enabled"] * 10, each("is-enabled", timers)
                runs = subprocess.check_output(["systemctl", "show", "-p", "NextElapseUSecRealtime", "--value", *timers],
                                               text=True)
                assert runs.count(f" 03:{minute}:00 ") == 10, runs
                return reloads() - before
            counts = set_jobs(10, 2), set_jobs(20, 3)
            assert counts == (2, 1), counts
            print("PASS: ten timed jobs of an account cost systemd two reloads, and their change one", flush=True)

            # Place the neighboring nginx workers and CPU-bound process on the same core.
            cpu = min(os.sched_getaffinity(0))
            nginx_cg = subprocess.check_output(["systemctl", "show", "-p", "ControlGroup", "--value",
                                                "coco-web-bob.service"], text=True).strip()
            for pid in (Path("/sys/fs/cgroup") / nginx_cg.lstrip("/") / "cgroup.procs").read_text().split():
                os.sched_setaffinity(int(pid), {cpu})
            stats = Path("/sys/fs/cgroup/coco.slice/coco-acct.slice/coco-acct-alice.slice/cpu.stat")
            def throttled():
                return int(dict(line.split() for line in stats.read_text().splitlines())["nr_throttled"])
            before = throttled()
            unit = "coco-lab-cpu.service"
            command("systemd-run", "--quiet", "--collect", "--unit", unit, "--slice=coco-acct-alice.slice",
                    "-p", "User=alice", "-p", "RuntimeMaxSec=100", "/usr/bin/taskset", "-c", str(cpu),
                    "/usr/bin/sha256sum", "/dev/zero")
            try:
                tls = ssl.create_default_context(cafile=str(cert))
                deadline = time.monotonic() + 60
                requests = 0
                while time.monotonic() < deadline:
                    assert http_get("bob.example.test", 18080, "/ok.txt", retry=False) == (200, "bob-ok")
                    assert http_get("localhost", 2087, "/health", tls=tls, retry=False) == (200, "management")
                    requests += 1
                    time.sleep(0.5)
                delta = throttled() - before
                command("systemctl", "is-active", "--quiet", unit)
                assert delta > 0 and requests >= 10, (delta, requests)
                print(f"PASS: {requests} neighbor and management request pairs, {delta} throttled CPU periods in 60s", flush=True)
            finally:
                command("systemctl", "stop", unit)

            # Cross memory.high and hold pressure below the account's hard limit.
            events = stats.with_name("memory.events")
            def high_events():
                return int(dict(line.split() for line in events.read_text().splitlines())["high"])
            before_high = high_events()
            allocator = "import time; block = bytearray(200 << 20); time.sleep(60)"
            memory_unit = "coco-lab-memory.service"
            command("systemd-run", "--quiet", "--collect", "--unit", memory_unit, "--slice=coco-acct-alice.slice",
                    "-p", "User=alice", "-p", "RuntimeMaxSec=90",
                    sys.executable, "-c", allocator)
            try:
                deadline = time.monotonic() + 60
                while high_events() == before_high:
                    assert time.monotonic() < deadline, "tenant allocation did not trigger memory.high"
                    assert http_get("localhost", 2087, "/health", tls=tls, retry=False) == (200, "management")
                    time.sleep(0.2)
                for _ in range(10):
                    assert http_get("bob.example.test", 18080, "/ok.txt", retry=False) == (200, "bob-ok")
                    assert http_get("localhost", 2087, "/health", tls=tls, retry=False) == (200, "management")
                    time.sleep(0.5)
                command("systemctl", "is-active", "--quiet", memory_unit)
                print(f"PASS: {high_events() - before_high} tenant memory.high events; neighbor and management responded", flush=True)
            finally:
                subprocess.run(["systemctl", "stop", memory_unit], stderr=subprocess.DEVNULL, check=False)

            # More processes than the plan's 64, and more requests at once than
            # its 8: the usage report counts each limit, for alice only.
            subprocess.run(["systemd-run", "--quiet", "--wait", "--collect", "--slice=coco-acct-alice.slice",
                            "-p", "User=alice", "-p", "RuntimeMaxSec=20", "/bin/sh", "-c",
                            "for i in $(seq 80); do sleep 3 & done; wait"], stderr=subprocess.DEVNULL, check=False)
            (public / "slow.php").write_text("<?php sleep(1);\n")
            os.chown(public / "slow.php", 45000, 45000)
            def slow(_):
                conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=30)
                try:
                    conn.request("GET", "/slow.php", headers={"Host": "alice.example.test"})
                    return conn.getresponse().status
                finally:
                    conn.close()
            with ThreadPoolExecutor(16) as pool:
                refused = list(pool.map(slow, range(16))).count(508)
            assert refused > 0, refused
            usage = {row["user"]: row for row in json.loads(subprocess.check_output(
                [executable, "-policy", str(policy), "-state", str(state), "-usage"], text=True))}
            assert usage["alice"]["limited_requests"] == refused, (usage["alice"], refused)
            assert usage["bob"]["limited_requests"] == 0, usage["bob"]
            limits = usage["alice"]["cgroup"]
            assert limits["cpu_nr_throttled"] > 0, limits
            if Path("/proc/pressure/memory").exists():
                assert limits["memory_stalled_usec"] > 0, limits
            if tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 11):
                assert limits["pids_max_count"] > 0 and usage["bob"]["cgroup"]["pids_max_count"] == 0, usage
            else:
                assert "pids_max_count" not in limits, limits
            print(f"PASS: the usage report counts the limits alice reached: {refused} refused requests, {limits}", flush=True)

            # Suspend alice: her services stop and site returns 403, while bob and management stay 200.
            # systemd still runs a job whose file has gone missing: that one has to end too.
            Path("/etc/systemd/system", timers[3]).unlink()
            before = reloads()
            submit({"Action": "suspend-account", "Account": "alice", "Owner": "seller", "Reason": "test", "Generation": 4})
            assert reloads() - before == 1, reloads() - before
            services = ["coco-web-alice.service", "coco-fpm-alice-84.service", "coco-files-alice.socket"]
            assert each("is-active", timers + services) == ["inactive"] * 13, each("is-active", timers + services)
            left = [unit for unit in timers + services if unit != timers[3]]
            assert each("is-enabled", left) == ["disabled"] * 12, each("is-enabled", left)
            assert http_get("alice.example.test", 18080, "/probe.php")[0] == 403
            assert http_get("bob.example.test", 18080, "/ok.txt") == (200, "bob-ok")
            tls = ssl.create_default_context(cafile=str(cert))
            assert http_get("localhost", 2087, "/health", tls=tls) == (200, "management")

            # Resume alice -> HTTP 200 returns.
            submit({"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": 5})
            assert http_get("alice.example.test", 18080, "/probe.php")[0] == 200
            assert each("is-active", timers + services) == ["active"] * 13, each("is-active", timers + services)
            assert each("is-enabled", timers + services) == ["enabled"] * 13, each("is-enabled", timers + services)

            # Terminate both accounts cleanly.
            for name in ("alice", "bob"):
                submit({"Action": "terminate-account", "Account": name, "Owner": "seller", "Generation": 6})
                created.discard(name)
            assert not list(Path("/etc/systemd/system").glob("user@4500[01].service"))
            left = [path for path in Path("/etc/systemd/system").rglob("coco-*") if "-alice" in path.name or "-bob" in path.name]
            assert not left, left
            print("PASS: live systemd slice, cgroup, ProtectHome/ProtectProc isolation, suspend/resume and cleanup")
        finally:
            subprocess.run(
                ["systemctl", "stop", "coco-lab-agent.socket", "coco-test-customer-nginx.service", "coco-test-mgmt-nginx.service"],
                check=False,
            )
            # The first account brings the rules that keep accounts off the
            # server's own services; they stay when the last one goes.
            subprocess.run(["systemctl", "disable", "--now", "coco-app-ports.service"], check=False, capture_output=True)
            subprocess.run(["nft", "delete", "table", "inet", "coco_apps"], check=False, capture_output=True)
            unit_files.append(Path("/etc/systemd/system/coco-app-ports.service"))
            for u in unit_files:
                u.unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], check=False)
            for name in list(created):
                subprocess.run(["systemctl", "stop", f"coco-web-{name}.service", f"coco-fpm-{name}-84.service", f"coco-acct-{name}.slice"], check=False)
                subprocess.run(["userdel", name], check=False)
                subprocess.run(["groupdel", name], check=False)
            command("umount", mount)


if __name__ == "__main__":
    check(str(Path(sys.argv[1]).resolve()))
