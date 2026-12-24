"""Root-only integration test for the unified Rust provisioning agent on a disposable Debian guest."""

import grp
import json
import os
from pathlib import Path
import pwd
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from quota_smoke import FS, QUOTA_ERROR, as_user, command, format_volume


def client(path, payload):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(20)
        sock.connect(path)
        sock.sendall(payload.encode())
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as response:
            print(response.read().decode().strip())


def check(executable):
    with tempfile.TemporaryDirectory(prefix="coco-unified-agent-", dir="/run") as temp:
        work = Path(temp)
        work.chmod(0o711)
        mount = work / "home"
        mount.mkdir()
        image = work / "disk.img"
        with image.open("xb") as disk:
            disk.truncate(512 << 20)
        format_volume(image)
        command("mount", "-o", "loop,prjquota", image, mount)

        created_accounts = set()
        try:
            volume = subprocess.check_output(
                ["findmnt", "-n", "-o", "UUID", "--target", mount], text=True
            ).strip()
            command("udevadm", "settle")

            run_base = work / "run-accounts"
            systemd_dir = work / "systemd"
            customer_sites = work / "customer-sites"
            account_nginx = work / "account-nginx"
            php_fpm = work / "php-fpm"
            web_access = work / "web-access"
            tls_dir = work / "tls"
            firewall_path = work / "coco.nft"
            sshd_dropin_dir = work / "sshd.d"
            web_log_dir = work / "web-log"
            web_log_dir.mkdir(mode=0o750)
            web_access.mkdir(mode=0o711)
            os.chown(web_access, 10003, 10003)

            policy = work / "agent.json"
            policy.write_text(
                json.dumps(
                    {
                        "PanelUID": 10003,
                        "VolumeUUID": volume,
                        "HomeBase": str(mount),
                        "RunBase": str(run_base),
                        "SystemdUnitDir": str(systemd_dir),
                        "CustomerNginxDir": str(customer_sites),
                        "AccountNginxDir": str(account_nginx),
                        "PhpFpmDir": str(php_fpm),
                        "WebAccessDir": str(web_access),
                        "TlsDir": str(tls_dir),
                        "FirewallPath": str(firewall_path),
                        "SshdDropinDir": str(sshd_dropin_dir),
                        "WebLogDir": str(web_log_dir),
                        "AppPortsFile": str(work / "app-ports.nft"),
                        "ManageServices": False,
                        "PostfixUID": 10005,
                        "UIDRange": {"First": 44000, "Last": 44099},
                        "ProjectRange": {"First": 104000, "Last": 104099},
                        "PhpVersions": ["8.4"],
                        "Plans": {
                            "starter": {
                                "DiskMiB": 4,
                                "Inodes": 32,
                                "MemoryMaxMiB": 256,
                                "MemoryHighMiB": 192,
                                "CPUQuotaPercent": 100,
                                "TasksMax": 64,
                                "PhpBudgetMiB": 128,
                                "PhpReserveMiB": 32,
                                "PhpWorkerMiB": 48,
                                "PhpConcurrencyCap": 2,
                                "MaxShell": "sftp",
                            },
                            "pro": {
                                "DiskMiB": 16,
                                "Inodes": 64,
                                "MemoryMaxMiB": 512,
                                "MemoryHighMiB": 384,
                                "CPUQuotaPercent": 200,
                                "TasksMax": 128,
                                "PhpBudgetMiB": 256,
                                "PhpReserveMiB": 32,
                                "PhpWorkerMiB": 48,
                                "PhpConcurrencyCap": 4,
                                "MaxShell": "jailed",
                            },
                        },
                    }
                )
            )
            policy.chmod(0o600)
            state = work / "state"
            agent_args = [executable, "-policy", str(policy), "-state", str(state)]

            password_hash = subprocess.check_output(
                ["openssl", "passwd", "-6", "-salt", "cocosalt", "synthetic-secret"],
                text=True,
            ).strip()
            ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialForTestingOnly test@lab"

            with socket.socket(socket.AF_UNIX) as listener:
                sock_path = str(work / "agent.sock")
                listener.bind(sock_path)
                os.chmod(sock_path, 0o666)
                listener.listen(1)
                listener.settimeout(15)

                def submit(req, expect_ok=True, uid=10003):
                    peer = subprocess.Popen(
                        [sys.executable, __file__, "client", sock_path, json.dumps(req)],
                        user=uid,
                        group=uid,
                        extra_groups=[],
                        stdout=subprocess.PIPE,
                        text=True,
                    )
                    with listener.accept()[0] as conn:
                        res = subprocess.run(agent_args, stdin=conn, stdout=conn, timeout=30)
                    out, _ = peer.communicate(timeout=10)
                    if uid != 10003 and res.returncode != 0 and peer.returncode == 21:
                        return
                    if peer.returncode or (res.returncode == 0) != expect_ok:
                        raise AssertionError(f"unexpected result for {req['Action']}: rc={res.returncode}, out={out}")
                    reply = json.loads(out)
                    if reply.get("ok") != expect_ok:
                        raise AssertionError(f"unexpected reply for {req['Action']}: {reply}")
                    return reply

                create_alice = {
                    "Action": "create-account",
                    "Account": "alice",
                    "Owner": "seller",
                    "UID": 44000,
                    "Project": 104000,
                    "Domain": "alice.example.test",
                    "Plan": "starter",
                    "Shell": "sftp",
                    "PhpVersion": "8.4",
                    "SSHKeys": [ssh_key],
                    "PasswordHash": password_hash,
                    "Htaccess": "Options -Indexes\n",
                    "Generation": 1,
                }
                # Unauthorized caller UID must fail peer-credential check.
                submit(create_alice, expect_ok=False, uid=10004)
                # Invalid shell above plan MaxShell must fail policy check.
                submit({**create_alice, "Shell": "jailed"}, expect_ok=False)

                submit(create_alice, expect_ok=True)
                created_accounts.add("alice")

                assert pwd.getpwnam("alice").pw_uid == 44000
                assert grp.getgrnam("alice").gr_gid == 44000
                alice_home = mount / "alice"
                assert (alice_home.stat().st_mode & 0o777) == 0o750
                assert ((alice_home / ".ssh" / "authorized_keys").stat().st_mode & 0o777) == 0o600

                # Project inheritance must propagate from alice's home to public_html files and enforce 4 MiB quota.
                as_user(44000, "inode", alice_home / "public_html" / "ok")
                as_user(44000, "space", alice_home / "public_html" / "ok", expected=QUOTA_ERROR[FS])

                # Rendered PHP-FPM and account nginx configs must pass native service checkers.
                (run_base / "alice").mkdir(parents=True, exist_ok=True)
                os.chown(run_base / "alice", 44000, 44000)
                subprocess.run(
                    ["/usr/sbin/php-fpm8.4", "-t", "-y", str(php_fpm / "alice-php84.conf")],
                    user=44000, group=44000, extra_groups=[],
                    check=True,
                )
                subprocess.run(
                    ["/usr/sbin/nginx", "-e", "stderr", "-t", "-c", str(account_nginx / "alice.conf")],
                    user=44000, group=44000, extra_groups=[],
                    check=True,
                )
                assert (web_access / "104000").stat().st_mode & 0o777 == 0o711

                # Idempotent retry of generation 1 succeeds without side effects.
                submit(create_alice, expect_ok=True)

                # Subdomain takeover by another account must be rejected.
                submit(
                    {
                        "Action": "create-account",
                        "Account": "bob",
                        "Owner": "seller",
                        "UID": 44001,
                        "Project": 104001,
                        "Domain": "sub.alice.example.test",
                        "Plan": "starter",
                        "Generation": 1,
                    },
                    expect_ok=False,
                )

                # Valid neighbor account bob is isolated from alice's home and quota.
                submit(
                    {
                        "Action": "create-account",
                        "Account": "bob",
                        "Owner": "neighbor",
                        "UID": 44001,
                        "Project": 104001,
                        "Domain": "bob.example.test",
                        "Plan": "starter",
                        "Generation": 1,
                    },
                    expect_ok=True,
                )
                created_accounts.add("bob")
                probe_read = subprocess.run(
                    [sys.executable, "-c", f"import os; os.listdir({str(alice_home)!r})"],
                    user=44001,
                    group=44001,
                    extra_groups=[],
                    capture_output=True,
                )
                assert probe_read.returncode != 0

                # Password update must never persist password hash into SQLite.
                new_hash = subprocess.check_output(
                    ["openssl", "passwd", "-6", "-salt", "nextsalt", "rotated-secret"],
                    text=True,
                ).strip()
                submit(
                    {
                        "Action": "set-password",
                        "Account": "alice",
                        "Owner": "seller",
                        "PasswordHash": new_hash,
                        "Generation": 2,
                    },
                    expect_ok=True,
                )
                with sqlite3.connect(state / "agent.sqlite3") as db:
                    dump = "\n".join(str(row) for row in db.execute("SELECT * FROM accounts"))
                    dump += "\n" + "\n".join(str(row) for row in db.execute("SELECT * FROM operations"))
                    assert "synthetic-secret" not in dump and password_hash not in dump and new_hash not in dump

                # Suspend, reject stale resume, then resume cleanly.
                submit(
                    {
                        "Action": "suspend-account",
                        "Account": "alice",
                        "Owner": "seller",
                        "Reason": "overdue",
                        "Generation": 3,
                    },
                    expect_ok=True,
                )
                assert (web_access / "104000").stat().st_mode & 0o777 == 0o600
                submit(
                    {"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": 2},
                    expect_ok=False,
                )
                submit(
                    {"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": 4},
                    expect_ok=True,
                )
                assert (web_access / "104000").stat().st_mode & 0o777 == 0o711

                # Upgrade plan to pro (16 MiB) and verify quota + config updates.
                submit(
                    {
                        "Action": "change-plan",
                        "Account": "alice",
                        "Owner": "seller",
                        "Plan": "pro",
                        "Generation": 5,
                    },
                    expect_ok=True,
                )
                as_user(44000, "space", alice_home / "public_html" / "ok")
                assert "MemoryMax=512M" in (systemd_dir / "coco-acct-alice.slice").read_text()
                assert "pm.max_children = 4" in (php_fpm / "alice-php84.conf").read_text()

                # Addon domain, TLS cert installation (no private key in SQLite), cron timers, DB limits, and firewall ruleset.
                submit(
                    {
                        "Action": "add-domain",
                        "Account": "alice",
                        "Owner": "seller",
                        "Domain": "shop.example.test",
                        "Kind": "addon",
                        "DocrootRel": "domains/shop/public_html",
                        "PhpVersion": "8.4",
                        "Generation": 6,
                    },
                    expect_ok=True,
                )
                assert (alice_home / "domains" / "shop" / "public_html").is_dir()

                cert_file = work / "shop.crt"
                key_file = work / "shop.key"
                command(
                    "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=shop.example.test",
                    "-out", str(cert_file), "-keyout", str(key_file),
                )
                key_pem = key_file.read_text()
                submit(
                    {
                        "Action": "install-tls-certificate",
                        "Account": "alice",
                        "Owner": "seller",
                        "Domain": "shop.example.test",
                        "CertPem": cert_file.read_text(),
                        "KeyPem": key_pem,
                        "ForceHttps": True,
                        "Generation": 7,
                    },
                    expect_ok=True,
                )
                assert ((tls_dir / "shop.example.test" / "privkey.pem").stat().st_mode & 0o777) == 0o600
                assert "listen 443 ssl;" in (customer_sites / "alice.conf").read_text()
                with sqlite3.connect(state / "agent.sqlite3") as db:
                    dump = "\n".join(str(row) for row in db.execute("SELECT * FROM accounts"))
                    dump += "\n" + "\n".join(str(row) for row in db.execute("SELECT * FROM operations"))
                    assert "PRIVATE KEY" not in dump

                submit(
                    {
                        "Action": "configure-cron",
                        "Account": "alice",
                        "Owner": "seller",
                        "Jobs": [{"Name": "wp", "Schedule": "hourly", "Command": "/usr/bin/php8.4", "Args": [str(alice_home / "public_html" / "wp-cron.php")]}],
                        "Generation": 8,
                    },
                    expect_ok=True,
                )
                assert (systemd_dir / "coco-cron-alice-wp.timer").exists()
                submit(
                    {"Action": "configure-cron", "Account": "alice", "Owner": "seller", "Jobs": [], "Generation": 9},
                    expect_ok=True,
                )
                assert not (systemd_dir / "coco-cron-alice-wp.timer").exists()

                submit(
                    {
                        "Action": "provision-database",
                        "Account": "alice",
                        "Owner": "seller",
                        "Engine": "mariadb",
                        "DbName": "bob_illegal",
                        "DbUser": "alice_u",
                        "Host": "localhost",
                        "Secret": "StrongTokenValue1234",
                        "Generation": 10,
                    },
                    expect_ok=False,
                )
                submit(
                    {
                        "Action": "provision-database",
                        "Account": "alice",
                        "Owner": "seller",
                        "Engine": "mariadb",
                        "DbName": "alice_wp",
                        "DbUser": "alice_wpuser",
                        "Host": "localhost",
                        "Secret": "StrongTokenValue1234",
                        "Generation": 10,
                    },
                    expect_ok=True,
                )
                # Firewall changes run on trial: refused when they would shut
                # the admin out, kept only when confirmed from an address the
                # new rules let in, and undone otherwise.
                fw_spec = {"TcpPorts": [80, 443], "AdminAllowCidrs": ["192.0.2.0/24"]}

                def fw(action, **fields):
                    return submit({"Action": action, "Owner": "admin", "Generation": 1, **fields})["details"]

                out = fw("apply-firewall", Spec=fw_spec, ClientIp="198.51.100.7", ClientPort=2087)
                assert out.get("lockout") is True and "refused" in out, out
                trial = fw("apply-firewall", Spec=fw_spec, Label="office only", ClientIp="192.0.2.10", ClientPort=2087)["trial"]
                assert fw("apply-firewall", Spec=fw_spec)["pending"] == trial["id"]
                out = fw("confirm-firewall", Trial=trial["id"], ClientIp="198.51.100.7", ClientPort=2087)
                assert "refused" in out, out
                assert not firewall_path.exists()
                out = fw("confirm-firewall", Trial=trial["id"], ClientIp="192.0.2.10", ClientPort=2087)
                assert out["committed"]["label"] == "office only", out
                assert "policy drop;" in firewall_path.read_text()
                kept = firewall_path.read_text()
                second = fw("apply-firewall", Spec={"TcpPorts": [80, 443, 8080]}, ClientIp="192.0.2.10", ClientPort=2087)["trial"]
                assert fw("undo-firewall", Trial=second["id"])["undone"] == second["id"]
                assert firewall_path.read_text() == kept
                status = fw("firewall-status")
                assert status["trial"] is None and status["last_undone"]["id"] == second["id"], status
                assert status["committed"]["spec"]["AdminAllowCidrs"] == ["192.0.2.0/24"], status
                assert status["countries"] is None, status

                submit(
                    {"Action": "remove-domain", "Account": "alice", "Owner": "seller", "Domain": "alice.example.test", "Generation": 11},
                    expect_ok=False,
                )
                submit(
                    {"Action": "remove-domain", "Account": "alice", "Owner": "seller", "Domain": "shop.example.test", "Generation": 11},
                    expect_ok=True,
                )
                assert not (tls_dir / "shop.example.test").exists()

                # Configure SSH/SFTP drop-in and restricted authorized_keys.
                former_key = ssh_key.replace("Mock", "Gone").replace("test@", "former@")
                configure_ssh = {
                    "Action": "configure-ssh",
                    "Account": "alice",
                    "Owner": "seller",
                    "Shell": "sftp",
                    "SSHKeys": [ssh_key, former_key],
                    "KeysOnly": True,
                    "Generation": 12,
                }
                submit(configure_ssh, expect_ok=True)
                keys_file = alice_home / ".ssh" / "authorized_keys"
                assert "ForceCommand /usr/local/bin/coco-sftp-shell" in (sshd_dropin_dir / "50-coco-alice.conf").read_text()
                assert "no-port-forwarding" in keys_file.read_text()
                assert "former@lab" in keys_file.read_text()

                # A key can be taken away from an account that has filled its
                # disk, and a reconcile goes through, although XFS holds root
                # to the quota too.
                full = alice_home / "public_html" / "full"
                as_user(44000, "fill", full, expected=QUOTA_ERROR[FS])
                submit({**configure_ssh, "SSHKeys": [ssh_key], "Generation": 13}, expect_ok=True)
                assert "test@lab" in keys_file.read_text() and "former@lab" not in keys_file.read_text()
                assert (keys_file.stat().st_uid, keys_file.stat().st_mode & 0o777) == (44000, 0o600)
                assert [p.name for p in keys_file.parent.iterdir()] == ["authorized_keys"]
                command(*agent_args, "-reconcile")
                full.unlink()

                # Verify Rust document-root security scanner on clean vs symlinked docroots.
                scan_ok = subprocess.run(
                    [executable, "scan", str(alice_home / "public_html")],
                    text=True,
                    capture_output=True,
                    check=True,
                )
                assert json.loads(scan_ok.stdout)["requires_review"] is False
                (alice_home / "public_html" / "escape").symlink_to("/etc/passwd")
                scan_bad = subprocess.run(
                    [executable, "scan", str(alice_home / "public_html")],
                    text=True,
                    capture_output=True,
                )
                assert scan_bad.returncode == 1
                assert json.loads(scan_bad.stdout)["requires_review"] is True
                (alice_home / "public_html" / "escape").unlink()

                # Verify usage metering from repquota + the front server's traffic log.
                # The account's own access log no longer counts, and an account
                # cannot break the usage run by planting a link or FIFO there.
                now = time.time()
                sock = f"unix:{run_base}/alice/web.sock"
                (web_log_dir / "traffic.log").write_text(
                    f"{now:.3f} {sock} 48 2000\n{now:.3f} unix:/elsewhere/web.sock 1 1\n"
                )
                (alice_home / "logs" / "nginx-access.log").unlink(missing_ok=True)
                (alice_home / "logs" / "nginx-access.log").symlink_to("/etc/shadow")
                usage_out = subprocess.check_output([*agent_args, "-usage"], text=True)
                usage_rows = {row["user"]: row for row in json.loads(usage_out)}
                assert usage_rows["alice"]["monthly_bandwidth_bytes"] == 2048
                assert usage_rows["alice"]["disk_used_bytes"] > 0
                assert usage_rows["alice"]["limited_requests"] == 0
                assert usage_rows["alice"]["mail_sent"] == 0
                # Mail is counted from the journal's entries of Postfix's own user
                # (here 10005). An account can write the same lines: they do not count.
                def mail_log(uid, ident, line):
                    subprocess.run(["logger", "-p", "mail.info", "-t", ident, "--", line],
                                   user=uid, group=uid, extra_groups=[], check=True)

                login = "7D4E5F6A7B: client=unknown[192.0.2.50], sasl_method=PLAIN, sasl_username=info@alice.example.test"
                mail_log(10005, "postfix/submission/smtpd", login)
                mail_log(10005, "postfix/pickup", "8E5F6A7B8C: uid=44000 from=<info@alice.example.test>")
                mail_log(10005, "postfix/pickup", "8E5F6A7B8D: uid=0 from=<info@alice.example.test>")
                mail_log(44000, "postfix/submission/smtpd", login)
                command("journalctl", "--sync")
                # A second run counts only what was appended since the first,
                # here with the status, as the front server writes it now.
                with (web_log_dir / "traffic.log").open("a") as log:
                    log.write(f"{now:.3f} {sock} 1 50 200\n{now:.3f} {sock} 1 50 508\n")
                usage_rows = {
                    row["user"]: row
                    for row in json.loads(subprocess.check_output([*agent_args, "-usage"], text=True))
                }
                assert usage_rows["alice"]["monthly_bandwidth_bytes"] == 2150
                assert usage_rows["alice"]["limited_requests"] == 1
                assert usage_rows["alice"]["mail_sent"] == 2, usage_rows["alice"]
                mail_log(10005, "postfix/smtps/smtpd", login)
                command("journalctl", "--sync")
                usage_out = subprocess.check_output([*agent_args, "-usage"], text=True)
                assert {row["user"]: row["mail_sent"] for row in json.loads(usage_out)}["alice"] == 3, usage_out
                (alice_home / "logs" / "nginx-access.log").unlink()

                # Simulate lost kernel quota and deleted vhost, then reconcile.
                (alice_home / "public_html" / "ok").unlink()
                command("setquota", "-P", "104000", "0", "4096", "0", "32", mount)
                (customer_sites / "alice.conf").unlink()
                command(*agent_args, "-reconcile")
                assert (customer_sites / "alice.conf").exists()
                as_user(44000, "inode", alice_home / "public_html" / "after-reconcile")
                as_user(44000, "space", alice_home / "public_html" / "after-reconcile")

                # Terminate alice and verify identity retirement prevents UID/project reuse.
                submit(
                    {
                        "Action": "terminate-account",
                        "Account": "alice",
                        "Owner": "seller",
                        "KeepDNS": True,
                        "Generation": 14,
                    },
                    expect_ok=True,
                )
                created_accounts.discard("alice")
                assert not alice_home.exists()
                assert not (customer_sites / "alice.conf").exists()
                submit(
                    {
                        "Action": "create-account",
                        "Account": "charlie",
                        "Owner": "seller",
                        "UID": 44000,
                        "Project": 104002,
                        "Domain": "charlie.example.test",
                        "Plan": "starter",
                        "Generation": 1,
                    },
                    expect_ok=False,
                )
                submit(
                    {
                        "Action": "terminate-account",
                        "Account": "bob",
                        "Owner": "neighbor",
                        "Generation": 2,
                    },
                    expect_ok=True,
                )
                created_accounts.discard("bob")
                print(f"PASS: unified Rust agent provisioning on {FS}, isolation, lifecycle, reconcile and retirement")
        finally:
            for acct in list(created_accounts):
                subprocess.run(["userdel", acct], check=False)
                subprocess.run(["groupdel", acct], check=False)
            command("umount", mount)


if __name__ == "__main__":
    if sys.argv[1] == "client":
        try:
            client(*sys.argv[2:])
        except (BrokenPipeError, ConnectionResetError):
            sys.exit(21)
    else:
        check(str(Path(sys.argv[1]).resolve()))
