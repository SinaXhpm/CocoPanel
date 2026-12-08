"""Root-only integration test for a disposable Debian guest."""

import errno
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile

from quota_smoke import as_user, command


def client(path, payload):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(20)
        sock.connect(path)
        sock.sendall(payload.encode())
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as response:
            print(response.read().decode().strip())


def check(executable, panel_client=None):
    with tempfile.TemporaryDirectory(prefix="adios-agent-", dir="/run") as temp:
        work = Path(temp)
        work.chmod(0o711)
        mount = work / "volume"
        mount.mkdir()
        image = work / "disk"
        with image.open("xb") as disk:
            disk.truncate(128 << 20)
        command("mkfs.ext4", "-q", "-O", "quota,project", "-E", "quotatype=prjquota", image)
        command("mount", "-o", "loop,prjquota", image, mount)
        try:
            volume = subprocess.check_output(["findmnt", "-n", "-o", "UUID", "--target", mount],
                                             text=True).strip()
            command("udevadm", "settle")
            home = mount / "alice"
            other = mount / "bob"
            for path, uid, project in ((home, 10001, 701), (other, 10002, 702)):
                path.mkdir()
                os.chown(path, uid, uid)
                command("chattr", "-p", str(project), "+P", path)
            policy = work / "policy.json"
            policy.write_text(json.dumps({
                "PanelUID": 10003, "VolumeUUID": volume, "Accounts": {"alice": 701, "bob": 702},
                "Owners": {"alice": "seller", "bob": "neighbor"},
                "Plans": {"small": {"DiskMiB": 4, "Inodes": 2}, "large": {"DiskMiB": 16, "Inodes": 8},
                          "mismatch": {"DiskMiB": 8, "Inodes": 2}}
            }))
            state = work / "state"
            args = [executable, "-policy", policy, "-state", state]
            with socket.socket(socket.AF_UNIX) as listener:
                address = str(work / "quota.sock")
                listener.bind(address)
                # The test admits both UIDs to exercise the agent's peer check.
                os.chmod(address, 0o666)
                listener.listen(1)
                listener.settimeout(15)

                def submit(plan, generation, success=True, uid=10003, account="alice", agent=executable):
                    payload = json.dumps({"Account": account, "Plan": plan, "Generation": generation})
                    use_panel = panel_client and uid == 10003
                    invocation = ([panel_client, "apply-quota", "-socket", address, "-account", account,
                                   "-plan", plan, "-generation", str(generation)] if use_panel else
                                  [sys.executable, __file__, "client", address, payload])
                    peer = subprocess.Popen(invocation,
                                            user=uid, group=uid, extra_groups=[], stdout=subprocess.PIPE,
                                            text=True)
                    with listener.accept()[0] as connection:
                        result = subprocess.run([agent, *args[1:]], stdin=connection, stdout=connection, timeout=20)
                    output, _ = peer.communicate(timeout=10)
                    if use_panel:
                        if (result.returncode == 0) != success or (peer.returncode == 0) != success:
                            raise AssertionError(f"panel quota result for {account}, {plan}, {generation}")
                        return
                    if uid != 10003 and result.returncode != 0 and peer.returncode == 21:
                        return
                    if peer.returncode or (result.returncode == 0) != success or json.loads(output) != {"ok": success}:
                        raise AssertionError(f"quota acknowledgment for {account}, {plan}, {generation}")

                submit("small", 1, False, uid=10004)
                submit("small", 1, False, account="unknown")
                submit("small", 1, agent=os.environ.get("ADIOS_PRE_UPGRADE_AGENT", executable))
                if "ADIOS_PRE_UPGRADE_AGENT" in os.environ:
                    command(*args, "-reconcile")
                submit("small", 1)
                as_user(10001, "inode", home / "site")
                as_user(10001, "space", home / "site", expected=errno.EDQUOT)
                as_user(10001, "inode", home / "extra", expected=errno.EDQUOT)
                as_user(10002, "inode", other / "site")
                as_user(10002, "space", other / "site")
                submit("large", 2)
                submit("small", 1, False)
                submit("small", 2, False)
                as_user(10001, "space", home / "site")
                as_user(10001, "inode", home / "extra")
            # Simulate lost kernel limits and start a fresh reconciliation process.
            command("setquota", "-P", "701", "0", "4096", "0", "2", mount)
            command(*args, "-reconcile")
            as_user(10001, "inode", home / "after-replay")
            with sqlite3.connect(state / "quota.sqlite3") as db:
                assert db.execute("SELECT generation FROM desired WHERE account='alice'").fetchone() == (2,)
                expected = 5 if "ADIOS_PRE_UPGRADE_AGENT" in os.environ else 4
                assert db.execute("SELECT COUNT(*) FROM audit WHERE event='applied'").fetchone() == (expected,)
            print("PASS: real quotas, peer identity, isolation, retries, ordering, replay and audit")
            if panel_client:
                address = str(work / "billing.sock")
                with socket.socket(socket.AF_UNIX) as listener:
                    listener.bind(address)
                    os.chown(address, 10003, 10003)
                    os.chmod(address, 0o600)
                    listener.listen(4)
                    listener.settimeout(1)
                    helper = Path(__file__).with_name("package_change_live.py")
                    with subprocess.Popen([sys.executable, helper, panel_client, address],
                                          user=10003, group=10003, extra_groups=[]) as tests:
                        drop_reply = True
                        while tests.poll() is None:
                            try:
                                connection, _ = listener.accept()
                            except TimeoutError:
                                continue
                            with connection:
                                result = subprocess.run(args, stdin=connection,
                                    stdout=subprocess.DEVNULL if drop_reply else connection, timeout=25)
                                if result.returncode == 0:
                                    drop_reply = False
                        if tests.returncode:
                            raise AssertionError("billing package changes failed")
                with sqlite3.connect(state / "quota.sqlite3") as db:
                    applied = db.execute("SELECT generation FROM audit WHERE event='applied' AND generation>2 ORDER BY seq").fetchall()
                    assert len(applied) == 3 and applied[0] == applied[1] < applied[2]
        finally:
            command("umount", mount)


if __name__ == "__main__":
    if sys.argv[1] == "client":
        try:
            client(*sys.argv[2:])
        except (BrokenPipeError, ConnectionResetError):
            sys.exit(21)
    else:
        check(*(str(Path(arg).resolve()) for arg in sys.argv[1:]))
