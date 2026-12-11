"""Root-only live learner test for a disposable Debian guest with Postfix, Rspamd and Redis."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def check(test_binary):
    tenant = "training.example.test"
    token = uuid.uuid4().hex
    labels = ("ham", "spam")
    recipients = {f"{label}-{token}@{tenant}": label for label in labels}
    config = Path("/etc/postfix/main.cf")
    saved = config.read_bytes()
    queue = {}
    with tempfile.TemporaryDirectory(prefix="adios-rspamd-", dir="/run") as temp:
        work = Path(temp)
        work.chmod(0o755)
        header_map = work / "headers"
        header_map.write_text(f"/^X-Adios-Sample: {token}$/ HOLD synthetic training fixture\n")
        try:
            command("postconf", "-e", "inet_interfaces=loopback-only", f"header_checks=regexp:{header_map}",
                    "default_transport=error:local test", "relay_transport=error:local test")
            command("postfix", "stop")
            command("postfix", "start")
            for recipient, label in recipients.items():
                content = ("The greenhouse committee will review the spring seed catalogue during the morning "
                           "meeting next week. Please bring the irrigation schedule and soil sample reports."
                           if label == "ham" else
                           "A fictional promotional sample lists coupons discounts bonuses offers vouchers "
                           "redemptions rebates rewards tokens prizes drawings catalogs purchases and credits.")
                msg = (f"From: fixture@{tenant}\nTo: {recipient}\nSubject: Synthetic {label} {token}\n"
                       f"X-Adios-Sample: {token}\n\n{content} {token}\n")
                command("sendmail", "-i", "-f", f"fixture@{tenant}", recipient, input=msg, text=True)
            for _ in range(60):
                result = command("postqueue", "-j", capture_output=True, text=True)
                for line in result.stdout.splitlines():
                    entry = json.loads(line)
                    for rcpt in entry["recipients"]:
                        if rcpt["address"] in recipients and entry["queue_name"] == "hold":
                            queue[recipients[rcpt["address"]]] = entry["queue_id"]
                if len(queue) == len(labels):
                    break
                time.sleep(1)
            if len(queue) != len(labels):
                raise RuntimeError("local synthetic messages did not enter the hold queue")
            env = dict(os.environ, ADIOS_TEST_SPAM_ID=queue["spam"], ADIOS_TEST_HAM_ID=queue["ham"])
            command(test_binary, "--ignored", "--exact", "training::tests::learns_real_held_messages", env=env)
        finally:
            for id_ in queue.values():
                subprocess.run(["postsuper", "-d", id_], check=False)
            config.write_bytes(saved)
            command("postfix", "stop")
            command("postfix", "start")


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 3 or sys.argv[1] != "--disposable-guest":
        sys.exit("usage on a disposable Debian guest: sudo python3 mail_training_live.py --disposable-guest RUST_TEST_BINARY")
    check(str(Path(sys.argv[2]).resolve()))
