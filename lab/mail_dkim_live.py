"""Verify Rspamd signing on the private Postfix/IMAP fixture in a disposable Debian guest."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import dkim
import dns.resolver

from mail_dns_live import serve
from mail_live import DOMAIN, check, has_listener, wait_for


def run(maps):
    selector = "live"
    config = Path("/etc/rspamd/local.d/dkim_signing.conf")
    active = subprocess.run(["systemctl", "is-active", "--quiet", "rspamd"]).returncode == 0
    with tempfile.TemporaryDirectory(dir="/var/lib/rspamd", prefix="adios-dkim-") as work, ExitStack() as cleanup:
        key = Path(work) / "signing.key"
        shutil.chown(work, user="_rspamd", group="_rspamd")
        public = subprocess.check_output([
            "runuser", "-u", "_rspamd", "--", "rspamadm", "dkim_keygen",
            "-d", DOMAIN, "-s", selector, "-b", "2048", "-k", str(key),
        ], text=True, timeout=60)
        # Exclusive creation keeps an existing signing configuration intact.
        with config.open("x") as settings:
            cleanup.callback(subprocess.run, ["systemctl", "restart" if active else "stop", "rspamd"], check=True)
            cleanup.callback(config.unlink)
            settings.write(f'use_esld = false;\ntry_fallback = false;\nsign_local = true;\n'
                           f'domain {{ "{DOMAIN}" {{ selector = "{selector}"; path = "{key}"; }} }}\n')
        subprocess.run(["rspamadm", "configtest"], check=True, timeout=60)
        subprocess.run(["systemctl", "restart", "rspamd"], check=True, timeout=90)
        wait_for(lambda: has_listener(11332), "Rspamd milter", timeout=180)
        delivered = check(maps, milter="inet:127.0.0.1:11332")
        with serve(maps["mail_zone"] + "\n" + public + "\n") as (_, port):
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = ["127.0.0.1"]
            resolver.port = port

            def lookup(name, timeout=5):
                if name.decode().rstrip(".").lower() != f"{selector}._domainkey.{DOMAIN}":
                    raise ValueError(f"unexpected DKIM signing identity {name!r}")
                answer, = resolver.resolve(name.decode(), "TXT", lifetime=timeout)
                return b"".join(answer.strings)

            if not dkim.verify(delivered, dnsfunc=lookup):
                raise RuntimeError("delivered message failed DKIM verification")
            changed = delivered.replace(b"synthetic round-trip marker", b"modified round-trip marker")
            if changed == delivered or dkim.verify(changed, dnsfunc=lookup):
                raise RuntimeError("modified message passed DKIM verification")
    print("PASS: verified the delivered Rspamd signature using the DNS key and rejected a modified body")


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 3 or sys.argv[1] != "--disposable-guest":
        sys.exit("usage: sudo python3 mail_dkim_live.py --disposable-guest mail-maps.json")
    run(json.loads(Path(sys.argv[2]).read_text()))
