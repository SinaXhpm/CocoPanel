"""Verify panel-rendered maps with private, loopback-only Debian 13 mail services.

Generate the fixture with cargo run --locked -q -p adios-agent-core --example mail-fixture.
Pass its JSON file to this script as root in a disposable Debian 13 guest with
postfix, dovecot-imapd and openssl. No system service configuration is edited.
For --roundcube, install nginx, php8.4-fpm, php8.4-sqlite3, roundcube-core and
roundcube-sqlite3. The webmail check sends and retrieves a message over loopback.
"""

import argparse
from contextlib import ExitStack
from email.message import EmailMessage
import grp
import imaplib
import json
import os
from pathlib import Path
import shutil
import smtplib
import socket
import subprocess
import sys
import time


ROOT = Path("/run/adios-mail-lab")
DOMAIN = "mailbox.example.test"
UID = 48201


def command(*args):
    return subprocess.check_output(args, text=True, timeout=30)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(check, description, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if result := check():
                return result
        except ConnectionRefusedError:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError(f"timed out waiting for {description}")
        time.sleep(0.25)


def has_listener(number):
    with socket.create_connection(("127.0.0.1", number), timeout=3):
        return True


def configure_postfix(maps, smtp_port, home):
    conf = ROOT / "postfix"
    conf.mkdir(mode=0o755)
    (ROOT / "queue").mkdir()
    (ROOT / "data").mkdir()
    shutil.chown(ROOT / "data", user="postfix", group="postfix")
    map_type = command("postconf", "-h", "default_database_type").strip()
    for name in ("domains", "mailboxes", "aliases"):
        path = conf / name
        path.write_text(maps[name])
        command("postmap", f"{map_type}:{path}")
    (conf / "main.cf").write_text(f"""
compatibility_level = 3.6
myhostname = smtp.example.test
mydestination =
inet_interfaces = 127.0.0.1
inet_protocols = ipv4
queue_directory = {ROOT}/queue
data_directory = {ROOT}/data
syslog_name = adios-mail-lab
mynetworks = 127.0.0.1/32
smtpd_relay_restrictions = reject_unauth_destination
default_transport = error:only local lab recipients
relay_transport = error:only local lab recipients
virtual_mailbox_base = {home}/mail
virtual_mailbox_domains = {map_type}:{conf}/domains
virtual_mailbox_maps = {map_type}:{conf}/mailboxes
virtual_alias_maps = {map_type}:{conf}/aliases
virtual_uid_maps = static:{UID}
virtual_gid_maps = static:{UID}
""")
    (conf / "master.cf").write_text(f"""
127.0.0.1:{smtp_port} inet n - n - - smtpd
pickup unix n - n 60 1 pickup
cleanup unix n - n - 0 cleanup
qmgr unix n - n 300 1 qmgr
rewrite unix - - n - - trivial-rewrite
bounce unix - - n - 0 bounce
defer unix - - n - 0 bounce
trace unix - - n - 0 bounce
error unix - - n - - error
retry unix - - n - - error
virtual unix - n n - - virtual
anvil unix - - n - 1 anvil
proxymap unix - - n - - proxymap
showq unix n - n - - showq
""")
    return conf


def configure_dovecot(maps, imap_port):
    passwd = ROOT / "passwd"
    passwd.write_text(maps["passwd"])
    os.chown(passwd, 0, grp.getgrnam("dovecot").gr_gid)
    passwd.chmod(0o640)
    conf = ROOT / "dovecot.conf"
    conf.write_text(f"""
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
instance_name = adios-mail-lab
base_dir = {ROOT}/dove-run
state_dir = {ROOT}/dove-state
log_path = {ROOT}/dovecot.log
protocols = imap
listen = 127.0.0.1
ssl = no
auth_allow_cleartext = yes
auth_mechanisms = plain login
mail_driver = maildir
mail_path = ~/default-maildir
passdb passwd-file {{
  passwd_file_path = {passwd}
}}
userdb passwd-file {{
  passwd_file_path = {passwd}
}}
namespace inbox {{
  inbox = yes
}}
service imap-login {{
  inet_listener imap {{
    port = {imap_port}
  }}
  inet_listener imaps {{
    port = 0
  }}
}}
""")
    command("doveconf", "-c", conf, "-n")
    return conf


def stop(proc):
    proc.terminate()
    proc.wait(timeout=15)


def check(maps, milter=None, quarantine=False, release_probe=None, roundcube=False):
    if os.geteuid() != 0:
        raise RuntimeError("root in a disposable Debian guest required")
    with ExitStack() as cleanup:
        ROOT.mkdir(mode=0o755)  # Exclusive creation protects any existing state.
        cleanup.callback(shutil.rmtree, ROOT)
        home = ROOT / "home/alice"
        home.mkdir(parents=True)
        os.chown(home, UID, UID)
        for box in ("info", "other"):
            path = home / "mail" / DOMAIN / box
            for directory in (path.parent.parent, path.parent, path):
                directory.mkdir(mode=0o700, exist_ok=True)
                os.chown(directory, UID, UID)
        smtp_port = port()
        smtp_conf = configure_postfix(maps, smtp_port, home)
        if quarantine:
            rules = smtp_conf / "hold-rules"
            rules.write_text("/^X-Adios-Quarantine: fixture$/ HOLD quarantine release test\n")
            with (smtp_conf / "main.cf").open("a") as config:
                config.write(f"header_checks = regexp:{rules}\nqueue_run_delay = 1s\n")
        if milter:
            with (smtp_conf / "main.cf").open("a") as config:
                config.write(f"smtpd_milters = {milter}\nmilter_default_action = tempfail\n")
        command("postfix", "-c", smtp_conf, "start")
        cleanup.callback(command, "postfix", "-c", smtp_conf, "stop")
        wait_for(lambda: has_listener(smtp_port), "private SMTP listener")
        imap_port = port()
        dove_conf = configure_dovecot(maps, imap_port)
        dovecot = subprocess.Popen(["dovecot", "-F", "-c", dove_conf])
        cleanup.callback(stop, dovecot)
        try:
            wait_for(lambda: has_listener(imap_port), "private IMAP listener")
            msg = EmailMessage()
            msg["From"] = f"info@{DOMAIN}"
            msg["To"] = f"alias@{DOMAIN}"
            msg["Subject"] = "AdiosPanel loopback delivery"
            msg["Message-ID"] = f"<adios-loopback@{DOMAIN}>"
            msg.set_content("synthetic round-trip marker")
            if quarantine:
                msg["X-Adios-Quarantine"] = "fixture"
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=15) as smtp:
                refused = smtp.send_message(msg)
                if refused:
                    raise RuntimeError(f"recipient refused: {refused}")
                if quarantine:
                    msg.replace_header("To", f"other@{DOMAIN}")
                    msg.replace_header("Message-ID", f"<quarantine-control@{DOMAIN}>")
                    msg.set_content("synthetic control message")
                    smtp.send_message(msg)
            inbox = home / "mail" / DOMAIN / "info" / "new"
            if quarantine:
                def held():
                    entries = (json.loads(row) for row in command("postqueue", "-c", smtp_conf, "-j").splitlines())
                    return {rcpt["address"]: entry["queue_id"] for entry in entries if entry["queue_name"] == "hold"
                            for rcpt in entry["recipients"]}

                def both_held():
                    queue = held()
                    return queue if len(queue) == 2 else None

                pending = wait_for(both_held, "two held messages")
                target = pending.get(f"info@{DOMAIN}") or pending.get(f"alias@{DOMAIN}")
                control = f"other@{DOMAIN}"
                if not target or control not in pending or (inbox.exists() and any(inbox.iterdir())):
                    raise RuntimeError("expected held target and control before delivery")
                if release_probe:
                    # The agent uses Postfix's default config path. Expose only this
                    # fixture's config at that path in the probe's mount namespace.
                    subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-ec",
                                    'mount --bind "$1" /etc/postfix; exec "$2" --ignored --exact agent::confirms_postfix_release',
                                    "release-probe", str(smtp_conf), str(release_probe.resolve())],
                                   env=dict(os.environ, ADIOS_TEST_RELEASE_ID=target), check=True, timeout=60)
                else:
                    command("postsuper", "-c", smtp_conf, "-H", target)
            wait_for(lambda: inbox.is_dir() and any(inbox.iterdir()), "alias delivery into tenant Maildir")
            if quarantine and held() != {control: pending[control]}:
                raise RuntimeError("control message did not remain held under its original queue ID")
            for box, expected in (("other", b"0"), ("info", b"1")):
                with imaplib.IMAP4("127.0.0.1", imap_port, timeout=15) as client:
                    client.login(f"{box}@{DOMAIN}", "local-test")
                    status, counts = client.select("INBOX", readonly=True)
                    if status != "OK" or counts != [expected]:
                        raise RuntimeError(f"{box} INBOX expected {expected!r}, received {counts!r}")
                    if box == "info":
                        status, data = client.fetch("1", "(BODY.PEEK[])")
                        delivered = next((item[1] for item in data if isinstance(item, tuple)), b"")
                        if status != "OK" or b"synthetic round-trip marker" not in delivered:
                            raise RuntimeError("IMAP fetch did not return the submitted message")
            print("PASS: generated alias and mailbox maps, SMTP delivery, mailbox authentication, isolated IMAP inboxes")
            if roundcube:
                import roundcube_live
                roundcube_live.check(imap_port, smtp_port)
            if quarantine:
                print("PASS: released one held queue ID to its IMAP recipient while the control stayed quarantined")
            return delivered
        except Exception:
            log = ROOT / "dovecot.log"
            if log.exists():
                print(log.read_text()[-2500:], file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("maps", type=Path)
    parser.add_argument("--quarantine", action="store_true")
    parser.add_argument("--roundcube", action="store_true")
    parser.add_argument("--release-probe", type=Path, help="Linux adios-agent Rust test binary")
    args = parser.parse_args()
    check(json.loads(args.maps.read_text()), quarantine=args.quarantine or args.release_probe is not None,
          release_probe=args.release_probe, roundcube=args.roundcube)
