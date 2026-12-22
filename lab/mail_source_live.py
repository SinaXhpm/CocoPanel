"""Verify that mail of an account with its own IP address leaves from it.

Run as root in a disposable Debian 13 guest with postfix and iproute2:

    cargo run --locked -q -p coco-agent-core --example mail-fixture > maps.json
    python3 lab/mail_source_live.py maps.json

It gives a Postfix of its own the service and the table the agent writes, with
the agent's commands, and sends to a mail server of its own on 198.51.100.9.
The two addresses it needs (RFC 5737) are on the loopback interface meanwhile.
"""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import smtplib
import socketserver
import sys
import threading

from mail_live import command, has_listener, port, wait_for

ROOT = Path("/run/coco-mail-source-lab")
OWN, SINK = "198.51.100.7", "198.51.100.9"
PARAMETER = "sender_dependent_default_transport_maps"
received = {}  # subject: (client address, HELO name)


class Sink(socketserver.StreamRequestHandler):
    """Takes every message and notes who brought it."""

    def say(self, line):
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self):
        helo, subject, in_message = "", "", False
        self.say("220 sink.example.test ESMTP")
        for raw in self.rfile:
            line = raw.decode(errors="replace").rstrip("\r\n")
            verb, _, rest = line.partition(" ")
            if in_message:
                if line.lower().startswith("subject: "):
                    subject = line[9:]
                elif line == ".":
                    in_message = False
                    received[subject] = (self.client_address[0], helo)
                    self.say("250 taken")
            elif verb.upper() in ("EHLO", "HELO"):
                helo = rest
                self.say("250 sink.example.test")
            elif verb.upper() == "DATA":
                in_message = True
                self.say("354 go on")
            elif verb.upper() == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


def configure(sink_port, smtp_port):
    conf = ROOT / "postfix"
    conf.mkdir(mode=0o755)
    (ROOT / "queue").mkdir()
    (ROOT / "data").mkdir()
    shutil.chown(ROOT / "data", user="postfix", group="postfix")
    (conf / "main.cf").write_text(f"""
compatibility_level = 3.6
myhostname = server.example.test
mydestination =
inet_interfaces = 127.0.0.1
inet_protocols = ipv4
queue_directory = {ROOT}/queue
data_directory = {ROOT}/data
syslog_name = coco-mail-source-lab
mynetworks = 127.0.0.1/32
smtpd_relay_restrictions = permit_mynetworks, reject
relayhost = [{SINK}]:{sink_port}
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
smtp unix - - n - - smtp
anvil unix - - n - 1 anvil
scache unix - - n - 1 scache
proxymap unix - - n - - proxymap
showq unix n - n - - showq
""")
    return conf


def check(maps):
    if os.geteuid() != 0:
        raise SystemExit("root in a disposable Debian guest required")
    with ExitStack() as cleanup:
        ROOT.mkdir(mode=0o755)  # Exclusive creation protects any existing state.
        cleanup.callback(shutil.rmtree, ROOT)
        for ip in (OWN, SINK):
            command("ip", "address", "add", f"{ip}/32", "dev", "lo")
            cleanup.callback(command, "ip", "address", "del", f"{ip}/32", "dev", "lo")
        sink = socketserver.ThreadingTCPServer((SINK, 0), Sink)
        sink.daemon_threads = True
        cleanup.callback(sink.server_close)
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        cleanup.callback(sink.shutdown)
        smtp_port = port()
        conf = configure(sink.server_address[1], smtp_port)
        command("postfix", "-c", conf, "start")
        cleanup.callback(command, "postfix", "-c", conf, "stop")
        wait_for(lambda: has_listener(smtp_port), "private SMTP listener")

        def send(subject, sender):
            """The address and the name a message arrives with."""
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=15) as smtp:
                smtp.sendmail(sender, ["someone@elsewhere.example.test"], f"Subject: {subject}\r\n\r\nsynthetic\r\n")
            return wait_for(lambda: received.get(subject), f"the message {subject!r}")

        before = send("before", "info@mailbox.example.test")
        if before[0] == OWN or before[1] != "server.example.test":
            raise SystemExit(f"FAILED: without the settings mail already arrives as {before}")

        # In the agent's order: the service, the table, the parameter.
        for service in maps["services"]:
            command("postconf", "-c", conf, "-M", service)
        command("postfix", "-c", conf, "reload")
        table = conf / "transports"
        table.write_text(maps["transports"])
        command("postmap", "-c", conf, f"hash:{table}")
        command("postconf", "-c", conf, "-e", f"{PARAMETER} = hash:{table}")
        command("postfix", "-c", conf, "reload")
        own = send("own", "info@mailbox.example.test")
        if own != (OWN, "mail.mailbox.example.test"):
            raise SystemExit(f"FAILED: the account's mail arrives as {own}")
        for subject, sender in (("neighbour", "info@neighbour.example.test"),
                                ("subdomain", "info@sub.mailbox.example.test"), ("bounce", "")):
            other = send(subject, sender)
            if other != before:
                raise SystemExit(f"FAILED: {subject}: mail that is not the account's arrives as {other}")

        # And back: the table lets go of the service before it is removed.
        table.write_text("")
        command("postmap", "-c", conf, f"hash:{table}")
        for service in maps["services"]:
            command("postconf", "-c", conf, "-MX", service.partition("=")[0])
        command("postfix", "-c", conf, "reload")
        after = send("after", "info@mailbox.example.test")
        if after != before:
            raise SystemExit(f"FAILED: afterwards mail arrives as {after}")
        print("PASS: an account's mail leaves from its own address under its own name, all other mail from the server's")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    check(json.loads(Path(sys.argv[1]).read_text()))
