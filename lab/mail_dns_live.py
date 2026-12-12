"""Resolve the Rust mail fixture using private PowerDNS and Unbound processes."""
import json
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path


DOMAIN = "mailbox.example.test."
RECORDS = [
    ("", "NS", "ns." + DOMAIN),
    ("ns.", "A", "192.0.2.53"),
    ("", "MX", "0 mail." + DOMAIN),
    ("mail.", "A", "192.0.2.25"),
    ("", "TXT", '"v=spf1 mx ip4:192.0.2.25 -all"'),
    ("lab._domainkey.", "TXT", '"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="'),
    ("_dmarc.", "TXT", '"v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@mailbox.example.test"'),
    ("_smtp._tls.", "TXT", '"v=TLSRPTv1; rua=mailto:tlsrpt@mailbox.example.test"'),
]


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def query(port, name, kind):
    result = subprocess.run(
        ["dig", "+short", "+tries=1", "+time=1", "@127.0.0.1", "-p", str(port), name, kind],
        capture_output=True, text=True, timeout=5,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


@contextmanager
def serve(zone):
    # Debian's Unbound AppArmor profile permits private state below this directory.
    with tempfile.TemporaryDirectory(dir="/var/lib/unbound", prefix="adios-mail-dns-") as directory, ExitStack() as stack:
        root = Path(directory)
        with socket.socket() as first, socket.socket() as second:
            for sock in (first, second):
                sock.bind(("127.0.0.1", 0))
            auth, resolver = first.getsockname()[1], second.getsockname()[1]
        (root / "zone").write_text(zone)
        (root / "named.conf").write_text(
            f'zone "{DOMAIN[:-1]}" {{ type master; file "{root}/zone"; }};\n'
        )
        (root / "pdns.conf").write_text(
            f"launch=bind\nbind-config={root}/named.conf\nsocket-dir={root}\n"
            f"local-address=127.0.0.1\nlocal-port={auth}\ndaemon=no\nguardian=no\ndisable-syslog=yes\n"
        )
        (root / "unbound.conf").write_text(
            f'server:\n interface: 127.0.0.1\n port: {resolver}\n directory: "{root}"\n'
            ' username: ""\n chroot: ""\n pidfile: ""\n use-syslog: no\n'
            ' do-ip6: no\n do-not-query-localhost: no\n module-config: "iterator"\n'
            ' local-zone: "test." nodefault\nforward-zone:\n name: "."\n'
            f' forward-addr: 127.0.0.1@{auth}\n forward-first: no\n'
        )
        for port, command in [
            (auth, ["/usr/sbin/pdns_server", f"--config-dir={root}"]),
            (resolver, ["/usr/sbin/unbound", "-d", "-p", "-c", str(root / "unbound.conf")]),
        ]:
            process = subprocess.Popen(command)
            stack.callback(stop, process)
            deadline = time.monotonic() + 30
            while not query(port, DOMAIN, "SOA"):
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{command[0]} failed to serve SOA")
                time.sleep(0.2)
        yield auth, resolver


def run(data):
    with serve(data["mail_zone"]) as ports:
        for port in ports:
            for prefix, kind, expected in RECORDS:
                actual = query(port, prefix + DOMAIN, kind)
                if actual != expected:
                    raise ValueError(f"DNS port {port} {prefix}{DOMAIN} {kind}: {actual!r}, expected {expected!r}")
    print(f"Verified {len(RECORDS)} mail DNS answers through PowerDNS and Unbound")


if __name__ == "__main__":
    run(json.loads(Path(sys.argv[1]).read_text()))
