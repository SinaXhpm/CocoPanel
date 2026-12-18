"""Verify the shipped nightly timers and reboot gates on a disposable Debian 13 guest."""

import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


ASSETS = Path(__file__).resolve().parents[1] / "deploy/upgrades"


def systemctl(*args, check=True):
    return subprocess.run(["systemctl", *args], check=check, capture_output=True, text=True)


class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/api/v1/health" and self.server.healthy else 503)
        self.end_headers()

    def log_message(self, *args):
        pass


def verify(directory, server):
    runtime = Path("/run/systemd/system")
    prefix = directory.name
    gate = prefix + "-gate.service"
    apt = prefix + "-apt.service"
    eligible = directory / "eligible"
    start = directory / "start"
    success = directory / "success"
    required = directory / "required"
    defer = directory / "defer"
    created = []

    def install(name, contents):
        path = runtime / name
        with path.open("x") as f:
            created.append(path)
            f.write(contents)

    def expect(case, allowed=False, health_failure=False):
        eligible.unlink(missing_ok=True)
        result = systemctl("start", gate, check=False)
        if eligible.exists() != allowed or (result.returncode != 0) != health_failure:
            raise RuntimeError(f"{case}: unexpected gate result ({result.returncode}) {result.stderr}")
        print(f"PASS {case}", flush=True)

    source = (ASSETS / "adios-maintenance-reboot.service").read_text()
    # Copy only the production gates and health probe. The sole test action records eligibility.
    lines = ["[Unit]", "StartLimitIntervalSec=0"]
    lines.extend(line for line in source.splitlines() if line.startswith("Condition"))
    lines.extend(["[Service]", "Type=oneshot"])
    lines.extend(line for line in source.splitlines() if line.startswith(("ExecCondition=", "ExecStartPre=")))
    gate_text = "\n".join(lines)
    for old, new in {
        "/run/reboot-required": required,
        "/run/adios-defer-reboot": defer,
        "/run/adios-apt-upgrade-start": start,
        "/var/lib/apt/periodic/upgrade-stamp": success,
        "apt-daily-upgrade.service": apt,
        "https://127.0.0.1:2087": f"http://127.0.0.1:{server.server_port}",
    }.items():
        if old not in gate_text:
            raise RuntimeError(f"Update fixture for changed production gate {old}")
        gate_text = gate_text.replace(old, str(new))

    try:
        install(gate, gate_text + f"\nExecStart=/usr/bin/touch {eligible}\n")
        install(apt, "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n")
        timers = {}
        for name, when in [("apt-daily", "02:30:00"), ("apt-daily-upgrade", "03:00:00"),
                           ("adios-maintenance-reboot", "04:00:00")]:
            timer = name + ".timer"
            if name.startswith("apt-"):
                base = (Path("/usr/lib/systemd/system") / timer).read_text()
                content = base + "\n" + (ASSETS / (timer + ".conf")).read_text()
            else:
                content = (ASSETS / timer).read_text()
            fixture = prefix + "-" + timer
            install(fixture, content + f"\n[Timer]\nUnit={apt}\n")
            timers[fixture] = when
        systemctl("daemon-reload")
        for fixture, when in timers.items():
            calendar = systemctl("show", "-p", "TimersCalendar", "--value", fixture).stdout
            if calendar.count("OnCalendar=") != 1 or when not in calendar:
                raise RuntimeError(f"Unexpected schedule for {fixture}: {calendar}")
            if systemctl("show", "-p", "Persistent", "--value", fixture).stdout.strip() != "no":
                raise RuntimeError(f"Unexpected catch-up run for {fixture}")
        print("PASS nightly schedules", flush=True)

        server.healthy = True
        expect("no reboot requested")
        required.touch()
        expect("upgrade never started")
        start.touch()
        expect("upgrade did not finish")
        yesterday = time.time() - 86400
        os.utime(start, (yesterday, yesterday))
        success.touch()
        expect("previous day's upgrade")
        # Set the success stamp ahead of the start, even on a coarse filesystem.
        start.touch()
        later = time.time() + 2
        os.utime(success, (later, later))
        defer.touch()
        expect("operator deferral")
        defer.unlink()
        systemctl("start", apt)
        expect("upgrade active")
        systemctl("stop", apt)
        server.healthy = False
        expect("management unavailable", health_failure=True)
        server.healthy = True
        expect("eligible after healthy upgrade", allowed=True)
    finally:
        systemctl("stop", apt, check=False)
        systemctl("reset-failed", gate, check=False)
        for path in created:
            path.unlink(missing_ok=True)
        systemctl("daemon-reload")


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("Run as root in the disposable Debian guest.")
    with tempfile.TemporaryDirectory(prefix="adios-upgrade-test-", dir="/run") as temp:
        with HTTPServer(("127.0.0.1", 0), Health) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                verify(Path(temp), server)
            finally:
                server.shutdown()
                thread.join()
