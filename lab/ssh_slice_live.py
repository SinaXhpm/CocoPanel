"""Live test of accounts' SSH and SFTP logins in the accounts' own slices:
sshd, PAM (deploy/pam/coco-account), coco-agent -pam-session and systemd.

Run as root in a disposable Debian 13 system with systemd, openssh-server and
openssh-client, where CocoPanel is not installed:

    python3 lab/ssh_slice_live.py COCO_AGENT

It installs the agent and the PAM service where a server has them, makes the
users lab_sshs (an account with a slice) and lab_sshp (not an account), runs
an sshd of its own on 127.0.0.1:22023, and removes everything again.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parent.parent
WORK = Path("/run/coco-lab-ssh")
ACCOUNT, PLAIN = "lab_sshs", "lab_sshp"
SLICE = f"coco-acct-{ACCOUNT}.slice"
SLICE_UNIT = Path("/etc/systemd/system") / SLICE
CGROUP = Path("/sys/fs/cgroup/coco.slice/coco-acct.slice") / SLICE
AGENT = Path("/usr/local/sbin/coco-agent")
POLICY = Path("/etc/coco/agent.json")
PAM = Path("/etc/pam.d/coco-account")
TASKS_MAX = 40


def sh(*cmd, check=True, text=None):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, input=text, timeout=120)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))}: exit {r.returncode}\n{r.stdout}{r.stderr}")
    return r


def ok(what, condition, detail=""):
    if not condition:
        log = sh("journalctl", "-n", "30", "--no-pager", "-o", "short", check=False).stdout
        raise SystemExit(f"FAILED: {what}\n{detail}\n{log}")
    print("ok  ", what, flush=True)


def wait(condition, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.1)
    return False


OPTIONS = ["-i", WORK / "key", "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={WORK}/known",
           "-o", "BatchMode=yes", "-o", "LogLevel=ERROR"]


def ssh_command(user, command):
    return [str(c) for c in ("ssh", "-p", "22023", *OPTIONS, f"{user}@127.0.0.1", command)]


def scopes():
    return sorted(p.name for p in CGROUP.glob("coco-ssh-*.scope")) if CGROUP.is_dir() else []


def owners(scope):
    """The users whose processes are in a login's scope."""
    pids = (CGROUP / scope / "cgroup.procs").read_text().split()
    return sorted({os.stat(f"/proc/{pid}").st_uid for pid in pids})


def write_slice():
    SLICE_UNIT.write_text(f"[Unit]\nDescription=Lab account\n[Slice]\nTasksAccounting=yes\nTasksMax={TASKS_MAX}\nMemoryMax=256M\n")
    sh("systemctl", "daemon-reload")


def setup(agent):
    for path in (AGENT, POLICY, PAM):
        if path.exists():
            raise SystemExit(f"{path} exists: run this in a disposable system without CocoPanel.")
    WORK.mkdir(mode=0o755)
    sh("install", "-m", "0755", agent, AGENT)
    POLICY.parent.mkdir(exist_ok=True)
    POLICY.write_text((REPO / "deploy/agent.json.example").read_text())
    POLICY.chmod(0o600)
    json.loads(POLICY.read_text())
    sh("install", "-m", "0644", REPO / "deploy/pam/coco-account", PAM)
    write_slice()
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", WORK / "hostkey")
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", WORK / "key")
    for user in (ACCOUNT, PLAIN):
        sh("useradd", "--create-home", "--shell", "/bin/bash", user)
        home = Path("/home") / user
        sh("install", "-d", "-m", "0700", "-o", user, "-g", user, home / ".ssh")
        sh("install", "-m", "0600", "-o", user, "-g", user, WORK / "key.pub", home / ".ssh/authorized_keys")
    (WORK / "sshd.conf").write_text(
        f"Port 22023\nListenAddress 127.0.0.1\nHostKey {WORK}/hostkey\nPidFile {WORK}/sshd.pid\n"
        "UsePAM yes\nPasswordAuthentication no\nSubsystem sftp /usr/lib/openssh/sftp-server\n"
        f"Match User {ACCOUNT}\n    PAMServiceName coco-account\n")
    Path("/run/sshd").mkdir(exist_ok=True)
    sh("/usr/sbin/sshd", "-t", "-f", WORK / "sshd.conf")
    sh("/usr/sbin/sshd", "-f", WORK / "sshd.conf")


def cleanup():
    sh("pkill", "-F", WORK / "sshd.pid", check=False)
    sh("systemctl", "stop", SLICE, check=False)
    for user in (ACCOUNT, PLAIN):
        sh("pkill", "-KILL", "-u", user, check=False)
        sh("userdel", "--remove", user, check=False)
    for path in (SLICE_UNIT, PAM, POLICY, AGENT):
        path.unlink(missing_ok=True)
    shutil.rmtree(WORK, ignore_errors=True)
    sh("systemctl", "daemon-reload", check=False)


def main():
    if len(sys.argv) != 2 or os.geteuid() != 0:
        raise SystemExit(__doc__)
    try:
        setup(Path(sys.argv[1]).resolve())

        r = sh(*ssh_command(ACCOUNT, "cat /proc/self/cgroup"), check=False)
        ok("a command runs in a scope in the account's slice",
           r.returncode == 0 and f"/coco.slice/coco-acct.slice/{SLICE}/coco-ssh-{ACCOUNT}-" in r.stdout, r)
        ok("the scope goes with the login", wait(lambda: not scopes()), scopes())
        r = sh("sftp", "-q", "-b", "-", "-P", "22023", *OPTIONS, f"{ACCOUNT}@127.0.0.1", check=False, text="ls -a\n")
        ok("SFTP works", r.returncode == 0 and ".ssh" in r.stdout, r)

        # Two logins at once.
        logins = [subprocess.Popen(ssh_command(ACCOUNT, "exec sleep 300")) for _ in range(2)]
        uid = os.stat(f"/home/{ACCOUNT}").st_uid
        ok("each login has a scope of its own, with sshd's process for it",
           wait(lambda: len(scopes()) == 2 and all(owners(s) == [0, uid] for s in scopes())), scopes())
        sessions = sh("loginctl", "list-sessions", "--no-legend", check=False).stdout
        ok("logind has no session for the account", ACCOUNT not in sessions, sessions)

        # The account's limit covers both logins and whatever else it runs.
        r = sh(*ssh_command(ACCOUNT, "for i in $(seq 80); do sleep 20 & done; exit 0"), check=False)
        current = int((CGROUP / "pids.current").read_text())
        events = (CGROUP / "pids.events").read_text()
        ok("the slice's process limit holds for logins", current <= TASKS_MAX and "max 0" not in events.splitlines(),
           f"{current} processes, {events}, {r}")
        for login in logins:
            login.kill()
            login.wait()
        sh("pkill", "-KILL", "-u", ACCOUNT, check=False)
        ok("the scopes are gone", wait(lambda: not scopes()), scopes())

        # Suspending an account stops its slice, inside a request's time.
        login = subprocess.Popen(ssh_command(ACCOUNT, "trap '' TERM HUP; while :; do sleep 1; done"))
        ok("a login that ignores signals runs", wait(lambda: len(scopes()) == 1), scopes())
        time.sleep(1)
        start = time.monotonic()
        sh("systemctl", "stop", SLICE)
        took = time.monotonic() - start
        ok("stopping the slice ends it", took < 15 and wait(lambda: login.poll() is not None), f"{took:.1f} s")

        # Without a slice there are no limits, so nothing may run.
        SLICE_UNIT.unlink()
        sh("systemctl", "daemon-reload")
        r = sh(*ssh_command(ACCOUNT, "echo ran"), check=False)
        ok("a login that cannot be placed runs nothing", r.returncode != 0 and "ran" not in r.stdout, r)
        log = sh("journalctl", "-t", "coco-agent", "-n", "5", "--no-pager", "-o", "cat").stdout
        ok("the journal says why", f"{ACCOUNT}: {SLICE} does not exist" in log, log)
        write_slice()
        ok("with the slice back, logins work", sh(*ssh_command(ACCOUNT, "true"), check=False).returncode == 0)

        r = sh(*ssh_command(PLAIN, "cat /proc/self/cgroup"), check=False)
        ok("other users' logins stay as they were", r.returncode == 0 and "coco-acct" not in r.stdout, r)
        print("all passed")
    finally:
        cleanup()


if __name__ == "__main__":
    main()
