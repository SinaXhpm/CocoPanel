"""Boot the web lab in a throwaway QEMU overlay of a Debian 13 cloud image."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def note(reason, serial):
    """The reason and the last lines of the guest, for the page of a GitHub run.

    The log of a run is only for people who are signed in, its notes are not.
    """
    lines = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|[^\n -~]", "", serial).splitlines()
    ends = [number for number, line in enumerate(lines) if line.startswith("COCO_LAB_EXIT=")]
    if ends:
        lines = lines[:ends[-1] + 1]  # what follows is the shutdown
    text = "\n".join([reason, *lines[-60:]])
    return "::error title=Guest checks::" + text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Debian 13 genericcloud amd64 qcow2")
    parser.add_argument("sha512", help="expected image digest from Debian")
    parser.add_argument("--quota-agent", type=Path, help="Linux amd64 quota agent to test in the guest")
    parser.add_argument("--agent", type=Path, help="Linux amd64 unified provisioning agent to test in the guest")
    parser.add_argument("--panel-client", type=Path, help="Linux amd64 coco-billing client for quota tests")
    parser.add_argument("--web-access", type=Path, help="Linux amd64 website suspension CLI")
    parser.add_argument("--fpm-plan", type=Path, help="Linux amd64 PHP-FPM budget planner")
    parser.add_argument("--management-panel", type=Path, help="run only the shipped management service tests in a fresh guest")
    parser.add_argument("--account-id", type=Path, help="Linux amd64 identity registry for management deployment")
    parser.add_argument("--mail-maps", type=Path, help="run mail and Roundcube tests with JSON from the mail-fixture Cargo example")
    args = parser.parse_args()
    if args.management_panel and (not args.account_id or not args.panel_client or args.agent or args.quota_agent or args.web_access or args.fpm_plan):
        parser.error("--management-panel needs only --account-id and --panel-client")
    if args.account_id and not args.management_panel:
        parser.error("--account-id requires --management-panel")
    if args.panel_client and not (args.quota_agent or args.management_panel):
        parser.error("--panel-client requires --quota-agent")
    with args.image.open("rb") as image:
        if hashlib.file_digest(image, "sha512").hexdigest() != args.sha512.lower():
            parser.error("Debian image digest mismatch")
    lab = Path(__file__).resolve().parent
    files = []
    for name in ("web_plan.py", "test_web_plan.py", "web_smoke.py", "quota_smoke.py", "quota_agent_live.py",
                 "agent_live.py", "agent_systemd_live.py", "package_change_live.py", "billing_live.py",
                 "management_systemd_live.py", "mail_live.py", "mail_dns_live.py", "mail_dkim_live.py",
                 "roundcube_live.py", "run-guest.sh"):
        files.append({
            "path": "/opt/web-lab/" + name,
            "encoding": "b64",
            "content": base64.b64encode((lab / name).read_bytes()).decode(),
        })
    if args.mail_maps:
        files.append({"path": "/opt/web-lab/mail-maps.json", "encoding": "b64",
                      "content": base64.b64encode(args.mail_maps.read_bytes()).decode()})
    binaries = {name: path for name, path in (("coco-quota-agent", args.quota_agent),
                ("coco-agent", args.agent),
                ("coco-billing", args.panel_client), ("coco-web-access", args.web_access),
                ("coco-fpm-plan", args.fpm_plan), ("coco-panel", args.management_panel),
                ("coco-account-id", args.account_id)) if path}
    config = {
        "write_files": files,
        "runcmd": [["bash", "/opt/web-lab/run-guest.sh", *binaries]],
        "power_state": {"mode": "poweroff", "delay": "now", "timeout": 60},
    }
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "user-data").write_text("#cloud-config\n" + json.dumps(config))
        (work / "meta-data").write_text("instance-id: coco-web-lab\nlocal-hostname: coco-lab\n")
        subprocess.run(["cloud-localds", "seed.iso", "user-data", "meta-data"], cwd=work, check=True)
        # A local symlink keeps user-provided filenames out of QEMU's option grammar.
        (work / "base.qcow2").symlink_to(args.image.resolve())
        drives = []
        if binaries:
            payload = work / "payload"
            payload.mkdir()
            for name, path in binaries.items():
                shutil.copyfile(path, payload / name)
            if args.management_panel:
                for component in ("systemd", "nginx"):
                    shutil.copytree(lab.parent / "deploy" / component, payload / "deploy" / component)
            subprocess.run(["genisoimage", "-quiet", "-R", "-V", "COCO_AGENT", "-o",
                            "agent.iso", str(payload)], cwd=work, check=True)
            drives = ["-drive", "file=agent.iso,format=raw,media=cdrom,readonly=on"]
        try:
            # Emulated where there is no KVM. That is many times slower, and the
            # agent can run into its own time limits.
            qemu = subprocess.run([
                "qemu-system-x86_64", "-machine", "pc", "-accel", "kvm", "-accel", "tcg", "-cpu", "max",
                "-smp", "2", "-m", "1024", "-display", "none", "-monitor", "none",
                "-serial", "file:serial.log", "-no-reboot", "-nic", "user,model=virtio-net-pci",
                "-drive", "file=base.qcow2,format=qcow2,if=virtio,snapshot=on",
                "-drive", "file=seed.iso,format=raw,media=cdrom,readonly=on",
            ] + drives, cwd=work, timeout=1800, stderr=subprocess.PIPE)
            said, failure = qemu.stderr, f"QEMU ended with {qemu.returncode}." if qemu.returncode else ""
        except subprocess.TimeoutExpired as late:
            said, failure = late.stderr, "The guest was not done after 30 minutes."
        finally:
            log = work / "serial.log"
            if log.exists():
                with log.open("rb") as source, open("web-lab-serial.log", "wb") as target:
                    shutil.copyfileobj(source, target)
        said = (said or b"").decode(errors="replace").strip()
        print(said, flush=True)
        serial = log.read_text(errors="replace") if log.exists() else ""
        if not failure and "COCO_LAB_EXIT=0" not in serial.splitlines():
            failure = "Guest checks failed."
        if failure:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print(note(f"{failure} {said[-2000:]}", serial), flush=True)
            raise SystemExit(f"{failure} See web-lab-serial.log")


if __name__ == "__main__":
    main()
