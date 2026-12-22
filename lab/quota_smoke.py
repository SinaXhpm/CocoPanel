"""Verify project quotas on fresh ext4 and XFS images inside a disposable guest,
with the commands the agents use. The live tests of the agents take their
volume from here: COCO_LAB_FS=xfs runs them on XFS instead of ext4.
"""

import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile


# What a write past the limits answers.
QUOTA_ERROR = {"ext4": errno.EDQUOT, "xfs": errno.ENOSPC}
FS = os.environ.get("COCO_LAB_FS", "ext4")
if FS not in QUOTA_ERROR:
    sys.exit("COCO_LAB_FS must be ext4 or xfs")


def command(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def format_volume(target, fs=FS):
    """Makes a file system with room for project quotas; mkfs.xfs wants 300 MiB."""
    if fs == "ext4":
        command("mkfs.ext4", "-q", "-F", "-O", "quota,project", "-E", "quotatype=prjquota", target)
    else:
        command("mkfs.xfs", "-q", "-f", target)


def probe(action, path):
    if action == "inode":
        path.touch(exist_ok=False)
    elif action == "fill":
        with path.open("wb", buffering=0) as output:
            while True:
                output.write(bytes(4096))
    else:
        with path.open("r+b") as output:
            if action == "space":
                os.posix_fallocate(output.fileno(), 0, 8 * 1024 * 1024)
            else:
                output.write(b"account-write\n")
                output.flush()
                os.fsync(output.fileno())


def as_user(uid, action, path, *, expected=0):
    # Match the exact kernel result for this filesystem and operation.
    result = subprocess.run(
        [sys.executable, __file__, action, str(path)],
        user=uid, group=uid, extra_groups=[],
    )
    if result.returncode != expected:
        raise RuntimeError(f"{path.name} {action}: expected {expected}, got {result.returncode}")


def report(mount, project):
    """The used files, and the limits in KiB and files, as the agent reads them."""
    table = subprocess.check_output(["repquota", "-P", "-O", "csv", mount], text=True)
    for line in table.splitlines():
        cols = line.split(",")
        if cols[0] == f"#{project}":
            return int(cols[7]), int(cols[5]), int(cols[9])
    raise RuntimeError(f"project {project} is missing from:\n{table}")


def check(fs):
    quota_error = QUOTA_ERROR[fs]
    with tempfile.TemporaryDirectory(prefix="coco-quota-") as work:
        root = Path(work)
        root.chmod(0o711)
        image, mount = root / "volume.img", root / "volume"
        mount.mkdir()
        with image.open("xb") as disk:
            disk.truncate(512 * 1024 * 1024)
        format_volume(image, fs)

        def attach():
            command("mount", "-t", fs, "-o", "loop,prjquota", image, mount)
            options = subprocess.check_output(["findmnt", "-no", "OPTIONS", mount], text=True)
            if "prjquota" not in options.strip().split(","):
                raise RuntimeError(f"{fs} is mounted without project quotas: {options}")

        home, mail, neighbor = (mount / name for name in ("home", "mail", "neighbor"))
        attach()
        try:
            for path, uid, project in ((home, 10001, 701), (mail, 10003, 701),
                                       (neighbor, 10002, 702)):
                path.mkdir(mode=0o700)
                os.chown(path, uid, uid)
                command("chattr", "-p", str(project), "+P", path)
            command("setquota", "-P", "701", "0", "4096", "0", "8", mount)

            as_user(10001, "inode", home / "site")
            as_user(10001, "write", home / "site")
            as_user(10001, "space", home / "site", expected=quota_error)
            # Two directory inodes plus six files across two distinct UIDs.
            for number in range(5):
                as_user(10003, "inode", mail / str(number))
            as_user(10001, "inode", home / "extra", expected=quota_error)
            if report(mount, 701) != (8, 4096, 8):
                raise RuntimeError(f"{fs}: repquota says {report(mount, 701)}")
            as_user(10002, "inode", neighbor / "site")
            as_user(10002, "space", neighbor / "site")
            as_user(10002, "write", neighbor / "site")
        finally:
            command("umount", mount)

        attach()
        try:
            as_user(10003, "inode", mail / "extra", expected=quota_error)
            as_user(10001, "space", home / "site", expected=quota_error)
            (mail / "0").unlink()
            as_user(10001, "inode", home / "replacement")
            as_user(10003, "inode", mail / "extra", expected=quota_error)
            as_user(10002, "inode", neighbor / "second")
            as_user(10002, "write", neighbor / "second")
        finally:
            command("umount", mount)
        print(f"{fs}: block and inode limits ({errno.errorcode[quota_error]}), shared project, neighbor write and remount passed",
              flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        for filesystem in ("ext4", "xfs"):
            check(filesystem)
    else:
        try:
            probe(sys.argv[1], Path(sys.argv[2]))
        except OSError as error:
            if error.errno not in (errno.EDQUOT, errno.ENOSPC):
                raise
            sys.exit(error.errno)
