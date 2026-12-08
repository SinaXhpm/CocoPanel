"""Verify project quotas on fresh ext4 and XFS images inside a disposable guest."""

import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def command(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def probe(action, path):
    if action == "inode":
        path.touch(exist_ok=False)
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


def assign(fs, mount, directory, project):
    if fs == "ext4":
        command("chattr", "-p", str(project), "+P", directory)
    else:
        command("xfs_quota", "-x", "-c", f"project -s -p {directory} {project}", mount)


def check(fs):
    quota_error = errno.EDQUOT if fs == "ext4" else errno.ENOSPC
    with tempfile.TemporaryDirectory(prefix="adios-quota-") as work:
        root = Path(work)
        root.chmod(0o711)
        image, mount = root / "volume.img", root / "volume"
        mount.mkdir()
        with image.open("xb") as disk:
            disk.truncate(512 * 1024 * 1024)
        if fs == "ext4":
            command("mkfs.ext4", "-q", "-O", "quota,project", "-E", "quotatype=prjquota", image)
        else:
            command("mkfs.xfs", "-q", image)

        def attach():
            command("mount", "-t", fs, "-o", "loop,prjquota", image, mount)

        home, mail, neighbor = (mount / name for name in ("home", "mail", "neighbor"))
        attach()
        try:
            for path, uid, project in ((home, 10001, 701), (mail, 10003, 701),
                                       (neighbor, 10002, 702)):
                path.mkdir(mode=0o700)
                os.chown(path, uid, uid)
                assign(fs, mount, path, project)
            if fs == "ext4":
                command("setquota", "-P", "701", "0", "4096", "0", "8", mount)
            else:
                command("xfs_quota", "-x", "-c", "limit -p bhard=4m ihard=8 701", mount)

            as_user(10001, "inode", home / "site")
            as_user(10001, "write", home / "site")
            as_user(10001, "space", home / "site", expected=quota_error)
            # Two directory inodes plus six files across two distinct UIDs.
            for number in range(5):
                as_user(10003, "inode", mail / str(number))
            as_user(10001, "inode", home / "extra", expected=quota_error)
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
