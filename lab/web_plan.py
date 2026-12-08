"""Phase 0 previews for a single document root and a single PHP-FPM pool."""

import argparse
from dataclasses import dataclass
import errno
import json
import os
import re
import stat
import sys


def directives(source):
    for number, line in enumerate(source.split(b"\n"), 1):
        line = line.removesuffix(b"\r").strip(b" \t")
        if line.endswith(b"\\"):
            raise ValueError(f"line {number}: continued lines need review")
        if not line or line.startswith(b"#"):
            continue
        yield number, b" ".join(re.split(rb"[ \t]+", line))


def wordpress_block(first, directives):
    """Consume only the known single-site WordPress rules for RewriteBase /."""
    number, line = first
    expected = [
        b"RewriteEngine On",
        b"RewriteBase /",
        rb"RewriteRule ^index\.php$ - [L]",
        b"RewriteCond %{REQUEST_FILENAME} !-f",
        b"RewriteCond %{REQUEST_FILENAME} !-d",
        b"RewriteRule . /index.php [L]",
    ]
    if line == b"<IfModule mod_rewrite.c>":
        expected.append(b"</IfModule>")
    else:
        expected.pop(0)  # The caller already consumed RewriteEngine On.
    for rule in expected:
        number, line = next(directives, (number + 1, None))
        if rule == b"RewriteBase /" and line == b"RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]":
            number, line = next(directives, (number + 1, None))
        if line != rule:
            raise ValueError(f"line {number}: unsupported or incomplete WordPress rewrite block; hold migration")


@dataclass(frozen=True)
class HtaccessPlan:
    server: str
    php_try_files: str


def htaccess_plan(source):
    """Translate a bounded root .htaccess file for the managed nginx vhost."""
    if len(source) > 65536:
        raise ValueError(".htaccess exceeds the 64 KiB preview limit")
    indexes = []
    listings_off = False
    wordpress = False
    entries = directives(source)
    for number, line in entries:
        words = line.split(b" ")
        name, args = words[0].lower(), words[1:]
        if name == b"options" and args == [b"-Indexes"]:
            listings_off = True
        elif name == b"directoryindex" and args and all(
            re.fullmatch(rb"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", arg)
            and arg.lower() != b"disabled" for arg in args
        ):
            indexes.extend(arg.decode("ascii") for arg in args)
        elif not wordpress and line in (b"<IfModule mod_rewrite.c>", b"RewriteEngine On"):
            wordpress_block((number, line), entries)
            wordpress = True
        else:
            raise ValueError(f"line {number}: unsupported .htaccess rule; hold migration")
    lines = ["autoindex off;"] if listings_off else []
    if wordpress and not indexes:
        indexes = ["index.php", "index.html"]
    if indexes:
        lines.append("index " + " ".join(indexes) + ";")
    php_try_files = "try_files $uri =404;"
    if wordpress:
        lines.extend(["# The PHP location must use the try_files directive from htaccess --context php.",
                      "fastcgi_pass_request_headers on;",
                      "location / { try_files $uri $uri/ @adios_wordpress; }",
                      "location @adios_wordpress {",
                      "    if (!-f $document_root/index.php) { return 404; }",
                      "    rewrite ^ /index.php last;",
                      "}"])
        php_try_files = "try_files $uri @adios_wordpress;"
    return HtaccessPlan("\n".join(lines), php_try_files)


def convert(source):
    """Preview the server-context directives."""
    return htaccess_plan(source).server


INVENTORY_ENTRIES = 20000
INVENTORY_RECORDS = 1000
INVENTORY_DEPTH = 32


def inventory_root(path):
    """Open each component without following links, including parents of the root."""
    path = os.fspath(path)
    if not os.path.isabs(path) or ".." in path.split("/") or len(os.fsencode(path)) > 4096:
        raise ValueError("specify an absolute document root without parent traversal")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for component in path.split("/"):
            if component not in ("", "."):
                child = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = child
        return os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
    finally:
        os.close(fd)


def mount_id(fd):
    # Bind mounts can share st_dev with the document root.
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        for line in info:
            if line.startswith(b"mnt_id:"):
                return int(line.split()[1])
    raise OSError(errno.ENOTSUP, "cannot inspect mount identity")


def inventory(root):
    """Inventory one Linux document tree. A clean report describes this scan only."""
    report = {"scan_complete": True, "requires_review": False, "entries_scanned": 0,
              "files": [], "findings": []}
    visited = set()

    class ScanLimit(Exception):
        pass

    def finding(path, reason, incomplete=True):
        report["requires_review"] = True
        if incomplete:
            report["scan_complete"] = False
        report["findings"].append({"path": path, "reason": reason})

    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)

    def scan(directory, parent, depth, root_mount):
        before = os.fstat(directory)
        visited.add((before.st_dev, before.st_ino))
        with os.scandir(directory) as entries:
            for entry in entries:
                path = f"{parent}/{entry.name}" if parent else entry.name
                if report["entries_scanned"] >= INVENTORY_ENTRIES:
                    raise ScanLimit(path, "entry limit reached")
                if len(report["files"]) + len(report["findings"]) >= INVENTORY_RECORDS:
                    raise ScanLimit(path, "report limit reached")
                report["entries_scanned"] += 1
                if len(os.fsencode(path)) > 4096:
                    finding(parent or ".", "relative path limit reached")
                    continue
                is_control = entry.name == ".htaccess"
                if is_control:
                    report["files"].append(path)
                try:
                    # Pin the entry before inspecting it. O_PATH never opens a
                    # device for I/O and O_NOFOLLOW pins a symlink itself.
                    fd = os.open(entry.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        info = os.fstat(fd)
                        if stat.S_ISLNK(info.st_mode):
                            finding(path, "symlink requires review")
                        elif mount_id(fd) != root_mount:
                            finding(path, "filesystem boundary requires review")
                        elif is_control and not stat.S_ISREG(info.st_mode):
                            finding(path, ".htaccess is not a regular file")
                        elif stat.S_ISDIR(info.st_mode):
                            if depth >= INVENTORY_DEPTH:
                                finding(path, "directory depth limit reached")
                            elif (info.st_dev, info.st_ino) in visited:
                                finding(path, "repeated directory requires review")
                            else:
                                child = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
                                try:
                                    scan(child, path, depth + 1, root_mount)
                                finally:
                                    os.close(child)
                        elif stat.S_ISREG(info.st_mode):
                            # procfs reopens this pinned inode, never a path that
                            # a tenant could replace between the check and open.
                            pinned = f"/proc/self/fd/{fd}"
                            if not os.access(pinned, os.R_OK, effective_ids=True):
                                finding(path, "entry is unreadable")
                            elif is_control and parent:
                                finding(path, "nested .htaccess requires review", incomplete=False)
                            elif is_control:
                                with open(pinned, "rb") as control:
                                    data = control.read(65537)
                                if stamp(info) != stamp(os.fstat(fd)):
                                    finding(path, "file changed during inventory")
                                else:
                                    try:
                                        htaccess_plan(data)
                                    except ValueError as exc:
                                        finding(path, str(exc), incomplete=False)
                        else:
                            finding(path, "special entry requires review")
                    finally:
                        os.close(fd)
                except OSError as exc:
                    finding(path, f"cannot inspect entry ({errno.errorcode.get(exc.errno, 'I/O error')})")
        if stamp(before) != stamp(os.fstat(directory)):
            finding(parent or ".", "directory changed during inventory")

    try:
        if not sys.platform.startswith("linux"):
            raise ValueError("inventory requires Linux descriptor-relative traversal and procfs")
        fd = inventory_root(root)
        try:
            initial = os.fstat(fd)
            scan(fd, "", 0, mount_id(fd))
            check = inventory_root(root)
            try:
                if not os.path.samestat(initial, os.fstat(check)):
                    finding(".", "document root changed during inventory")
            finally:
                os.close(check)
        finally:
            os.close(fd)
    except ScanLimit as exc:
        finding(*exc.args)
    except OSError as exc:
        finding(".", f"cannot inspect document root ({errno.errorcode.get(exc.errno, 'I/O error')})")
    except ValueError as exc:
        finding(".", str(exc))
    report["files"].sort()
    report["findings"].sort(key=lambda item: (item["path"], item["reason"]))
    return report


def pool_settings(pool_mib, reserve_mib, worker_mib, concurrency_cap):
    """pool_mib is a disjoint allocation within both account and host limits."""
    if min(pool_mib, reserve_mib, worker_mib, concurrency_cap) <= 0:
        raise ValueError("budgets, worker estimate and concurrency cap must be positive")
    children = min((pool_mib - reserve_mib) // worker_mib, concurrency_cap)
    if children < 1:
        raise ValueError("pool budget cannot fit one measured worker and its reserve")
    return f"pm = ondemand\npm.max_children = {children}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    htaccess = commands.add_parser("htaccess", help="read one root .htaccess file from stdin")
    htaccess.add_argument("--context", choices=("server", "php"), default="server",
                          help="select server directives or the PHP location's try_files directive")
    scan = commands.add_parser("inventory", help="inspect a Linux document root for migration controls")
    scan.add_argument("root", help="absolute document root")
    pool = commands.add_parser("fpm", help="preview a pool's process-manager settings")
    for flag, help_text in [
        ("pool-mib", "memory assigned exclusively to this pool"),
        ("reserve-mib", "memory for master, shared allocations and safety margin"),
        ("worker-mib", "measured busy-worker footprint with headroom"),
        ("concurrency-cap", "worker limit allowed by plan and load tests"),
    ]:
        pool.add_argument("--" + flag, type=int, required=True, help=help_text)
    args = parser.parse_args()
    if args.command == "inventory":
        report = inventory(args.root)
        print(json.dumps(report, indent=2))
        parser.exit(int(report["requires_review"]))
    try:
        if args.command == "htaccess":
            plan = htaccess_plan(sys.stdin.buffer.read(65537))
            result = plan.php_try_files if args.context == "php" else plan.server
        else:
            result = pool_settings(args.pool_mib, args.reserve_mib, args.worker_mib,
                                   args.concurrency_cap)
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    if result:
        print(result)


if __name__ == "__main__":
    main()
