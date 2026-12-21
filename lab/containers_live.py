"""Live test of apps in containers through the root agent on Debian 13.

Run as root in a disposable guest: python3 containers_live.py PATH_TO_COCO_AGENT.
Needs what apps_live.py needs (without PHP and Cargo projects) and podman,
uidmap, passt, catatonit, busybox-static and openssl. It works offline: its
images come from a small registry of its own. --only=services,lifecycle runs
some of its stages. With --backup=PATH_TO_COCO_BACKUP
it also takes an app with a database through a backup and back. With --online it
installs real projects (Next.js and others) and real images instead; the
registry mirrors to ask, if Docker Hub does not answer, are in --mirrors=a,b,
and --disk=FOLDER has room for 10 GB.
"""

import base64
import contextlib
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from apps_live import ALICE, BOB, CONNECT, SQUAT, Lab, get, page, python_as, unit_state, wait_for
from quota_smoke import command

REGISTRY = "127.0.0.1:5443"
SITE = "alice.example.test"
UNITS = Path("/etc/systemd/system")

# What the page of the lab's own image answers: `?<word>` picks one.
INFO = r"""#!/bin/sh
echo "Content-Type: text/plain"; echo
case "$QUERY_STRING" in
  env) tr '\0' '\n' < /proc/1/environ ;;
  id) id; grep NoNewPrivs /proc/self/status; cat /proc/self/uid_map; echo "oom $(cat /proc/1/oom_score_adj)" ;;
  ps) ps ;;
  limits) cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max /sys/fs/cgroup/pids.max ;;
  see) ls -d /home /srv /etc/coco /run/coco* /data 2>&1 ;;
  value) wget -qO- -T 3 http://db:5432/value ;;
  write) echo note > /data/note; ls -ln /data ;;
  reach=*) wget -qO- -T 3 "http://${QUERY_STRING#reach=}" 2>&1 ;;
  hog) tail /dev/zero ;;
  chatter) yes "nothing to say" | head -n 30000 >&2 ;;
  bomb) b() { b | b & b; }; b ;;
  spin) for i in 1 2 3 4 5 6; do (while :; do :; done) & done; sleep 6; kill $(jobs -p) ;;
  *) echo "version VERSION" ;;
esac
"""

DOCKERFILE = r"""FROM scratch
COPY busybox /bin/busybox
RUN ["/bin/busybox", "--install", "-s", "/bin"]
COPY info /www/cgi-bin/info
RUN chmod 755 /www/cgi-bin/info && mkdir -p /data /tmp /opt/defaults && ln -s /etc /link
RUN echo "from the image" | tee /opt/defaults/page > /opt/motd && chown 33:33 /opt/defaults /opt/defaults/page
CMD ["sh", "-c", "echo 'the web server starts' > /dev/stderr; exec httpd -f -p 3000 -h /www"]
"""

# A "database": it keeps its files as a user of its own.
DATABASE = r"""FROM scratch
COPY busybox /bin/busybox
RUN ["/bin/busybox", "--install", "-s", "/bin"]
RUN mkdir -p /data /etc && echo "db:x:999:999::/data:/bin/sh" > /etc/passwd && chown 999:999 /data
USER db
CMD ["sh", "-c", "[ -f /data/value ] || echo first > /data/value; chmod 600 /data/value; echo 'the database starts' > /dev/stdout; exec httpd -f -p 5432 -h /data"]
"""


class Registry(BaseHTTPRequestHandler):
    """Serves images that `podman push dir:` wrote to FOLDER/<name>_<tag>."""
    folder, asked, wants = None, [], None

    def do_GET(self):
        parts = self.path.strip("/").split("/")
        type(self).asked.append(self.path)
        if self.wants and self.headers.get("Authorization") != self.wants:
            return self.answer(b'{"errors":[{"code":"UNAUTHORIZED","message":"login first"}]}', "application/json", 401)
        if parts == ["v2"]:
            return self.answer(b"{}", "application/json")
        name, what, ref = "/".join(parts[1:-2]), parts[-2], parts[-1]
        for image in sorted(self.folder.glob(name.replace("/", "+") + "_*")):
            if what == "blobs" and (image / ref.removeprefix("sha256:")).is_file():
                return self.answer((image / ref.removeprefix("sha256:")).read_bytes(), "application/octet-stream")
            if what == "manifests" and image.name.endswith(f"_{ref}"):
                body = (image / "manifest.json").read_bytes()
                return self.answer(body, json.loads(body)["mediaType"])
        self.answer(b"{}", "application/json", 404)

    do_HEAD = do_GET

    def answer(self, body, kind, status=200):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="lab"')
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)

    def log_message(self, *_):
        pass


def push_image(work, name, dockerfile):
    """Builds an image and makes it the registry's <name>:1."""
    podman = ["podman", "--root", str(work / "store"), "--runroot", str(work / "store-run"), "--cgroup-manager=cgroupfs"]
    (work / "build/Dockerfile").write_text(dockerfile)
    command(*podman, "build", "--quiet", "--tag", "x", work / "build", stdout=subprocess.DEVNULL)
    out = Registry.folder / f"{name.replace('/', '+')}_1"
    shutil.rmtree(out, ignore_errors=True)
    command(*podman, "push", "--quiet", "x", f"dir:{out}")


def start_registry(work):
    """The lab's registry, with a certificate only Podman trusts."""
    Registry.folder = work / "images"
    Registry.folder.mkdir()
    build = work / "build"
    build.mkdir()
    shutil.copyfile("/usr/bin/busybox", build / "busybox")
    (build / "busybox").chmod(0o755)
    (build / "info").write_text(INFO.replace("VERSION", "hub"))
    push_image(work, "lab/db", DATABASE)
    push_image(work, "library/lab-web", DOCKERFILE)
    cert, key = work / "registry.crt", work / "registry.key"
    command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
            "-subj", "/CN=lab", "-addext", "subjectAltName=IP:127.0.0.1", "-out", cert, "-keyout", key,
            stderr=subprocess.DEVNULL)
    trust = Path("/etc/containers/certs.d") / REGISTRY
    trust.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cert, trust / "ca.crt")
    server = ThreadingHTTPServer(("127.0.0.1", int(REGISTRY.split(":")[1])), Registry)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return trust


def install(lab, account, name, seconds=60):
    code, log = lab.job(account, name, "install", seconds=seconds)
    assert code == 0, (account, name, code, log[-3000:])
    # What it installed starts now; until then the old version answers.
    queued = ["systemctl", "list-jobs", "--no-legend", "--plain"]
    wait_for("the start after it", lambda: f"coco-app-{account}-" not in subprocess.check_output(queued, text=True), 40)
    return log


def info(what, path="/cgi-bin/info"):
    return page(f"{path}?{what}")[1]


def user_in_containers(id, kind="uid"):
    """The server's ID for a user, or group, of alice's containers."""
    line = next(l for l in Path(f"/etc/sub{kind}").read_text().splitlines() if l.startswith("alice:"))
    return int(line.split(":")[1]) + id - 1


def slice_file(app, name):
    group = Path("/sys/fs/cgroup/coco.slice/coco-acct.slice/coco-acct-alice.slice") / f"coco-acct-alice-{app}.slice"
    return (group / name).read_text()


def slowest(path, during, seconds=6):
    """The longest wait for a page while something else goes on."""
    worker = threading.Thread(target=during, daemon=True)
    worker.start()
    longest, until = 0, time.monotonic() + seconds
    while time.monotonic() < until:
        started = time.monotonic()
        status, body = get(path)
        assert status == 200, (status, body[:200])
        longest = max(longest, time.monotonic() - started)
        time.sleep(0.05)
    return longest


def quietly(path):
    try:
        get(path)
    except OSError:
        pass


WEB = {"Name": "web", "Kind": "container", "Root": "apps/web", "Domain": SITE, "Path": "/", "Port": 3000,
       "Env": {"greeting": "hello \"lab\" $HOME  #1", "database.host": "db"},
       "Volumes": [{"From": "data", "To": "/data"}, {"From": "~/shared", "To": "/srv", "ReadOnly": True}],
       "Limits": {"MemoryMiB": 64, "CPUPercent": 50, "Processes": 60}}


def put_project(lab, version):
    lab.put(ALICE, "apps/web/Dockerfile", DOCKERFILE)
    lab.put(ALICE, "apps/web/info", INFO.replace("VERSION", version))
    target = lab.mount / "alice/apps/web/busybox"
    shutil.copyfile("/usr/bin/busybox", target)
    os.chown(target, ALICE, ALICE)
    target.chmod(0o755)


def check_build(lab):
    """An app made from the Dockerfile in its folder."""
    lab.apps("alice", [WEB])
    wait_for("a reason", lambda: lab.act("alice", "web", "status")["Reason"] == "there is nothing to start yet: run install")
    code, log = lab.job("alice", "web", "install")
    assert code == 1 and "no Dockerfile" in log, log
    put_project(lab, "1")
    started = time.monotonic()
    log = install(lab, "alice", "web")
    assert "localhost/coco/web" in log, log
    wait_for("the built app", lambda: info("").strip() == "version 1")
    print(f"PASS: an image built from a Dockerfile answers its domain {time.monotonic() - started:.0f}s later", flush=True)

    env = dict(l.split("=", 1) for l in info("env").splitlines() if "=" in l)
    assert env["greeting"] == WEB["Env"]["greeting"] and env["database.host"] == "db" and env["PORT"] == "3000", env
    seen = info("id")
    assert "uid=0(root)" in seen or "uid=0" in seen, seen
    assert "NoNewPrivs:\t1" in seen and str(ALICE) in seen, seen
    # The account's web server and PHP have 0: memory runs out for apps first.
    assert "oom 200\n" in seen, seen
    assert [x.split()[0] for x in info("limits").splitlines()] == [str(64 << 20), "50000", "60"]
    # Its own processes, its own files: no other account, no server.
    ps = info("ps")
    assert "httpd" in ps and "systemd" not in ps and len(ps.splitlines()) < 12, ps
    see = info("see")
    assert "/data" in see.splitlines() and see.count("No such file") == 3, see
    # What it writes is the account's own.
    info("write")
    note = lab.mount / "alice/apps/web/data/note"
    assert note.read_text() == "note\n" and note.stat().st_uid == ALICE
    assert (lab.mount / "alice/shared").is_dir()
    print("PASS: variables, limits and files are as set; no other process, home or setting of the server to see", flush=True)

    # A failed build leaves the running version alone.
    lab.put(ALICE, "apps/web/Dockerfile", DOCKERFILE + "RUN false\n")
    code, log = lab.job("alice", "web", "install")
    assert code not in (0, None) and info("").strip() == "version 1", log
    put_project(lab, "2")
    install(lab, "alice", "web")
    wait_for("version 2", lambda: info("").strip() == "version 2")
    code, log = lab.job("alice", "web", "run", "sh", "-c", "echo \"$greeting\"; cat /data/note; id -u")
    assert code == 0 and WEB["Env"]["greeting"] in log and "note\n0\n" in log, log
    assert lab.job("alice", "web", "run", "false")[0] == 1
    logs = "\n".join(lab.act("alice", "web", "logs")["lines"])
    assert "Started" in logs, logs
    print("PASS: a failed build changes nothing, a good one replaces the app, commands run beside it", flush=True)


def check_ports(lab):
    """Only the account reaches its container, which reaches the account's own."""
    port = int(lab.act("alice", "web", "status")["Address"].split(":")[1])
    assert python_as(ALICE, CONNECT, port).stdout.strip() == "connected"
    assert python_as(BOB, CONNECT, port).stdout.strip() == "ConnectionRefusedError"
    lab.apps("bob", [{**WEB, "Domain": "bob.example.test", "Image": f"{REGISTRY}/library/lab-web:1", "Env": {}}])
    install(lab, "bob", "web")
    wait_for("bob's app", lambda: page("/cgi-bin/info", "bob.example.test")[1].strip() == "version hub")
    other = int(lab.act("bob", "web", "status")["Address"].split(":")[1])
    own = info(f"reach=host.docker.internal:{port}/cgi-bin/info")
    assert own.strip() == "version 2", own
    refused = info(f"reach=host.docker.internal:{other}/cgi-bin/info")
    assert "version" not in refused, refused
    # Not as a user of its containers either, on the server's own network.
    # Anything of an account can become one while its namespace is there.
    def inside(uid, account, code, *args):
        holder = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", f"coco-containers-{account}.service"],
                                         text=True).strip()
        return subprocess.Popen(["nsenter", f"--user=/proc/{holder}/ns/user", "--preserve-credentials", "setpriv", "--no-new-privs",
                                 "--reuid=999", "--regid=999", "--clear-groups", sys.executable, "-c", code, *map(str, args)],
                                user=uid, group=uid, extra_groups=[], stdout=subprocess.PIPE, text=True)
    assert inside(BOB, "bob", "import os; print(os.getuid())").communicate()[0] == "999\n"
    service = ThreadingHTTPServer(("127.0.0.1", 6379), Registry)  # stands for the spam filter's Redis
    threading.Thread(target=service.serve_forever, daemon=True).start()
    for target in (port, other, 6379):
        assert inside(BOB, "bob", CONNECT, target).communicate()[0].strip() == "ConnectionRefusedError", target
    assert python_as(BOB, CONNECT, 6379).stdout.strip() == "ConnectionRefusedError"
    assert "Not Found" not in info("reach=host.docker.internal:6379/") and not Registry.asked[-1:] == ["/"]
    assert python_as(0, CONNECT, 6379).stdout.strip() == "connected"
    service.shutdown()
    service.server_close()
    lab.act("alice", "web", "stop")
    wait_for("the port to be free", lambda: python_as(0, CONNECT, port).stdout.strip() != "connected")
    squatter = inside(BOB, "bob", SQUAT, port, "listen")
    assert squatter.stdout.readline().strip() == "up"
    lab.act("alice", "web", "start")
    wait_for("the app after a squatter", lambda: info("").strip() == "version 2")
    assert squatter.wait(5) == -9
    print("PASS: no account, and no user of its containers, reaches a service of the server or another account's port", flush=True)

    # The same image and names next door, in a namespace of its own.
    lines = [l.split(None, 1) for l in subprocess.check_output(["ps", "-eo", "user:20,args"], text=True).splitlines()]
    assert sorted(user for user, args in lines if args.startswith("httpd -f -p 3000")) == ["alice", "bob"], lines
    lab.apps("bob", [])
    print("PASS: a container reaches its account's ports and no other account's, in either direction", flush=True)


def check_limits(lab):
    """One app at its limits; another one of the same account goes on."""
    calm = {**WEB, "Name": "calm", "Path": "/calm", "Root": "apps/calm", "Image": f"{REGISTRY}/library/lab-web:1",
            "Args": ["httpd", "-f", "-p", "3000", "-h", "/"], "Volumes": [], "Env": {}, "Limits": None}
    calm.pop("Limits")
    lab.apps("alice", [WEB, calm])
    install(lab, "alice", "calm")
    # /calm/... is the container's own /calm/..., which is not there: 404 from
    # the container itself is an answer too, so give it a page.
    lab.apps("alice", [WEB, {**calm, "Args": ["sh", "-c", "mkdir /calm; echo calm > /calm/page; exec httpd -f -p 3000 -h /"]}])
    wait_for("the neighbour", lambda: page("/calm/page") == (200, "calm\n"))
    assert "MemoryMax=1536M\nCPUQuota=400%\nTasksMax=192\n" in (UNITS / "coco-acct-alice-calm.slice").read_text()
    before = slowest("/calm/page", lambda: None, 2)

    hog = slowest("/calm/page", lambda: quietly("/cgi-bin/info?hog"), 5)
    status = lab.act("alice", "web", "status")
    assert status["Usage"]["out_of_memory"] > 0 and status["Usage"]["memory_peak_bytes"] <= 65 << 20, status
    wait_for("the app after it ran out of memory", lambda: info("").strip() == "version 2")

    spin = slowest("/calm/page", lambda: quietly("/cgi-bin/info?spin"), 6)
    status = lab.act("alice", "web", "status")
    assert status["Usage"]["cpu_throttled"] > 10, status

    bomb = slowest("/calm/page", lambda: quietly("/cgi-bin/info?bomb"), 5)
    used = int(slice_file("web", "pids.current"))
    assert used <= 60 and int(slice_file("web", "pids.events").split()[1]) > 0, used
    lab.act("alice", "web", "restart")
    wait_for("the app after the fork bomb", lambda: info("").strip() == "version 2")
    assert lab.act("alice", "calm", "status")["Usage"]["out_of_memory"] == 0
    assert max(hog, spin, bomb) < 1.5, (before, hog, spin, bomb)

    # It writes 30,000 lines at once; the server's log takes a few thousand.
    info("chatter")
    said = ["journalctl", "-u", "coco-app-alice-web.service", "--since", "-1min", "-o", "cat", "--no-pager"]
    kept = wait_for("its lines in the log", lambda: subprocess.check_output(said, text=True).count("nothing to say\n"))
    time.sleep(1)
    kept = subprocess.check_output(said, text=True).count("nothing to say\n")
    assert 500 < kept < 10000, kept
    print(f"PASS: one app out of memory, CPU and processes; the one beside it answered within {before * 1000:.0f} ms "
          f"before and {hog * 1000:.0f}, {spin * 1000:.0f} and {bomb * 1000:.0f} ms meanwhile", flush=True)

    # New limits hold at once.
    smaller = {**calm, "Args": ["sh", "-c", "mkdir /calm; echo calm > /calm/page; exec httpd -f -p 3000 -h /"],
               "Limits": {"Processes": 50}}
    lab.apps("alice", [WEB, smaller])
    assert slice_file("calm", "pids.max").strip() == "50"
    lab.apps("alice", [WEB])
    wait_for("the neighbour's slice to go", lambda: not (UNITS / "coco-acct-alice-calm.slice").exists())


SHOP = {**WEB, "Name": "shop", "Image": "lab-web:1", "Root": "apps/shop", "Env": {}, "Limits": None,
        "Volumes": [], "Workers": [{"Name": "jobs", "Run": ["sh", "-c", "while :; do wget -qO- http://db:5432/value > /data/seen; sleep 0.3; done"]}],
        "Services": [{"Name": "db", "Image": f"{REGISTRY}/lab/db:1", "Volumes": [{"From": "db", "To": "/data"}],
                      "Limits": {"MemoryMiB": 48}}]}
SHOP.pop("Limits")


def check_services(lab):
    """An app with a database of its own."""
    def listening():
        out = subprocess.check_output(["ss", "-Hltn"], text=True)
        return {line.split()[3] for line in out.splitlines()}

    lab.apps("alice", [])
    wait_for("the last app to close its port", lambda: not any(a.startswith("127.0.0.1:12") for a in listening()))
    before = listening()
    lab.apps("alice", [SHOP])
    Registry.asked.clear()
    install(lab, "alice", "shop")
    # Docker Hub's image came from the mirror in the policy.
    assert any(p.startswith("/v2/library/lab-web/manifests/") for p in Registry.asked), Registry.asked
    wait_for("the app's database", lambda: info("value") == "first\n")
    parts = {u["Name"]: u["ActiveState"] for u in lab.act("alice", "shop", "status")["Units"]}
    assert parts == {"network": "active", "db": "active", "web": "active", "jobs-1": "active"}, parts
    # The app has one port, on the server's own address, its database none.
    new = listening() - before
    assert new == {lab.act("alice", "shop", "status")["Address"]}, new
    folder = lab.mount / "alice/apps/shop/db"
    owner = (folder / "value").stat().st_uid
    assert owner not in (0, ALICE) and folder.stat().st_uid == owner, owner

    def pid(part):
        return subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", f"coco-app-alice-shop{part}.service"],
                                       text=True).strip()
    db = pid("_db")
    lab.act("alice", "shop", "restart")
    wait_for("the app after a restart", lambda: info("value") == "first\n")
    print("PASS: an app and its database in a network of their own, the database with files and memory of its own", flush=True)

    # Both opened /dev/stderr or /dev/stdout by name, as nginx and Apache do.
    lines = lab.act("alice", "shop", "logs")["lines"]
    for part, said in (("shop", "the web server starts"), ("db", "the database starts")):
        assert any(f" {part}[" in l and l.endswith(f": {said}") for l in lines), (part, lines)
    quiet = {"Name": "quiet", "Kind": "container", "Root": "apps/quiet", "Image": f"{REGISTRY}/lab/db:1", "Domain": "", "Env": {}, "Enabled": False}
    lab.apps("alice", [SHOP, quiet])
    for _ in range(2):
        code, log = lab.job("alice", "quiet", "run", "sh", "-c", "id -u; echo end > /dev/stderr")
        assert code == 0 and log == "999\nend\n== exit 0\n", log
    print("PASS: programs may open /dev/stdout and /dev/stderr, as root and as another user; the log says which part wrote", flush=True)

    # As with Docker: port 80 without root, room in /dev/shm (half of the
    # app's 1536 MiB here), and new volumes with what the image has there.
    code, log = lab.job("alice", "quiet", "run", "sh", "-c", "echo hi > /data/x; httpd -p 80 -h /data; wget -qO- http://127.0.0.1/x; df -m /dev/shm")
    assert code == 0 and log.startswith("hi\n") and " 768 " in log, log
    full = {**quiet, "Name": "full", "Root": "apps/full", "Image": "lab-web:1", "Volumes": [
        {"From": "defaults", "To": "/opt/defaults"}, {"From": "conf/motd", "To": "/opt/motd"}, {"From": "linked", "To": "/link/ssl"}]}
    lab.apps("alice", [SHOP, full])
    root = lab.mount / "alice/apps/full"
    for said in ("from the image", "changed"):
        code, log = lab.job("alice", "full", "run", "sh", "-c", "cat /opt/defaults/page /opt/motd; echo changed > /opt/motd; ls /link/ssl")
        assert code == 0 and log == f"from the image\n{said}\n== exit 0\n", log
    ids = {(p.stat().st_uid, p.stat().st_gid) for p in (root / "defaults", root / "defaults/page")}
    assert ids == {(user_in_containers(33), user_in_containers(33, "gid"))}, (ids, Path("/etc/subuid").read_text(), Path("/etc/subgid").read_text())
    assert (root / "conf/motd").read_text() == "changed\n"
    assert not list((root / "linked").iterdir()) and not list(root.glob("**/*.new")), "a link in an image led out of it"
    print("PASS: new volumes start with the image's files and their owners; port 80 and /dev/shm as with Docker", flush=True)

    # Images share layers: whoever deletes some waits for whoever fetches.
    with open("/run/coco-accounts/alice/podman/images.lock") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        lab.act("alice", "shop", "install")
        time.sleep(1.5)
        status = lab.act("alice", "shop", "install-status")
        assert status["running"] and "pull" not in status["log"], status
        fcntl.flock(lock, fcntl.LOCK_SH)
        wait_for("the install", lambda: lab.act("alice", "shop", "install-status")["exit"] == 0)
    # A job ends with its app.
    lab.put(ALICE, "apps/slow/coco-build.sh", "echo working; sleep 120\n")
    lab.apps("alice", [SHOP, {**quiet, "Name": "slow", "Root": "apps/slow", "Image": None}])
    lab.act("alice", "slow", "install")
    wait_for("the slow build", lambda: "working" in lab.act("alice", "slow", "install-status")["log"])
    lab.apps("alice", [SHOP])
    wait_for("the end of the slow build", lambda: unit_state("coco-install-alice-slow.service") != "active", 15)
    print("PASS: images are not deleted while others are fetched, and the job of a deleted app ends", flush=True)

    # A new version of the app leaves its database alone, until that has a
    # new image of its own.
    web, db = pid(""), pid("_db")
    install(lab, "alice", "shop")
    wait_for("the app's new start", lambda: pid("") not in (web, "0") and info("value") == "first\n")
    assert pid("_db") == db, "the database was restarted for nothing"
    push_image(lab.work, "lab/db", DATABASE.replace("exec httpd", "echo second > /data/second; exec httpd"))
    install(lab, "alice", "shop")
    wait_for("the database's new image", lambda: pid("_db") not in (db, "0") and (folder / "second").exists() and info("value") == "first\n", 30)
    # Nothing runs on the old images then, so the next install drops them.
    push_image(lab.work, "library/lab-web", DOCKERFILE + "RUN echo new > /new\n")
    for _ in range(2):
        log = install(lab, "alice", "shop")
    assert "lab-web" in log and "<none>" not in log, log
    wait_for("the newest app", lambda: info("value") == "first\n")
    db = pid("_db")
    print("PASS: installing again restarts the app, and its database only for a new image; old images go", flush=True)

    # Whatever goes down comes back by itself, the network with all in it.
    for part in ("", "_db", "_network"):
        was = pid(part)
        command("systemctl", "kill", "--signal=KILL", f"coco-app-alice-shop{part}.service")
        wait_for(f"a new start of shop{part}", lambda: pid(part) not in (was, "0") and info("value") == "first\n", 40)
    assert pid("_db") != db
    print("PASS: the app, its database and their network come back by themselves", flush=True)

    code, log = lab.job("alice", "shop", "run", "wget", "-qO-", "http://db:5432/value")
    assert code == 0 and log.startswith("first\n"), log
    # The account gets the database's files back when it wants them.
    assert lab.job("alice", "shop", "fix-ownership", status="run")[0] == 0
    assert (folder / "value").stat().st_uid == ALICE
    lab.act("alice", "shop", "restart")
    wait_for("the database with its files back", lambda: info("value") == "first\n" and (folder / "value").stat().st_uid == owner)
    print("PASS: commands reach the database, files go to the account and back", flush=True)


# It runs as root in its container, and keeps files of another user there, as
# WordPress and Nextcloud do. Nothing repairs their owners when it starts.
FULL = {"Name": "full", "Kind": "container", "Root": "apps/full", "Image": "lab-web:1", "Domain": "", "Env": {}, "Enabled": False,
        "Volumes": [{"From": "defaults", "To": "/opt/defaults"}]}


def check_backup(lab):
    """A backup has the files a container's own user wrote, and a restore
    puts them back under a running database, with their owners."""
    if not lab.backup_bin:
        print("SKIP: backups need --backup=PATH_TO_COCO_BACKUP", flush=True)
        return
    lab.apps("alice", [SHOP, FULL])
    install(lab, "alice", "shop")
    wait_for("the database", lambda: info("value") == "first\n")
    value = lab.mount / "alice/apps/shop/db/value"
    owner = value.stat().st_uid
    folder = lab.mount / "alice/apps/full/defaults"

    def owners():
        return {(p.stat().st_uid, p.stat().st_gid) for p in (folder, folder / "page")}
    www = {(user_in_containers(33), user_in_containers(33, "gid"))}
    if folder.exists():
        shutil.rmtree(folder)
    assert lab.job("alice", "full", "run", "true")[0] == 0 and owners() == www, (owners(), www)
    assert owner != ALICE and value.stat().st_mode & 0o777 == 0o600
    backup, status = lab.backup_job(None, "status", {"Action": "start-backup", "Format": "coco"})
    said = [w for w in status.get("warnings", []) if "the panel did not answer" not in w]
    assert len(said) == 1 and "copied while they ran" in said[0] and said[0].count("shop") == 1, said
    names = subprocess.check_output(["tar", "-tf", next((lab.work / "backups/alice" / backup).glob("*.tar.zst"))], text=True).splitlines()
    assert "alice/home/apps/shop/db/value" in names or any(n.endswith("home/apps/shop/db/value") for n in names), names[:40]
    assert not [n for n in names if "share/containers" in n], "images in the backup"

    # A newer value, then back to the old one.
    code, log = lab.job("alice", "shop", "run", "sh", "-c", "true")
    assert code == 0, log
    value.write_text("second\n")
    wait_for("the newer value", lambda: info("value") == "second\n")
    (folder / "page").write_text("changed\n")
    for p in (folder, folder / "page"):
        os.chown(p, ALICE, ALICE)
    _, status = lab.backup_job(backup, "restore", {"Action": "start-restore", "BackupId": backup, "Mode": "unpack"})
    assert not status.get("warnings"), status
    wait_for("the value of the backup", lambda: info("value") == "first\n")
    wait_for("its owner", lambda: value.stat().st_uid == owner)
    assert (folder / "page").read_text() == "from the image\n" and owners() == www, (owners(), www)
    print("PASS: backups have the files of a container's own users, and a restore gives them back to those", flush=True)

    # On a new server: the settings from the backup, the images again.
    _, status = lab.backup_job(backup, "inspect", {"Action": "start-restore", "BackupId": backup, "Mode": "inspect"})
    app = next(a for a in status["result"]["bundle"]["apps"] if a["name"] == "shop")
    assert app["image"] == "lab-web:1" and app["services"][0]["limits"]["memory_mib"] == 48, app
    lab.apps("alice", [])
    wait_for("the files to be the account's", lambda: value.stat().st_uid == ALICE, 40)
    shutil.rmtree(lab.mount / "alice/apps")
    # Without a container app the account has no other users; with it, as a
    # move between servers does it, the files get their owners.
    for apps, who in (([], {(ALICE, ALICE)}), ([SHOP, FULL], www)):
        lab.apps("alice", apps)
        lab.backup_job(backup, "restore", {"Action": "start-restore", "BackupId": backup, "Mode": "unpack"})
        assert value.read_text() == "first\n" and owners() == who, (owners(), who)
        assert value.stat().st_uid == (owner if apps else ALICE)
    # Only the images that are missing, and nothing is built again.
    code, log = lab.job("alice", "shop", "images", status="install")
    assert code == 0 and log.count("Trying to pull") == 2, log[-2000:]
    wait_for("the app from the backup", lambda: info("value") == "first\n")
    code, log = lab.job("alice", "shop", "images", status="install")
    assert code == 0 and log.count("is here already") == 2 and "Trying to pull" not in log, log[-2000:]
    print("PASS: images gets what a backup leaves out, and only that", flush=True)

    # A restore that is cut off, and one whose account is suspended meanwhile.
    def restore_state():
        listed = lab.ok({"Action": "list-backups", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"] + 1})["backups"]
        return next(b for b in listed if b["id"] == backup).get("restore") or {}

    def running():
        out = subprocess.run(["ps", "-eo", "uid,args"], capture_output=True, text=True).stdout.splitlines()[1:]
        return [l for l in out if (int(l.split()[0]) == ALICE or 100000 <= int(l.split()[0]) < 2**31) and "slow-backup" not in l]
    unit = f"coco-restore-alice-{backup}.service"
    for how in ("cut off", "suspended"):
        with paused_restore(lab, backup) as go:
            wait_for("its containers to stop", lambda: subprocess.run(["systemctl", "is-active", "--quiet", "coco-app-alice-shop.service"]).returncode != 0, 60)
            if how == "cut off":
                # As the kernel does when memory runs out. (systemd runs no
                # ExecStopPost= after a "systemctl kill" of the whole unit.)
                os.kill(int(subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit], text=True)), 9)
                wait_for("the app after a restore was cut off", lambda: info("value") == "first\n", 60)
            else:
                lab.gen["alice"] += 1
                lab.ok({"Action": "suspend-account", "Account": "alice", "Owner": "seller", "Reason": "test", "Generation": lab.gen["alice"]})
                go.touch()
            state = wait_for("the end of the restore", lambda: restore_state().get("state") in ("done", "failed") and restore_state(), 60)
            # Suspended, the files may or may not have come back; what counts
            # is that nothing of the account runs afterwards.
            assert how != "cut off" or (state["state"] == "failed" and "cut off" in state["error"]), state
        if how == "suspended":
            wait_for("the restore's unit to end", lambda: subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode != 0, 60)
            time.sleep(2)
            assert not running(), running()
            lab.gen["alice"] += 1
            lab.ok({"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"]})
            wait_for("the app after resuming", lambda: info("value") == "first\n", 60)
    print("PASS: a restore that is cut off starts its containers again; one whose account was suspended meanwhile starts none", flush=True)
    # A suspended account is backed up too, and nothing of it runs afterwards.
    lab.gen["alice"] += 1
    lab.ok({"Action": "suspend-account", "Account": "alice", "Owner": "seller", "Reason": "test", "Generation": lab.gen["alice"]})
    lab.backup_job(None, "status", {"Action": "start-backup", "Format": "coco"})
    out = subprocess.run(["pgrep", "-u", str(ALICE)], capture_output=True, text=True).stdout
    assert not out, subprocess.run(["ps", "-u", str(ALICE), "-o", "args"], capture_output=True, text=True).stdout
    lab.gen["alice"] += 1
    lab.ok({"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"]})
    print("PASS: the app comes back from a backup as on a new server; a suspended account is backed up and stays quiet", flush=True)


@contextlib.contextmanager
def paused_restore(lab, backup):
    """A restore of the backup that waits, where it unpacks the files, until
    the file it gives is there."""
    wrapper, go = lab.work / "slow-backup", lab.work / "go"
    go.unlink(missing_ok=True)
    wrapper.write_text(f"#!/bin/sh\nwhile [ ! -e {go} ]; do sleep 0.1; done\nexec {lab.backup_bin} \"$@\"\n")
    wrapper.chmod(0o755)
    policy = lab.work / "agent.json"
    settings = json.loads(policy.read_text())
    real, settings["BackupBin"] = settings["BackupBin"], str(wrapper)
    policy.write_text(json.dumps(settings))
    try:
        lab.gen["alice"] += 1
        lab.ok({"Action": "start-restore", "Account": "alice", "Owner": "seller", "BackupId": backup, "Mode": "unpack",
                "Generation": lab.gen["alice"]})
        wait_for("the restore to unpack", lambda: subprocess.run(["pgrep", "-f", str(wrapper)], capture_output=True).returncode == 0, 30)
        settings["BackupBin"] = real
        policy.write_text(json.dumps(settings))
        yield go
    finally:
        settings["BackupBin"] = real
        policy.write_text(json.dumps(settings))
        subprocess.run(["pkill", "-KILL", "-f", str(wrapper)])
        go.unlink(missing_ok=True)


def check_shared(lab):
    """A folder that two apps write to stays theirs while one is left, and
    becomes the account's again with the last one."""
    both = [{**FULL, "Name": name, "Root": f"apps/{name}", "Volumes": [{"From": "~/shared", "To": "/shared"}]} for name in ("one", "two")]
    lab.apps("alice", both)
    install(lab, "alice", "one")
    code, log = lab.job("alice", "one", "run", "sh", "-c", "echo x > /shared/f && chown 33:33 /shared/f")
    assert code == 0, log
    shared, www = lab.mount / "alice/shared/f", user_in_containers(33)
    assert shared.stat().st_uid == www, shared.stat()

    def tidied():
        out = subprocess.run(["systemctl", "list-units", "--no-legend", "--plain", "coco-containers-tidy-alice-*", "coco-containers-clean-alice*"],
                             capture_output=True, text=True).stdout
        return not out.strip()
    lab.apps("alice", both[1:])
    time.sleep(1)
    wait_for("the clean-up after one app", tidied, 60)
    assert shared.stat().st_uid == www, "the other app still writes there"
    lab.apps("alice", [])
    wait_for("the folder to be the account's", lambda: shared.stat().st_uid == ALICE, 60)
    print("PASS: a folder that two apps share stays theirs while one of them is left", flush=True)


class Names(socketserver.BaseRequestHandler):
    """A name server: every name has the address 192.0.2.77."""
    def handle(self):
        query, sock = self.request
        end = query.index(b"\0", 12) + 5  # a name, its type and class
        answer = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + bytes([192, 0, 2, 77]) if query[end - 4:end - 2] == b"\0\1" else b""
        head = query[:2] + b"\x81\x80\0\1\0" + (b"\1" if answer else b"\0") + b"\0\0\0\0"
        sock.sendto(head + query[12:end] + answer, self.client_address)


def check_names(lab):
    """Names in containers, on a server whose own resolver is on 127.0.0.1
    or, as systemd-resolved has it, on 127.0.0.53."""
    lab.apps("alice", [{**FULL, "Name": "names", "Root": "apps/names", "Volumes": []}])
    install(lab, "alice", "names")
    conf = Path("/etc/resolv.conf")
    had = conf.read_bytes()
    for address in ("127.0.0.1", "127.0.0.53"):
        with socketserver.ThreadingUDPServer((address, 53), Names) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                conf.write_text(f"nameserver {address}\n")
                code, log = lab.job("alice", "names", "run", "nslookup", "shop.example.test")
            finally:
                conf.write_bytes(had)
                server.shutdown()
        assert code == 0 and "192.0.2.77" in log, (address, code, log)
    print("PASS: containers find names where the server's resolver is on 127.0.0.1 or 127.0.0.53", flush=True)


def check_logins(lab):
    """Logins for private images: kept in the home, never shown."""
    def call(**fields):
        return lab.ok({"Action": "registry-login", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"], **fields})["registries"]
    assert call() == {}
    assert call(Registry=REGISTRY, Username="octocat", Password="to'k \"en$x") == {REGISTRY: "octocat"}
    file = lab.mount / "alice/.config/coco/registries.json"
    assert file.stat().st_uid == ALICE and file.stat().st_mode & 0o777 == 0o600, oct(file.stat().st_mode)
    Registry.wants = "Basic " + base64.b64encode(b"octocat:to'k \"en$x").decode()
    lab.apps("alice", [{**WEB, "Image": f"{REGISTRY}/library/lab-web:1", "Volumes": []}])
    install(lab, "alice", "web")
    assert call(Registry=REGISTRY) == {}
    code, log = lab.job("alice", "web", "install")
    assert code not in (0, None) and "unauthorized" in log.lower(), log
    Registry.wants = None
    refused = lab.call({"Action": "registry-login", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"],
                        "Registry": "https://x", "Username": "u", "Password": "p"})
    assert not refused["ok"] and "is not a registry" in refused["error"], refused
    print("PASS: private images with a login, and none without", flush=True)


def check_lifecycle(lab):
    """Suspension, a reconcile, a start of the server, and the end."""
    def running(uid):
        out = subprocess.run(["ps", "-eo", "uid,args"], capture_output=True, text=True).stdout.splitlines()[1:]
        return [l for l in out if int(l.split()[0]) == uid or 100000 <= int(l.split()[0]) < 2**31]
    pids = lambda: sorted(running(ALICE))
    lab.apps("alice", [SHOP])
    install(lab, "alice", "shop")
    wait_for("the app", lambda: info("value") == "first\n")
    had = pids()
    command(lab.executable, "-policy", lab.work / "agent.json", "-state", lab.work / "state", "-reconcile")
    time.sleep(1)
    now = pids()
    assert [u for u in now if "conmon" in u] == [u for u in had if "conmon" in u], ("a reconcile restarted containers", had, now)
    lab.gen["alice"] += 1
    lab.ok({"Action": "suspend-account", "Account": "alice", "Owner": "seller", "Reason": "test", "Generation": lab.gen["alice"]})
    assert get("/cgi-bin/info")[0] == 403 and not running(ALICE), running(ALICE)
    lab.gen["alice"] += 1
    lab.ok({"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"]})
    wait_for("the app after resuming", lambda: info("value") == "first\n", 40)
    # What a start of the server does: everything gone from /run, then the
    # enabled units.
    enabled = [u.name for u in (UNITS / "multi-user.target.wants").glob("coco-*-alice*")]
    assert "coco-app-alice-shop.service" in enabled, enabled
    command("systemctl", "stop", "coco-acct-alice.slice")
    wait_for("everything to stop", lambda: not running(ALICE))
    shutil.rmtree("/run/coco-accounts/alice")
    command("systemctl", "start", *enabled)
    wait_for("the app after a start of the server", lambda: info("value") == "first\n", 40)
    print("PASS: a reconcile restarts nothing; suspension stops all; resuming and a server start bring it back", flush=True)

    home, storage = lab.mount / "alice", lab.mount / "alice/.local/share/containers/storage"
    assert storage.is_dir()
    lab.apps("alice", [])
    wait_for("Podman's files to go", lambda: not any(storage.glob("overlay/*/diff")), 40)
    wait_for("the last container", lambda: not [p for p in running(ALICE) if "nginx" not in p and "php-fpm" not in p])
    assert (home / "apps/shop/db/value").stat().st_uid == ALICE, "the files are the account's own again"
    left = [p.name for p in UNITS.glob("coco-*alice*") if "app" in p.name or "containers" in p.name or p.name.count("-") > 2
            and p.suffix == ".slice"]
    assert not left and not list((lab.work / "apps-env").glob("alice-*")), left
    print("PASS: deleting the last container leaves no unit, setting or image, and the files to the account", flush=True)


def main(executable, backup_bin, online, mirrors, only=(), disk_in=None):
    if not Path("/run/systemd/system").is_dir():
        print("SKIP: needs systemd as PID 1")
        return
    with tempfile.TemporaryDirectory(prefix="coco-containers-live-", dir="/run") as temp:
        work = Path(temp)
        work.chmod(0o711)
        policy = {"ManageContainers": True, "ContainersDir": str(work / "containers"),
                  "RegistryMirrors": {"docker.io": mirrors if online else [REGISTRY]}}
        plan = {"MaxContainers": 8, "MemoryMaxMiB": 2048, "MemoryHighMiB": 1536, "DiskMiB": 16000 if online else 1200,
                "Inodes": 600000}
        lab = Lab(work, executable, backup_bin, policy=policy, plan=plan, disk_gib=20 if online else 3, disk_in=disk_in)
        started = f"@{int(time.time())}"
        trust = None if online else start_registry(work)
        try:
            lab.setup()
            if online:
                import frameworks_live
                frameworks_live.check(lab, only)
            else:
                for name, stage in (("build", check_build), ("ports", check_ports), ("limits", check_limits), ("names", check_names),
                                    ("logins", check_logins), ("services", check_services), ("backup", check_backup),
                                    ("shared", check_shared), ("lifecycle", check_lifecycle)):
                    if not only or name in only:
                        stage(lab)
        except BaseException:
            for unit in sorted(UNITS.glob("coco-*alice*.service")):
                if "app" in unit.name or "containers" in unit.name:
                    print(f"--- {unit.name}", flush=True)
                    subprocess.run(["journalctl", "-u", unit.name, "--since", started, "-n", "12", "-o", "cat", "--no-pager"], check=False)
            raise
        finally:
            lab.close()
            if trust:
                shutil.rmtree(trust)
    print("PASS: containers, live")


if __name__ == "__main__":
    options = dict(a.removeprefix("--").split("=", 1) if "=" in a else (a.removeprefix("--"), "") for a in sys.argv[2:])
    main(str(Path(sys.argv[1]).resolve()), options.get("backup"), "online" in options,
         [m for m in options.get("mirrors", "").split(",") if m], options.get("only", "").split(",") if "only" in options else (),
         options.get("disk"))
