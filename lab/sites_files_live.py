"""Live test of what an account's owner gets: a site that works without being
set up, the settings of a site, the file manager's service, and an IP address
of the account's own.

Run as root in a disposable Debian 13 system with systemd, nginx, php8.4-fpm,
openssl, acl, quota, iproute2 and e2fsprogs:

    python3 sites_files_live.py COCO_AGENT COCO_FILES

It makes accounts named lab_* through the real agent, behind a front web
server of its own on ports 28080 and 28443, and removes everything again.
"""

import argparse
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

HTTP, HTTPS = 28080, 28443
WORK = Path("/run/coco-lab-sites")
UNITS = Path("/etc/systemd/system")
PANEL = "coco-labpanel"
A, B, C = "lab_alice", "lab_bob", "lab_carol"
OWN_IP = "198.51.100.7"  # for documentation (RFC 5737), so nobody's
passed = []


def sh(*cmd, check=True, user=None, text=None):
    if user:
        cmd = ("runuser", "-u", user, "--", *cmd)
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, input=text)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))}: exit {r.returncode}\n{r.stdout}{r.stderr}")
    return r


def ok(what, condition, detail=""):
    if not condition:
        raise SystemExit(f"FAILED: {what}\n{detail}")
    passed.append(what)
    print("ok  ", what, flush=True)


class Agent:
    """Talks to the agent the way the panel does, as the panel's user."""

    def __init__(self):
        self.gen = {}

    def __call__(self, action, account, expect=True, **fields):
        g = self.gen[account] = self.gen.get(account, 0) + 1
        req = {"Action": action, "Account": account, "Owner": "root", "Generation": g, **fields}
        code = (
            "import socket,sys\n"
            "s=socket.socket(socket.AF_UNIX); s.settimeout(55); s.connect(sys.argv[1])\n"
            "s.sendall(sys.stdin.buffer.read()); s.shutdown(socket.SHUT_WR)\n"
            "sys.stdout.write(s.makefile('rb').read().decode())\n"
        )
        r = sh(sys.executable, "-c", code, WORK / "agent.sock", user=PANEL, text=json.dumps(req))
        reply = json.loads(r.stdout or "{}")
        if bool(reply.get("ok")) != expect:
            log = sh("journalctl", "-n", "25", "--no-pager", "-o", "cat", check=False).stdout
            raise SystemExit(f"FAILED: {action} {fields}: {reply}\n{log}")
        if not expect:
            self.gen[account] -= 1
        return reply


def web(host, path="/", tls=False, method="GET", body=None, headers=None, raw=False):
    """One request of a visitor to the front web server."""
    for attempt in range(40):
        try:
            if tls:
                ctx = ssl._create_unverified_context()
                s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", HTTPS), 10), server_hostname=host)
                c = http.client.HTTPSConnection("127.0.0.1", HTTPS, timeout=20)
                c.sock = s
            else:
                c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=20)
            c.request(method, path, body=body, headers={"Host": host, **(headers or {})})
            r = c.getresponse()
            data = r.read()
            if r.status == 502 and attempt < 39:  # the account's server is starting
                time.sleep(0.1)
                continue
            return (r, data if raw else data.decode(errors="replace"))
        except (ConnectionError, OSError):
            if attempt == 39:
                raise
            time.sleep(0.1)


def files(account, op=None, method="POST", path="/op", body=None, user=PANEL, headers=None):
    """One request of the panel to an account's file service."""
    code = (
        "import http.client,json,socket,sys,base64\n"
        "q=json.load(sys.stdin)\n"
        "class C(http.client.HTTPConnection):\n"
        "  def connect(self):\n"
        "    self.sock=socket.socket(socket.AF_UNIX); self.sock.settimeout(50); self.sock.connect(q['sock'])\n"
        "c=C('files')\n"
        "try: c.request(q['method'],q['path'],body=base64.b64decode(q['body']),headers=q['headers'])\n"
        "except (BrokenPipeError,ConnectionResetError): pass\n"  # refused before all of it was sent
        "r=c.getresponse(); d=r.read()\n"
        "print(json.dumps({'status':r.status,'headers':dict(r.getheaders()),'body':base64.b64encode(d).decode()}))\n"
    )
    import base64

    if op is not None:
        body = json.dumps(op).encode()
    q = {"sock": f"/run/coco-files/{account}.sock", "method": method, "path": path,
         "body": base64.b64encode(body or b"").decode(), "headers": headers or {}}
    r = sh(sys.executable, "-c", code, user=user, text=json.dumps(q), check=False)
    if r.returncode:
        return 0, r.stderr.strip().splitlines()[-1]
    out = json.loads(r.stdout)
    data = base64.b64decode(out["body"])
    if op is not None:
        return out["status"], json.loads(data)
    return out["status"], data


def unit(name, prop):
    return sh("systemctl", "show", "-P", prop, name).stdout.strip()


def need_fresh_system():
    if os.geteuid() or not Path("/run/systemd/system").is_dir():
        raise SystemExit("needs root in a disposable system with systemd")
    for tool in ("nginx", "php-fpm8.4", "setquota", "setfacl", "openssl"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} is missing")
    if WORK.exists():
        raise SystemExit(f"{WORK} is there: another run is going on, or an earlier one was cut off")


def setup(agent_bin, files_bin, plan=None, **extra):
    if files_bin.parts[1] in ("root", "home"):
        raise SystemExit(f"put {files_bin.name} somewhere else, such as /usr/local/bin: its service cannot see /{files_bin.parts[1]}")
    WORK.mkdir(mode=0o711)
    home = sh("findmnt", "-no", "FSTYPE,OPTIONS,UUID", "-T", "/home").stdout.split()
    if home[0] not in ("ext4", "xfs") or "prjquota" not in home[1].split(","):
        image = WORK / "home.img"
        with image.open("xb") as f:
            f.truncate(512 << 20)
        sh("mkfs.ext4", "-q", "-O", "quota,project", "-E", "quotatype=prjquota", image)
        sh("mount", "-o", "loop,prjquota", image, "/home")
        home = sh("findmnt", "-no", "FSTYPE,OPTIONS,UUID", "-T", "/home").stdout.split()
    if sh("id", PANEL, check=False).returncode:
        sh("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", PANEL)
    panel = pwd.getpwnam(PANEL)
    for d in ("sites", "accounts", "fpm", "tls", "traffic", "sshd", "htpasswd", "state", "acme"):
        (WORK / d).mkdir(mode=0o755)
    (WORK / "state").chmod(0o700)
    (WORK / "access").mkdir(mode=0o711)
    os.chown(WORK / "access", panel.pw_uid, panel.pw_gid)
    policy = {
        "PanelUID": panel.pw_uid, "VolumeUUID": home[2], "HomeBase": "/home", "RunBase": "/run/coco-accounts",
        "AppPortsFile": f"{WORK}/app-ports.nft",
        "CustomerNginxDir": f"{WORK}/sites", "AccountNginxDir": f"{WORK}/accounts", "PhpFpmDir": f"{WORK}/fpm",
        "WebAccessDir": f"{WORK}/access", "TlsDir": f"{WORK}/tls", "AcmeWebroot": f"{WORK}/acme",
        "TrafficDir": f"{WORK}/traffic", "HtpasswdDir": f"{WORK}/htpasswd", "SshdDropinDir": f"{WORK}/sshd",
        "FirewallPath": f"{WORK}/x.nft", "PlansFile": f"{WORK}/plans.json", "SkelDir": f"{WORK}/skel",
        "FilesBin": str(files_bin), "CustomerNginxUnit": "coco-labfront.service", "CustomerNginxConf": f"{WORK}/front.conf",
        "CustomerHttpPort": HTTP, "CustomerHttpsPort": HTTPS, "ManageServices": True,
        "UIDRange": {"First": 47000, "Last": 47999}, "ProjectRange": {"First": 470000, "Last": 470999},
        "PhpVersions": ["8.4"],
        "Plans": {"lab": {"DiskMiB": 64, "Inodes": 5000, "MemoryMaxMiB": 384, "MemoryHighMiB": 320, "CPUQuotaPercent": 200,
                          "PhpBudgetMiB": 256, "PhpReserveMiB": 64, "PhpWorkerMiB": 64, "PhpConcurrencyCap": 1, "MaxShell": "sftp", **(plan or {})}},
        **extra,
    }
    (WORK / "agent.json").write_text(json.dumps(policy))
    (WORK / "agent.json").chmod(0o600)
    (WORK / "front.conf").write_text(
        f"user www-data;\npid {WORK}/front.pid;\nerror_log {WORK}/front.log warn;\nevents {{ worker_connections 256; }}\n"
        f"http {{\n include /etc/nginx/mime.types;\n access_log off;\n server_names_hash_bucket_size 256;\n"
        f" client_body_temp_path {WORK}/front-body;\n proxy_temp_path {WORK}/front-proxy;\n"
        f" server {{ listen {HTTP} default_server; server_name _; return 404; }}\n include {WORK}/sites/*.conf;\n}}\n")
    (UNITS / "coco-labfront.service").write_text(
        f"[Service]\nExecStart=/usr/sbin/nginx -g 'daemon off;' -c {WORK}/front.conf\nExecReload=/bin/kill -HUP $MAINPID\n")
    (UNITS / "coco-labagent.socket").write_text(
        f"[Socket]\nListenStream={WORK}/agent.sock\nSocketUser={PANEL}\nSocketMode=0600\nAccept=yes\n")
    (UNITS / "coco-labagent@.service").write_text(
        f"[Service]\nExecStart={agent_bin} -policy {WORK}/agent.json -state {WORK}/state\n"
        "StandardInput=socket\nStandardOutput=socket\nStandardError=journal\nUMask=0077\n")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "start", "coco-labagent.socket", "coco-labfront.service")


def put(account, rel, content, mode=0o644):
    """A file as the customer would upload it."""
    p = Path("/home") / account / rel
    sh("install", "-D", "-o", account, "-g", account, "-m", oct(mode)[2:], "/dev/stdin", p, text=content)


PROBE = """<?php
header('X-Script: ' . $_SERVER['SCRIPT_NAME']);
echo json_encode(['uri' => $_SERVER['REQUEST_URI'], 'path_info' => $_SERVER['PATH_INFO'] ?? '', 'q' => $_GET,
  'https' => $_SERVER['HTTPS'] ?? '', 'ip' => $_SERVER['REMOTE_ADDR'], 'body' => strlen(file_get_contents('php://input')),
  'file' => array_map(fn($f) => [$f['error'], $f['size']], $_FILES), 'host' => $_SERVER['HTTP_HOST'],
  'ini' => array_combine($k = ['memory_limit','upload_max_filesize','post_max_size','max_execution_time','display_errors','date.timezone','max_input_vars'], array_map('ini_get', $k)),
  'uid' => posix_getuid(), 'pid' => getmypid()]);
"""


def sites(agent):
    agent("create-account", A, UID=47000, Project=470000, Domain="alice.example", Plan="lab")
    put(A, "public_html/index.php", PROBE)
    r, body = web("alice.example")
    d = json.loads(body)
    ok("a new account runs PHP without being set up", r.status == 200 and d["uid"] == 47000, body)
    ok("the visitor's address reaches the site", d["ip"] == "127.0.0.1", body)
    r, body = web("www.alice.example")
    ok("www works without being set up", r.status == 200 and json.loads(body)["host"] == "www.alice.example", body)
    r, body = web("alice.example", "/2026/hello-world/?p=1")
    d = json.loads(body)
    ok("an address without a file goes to index.php", d["uri"] == "/2026/hello-world/?p=1" and d["q"] == {"p": "1"}, body)
    r, body = web("alice.example", "/index.php/some/path?x=2")
    ok("PATH_INFO arrives", json.loads(body)["path_info"] == "/some/path" and json.loads(body)["q"] == {"x": "2"}, body)
    put(A, "public_html/a.css", "body{}\n" * 400)
    r, body = web("alice.example", "/a.css", headers={"Accept-Encoding": "gzip"}, raw=True)
    ok("styles are sent compressed", r.getheader("Content-Encoding") == "gzip" and len(body) < 400, dict(r.getheaders()))
    put(A, "public_html/img.jpg/real.txt", "x")
    for path, want in {"/.env": 404, "/.git/config": 404, "/img.jpg/real.txt/x.php": 200, "/old.phtml": 403, "/x.php5": 403}.items():
        put(A, "public_html/.env", "SECRET=1")
        put(A, "public_html/old.phtml", "<?php secret();")
        r, body = web("alice.example", path)
        ok(f"{path} answers {want}", r.status == want and "SECRET" not in body and "secret" not in body, f"{r.status} {body[:200]}")
    put(A, "public_html/.well-known/security.txt", "Contact: x")
    r, body = web("alice.example", "/.well-known/security.txt")
    ok("/.well-known is served", r.status == 200 and body == "Contact: x", body)

    boundary = "xyz"
    form = lambda size: (f'--{boundary}\r\nContent-Disposition: form-data; name="f"; filename="v.bin"\r\n\r\n'.encode()
                         + b"0" * size + f"\r\n--{boundary}--\r\n".encode())
    up = lambda size: web("alice.example", "/index.php", method="POST", body=form(size),
                          headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    r, body = up(20 << 20)
    ok("a 20 MiB upload arrives", r.status == 200 and json.loads(body)["file"]["f"] == [0, 20 << 20], body[:300])
    r, body = up(70 << 20)
    ok("an upload over the limit is refused", r.status == 413, r.status)

    # Settings, one change at a time; the rest stays.
    site = lambda expect=True, **c: agent("configure-site", A, expect=expect, Domain=c.pop("_domain", "alice.example"), Changes=c)
    site(MaxUploadMiB=8, MaxSeconds=300, Php={"memory_limit": "256M", "display_errors": "on", "date.timezone": "Asia/Tehran"})
    d = json.loads(web("alice.example")[1])
    ok("PHP has the new values", d["ini"]["memory_limit"] == "256M" and d["ini"]["upload_max_filesize"] == "8M"
       and d["ini"]["max_execution_time"] == "300" and d["ini"]["date.timezone"] == "Asia/Tehran", d["ini"])
    r, _ = up(20 << 20)
    ok("the web server has the new limit too", r.status == 413, r.status)
    agent("add-domain", A, Domain="shop.example", Kind="addon", DocrootRel="shop")
    put(A, "shop/index.php", PROBE)
    d2 = json.loads(web("shop.example")[1])
    ok("another site in the same PHP worker keeps its own values", d2["pid"] == json.loads(web("alice.example")[1])["pid"]
       and json.loads(web("shop.example")[1])["ini"]["memory_limit"] == "128M" and d2["ini"]["display_errors"] == "0", d2)
    site(Php={"display_errors": None})
    d = json.loads(web("alice.example")[1])
    ok("one PHP setting goes back, the others stay", d["ini"]["display_errors"] in ("", "0") and d["ini"]["memory_limit"] == "256M", d["ini"])

    for bad in ({"MaxUploadMiB": 5000}, {"Php": {"memory_limit": "4096M"}}, {"Php": {"auto_prepend_file": "/etc/passwd"}},
                {"DocrootRel": "mail"}, {"DocrootRel": "../lab_bob"}, {"DocrootRel": ".ssh"}, {"PhpVersion": "5.6"}, {"RedirectTarget": "https://x.example/"}):
        site(False, **bad)
    ok("settings the plan or the server cannot take are refused", True)
    ok("a refused change leaves the site as it was", json.loads(web("alice.example")[1])["ini"]["memory_limit"] == "256M")

    put(A, "public_html/pics/one.txt", "1")
    ok("folders are not listed", web("alice.example", "/pics/")[0].status == 404 or "one.txt" not in web("alice.example", "/pics/")[1])
    site(Rewrite="off", DirectoryListing=True, IndexFiles=["home.html", "index.php"], CacheDays=30)
    ok("folders are listed when the owner wants it", "one.txt" in web("alice.example", "/pics/")[1])
    ok("rewriting is off", web("alice.example", "/nothing/here")[0].status == 404)
    put(A, "public_html/home.html", "start")
    ok("the start page is the owner's choice", web("alice.example")[1] == "start")
    r = web("alice.example", "/a.css")[0]
    ok("browsers may keep styles", "max-age=2592000" in (r.getheader("Cache-Control") or ""), dict(r.getheaders()))
    ok("but not pages", "max-age" not in (web("alice.example", "/index.php")[0].getheader("Cache-Control") or ""))
    site(Rewrite="single-page", DirectoryListing=False)
    put(A, "public_html/index.html", "<div id=app>")
    ok("a single-page app answers its addresses", web("alice.example", "/users/7")[1] == "<div id=app>")
    sh("rm", "/home/lab_alice/public_html/index.html")
    ok("and gives 404, no loop, without its page", web("alice.example", "/users/7")[0].status == 404)

    site(Www="bare")
    r = web("www.alice.example", "/a?b=c")[0]
    ok("www sends visitors to the bare name", r.status == 301 and r.getheader("Location") == "http://alice.example/a?b=c", dict(r.getheaders()))
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=alice.example",
       "-addext", "subjectAltName=DNS:alice.example,DNS:www.alice.example", "-out", WORK / "c.pem", "-keyout", WORK / "k.pem")
    agent("install-tls-certificate", A, Domain="alice.example", CertPem=(WORK / "c.pem").read_text(), KeyPem=(WORK / "k.pem").read_text())
    site(ForceHttps=True, Www="www", IndexFiles=["index.php"], Rewrite="auto")
    r = web("alice.example", "/x")[0]
    ok("the bare name goes to https and www", r.status == 301 and r.getheader("Location") == "https://www.alice.example/x", dict(r.getheaders()))
    r, body = web("www.alice.example", "/x", tls=True)
    ok("https works and the site knows it", json.loads(body)["https"] == "on", body)
    r = web("alice.example", "/y", tls=True)[0]
    ok("also from https", r.status == 301 and r.getheader("Location") == "https://www.alice.example/y")
    (WORK / "acme" / ".well-known" / "acme-challenge").mkdir(parents=True)
    (WORK / "acme" / ".well-known" / "acme-challenge" / "tok").write_text("answer")
    ok("certificate checks are answered on every name", web("alice.example", "/.well-known/acme-challenge/tok")[1] == "answer"
       and web("www.alice.example", "/.well-known/acme-challenge/tok")[1] == "answer")

    agent("configure-site", A, Domain="shop.example", Changes={"PhpVersion": "none"})
    r, body = web("shop.example", "/index.php")
    ok("without PHP a script is never shown", r.status == 403 and "<?php" not in body, body[:200])
    agent("configure-site", A, Domain="shop.example", Changes={"DocrootRel": "shop/public", "PhpVersion": "8.4"})
    put(A, "shop/public/index.php", "<?php echo 'public';")
    ok("a site can move to another folder", web("shop.example")[1] == "public")
    agent("add-domain", A, Domain="old.example", Kind="redirect", RedirectTarget="https://alice.example/")
    agent("configure-site", A, Domain="old.example", Changes={"RedirectTarget": "https://shop.example/new", "RedirectStatus": 302})
    r = web("www.old.example", "/any")[0]
    ok("a redirect domain takes a new target", r.status == 302 and r.getheader("Location") == "https://shop.example/new")
    agent("configure-site", A, expect=False, Domain="old.example", Changes={"MaxUploadMiB": 9})
    d = agent("account-details", A)["details"]
    ok("the settings can be read back", d["domains"][0]["settings"]["Www"] == "www" and d["domains"][0]["settings"]["Php"]["memory_limit"] == "256M"
       and d["limits"]["DiskMiB"] == 64 and [x["domain"] for x in d["domains"]] == ["alice.example", "shop.example", "old.example"], json.dumps(d)[:600])


def file_service(agent):
    agent("create-account", B, UID=47001, Project=470001, Domain="bob.example", Plan="lab")
    agent("create-account", C, UID=47002, Project=470002, Domain="carol.example", Plan="lab")
    put(C, "public_html/a.css", "body{}")
    svc = f"coco-files-{C}.service"
    sh("systemctl", "stop", svc)
    ok("the service does not run before it is needed", unit(svc, "ActiveState") == "inactive")
    started = time.monotonic()
    st, r = files(C, {"op": "list", "path": "public_html"})
    took = time.monotonic() - started
    ok(f"the first request starts it ({took * 1000:.0f} ms with Python's own start)", st == 200 and any(e["name"] == "a.css" for e in r["result"]["entries"]), r)
    pid = int(unit(svc, "MainPID"))
    status = Path(f"/proc/{pid}/status").read_text()
    ok("it runs as the account, without privileges", "Uid:\t47002" in status and "CapEff:\t0000000000000000" in status and "NoNewPrivs:\t1" in status)
    ok("in the account's slice", f"coco-acct-{C}.slice" in Path(f"/proc/{pid}/cgroup").read_text())
    rss = next(int(l.split()[1]) for l in status.splitlines() if l.startswith("VmRSS"))
    ok(f"with little memory ({rss // 1024} MiB)", rss < 40_000)
    for who in (C, B, "www-data", "nobody"):
        st, why = files(C, {"op": "list"}, user=who)
        ok(f"{who} cannot connect to it", st == 0 and "PermissionError" in why, (st, why))
    r = sh("nsenter", "-t", pid, "-m", "ls", "/home", check=False)
    ok("other homes do not exist for it", r.stdout.split() == [C], r.stdout + r.stderr)
    r = sh("nsenter", "-t", pid, "-n", "ip", "-o", "link", check=False)
    ok("it has no network", r.stdout.count("\n") <= 1 and "eth" not in r.stdout, r.stdout)
    # Another program of the account may not take the socket over.
    r = sh("ls", f"/proc/{pid}/fd", user=C, check=False)
    ok("its open files are closed to the account's other programs", r.returncode != 0, r.stdout)

    st, r = files(C, method="PUT", path="/content?path=public_html/up/new.txt&parents=1", body=b"hello")
    p = Path(f"/home/{C}/public_html/up/new.txt")
    ok("a file is saved as the account's", st == 200 and p.read_text() == "hello" and p.stat().st_uid == 47002 and oct(p.stat().st_mode)[-3:] == "644", r)
    ok("and is on the site at once", web("carol.example", "/up/new.txt")[1] == "hello")
    for bad in ("../lab_bob/public_html", "/../../etc/passwd"):
        st, r = files(C, {"op": "info", "path": bad})
        ok(f"{bad} leads nowhere", st == 404, r)
    sh("ln", "-s", "/etc/passwd", f"/home/{C}/public_html/leak", user=C)
    st, r = files(C, {"op": "read", "path": "public_html/leak"})
    ok("a link out of the home is not followed", st == 403, r)

    # The account's quota: 64 MiB.
    st, r = files(C, {"op": "space"})
    ok("the space is the plan's, not the disk's", r["result"]["total_bytes"] <= 64 << 20 and r["result"]["total_files"] <= 5000, r)
    st, r = files(C, method="PUT", path="/content?path=big.bin", body=b"0" * (50 << 20))
    ok("50 MiB fit", st == 200, r[:300])
    st, r = files(C, method="PUT", path="/content?path=more.bin", body=b"0" * (30 << 20))
    ok("what does not fit is refused", st == 507 and b"disk space" in r and not Path(f"/home/{C}/more.bin").exists(), r[:300])
    st, r = files(C, {"op": "copy", "path": "big.bin", "to": "copy.bin"})
    ok("also for a copy", st == 507 and not Path(f"/home/{C}/copy.bin").exists(), r)
    st, r = files(C, {"op": "delete", "paths": ["big.bin"], "permanent": True})
    ok("deleting gives the space back", st == 200 and files(C, {"op": "space"})[1]["result"]["free_bytes"] > 40 << 20, r)

    agent("suspend-account", C, Reason="test")
    st, why = files(C, {"op": "list"})
    ok("a suspended account has no file manager", st == 0 and unit(svc, "ActiveState") in ("inactive", "failed"), (st, why))
    agent("open-files", C, expect=False)
    agent("resume-account", C)
    ok("it is back after resuming", files(C, {"op": "list"})[0] == 200)
    # Broken by hand, as after a half-finished upgrade.
    sh("systemctl", "stop", f"coco-files-{C}.socket", svc)
    (UNITS / f"coco-files-{C}.socket").unlink()
    ok("without its socket it is gone", files(C, {"op": "list"})[0] == 0)
    agent("open-files", C)
    ok("the panel can have it repaired", files(C, {"op": "list"})[0] == 200)
    sh("pkill", "-KILL", "-f", f"serve --home /home/{C}", user=C)
    time.sleep(0.5)
    ok("killed by the account, it starts again", files(C, {"op": "list"})[0] == 200)


def own_address(agent):
    """An address of the account's own: only its sites answer there."""
    sh("ip", "address", "add", f"{OWN_IP}/32", "dev", "lo")
    put(B, "public_html/index.html", "bob")
    put(C, "public_html/index.html", "carol")

    def at(address, host):
        c = http.client.HTTPConnection(address, HTTP, timeout=20)
        c.request("GET", "/", headers={"Host": host})
        r = c.getresponse()
        return r.status, r.read().decode(errors="replace")

    def shows(address, host, want):  # nginx's old workers may take a request or two more
        for _ in range(50):
            got = at(address, host)
            if got == want:
                break
            time.sleep(0.1)
        return got

    agent("configure-addresses", B, Addresses={"Ipv4": OWN_IP})
    for what, address, host, want in (
        ("the account's own address shows its main site", OWN_IP, OWN_IP, (200, "bob")),
        ("also under its name", OWN_IP, "bob.example", (200, "bob")),
        ("another account's site does not answer there", OWN_IP, "carol.example", (200, "bob")),
        ("the shared address still has the site", "127.0.0.1", "bob.example", (200, "bob")),
        ("and the other account's", "127.0.0.1", "carol.example", (200, "carol")),
    ):
        got = shows(address, host, want)
        ok(what, got == want, got)
    for name in ("bob.example", "alice.example"):
        try:
            with socket.create_connection((OWN_IP, HTTPS), 10) as s:
                cert = ssl._create_unverified_context().wrap_socket(s, server_hostname=name).getpeercert(True)
        except (ssl.SSLError, ConnectionError) as e:
            cert = None
            print("     ", e)
        ok(f"without a certificate for the main site, https for {name} is refused there", cert is None)
    agent("configure-addresses", C, expect=False, Addresses={"Ipv4": OWN_IP})
    ok("an address belongs to one account", True)
    agent("configure-addresses", B, Addresses={})
    got = shows(OWN_IP, "carol.example", (200, "carol"))
    ok("taken away, the address is like the shared one again", got == (200, "carol") and at(OWN_IP, OWN_IP)[0] == 404, got)


def cleanup():
    sh("ip", "address", "del", f"{OWN_IP}/32", "dev", "lo", check=False)
    for a in (A, B, C):
        for u in UNITS.glob(f"coco-*{a}*"):
            if u.is_file():
                sh("systemctl", "disable", "--now", u.name, check=False)
        sh("systemctl", "stop", f"coco-acct-{a}.slice", check=False)
        sh("pkill", "-KILL", "-u", a, check=False)
        for u in list(UNITS.glob(f"coco-*{a}*")):
            u.unlink() if u.is_file() else shutil.rmtree(u)
        sh("userdel", a, check=False)
        shutil.rmtree(Path("/home") / a, ignore_errors=True)
    for uid in (47000, 47001, 47002):
        shutil.rmtree(UNITS / f"user-{uid}.slice.d", ignore_errors=True)
    sh("systemctl", "stop", "coco-labagent.socket", "coco-labfront.service", check=False)
    # The rules around the server's own services, which came with the first account.
    sh("systemctl", "disable", "--now", "coco-app-ports.service", check=False)
    sh("nft", "delete", "table", "inet", "coco_apps", check=False)
    (UNITS / "coco-app-ports.service").unlink(missing_ok=True)
    for u in UNITS.glob("coco-lab*"):
        u.unlink()
    sh("systemctl", "daemon-reload")
    sh("systemctl", "reset-failed", check=False)
    if (WORK / "home.img").exists():
        sh("umount", "/home", check=False)
    shutil.rmtree(WORK, ignore_errors=True)
    sh("userdel", PANEL, check=False)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("agent", type=Path)
    p.add_argument("files", type=Path)
    p.add_argument("--keep", action="store_true", help="leave everything in place for a look")
    args = p.parse_args()
    need_fresh_system()
    agent = Agent()
    try:
        setup(args.agent.resolve(), args.files.resolve())
        # Both halves use accounts of their own, so they run side by side.
        failed = []

        def run(part):
            try:
                part(agent)
            except BaseException as e:
                failed.append(f"{part.__name__}: {e}")

        parts = [threading.Thread(target=run, args=(p,)) for p in (sites, file_service)]
        for t in parts:
            t.start()
        for t in parts:
            t.join()
        if failed:
            raise SystemExit("\n".join(failed))
        own_address(agent)
        agent("terminate-account", A)
        ok("a terminated account leaves no units", not list(UNITS.glob(f"coco-*{A}*")) and not Path(f"/run/coco-files/{A}.sock").exists(),
           list(UNITS.glob(f"coco-*{A}*")))
        ok("its neighbour is untouched", files(B, {"op": "list"})[0] == 200)
        print(f"{len(passed)} checks passed")
    finally:
        if not args.keep:
            cleanup()


if __name__ == "__main__":
    main()
