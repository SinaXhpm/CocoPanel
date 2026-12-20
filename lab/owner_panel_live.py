"""Live test of everything an account's owner does in the panel, through the
whole chain: management web server, panel, agent, and the real services.

Run as root in a disposable Debian 13 system with systemd, nginx, php8.4-fpm
(with mysqli and pgsql), mariadb-server, postgresql, pure-ftpd, openssh,
curl, acl, quota and e2fsprogs, and the binaries built from this tree:

    python3 owner_panel_live.py ADIOS_AGENT ADIOS_FILES ADIOS_PANEL ADIOS_ACCOUNT_ID

It makes one account named lab_dora, answers on ports 22078 and 22083 next to
the front web server of sites_files_live.py, sets the FTP server up with
deploy/ftp/pure-ftpd.sh, and removes everything again.
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import struct
import subprocess
import threading
import time
from urllib.parse import parse_qs, quote, urlparse

import sites_files_live as base
from sites_files_live import PANEL, UNITS, WORK, ok, sh, web

REPO = Path(__file__).resolve().parent.parent
D = "lab_dora"
HOME = Path("/home") / D
PANEL_PORT, DISK_PORT = 22083, 22078
PASSWORD = secrets.token_urlsafe(18)


def totp(secret, at):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(at) // 30), hashlib.sha1).digest()
    o = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def https(port, method, path, body=None, headers=None):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=70, context=ssl._create_unverified_context())
    try:
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        return r, r.read()
    finally:
        c.close()


class Login:
    """One signed-in browser."""

    def __init__(self, user, password):
        r, body = https(PANEL_PORT, "POST", "/api/v1/auth/login", json.dumps({"username": user, "password": password}), {"Content-Type": "application/json"})
        if r.status != 200:
            raise SystemExit(f"login {user}: {r.status} {body}")
        self.headers = {"Cookie": r.getheader("Set-Cookie").split(";")[0], "X-CSRF-Token": json.loads(body)["csrf_token"]}

    def raw(self, method, url, body=None, /, **headers):
        return https(PANEL_PORT, method, url, body, {**self.headers, **{k.replace("_", "-"): v for k, v in headers.items()}})

    def __call__(self, method, url, /, want=200, **body):
        r, data = self.raw(method, url, json.dumps(body) if method != "GET" else None)
        out = json.loads(data or b"{}")
        if want and r.status != want:
            raise SystemExit(f"FAILED: {method} {url} {body}: {r.status} {out}")
        return out


def start_panel(panel_bin, ids_bin):
    """The panel and its web server, with the shipped configuration."""
    for d in ("panel", "ids"):
        sh("install", "-d", "-m", "0700", "-o", PANEL, "-g", PANEL, WORK / d)
    for d in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (WORK / "mgmt" / d).mkdir(parents=True)
    for name, src in (("adios-panel", panel_bin), ("adios-account-id", ids_bin)):
        sh("install", "-m", "0755", src, WORK / name)
    sh(WORK / "adios-account-id", "init", "-state", WORK / "ids", "-uid-range", "47000-47999", "-project-range", "470000-470999", user=PANEL)
    sh("env", f"ADIOS_PANEL_PASSWORD={PASSWORD}", WORK / "adios-panel", "bootstrap", "-state", WORK / "panel", "-username", "boss", "-role", "admin", "-owner", "root", user=PANEL)
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=panel.lab.example",
       "-keyout", WORK / "host.key", "-out", WORK / "host.pem")
    conf = (REPO / "deploy/nginx/adios-management.conf").read_text()
    for port in ("2078", "2080", "2082", "2083", "2086", "2087", "2095", "2096", "2222"):
        conf = re.sub(rf"\b{port}\b", str(20000 + int(port)), conf)
    for old, new in {"user adios-management;": "user www-data;", "/run/adios-management-nginx.pid": f"{WORK}/mgmt.pid", "/run/adios-panel.sock": f"{WORK}/panel.sock",
                     "/etc/adios/management-chain.pem": f"{WORK}/host.pem", "/etc/adios/management-key.pem": f"{WORK}/host.key",
                     "/var/lib/adios-management-nginx": f"{WORK}/mgmt", "/var/log/nginx/": f"{WORK}/"}.items():
        if old not in conf:
            raise SystemExit(f"the shipped configuration has no {old}")
        conf = conf.replace(old, new)
    (WORK / "mgmt.conf").write_text(conf)
    sh("nginx", "-t", "-c", WORK / "mgmt.conf")
    (UNITS / "adios-labpanel.socket").write_text(f"[Socket]\nListenStream={WORK}/panel.sock\nSocketUser=www-data\nSocketMode=0600\n")
    (UNITS / "adios-labpanel.service").write_text(
        f"[Service]\nUser={PANEL}\nExecStart={WORK}/adios-panel serve -systemd-socket -state {WORK}/panel -agent-socket {WORK}/agent.sock "
        f"-identity-dir {WORK}/ids -guard-socket=\nProtectSystem=strict\nProtectHome=yes\nReadWritePaths={WORK}/panel {WORK}/ids\nNoNewPrivileges=yes\nMemoryAccounting=yes\n")
    (UNITS / "adios-labmgmt.service").write_text(f"[Service]\nExecStart=/usr/sbin/nginx -g 'daemon off;' -c {WORK}/mgmt.conf\n")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "start", "adios-labpanel.socket", "adios-labmgmt.service")
    for attempt in range(60):
        try:
            return ok("the panel answers behind its web server", https(PANEL_PORT, "GET", "/api/v1/health")[0].status == 200)
        except OSError:
            time.sleep(0.1)
    raise SystemExit(sh("systemctl", "status", "--no-pager", "adios-labmgmt.service", check=False).stdout)


def settings(dora):
    s = dora("GET", f"/api/v1/settings?account={D}")
    byname = {x["name"]: x for g in s["groups"] for x in g["settings"]}
    ok("the owner sees every setting with its value", byname["max_upload_mib"]["value"] == 64 and byname["php_version"]["value"] == "8.4" and len(byname) > 30, sorted(byname))
    base.put(D, "public_html/index.php", base.PROBE)
    dora("POST", "/api/v1/settings", account=D, set={"max_upload_mib": 200, "php.memory_limit": 256, "php.date.timezone": "Europe/Berlin", "www": "bare"})
    ini = json.loads(web("dora.example")[1])["ini"]
    ok("a change in the panel reaches PHP", ini["upload_max_filesize"] == "200M" and ini["memory_limit"] == "256M" and ini["date.timezone"] == "Europe/Berlin", ini)
    ok("and the web server", web("www.dora.example")[0].status == 301)
    r = dora("POST", "/api/v1/settings", want=400, account=D, set={"php.memory_limit": 4096})
    ok("a wrong value is explained", "32 to 384 MiB" in r["error"], r)
    dora("POST", "/api/v1/settings", account=D, set={"docroot": "sites/shop"})
    base.put(D, "sites/shop/index.php", "<?php echo 'moved';")
    ok("the site moved to a new folder", (HOME / "sites/shop").stat().st_uid == HOME.stat().st_uid and web("dora.example")[1] == "moved")
    dora("POST", "/api/v1/settings", account=D, set={"docroot": "public_html"}, reset=["www", "max_upload_mib"])
    ok("settings go back to their defaults", json.loads(web("www.dora.example")[1])["ini"]["upload_max_filesize"] == "64M")


def panel_files(dora):
    data = os.urandom(1 << 20) * 40
    start = time.monotonic()
    r, body = dora.raw("PUT", f"/api/v1/files/content?account={D}&path=big.bin", data)
    up = time.monotonic() - start
    ok(f"40 MiB are saved through the panel ({40 / up:.0f} MiB/s)", r.status == 200 and (HOME / "big.bin").stat().st_size == len(data), body[:300])
    start = time.monotonic()
    r, body = dora.raw("GET", f"/api/v1/files/download?account={D}&path=big.bin")
    ok(f"and come back the same ({40 / (time.monotonic() - start):.0f} MiB/s)", body == data)
    r, body = dora.raw("GET", f"/api/v1/files/download?account={D}&path=big.bin", Range="bytes=1000-1999")
    ok("a download can be continued", r.status == 206 and body == data[1000:2000])
    r, body = dora.raw("PUT", f"/api/v1/files/content?account={D}&path=more.bin", data)
    ok("more than the plan's space is refused", r.status == 507 and json.loads(body)["code"] == "no-space", (r.status, body[:200]))
    stored = list((WORK / "mgmt").rglob("*"))
    ok("no part of a file is stored on the way", not [p for p in stored if p.is_file()], stored)
    peak = int(sh("systemctl", "show", "-P", "MemoryPeak", "adios-labpanel.service").stdout)
    ok(f"the panel needed little memory ({peak >> 20} MiB)", peak < 120 << 20)
    dora("POST", "/api/v1/files/action", account=D, op="delete", path="big.bin", permanent=True)
    up = dora("POST", "/api/v1/files/uploads", want=201, account=D, dest="public_html/v/film.bin", size=20 << 20, parents=True)
    for off in (0, 16 << 20):
        part = data[off:min(off + (16 << 20), 20 << 20)]
        r, body = dora.raw("PUT", f"/api/v1/files/uploads/{up['id']}?offset={off}", part)
        ok(f"a piece of an upload at {off >> 20} MiB", r.status == 200, body[:200])
    r, body = dora.raw("POST", f"/api/v1/files/uploads/{up['id']}/finish", json.dumps({"parents": True}))
    ok("the upload is on the site", r.status == 200 and web("dora.example", "/v/film.bin", raw=True)[1] == data[:20 << 20], body[:200])
    dora("POST", "/api/v1/files/action", account=D, op="delete", path="public_html/v", permanent=True)


def cron(dora):
    base.put(D, "job.php", "<?php echo 'hello from ', get_current_user(), ' 100%', PHP_EOL; file_put_contents('/home/lab_dora/ran', $argv[1]); exit(3);")
    out = dora("POST", "/api/v1/cron", account=D, op="add", schedule="*/5 * * * *", command="php ~/job.php a%20b >/dev/null 2>&1")
    ok("a cron job takes a crontab line", out["name"] == "job" and out["jobs"][0]["next_run"] > time.time() - 1 and out["jobs"][0]["when"] == "Every 5 minutes", out)
    ok("it runs at most 5 minutes from now", out["jobs"][0]["next_run"] - time.time() <= 300, out)
    dora("POST", "/api/v1/cron", account=D, op="run", name="job")
    for _ in range(50):
        job = dora("GET", f"/api/v1/cron?account={D}")["jobs"][0]
        if not job["running"] and job.get("last_run"):
            break
        time.sleep(0.1)
    ok("it ran as asked, and its failure shows", (HOME / "ran").read_text() == "a%20b" and job["last_ok"] is False and job["exit_code"] == 3, job)
    log = dora("GET", f"/api/v1/cron/log?account={D}&name=job")["lines"]
    ok("what it printed can be read", any("hello from lab_dora 100%" in line for line in log), log)
    dora("POST", "/api/v1/cron", account=D, op="delete", name="job")
    ok("a deleted job leaves no units", not list(UNITS.glob(f"adios-cron-{D}-*")))
    dora("POST", "/api/v1/cron", want=400, account=D, op="add", schedule="61 * * * *", command="php job.php")


CONNECT = """<?php mysqli_report(MYSQLI_REPORT_OFF); $q = $_GET;
$m = @new mysqli('localhost', $q['db'], $q['my'], $q['db']);
$p = @pg_connect("host=localhost dbname={$q['db']} user={$q['db']} password={$q['pg']}");
if ($p) { @pg_query($p, 'CREATE TABLE IF NOT EXISTS t (a int)'); }
echo json_encode(['my' => $m->connect_errno ? $m->connect_error : ($m->query('CREATE TABLE IF NOT EXISTS t (a int)') ? 'ok' : $m->error),
  'pg' => $p ? (pg_last_error($p) ?: 'ok') : 'no']);
"""


def databases(dora):
    base.put(D, "public_html/db.php", CONNECT)
    pw = {}
    for engine in ("mariadb", "postgresql"):
        out = dora("POST", "/api/v1/databases", account=D, op="add", name="shop", engine=engine)
        pw[engine] = out["password"]
        ok(f"{engine}: one request makes database, user and password", out["database"]["name"] == "lab_dora_shop")

    def connect(my, pg):
        return json.loads(web("dora.example", f"/db.php?db=lab_dora_shop&my={quote(my)}&pg={quote(pg)}")[1])

    r = connect(pw["mariadb"], pw["postgresql"])
    ok("the site works with both", r == {"my": "ok", "pg": "ok"}, r)
    new = {e: dora("POST", "/api/v1/databases", account=D, op="password", name="shop", engine=e)["password"] for e in pw}
    r, r2 = connect(pw["mariadb"], pw["postgresql"]), connect(new["mariadb"], new["postgresql"])
    ok("a new password ends the old one", "denied" in r["my"] and r["pg"] == "no" and r2 == {"my": "ok", "pg": "ok"}, (r, r2))
    left = sh("mariadb", "-N", "-e", "SHOW DATABASES", check=False).stdout
    ok("the database is there", "lab_dora_shop" in left, left)
    for engine in pw:
        dora("POST", "/api/v1/databases", account=D, op="delete", name="shop", engine=engine)
    left = sh("mariadb", "-N", "-e", "SHOW DATABASES; SELECT user FROM mysql.user").stdout + sh("psql", "-tAc", "SELECT datname FROM pg_database UNION SELECT rolname FROM pg_roles", user="postgres").stdout
    ok("deleting takes database and user away, also while in use", "lab_dora_shop" not in left, left)


def ftp(dora):
    key = (WORK / "host.key").read_text() + (WORK / "host.pem").read_text()
    Path("/etc/ssl/private/pure-ftpd.pem").write_text(key)
    Path("/etc/ssl/private/pure-ftpd.pem").chmod(0o600)
    sh("bash", REPO / "deploy/ftp/pure-ftpd.sh")
    sh("systemctl", "unmask", "pure-ftpd.service", check=False)
    sh("systemctl", "restart", "pure-ftpd.service")
    out = dora("POST", "/api/v1/ftp", account=D, op="add", login="designer", folder="public_html", quota_mib=5)
    login, pw = out["login"], out["password"]

    def curl(*args, user=f"{login}:{pw}", tls=True):
        return sh("curl", "-sS", "-m", "15", "-k", *(["--ssl-reqd"] if tls else []), "-u", user, *args, check=False)

    r = curl("ftp://127.0.0.1/")
    ok("an FTP login made in the panel works", r.returncode == 0 and "index.php" in r.stdout, r.stdout + r.stderr)
    (WORK / "up.html").write_text("<b>ftp</b>")
    r = curl("-T", WORK / "up.html", "ftp://127.0.0.1/up.html")
    up = HOME / "public_html/up.html"
    ok("a file sent over FTP is on the site", r.returncode == 0 and web("dora.example", "/up.html")[1] == "<b>ftp</b>" and up.stat().st_uid == HOME.stat().st_uid, r.stderr)
    r = curl("ftp://127.0.0.1/%2e%2e/%2e%2e/%2e%2e/etc/passwd")
    ok("the login cannot leave its folder", r.returncode != 0 and "root:" not in r.stdout, r.stdout)
    r = curl("ftp://127.0.0.1/", tls=False)
    ok("without encryption the FTP server refuses", r.returncode != 0, r.stdout)
    r = curl("ftp://127.0.0.1/", user=f"{D}:{PASSWORD}")
    ok("the account's own name and password open its home", r.returncode == 0 and "public_html" in r.stdout, r.stdout + r.stderr)
    own = [x for x in dora("GET", f"/api/v1/ftp?account={D}")["logins"] if x["own"]]
    ok("and that login is in the list", len(own) == 1 and own[0]["login"] == D and own[0]["folder"] == "", own)
    r = sh("curl", "-sS", "-m", "15", "-k", "--ssl-reqd", "-u", "root:x", "ftp://127.0.0.1/", check=False)
    ok("system users have no FTP", r.returncode != 0, r.stdout)
    (WORK / "large").write_bytes(b"0" * (8 << 20))
    r = curl("-T", WORK / "large", "ftp://127.0.0.1/large")
    ok("a login's own limit holds", r.returncode != 0 and not ((HOME / "public_html/large").exists() and (HOME / "public_html/large").stat().st_size > 5 << 20), r.stderr)
    new = dora("POST", "/api/v1/ftp", account=D, op="password", login="designer")["password"]
    ok("a new password ends the old one over FTP", curl("ftp://127.0.0.1/").returncode != 0 and curl("ftp://127.0.0.1/", user=f"{login}:{new}").returncode == 0)
    dora("POST", "/api/v1/ftp", account=D, op="delete", login="designer")
    ok("a deleted login is gone", curl("ftp://127.0.0.1/", user=f"{login}:{new}").returncode != 0)


def ssh_keys(dora):
    out = dora("POST", "/api/v1/ssh-keys", account=D, op="generate", name="Lab laptop")
    key = WORK / "id"
    key.write_text(out["private_key"])
    key.chmod(0o600)
    # The account's login shells, as the installer puts them, and the rules
    # the agent wrote for the account.
    sh("install", "-D", "-m", "0755", REPO / "deploy/jail/adios-jail", "/usr/local/lib/adios/adios-jail")
    sh("install", "-m", "0755", REPO / "deploy/jail/adios-sftp-shell", REPO / "deploy/jail/adios-jail-shell", "/usr/local/bin/")
    (WORK / "sshd.conf").write_text(f"Port 22022\nListenAddress 127.0.0.1\nHostKey {WORK}/hostkey\nPidFile {WORK}/sshd.pid\n"
                                    f"StrictModes yes\nPasswordAuthentication no\nUsePAM no\nSubsystem sftp /usr/lib/openssh/sftp-server\nInclude {WORK}/sshd/*.conf\n")
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", WORK / "hostkey")
    Path("/run/sshd").mkdir(exist_ok=True)
    sh("/usr/sbin/sshd", "-f", WORK / "sshd.conf")
    try:
        def sftp():
            return sh("sftp", "-q", "-b", "-", "-P", "22022", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={WORK}/known", "-o", "BatchMode=yes",
                      f"{D}@127.0.0.1", text="ls public_html\n", check=False)
        r = sftp()
        ok("a key made in the panel opens SFTP", r.returncode == 0 and "index.php" in r.stdout, r.stdout + r.stderr)
        dora("POST", "/api/v1/settings", account=D, set={"access.ssh_keys_only": True, "access.shell": "jailed"})
        sh("pkill", "-HUP", "-F", WORK / "sshd.pid")
        time.sleep(0.5)
        ok("changing the access keeps the keys", len(dora("GET", f"/api/v1/ssh-keys?account={D}")["keys"]) == 1 and sftp().returncode == 0)
        r = sh("ssh", "-p", "22022", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={WORK}/known", "-o", "BatchMode=yes", f"{D}@127.0.0.1", "id -un; ls /home", check=False)
        ok("with the terminal allowed, the key opens one, inside the account", r.stdout.split() == [D, D], r.stdout + r.stderr)
        dora("POST", "/api/v1/ssh-keys", account=D, op="delete", fingerprint=out["key"]["fingerprint"])
        ok("a deleted key opens nothing", sftp().returncode != 0)
    finally:
        sh("pkill", "-F", WORK / "sshd.pid", check=False)


def web_disk(dora):
    out = dora("POST", "/api/v1/webdisk", account=D, op="add", login="laptop")
    auth = f"{out['login']['username']}:{out['password']}"
    basic = {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()}
    host = f"localhost:{DISK_PORT}"

    def dav(method, path, body=None, want=None, port=DISK_PORT, **headers):
        r, data = https(port, method, path, body, {"Host": host, **basic, **{k.replace("_", "-"): v for k, v in headers.items()}})
        if want and r.status != want:
            raise SystemExit(f"FAILED: {method} {path}: {r.status} {data[:300]}")
        return r, data

    ok("the Web Disk's address has its own port", out["url"].endswith(":2078/"), out)
    r, data = https(DISK_PORT, "PROPFIND", "/", headers={"Host": host})
    ok("it asks for a login", r.status == 401 and r.getheader("WWW-Authenticate", "").startswith("Basic"))
    _, data = dav("PROPFIND", "/", want=207, Depth="1")
    ok("it lists the home", b"/public_html/" in data, data[:400])
    dav("MKCOL", "/disk", want=201)
    blob = os.urandom(1 << 20) * 30
    start = time.monotonic()
    dav("PUT", "/disk/a%20b.bin", blob, want=201)
    took = time.monotonic() - start
    ok(f"30 MiB are stored as the account's file ({30 / took:.0f} MiB/s)", (HOME / "disk/a b.bin").stat().st_uid == HOME.stat().st_uid and (HOME / "disk/a b.bin").stat().st_size == len(blob))
    dav("MOVE", "/disk/a%20b.bin", want=201, Destination=f"https://{host}/disk/c.bin")
    r, data = dav("GET", "/disk/c.bin", want=200)
    ok("a renamed file comes back whole", data == blob and r.getheader("Content-Disposition") == "attachment")
    r, data = dav("PUT", "/disk/too-much.bin", blob + blob)
    ok("a full account says so, and keeps nothing", r.status == 507 and not (HOME / "disk/too-much.bin").exists(), (r.status, data[:200]))
    r, data = dav("LOCK", "/disk/c.bin", '<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>x</D:owner></D:lockinfo>', want=200, Timeout="Second-60")
    token = r.getheader("Lock-Token")
    ok("a locked file is closed to others", dav("PUT", "/disk/c.bin", b"x")[0].status == 423)
    dav("UNLOCK", "/disk/c.bin", want=204, Lock_Token=token)
    dav("DELETE", "/disk", want=204)
    ok("a folder is deleted", not (HOME / "disk").exists())
    r, data = https(PANEL_PORT, "PROPFIND", "/", headers={**basic, "X-Adios-Service": "webdisk"})
    ok("a client cannot name the service itself", r.status in (404, 405) and b"DAV:" not in data, (r.status, data[:200]))
    r, data = https(DISK_PORT, "GET", "/api/v1/health", headers={"Host": host})
    ok("the panel does not answer on the Web Disk's port", r.status == 401)
    # What a desktop does: many small requests at once.
    start, bad = time.monotonic(), []

    def many():
        for _ in range(25):
            if dav("PROPFIND", "/public_html/", Depth="1")[0].status != 207:
                bad.append(1)

    threads = [threading.Thread(target=many) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    ok(f"200 listings from 8 windows ({200 / (time.monotonic() - start):.0f} per second)", not bad)
    return dav


def cleanup():
    sh("systemctl", "stop", "adios-labmgmt.service", "adios-labpanel.socket", "adios-labpanel.service", check=False)
    sh("systemctl", "stop", "pure-ftpd.service", check=False)
    sh("systemctl", "mask", "pure-ftpd.service", check=False)
    for d in sh("mariadb", "-N", "-e", "SHOW DATABASES", check=False).stdout.split():
        if d.startswith("lab_dora_"):
            sh("mariadb", "-e", f"DROP DATABASE `{d}`", check=False)
    base.A, keep = D, base.A
    base.cleanup()
    base.A = keep


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("agent", "files", "panel", "ids"):
        p.add_argument(name, type=Path)
    p.add_argument("--keep", action="store_true", help="leave everything in place for a look")
    args = p.parse_args()
    base.need_fresh_system()
    try:
        base.setup(args.agent.resolve(), args.files.resolve(), ManageDatabases=True, ManageFtp=True, plan={"MaxShell": "jailed", "MaxDatabases": 5})
        start_panel(args.panel.resolve(), args.ids.resolve())
        boss = Login("boss", PASSWORD)
        uri = boss("POST", "/api/v1/auth/totp/setup")["otpauth_uri"]
        boss("POST", "/api/v1/auth/totp/enable", code=totp(parse_qs(urlparse(uri).query)["secret"][0], time.time()))
        boss("POST", "/api/v1/accounts", want=201, account=D, domain="dora.example", plan="lab", password=PASSWORD)
        dora = Login(D, PASSWORD)
        settings(dora)
        failed = []

        def run(*parts):
            try:
                for part in parts:
                    part(dora)
            except BaseException as e:
                failed.append(f"{part.__name__}: {e}")

        # They touch different things; the two that fill the disk take turns.
        lanes = [threading.Thread(target=run, args=parts) for parts in ((panel_files, web_disk), (cron, databases), (ftp, ssh_keys))]
        [t.start() for t in lanes]
        [t.join() for t in lanes]
        if failed:
            raise SystemExit("\n".join(failed))
        disk = dora("POST", "/api/v1/webdisk", account=D, op="password", login="laptop")["password"]
        auth = {"Authorization": "Basic " + base64.b64encode(f"{D}_laptop:{disk}".encode()).decode()}
        own = ("curl", "-sS", "-m", "15", "-k", "--ssl-reqd", "-u")
        boss("POST", "/api/v1/accounts/action", account=D, action="set-password", password=PASSWORD + "2")
        ok("the account's new password counts for FTP too", sh(*own, f"{D}:{PASSWORD}", "ftp://127.0.0.1/", check=False).returncode != 0
           and sh(*own, f"{D}:{PASSWORD}2", "ftp://127.0.0.1/", check=False).returncode == 0)
        boss("POST", "/api/v1/accounts/action", account=D, action="suspend", reason="test")
        ok("a suspended account has no FTP", sh(*own, f"{D}:{PASSWORD}2", "ftp://127.0.0.1/", check=False).returncode != 0)
        ok("a suspended account's Web Disk is closed", https(DISK_PORT, "PROPFIND", "/", headers=auth)[0].status == 403)
        boss("POST", "/api/v1/accounts/action", account=D, action="resume")
        ok("FTP works again after resuming", sh(*own, f"{D}:{PASSWORD}2", "ftp://127.0.0.1/", check=False).returncode == 0)
        ok("and so does the Web Disk", https(DISK_PORT, "PROPFIND", "/", headers={**auth, "Depth": "0"})[0].status == 207)
        boss("POST", "/api/v1/accounts/action", account=D, action="terminate")
        ok("a terminated account has no FTP", sh(*own, f"{D}:{PASSWORD}2", "ftp://127.0.0.1/", check=False).returncode != 0)
        ok("and leaves nothing behind", not HOME.exists() and not list(UNITS.glob(f"adios-*{D}*")) and https(DISK_PORT, "PROPFIND", "/", headers=auth)[0].status == 401,
           list(UNITS.glob(f"adios-*{D}*")))
        print(f"{len(base.passed)} checks passed")
    except SystemExit:
        print(sh("journalctl", "-u", "adios-labpanel.service", "-u", "adios-labagent@*", "-n", "30", "--no-pager", "-o", "cat", check=False).stdout)
        raise
    finally:
        if not args.keep:
            cleanup()


if __name__ == "__main__":
    main()
