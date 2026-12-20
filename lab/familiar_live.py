"""Live test of what administrators know from cPanel, WHM and DirectAdmin: the
old addresses and ports through the shipped nginx configuration, and whmapi1,
uapi, whmlogin, da and /scripts against a running panel.

Run as root on a disposable Debian 13 system with nginx, openssl and util-linux:

    python3 familiar_live.py ADIOS_PANEL ADIOS_ACCOUNT_ID

Everything runs in namespaces of its own (network, mounts, processes and
hostname), so it changes nothing on the system and needs no free port. The
root agent is played by this script; the other parts are the real ones.
"""

import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

REPO = Path(__file__).resolve().parent.parent
HOST = "panel.lab.example"
PANEL_SOCKET = "/run/adios-panel.sock"
failures = []


def ok(what, good, detail=""):
    print(("ok   " if good else "FAIL ") + what + ("" if good else f": {detail}"), flush=True)
    if not good:
        failures.append(what)


def sh(*args, check=True, **kw):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=60, **kw)
    if check and r.returncode:
        raise SystemExit(f"{args}: {r.stdout}{r.stderr}")
    return r


# The system

def namespace():
    """Puts empty folders over the ones the test writes to."""
    sh("mount", "--make-rprivate", "/")
    sh("hostname", HOST)
    sh("ip", "link", "set", "lo", "up")
    nginx = Path(tempfile.mkdtemp(dir="/dev/shm"))
    shutil.copytree("/etc/nginx", nginx / "n", symlinks=True)
    for d in ("/run", "/etc/adios", "/usr/local", "/var/lib", "/var/log"):
        Path(d).mkdir(exist_ok=True)
        sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", d)
    sh("mount", "--bind", nginx / "n", "/etc/nginx")
    for old in list(Path("/etc/nginx/sites-enabled").glob("*")) + list(Path("/etc/nginx/conf.d").glob("*")):
        old.unlink()
    # The users, only in here.
    for name, lines in (("passwd", "adios-panel:x:60001:60001::/nonexistent:/usr/sbin/nologin\nadios-management:x:60002:60002::/nonexistent:/usr/sbin/nologin\n"),
                        ("group", "adios-panel:x:60001:\nadios-management:x:60002:\n")):
        old = [x for x in Path("/etc", name).read_text().splitlines(True) if not x.startswith(("adios-panel:", "adios-management:"))]
        (nginx / name).write_text("".join(old) + lines)
        sh("mount", "--bind", nginx / name, f"/etc/{name}")
    for d in ("/usr/local/bin", "/usr/local/sbin", "/var/log/nginx", "/var/log/adios-web", "/var/lib/nginx", "/var/lib/adios-management-nginx",
              "/var/lib/adios-acme/.well-known/acme-challenge", "/var/lib/roundcube/public_html", "/etc/nginx/adios-sites.d", "/run/lock"):
        Path(d).mkdir(parents=True, exist_ok=True)
    for d in ("adios-panel", "adios-account-id"):
        sh("install", "-d", "-m", "0700", "-o", "adios-panel", "-g", "adios-panel", f"/var/lib/{d}")


def agent():
    """Plays the root agent: says yes, and knows one plan and two services."""
    def answer(req):
        match req["Action"]:
            case "host-health":
                return {"fqdn": HOST, "stats": {"load1": 0.5, "load5": 0.25, "load15": 0.1}}
            case "list-plans":
                return {"plans": {"starter": {"DiskMiB": 2048, "MaxDomains": 5}}}
            case "service-status" | "service-action":
                return {"services": [{"unit": "nginx.service", "load": "loaded", "active": "active"}]}
            case "account-details":
                return {"home": "/home/" + req["Account"], "domains": [{"domain": "shop.example", "kind": "main", "docroot": "public_html", "php_version": "8.4"}]}
            case "start-backup":
                folder = Path("/var/backups/adios", req["Account"], "job1")
                folder.mkdir(parents=True, exist_ok=True)
                (folder / f"cpmove-{req['Account']}.tar.gz").write_text("backup")
                return {"job": "job1", "kind": "backup", "state": "queued"}
            case "list-backups":
                return {"backups": [{"id": "job1", "file": f"cpmove-{req['Account']}.tar.gz", "status": {"state": "done"}}]}
        return None

    s = socket.socket(socket.AF_UNIX)
    s.bind("/run/adios-agent.sock")
    os.chmod("/run/adios-agent.sock", 0o666)
    s.listen(16)

    def serve():
        while True:
            c, _ = s.accept()
            with c, c.makefile("rwb") as f:
                f.write(json.dumps({"ok": True, "details": answer(json.loads(f.read()))}).encode())
    threading.Thread(target=serve, daemon=True).start()


def start(panel_bin, ids_bin):
    sh("install", "-m", "0755", panel_bin, "/usr/local/bin/adios-panel")
    sh("install", "-m", "0755", ids_bin, "/usr/local/bin/adios-account-id")
    as_panel = ("setpriv", "--reuid", "60001", "--regid", "60001", "--clear-groups")
    sh(*as_panel, "/usr/local/bin/adios-account-id", "init", "-state", "/var/lib/adios-account-id", "-uid-range", "47000-47999", "-project-range", "470000-470999")
    sh(*as_panel, "/usr/local/bin/adios-panel", "bootstrap", "-username", "boss", "-role", "admin", "-owner", "root", env={**os.environ, "ADIOS_PANEL_PASSWORD": "Lab-Password-1234"})
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", f"/CN={HOST}",
       "-keyout", "/etc/adios/management-key.pem", "-out", "/etc/adios/management-chain.pem")
    sh("bash", "-ec", "cd '%s'; . deploy/lib.sh; install_web_config; install_commands" % REPO)
    Path("/etc/nginx/adios-sites.d/shop.conf").write_text("""
server { listen 80; server_name shop.example;
    include /etc/nginx/adios-panel-path[s].conf;
    location / { return 200 "the site"; } }
server { listen 80; server_name webmail.shop.example;
    location / { include /etc/nginx/adios-panel-name[s].conf; return 301 https://$host$request_uri; } }
server { listen 443 ssl; server_name cpanel.shop.example whm.shop.example;
    ssl_certificate /etc/adios/management-chain.pem; ssl_certificate_key /etc/adios/management-key.pem;
    include /etc/nginx/adios-panel-name[s].conf; }
""")
    # As systemd does it: the socket belongs to the management web server.
    subprocess.Popen(["systemd-socket-activate", "-l", PANEL_SOCKET, *as_panel, "/usr/local/bin/adios-panel", "serve", "-systemd-socket"],
                     stderr=open("/var/log/panel", "w"))
    for _ in range(100):
        if Path(PANEL_SOCKET).exists():
            break
        time.sleep(0.05)
    os.chmod(PANEL_SOCKET, 0o600)
    shutil.chown(PANEL_SOCKET, "adios-management")
    for conf in ("/etc/nginx/nginx.conf", "/etc/adios/management-nginx.conf"):
        sh("nginx", "-t", "-c", conf)
        sh("nginx", "-c", conf)


# The checks

def get(port, path, host=HOST, tls=False, headers=None, method="GET", sni=None):
    ctx = ssl._create_unverified_context()
    if tls:
        raw = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 10), server_hostname=sni or host)
    else:
        raw = socket.create_connection(("127.0.0.1", port), 10)
    c = http.client.HTTPConnection("127.0.0.1", port)
    c.sock = raw
    c.request(method, path, headers={"Host": host, **(headers or {})})
    r = c.getresponse()
    r.text = r.read().decode(errors="replace")
    c.close()
    return r


def leads(what, port, path, to, code, **kw):
    r = get(port, path, **kw)
    ok(what, (r.status, r.getheader("Location")) == (code, to), (r.status, r.getheader("Location"), r.text[:100]))


def addresses():
    secret = {"Authorization": "whm root:secret"}
    leads("http://server:2082 opens the owners' panel", 2082, "/x?y=1", f"https://{HOST}:2083/x?y=1", 301)
    leads("http://server:2086 opens the admins' panel", 2086, "/", f"https://{HOST}:2087/", 301)
    leads("http on 2083 becomes https", 2083, "/", f"https://{HOST}:2083/", 301)
    leads("http on 2087 becomes https", 2087, "/", f"https://{HOST}:2087/", 301)
    leads("http on 2096 becomes https", 2096, "/", f"https://{HOST}:2096/", 301)
    leads("http on 2222 becomes https", 2222, "/", f"https://{HOST}:2222/", 301)
    ok("a token sent without encryption is an error", [get(p, "/json-api/listaccts", headers=secret).status for p in (2082, 2086, 2083, 2087, 2222)] == [403, 403, 400, 400, 400])
    ok("the panel itself answers", "AdiosPanel" in get(2083, "/", tls=True).text)
    leads("DirectAdmin's address opens the panel", 2222, "/", f"https://{HOST}:2083/", 302, tls=True)
    leads("DirectAdmin's login page too", 2222, "/CMD_LOGIN", "/", 303, tls=True, method="POST")
    ok("DirectAdmin's API still answers programs", get(2222, "/CMD_API_LOGIN_TEST", tls=True).status == 401)
    ok("DirectAdmin's newer API is absent, not a page", get(2222, "/api/session", tls=True).status == 404)
    leads("cPanel's login address", 2083, "/login/?user=a&pass=old-secret", "/", 303, tls=True)
    leads("a bookmark from cPanel", 2083, "/cpsess1234567890/frontend/jupiter/index.html", "/", 303, tls=True)
    leads("a bookmark from cPanel's webmail", 2096, "/cpsess1234567890/3rdparty/roundcube/index.php", "/", 302, tls=True)

    site = {"host": "shop.example"}
    leads("site/cpanel", 80, "/cpanel", f"https://{HOST}:2083/", 302, **site)
    leads("site/whm/", 80, "/whm/", f"https://{HOST}:2087/", 302, **site)
    leads("site/webmail", 80, "/webmail", f"https://{HOST}:2096/", 302, **site)
    ok("other pages are the site's", [get(80, p, **site).text for p in ("/", "/cpanel2", "/webmail/inbox")] == ["the site"] * 3)
    leads("http://address/whm", 80, "/whm", f"https://{HOST}:2087/", 302, host="203.0.113.9")
    ok("the address alone shows nothing", get(80, "/", host="203.0.113.9").status == 404)
    leads("http://cpanel.domain", 80, "/", f"https://{HOST}:2083/", 302, host="cpanel.any.example")
    leads("http://whm.domain", 80, "/", f"https://{HOST}:2087/", 302, host="whm.any.example")
    leads("http://webmail.domain without a certificate", 80, "/", f"https://{HOST}:2096/", 302, host="webmail.shop.example")
    leads("https://cpanel.domain", 443, "/", f"https://{HOST}:2083/", 302, host="cpanel.shop.example", tls=True)
    leads("https://whm.domain", 443, "/", f"https://{HOST}:2087/", 302, host="whm.shop.example", tls=True)
    Path("/var/lib/adios-acme/.well-known/acme-challenge/t1").write_text("answer")
    ok("cpanel.domain can get a certificate", get(80, "/.well-known/acme-challenge/t1", host="cpanel.any.example").text == "answer")

    # Turning the addresses off survives an update.
    for f in ("paths", "names"):
        Path(f"/etc/nginx/adios-panel-{f}.conf").write_text("")
    sh("bash", "-ec", "cd '%s'; . deploy/lib.sh; install_web_config" % REPO)
    sh("nginx", "-s", "reload")
    for _ in range(50):
        if get(80, "/cpanel", **site).text == "the site":
            break
        time.sleep(0.1)
    ok("emptied files turn them off", get(80, "/cpanel", **site).text == "the site" and get(80, "/", host="cpanel.any.example").status == 404)


def commands():
    def run(*args, status=0, **kw):
        r = sh(*args, check=False, **kw)
        ok("$ " + " ".join(args), r.returncode == status, (r.returncode, r.stdout, r.stderr))
        return r.stdout if status == 0 else r.stderr
    out = run("/scripts/wwwacct", "shop.example", "alice")
    ok("a new account's password is shown", "Password:" in out and f"https://{HOST}:2083" in out, out)
    ok("whoowns", run("/scripts/whoowns", "shop.example") == "alice\n")
    ok("YAML by default", "\n      user: alice\n" in run("whmapi1", "listaccts"))
    ok("JSON when asked", json.loads(run("whmapi1", "--output=json", "accountsummary", "user=alice"))["data"]["acct"][0]["domain"] == "shop.example")
    run("/scripts/suspendacct", "alice", "not paid")
    ok("it is suspended", json.loads(run("whmapi1", "listsuspended", "--output=json"))["data"]["account"][0]["user"] == "alice")
    run("da", "unsuspend-user", "alice")
    ok("the reason of a failure is shown", "unknown account" in run("/scripts/suspendacct", "nobody", status=1))
    r = json.loads(run("uapi", "--user=alice", "--output=json", "DomainInfo", "single_domain_data", "domain=shop.example"))
    ok("uapi", r["result"]["data"]["documentroot"] == "/home/alice/public_html", r)
    run("/scripts/restartsrv_httpd")
    ok("pkgacct", run("/scripts/pkgacct", "alice", "/var/log").strip() == "/var/log/cpmove-alice.tar.gz")

    link = run("whmlogin").strip()
    path = link.removeprefix(f"https://{HOST}:2087")
    first, second = get(2087, path, tls=True), get(2087, path, tls=True)
    ok("whmlogin signs in once", first.status == 303 and "adios_session=" in (first.getheader("Set-Cookie") or "") and second.status == 401, (link, first.status, second.status))

    # Only root, and only from this server.
    nobody = ("setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups")
    ok("not for other users", "as root" in run(*nobody, "/usr/local/bin/whmapi1", "listaccts", status=1))
    raw = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect('%s'); s.sendall(('GET /json-api/listaccts?api.version=1 HTTP/1.1\\r\\nHost: x\\r\\nAuthorization: whm root:local\\r\\nX-Adios-User: alice\\r\\n'+sys.argv[1]+'Connection: close\\r\\n\\r\\n').encode()); print(s.recv(400).decode())" % PANEL_SOCKET
    ok("the socket is closed to them", "PermissionError" in sh(*nobody, "python3", "-c", raw, "", check=False).stderr)
    web = ("setpriv", "--reuid", "60002", "--regid", "60002", "--clear-groups")
    ok("the web server's user is not root", " 400 " in sh(*web, "python3", "-c", raw, "").stdout and " 401 " in sh(*web, "python3", "-c", raw, "X-Adios-Client-IP: 198.51.100.7\r\n").stdout)
    ok("root with a client's address is that client", " 401 " in sh("python3", "-c", raw, "X-Adios-Client-IP: 198.51.100.7\r\n").stdout)
    fake = {"Authorization": "whm root:local", "X-Adios-User": "alice"}
    ok("nobody is root over the network", [get(2087, "/json-api/" + f, tls=True, headers=fake).status for f in ("listaccts", "list_users")] + [get(2083, "/execute/DomainInfo/list_domains", tls=True, headers=fake).status] == [401] * 3)

    # An account owner's own script, over HTTPS with an API token.
    c = http.client.HTTPConnection("panel")
    c.sock = socket.socket(socket.AF_UNIX)
    c.sock.connect(PANEL_SOCKET)
    c.request("POST", "/api/v1/tokens", json.dumps({"name": "script", "expires_days": 1}), {"X-Adios-User": "alice"})
    made = json.loads(c.getresponse().read())
    r = get(2083, "/execute/DomainInfo/list_domains?password=do-not-log", tls=True, headers={"Authorization": f"cpanel alice:{made.get('token')}"})
    ok("UAPI over HTTPS", r.status == 200 and json.loads(r.text)["data"]["main_domain"] == "shop.example", (made, r.status, r.text))
    time.sleep(0.2)
    logs = "".join(p.read_text(errors="replace") for p in Path("/var/log/nginx").glob("adios-management*"))
    ok("passwords stay out of the log", "do-not-log" not in logs and "old-secret" not in logs)

    r = sh("/scripts/removeacct", "alice", check=False, input="no\n")
    ok("removeacct asks first", r.returncode == 1 and "nothing was deleted" in r.stderr, r)
    run("/scripts/removeacct", "--force", "alice")
    ok("the account is gone", "no account" in run("/scripts/whoowns", "shop.example", status=1))


def main():
    if len(sys.argv) != 3 or os.geteuid():
        raise SystemExit(__doc__)
    if not os.environ.get("ADIOS_LAB_INSIDE"):
        args = [os.path.abspath(a) for a in sys.argv[1:]]
        left = not os.path.lexists("/scripts")
        work = Path(tempfile.mkdtemp(dir="/dev/shm"))
        try:
            for i, a in enumerate(args):  # /usr/local may hold them
                args[i] = str(shutil.copy2(a, work / str(i)))
            status = subprocess.run(["unshare", "--net", "--mount", "--uts", "--pid", "--fork", "--kill-child", "--mount-proc", sys.executable, __file__, *args],
                                    env={**os.environ, "ADIOS_LAB_INSIDE": "1"}).returncode
        finally:
            shutil.rmtree(work)
            if left and os.path.islink("/scripts"):
                os.unlink("/scripts")
        raise SystemExit(status)
    namespace()
    agent()
    start(*sys.argv[1:])
    try:
        commands()
        addresses()
    finally:
        if failures or sys.exc_info()[0]:
            print(Path("/var/log/panel").read_text()[-3000:])
    if failures:
        raise SystemExit(f"{len(failures)} checks failed")
    print("all checks passed")


if __name__ == "__main__":
    main()
