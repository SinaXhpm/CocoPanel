"""Smoke test of a server that deploy/install.sh has just set up.

Run as root on that server, which must be a disposable one:

    python3 lab/installed_smoke.py ADMIN_PASSWORD [--keep] [--online]

It signs in as the first admin, sets two-factor authentication up, makes one
account with a domain, and uses every service the way its owner would: site,
files, Web Disk, databases, FTP, mail, webmail, calendar and DNS, and with
--online a WordPress, which needs GitHub and wordpress.org. The account
is deleted afterwards; the admin's two-factor secret is printed.
"""

import argparse
import base64
import email.message
import http.client
import imaplib
import json
from pathlib import Path
import secrets
import smtplib
import ssl
import subprocess
import time
from urllib.parse import parse_qs, urlparse

import owner_panel_live as live

# A new name each time: the server never gives a deleted account's name away.
NAME = f"smoke{secrets.randbelow(10**6):06d}"
DOMAIN = NAME + ".example"
HOME = Path("/home") / NAME
PASSWORD = secrets.token_urlsafe(16)
bad = []


def check(what, fn):
    """Runs one check; a failure is noted and the others go on."""
    try:
        got = fn()
        if got is False:
            raise AssertionError("not as expected")
        print("ok  ", what, flush=True)
        return got
    except (Exception, SystemExit) as e:  # noqa: BLE001
        bad.append(what)
        print("BAD ", what, "-", f"{type(e).__name__}: {e}"[:400], flush=True)


def sh(*cmd, text=None):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, input=text)


def site(path="/", host=DOMAIN, port=80):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read().decode(errors="replace")


def mail_round_trip(address, password):
    ctx = ssl._create_unverified_context()
    m = email.message.EmailMessage()
    token = secrets.token_hex(8)
    m["From"], m["To"], m["Subject"] = address, address, f"smoke {token}"
    m.set_content("hello")
    with smtplib.SMTP_SSL("127.0.0.1", 465, context=ctx, timeout=30) as s:
        s.login(address, password)
        s.send_message(m)
    with imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=ctx, timeout=30) as box:
        box.login(address, password)
        for _ in range(60):
            for folder in ("INBOX", "INBOX.Junk", "Junk", "INBOX.spam", "spam"):
                if box.select(folder, readonly=True)[0] == "OK" and box.search(None, "SUBJECT", token)[1][0]:
                    return folder
            time.sleep(0.5)
    raise AssertionError("the message did not arrive: " + sh("journalctl", "-n", "15", "--no-pager", "-o", "cat", "-u", "postfix@-", "-u", "rspamd", "-u", "dovecot").stdout)


def services(me):
    """Mail, calendar, webmail and DNS of the account."""
    box, box_pw = f"info@{DOMAIN}", secrets.token_urlsafe(16)
    check("a mailbox", lambda: me("POST", "/api/v1/email/mailbox", want=None, account=NAME, action="create", email=box, password=box_pw, quota_mib=100)["ok"])
    check("a message sent and read", lambda: mail_round_trip(box, box_pw))
    auth = {"Authorization": "Basic " + base64.b64encode(f"{box}:{box_pw}".encode()).decode(), "Depth": "0"}

    def calendar():
        r, body = live.https(2080, "PROPFIND", f"/{box.replace('@', '%40')}/", headers=auth)
        assert r.status == 207, (r.status, body[:300])
        # Dovecot checks the password (Radicale logs in to IMAP on loopback),
        # so a wrong one has to be refused here too.
        bad = dict(auth, Authorization="Basic " + base64.b64encode(f"{box}:no-{box_pw}".encode()).decode())
        r, body = live.https(2080, "PROPFIND", f"/{box.replace('@', '%40')}/", headers=bad)
        assert r.status == 401, (r.status, body[:300])

    def webmail():
        r, body = live.https(2096, "GET", "/")
        assert b"rcmloginuser" in body, (r.status, body[-300:])

    def own_address():
        # The new domain has no certificate yet, so its HTTPS does not answer.
        c = http.client.HTTPConnection("127.0.0.1", 80, timeout=10)
        c.request("GET", "/", headers={"Host": "webmail." + DOMAIN})
        to = c.getresponse().getheader("Location", "")
        assert to.startswith("https://") and to.endswith(":2096/"), to

    check("the calendar on port 2080", calendar)
    check("webmail on port 2096", webmail)
    check("webmail.<domain> leads there", own_address)

    def dns():
        r = sh("dig", "+short", "+time=3", "@127.0.0.1", DOMAIN, "SOA")
        assert "ns1.lab.example" in r.stdout, r.stdout + r.stderr

    def record():
        made = me("POST", "/api/v1/dns/records", account=NAME, op="add", name="shop", type="A", value="203.0.113.7")
        r = sh("dig", "+short", "+time=3", "@127.0.0.1", "shop." + DOMAIN, "A")
        assert r.stdout.strip() == "203.0.113.7", r.stdout + r.stderr
        mail = sh("dig", "+short", "+time=3", "@127.0.0.1", "default._domainkey." + DOMAIN, "TXT").stdout
        assert "v=DKIM1" in mail and len(made["records"]) > 8, (mail, made)

    check("the domain's DNS zone", dns)
    check("a DNS record its owner adds", record)


def wordpress(me):
    """A site in a folder, from its install to its removal."""
    where = {"account": NAME, "domain": DOMAIN, "path": "blog"}
    title = "Tim's \"$HOME\" & co"

    def databases():
        return [d["name"] for d in me("GET", f"/api/v1/databases?account={NAME}")["databases"]]

    def done():
        for _ in range(300):
            task = me("GET", f"/api/v1/wordpress/task?account={NAME}")
            if not task["running"]:
                return task
            time.sleep(1)
        raise AssertionError("still running after five minutes")

    def task(op, **more):
        me("POST", "/api/v1/wordpress/task", op=op, **where, **more)
        end = done()
        assert end["exit"] == 0, end["log"][-600:]
        return end["log"]

    def info():
        found = me("GET", f"/api/v1/wordpress/site?account={NAME}&domain={DOMAIN}&path=blog")["site"]
        assert "error" not in found, found
        return found

    def install():
        assert me("GET", f"/api/v1/wordpress?account={NAME}")["available"], "WP-CLI is not installed; see deploy/wordpress/wp-cli.sh"
        made = me("POST", "/api/v1/wordpress/install", title=title, admin_user="tim", admin_email=f"tim@{DOMAIN}", locale="de_DE", **where)
        # Its secrets are in no process list while it runs.
        assert "tim@" not in sh("ps", "-eo", "args").stdout, "the first login's address is in the process list"
        end = done()
        assert end["exit"] == 0, end["log"][-600:]
        assert made["database"] in databases()
        left = [p.name for p in HOME.glob(".coco-wordpress*")]
        assert left == [".coco-wordpress.log"], left
        config = HOME / "public_html/blog/wp-config.php"
        assert config.stat().st_mode & 0o777 == 0o600 and config.owner() == NAME, oct(config.stat().st_mode)

    def pages():
        status, text = site("/blog/")
        assert status == 200 and "co</title>" in text and "wp-content" in text, (status, text[:300])
        status, text = site("/blog/index.php/wp-json/")
        assert status == 200 and json.loads(text)["name"], (status, text[:300])

    def reads():
        sites = me("GET", f"/api/v1/wordpress?account={NAME}")["sites"]
        assert [(s["domain"], s["path"], s["set_up"]) for s in sites] == [(DOMAIN, "blog", True)], sites
        found = info()
        assert found["title"] and found["locale"] == "de_DE" and found["themes"] and found["admins"][0]["login"] == "tim", found
        return found

    def password():
        new = me("POST", "/api/v1/wordpress/password", user=info()["admins"][0]["id"], **where)["password"]
        c = http.client.HTTPConnection("127.0.0.1", 80, timeout=30)
        for given, right in (("no-" + new, False), (new, True)):
            c.request("POST", "/blog/wp-login.php", f"log=tim&pwd={given}", {"Host": DOMAIN, "Content-Type": "application/x-www-form-urlencoded", "Cookie": "wordpress_test_cookie=WP+Cookie+check"})
            r = c.getresponse()
            r.read()
            assert ("wordpress_logged_in" in r.getheader("Set-Cookie", "")) == right, (right, r.status)

    def plugins():
        task("plugins", verb="install", names=["classic-editor"], activate=True)
        assert any(p["name"] == "classic-editor" and p["status"] == "active" for p in info()["plugins"])
        # One that breaks the site can still be turned off.
        broken = HOME / "public_html/blog/wp-content/plugins/classic-editor/classic-editor.php"
        broken.write_text(broken.read_text() + "\nno_such_function();\n")
        assert site("/blog/")[0] == 500
        task("plugins", verb="deactivate", names=["classic-editor"])
        assert site("/blog/")[0] == 200
        task("plugins", verb="delete", names=["classic-editor"])

    def maintenance():
        task("maintenance", on=True)
        assert site("/blog/")[0] == 503 and info()["maintenance"]
        task("maintenance", on=False)
        assert site("/blog/")[0] == 200

    def updates():
        task("auto-updates", core="all", plugins=True, themes=False)
        assert info()["auto_core"] == "all"
        task("update", core="latest", plugins=["*"], themes=["*"])

    def verify():
        task("verify")
        core = HOME / "public_html/blog/wp-includes/version.php"
        core.write_text(core.read_text() + "\n// changed\n")
        me("POST", "/api/v1/wordpress/task", op="verify", **where)
        end = done()
        assert end["exit"] == 1 and "version.php" in end["log"], end

    def refused():
        before = databases()
        why = me("POST", "/api/v1/wordpress/install", want=409, title="x", admin_user="tim", admin_email=f"tim@{DOMAIN}", **where)["error"]
        # Files in the way: the install fails, and so its database goes.
        me("POST", "/api/v1/wordpress/install", title="x", admin_user="tim", admin_email=f"tim@{DOMAIN}", account=NAME, domain=DOMAIN, path="")
        end = done()
        assert end["exit"] == 1 and "files in the site's folder" in end["log"] and databases() == before, (why, end, databases())

    if check("WordPress: an install in a folder", lambda: install() or True):
        check("WordPress: its pages and its API answer", pages)
        check("WordPress: what the panel reads of it", reads)
        check("WordPress: a new password signs in", password)
        check("WordPress: plugins, also a broken one", plugins)
        check("WordPress: maintenance mode", maintenance)
        check("WordPress: automatic updates and updates", updates)
        check("WordPress: changed files are found", verify)
        check("WordPress: no second one in its place, or over files", refused)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("password")
    p.add_argument("--admin", default="admin")
    p.add_argument("--keep", action="store_true", help="leave the account in place")
    p.add_argument("--web-only", action="store_true", help="the server was installed with --profile web-only")
    p.add_argument("--online", action="store_true", help="also install a WordPress, from GitHub and wordpress.org")
    args = p.parse_args()
    live.PANEL_PORT = 2083
    failed = sh("systemctl", "--failed", "--no-legend", "--plain").stdout.strip()
    check("no service has failed", lambda: not failed or (_ for _ in ()).throw(AssertionError(failed)))
    boss = live.Login(args.admin, args.password)
    uri = boss("POST", "/api/v1/auth/totp/setup")["otpauth_uri"]
    secret = parse_qs(urlparse(uri).query)["secret"][0]
    boss("POST", "/api/v1/auth/totp/enable", code=live.totp(secret, time.time()))
    print("the admin's two-factor secret:", secret)
    boss("POST", "/api/v1/dns/settings", nameservers=["ns1.lab.example", "ns2.lab.example"])
    plan = sorted(boss("GET", "/api/v1/plans")["plans"])[0]
    try:
        check(f"an account on the plan {plan}", lambda: boss("POST", "/api/v1/accounts", want=201, account=NAME, domain=DOMAIN, plan=plan, password=PASSWORD))
        me = live.Login(NAME, PASSWORD)

        def php():
            r, body = me.raw("PUT", f"/api/v1/files/content?account={NAME}&path=public_html/index.php", b"<?php echo 'php ', PHP_VERSION, ' ', posix_getuid();")
            assert r.status == 200, body
            for _ in range(30):
                status, text = site()
                if status == 200:
                    break
                time.sleep(0.2)
            assert text.startswith("php 8.") and text.endswith(str(HOME.stat().st_uid)), (status, text[:200])
            return text

        check("a page saved in the file manager runs on the site", php)
        check("www too", lambda: site(host="www." + DOMAIN)[0] == 200)
        check("a setting reaches the site", lambda: me("POST", "/api/v1/settings", account=NAME, set={"php.display_errors": True, "max_upload_mib": 128}))

        def protection():
            def get(path, **headers):
                c = http.client.HTTPConnection("127.0.0.1", 80, timeout=20)
                c.request("GET", path, headers={"Host": DOMAIN, **headers})
                r = c.getresponse()
                return r.status, r.read().decode(errors="replace")

            def web(**settings):
                me("POST", "/api/v1/web/settings", account=NAME, domain=DOMAIN, **{"protected_dirs": [], "deny_ips": [], "error_pages": [], **settings})

            me("POST", "/api/v1/files/action", account=NAME, op="mkdir", path="public_html/staff")
            for name, text in (("staff/plan.html", "the plan"), ("gone.html", "nothing here"), ("logo.png", "a picture")):
                r, body = me.raw("PUT", f"/api/v1/files/content?account={NAME}&path=public_html/{name}", text.encode())
                assert r.status == 200, body
            key = secrets.token_urlsafe(12)
            login = lambda pw: {"Authorization": "Basic " + base64.b64encode(f"eve:{pw}".encode()).decode()}
            web(protected_dirs=[{"path": "/staff", "realm": "Staff", "users": [{"name": "eve", "password": key}]}],
                error_pages=[{"code": 404, "path": "/gone.html"}],
                hotlink={"extensions": ["png"], "allowed_sites": [], "allow_direct": True})
            seen = {
                "no password": get("/staff/plan.html")[0], "a wrong one": get("/staff/plan.html", **login("no-" + key))[0],
                "the right one": get("/staff/plan.html", **login(key)), "the rest of the site": get("/gone.html")[0],
                "a missing page": get("/nowhere.html")[0], "a picture here": get("/logo.png", Referer=f"http://{DOMAIN}/")[0],
                "a picture on another site": get("/logo.png", Referer="http://other.example/")[0],
            }
            # A missing page is index.php's until the owner says otherwise.
            me("POST", "/api/v1/settings", account=NAME, domain=DOMAIN, set={"rewrite": "off"})
            seen["a missing page, with rewrite off"] = get("/nowhere.html")
            me("POST", "/api/v1/settings", account=NAME, domain=DOMAIN, set={"rewrite": "auto"})
            web(deny_ips=["127.0.0.1"])
            seen["a blocked address"] = get("/gone.html")[0]
            web()
            seen["all of it off"] = get("/staff/plan.html")
            assert seen == {
                "no password": 401, "a wrong one": 401, "the right one": (200, "the plan"), "the rest of the site": 200,
                "a missing page": 200, "a missing page, with rewrite off": (404, "nothing here"), "a picture here": 200, "a picture on another site": 403,
                "a blocked address": 403, "all of it off": (200, "the plan"),
            }, seen

        check("a folder with a password, error pages, pictures and blocked addresses", protection)

        def database():
            for engine in ("mariadb", "postgresql"):
                made = me("POST", "/api/v1/databases", account=NAME, op="add", name="test", engine=engine)
                code = {"mariadb": "echo (new mysqli('localhost', $argv[1], $argv[2], $argv[1]))->query('SELECT 7')->fetch_row()[0];",
                        "postgresql": "echo pg_fetch_result(pg_query(pg_connect(\"host=localhost dbname=$argv[1] user=$argv[1] password=$argv[2]\"), 'SELECT 7'), 0);"}[engine]
                r = sh("runuser", "-u", NAME, "--", "php", "-r", code, made["database"]["name"], made["password"])
                assert r.stdout == "7", (engine, r.stdout, r.stderr)

        if not args.web_only:
            check("databases on both servers", database)

        def ftp():
            for login in (f"{NAME}:{PASSWORD}", "{login}:{password}".format(**me("POST", "/api/v1/ftp", account=NAME, op="add", login="web"))):
                r = sh("/usr/bin/curl", "-sS", "-m", "20", "-k", "--ssl-reqd", "-u", login, "ftp://127.0.0.1/")
                assert r.returncode == 0 and ("public_html" in r.stdout or "index.php" in r.stdout), r.stderr

        if not args.web_only:
            check("FTP, with the account's login and another", ftp)

        def disk():
            made = me("POST", "/api/v1/webdisk", account=NAME, op="add", login="laptop")
            auth = {"Authorization": "Basic " + base64.b64encode(f"{made['login']['username']}:{made['password']}".encode()).decode(), "Depth": "1"}
            r, body = live.https(2078, "PROPFIND", "/", headers=auth)
            assert r.status == 207 and b"public_html" in body, (r.status, body[:200])

        check("the Web Disk on port 2078", disk)

        def cron():
            me("POST", "/api/v1/cron", account=NAME, op="add", name="hello", schedule="@daily", command="cd ~ && php -r 'echo 6 * 7;' | cat")
            me("POST", "/api/v1/cron", account=NAME, op="run", name="hello")
            for _ in range(50):
                if any(line.endswith(" 42") for line in me("GET", f"/api/v1/cron/log?account={NAME}&name=hello")["lines"]):
                    return
                time.sleep(0.1)
            raise AssertionError("no output")

        check("a cron job", cron)

        def refused():
            for path, body in (("databases", {"op": "add", "name": "x"}), ("ftp", {"op": "add", "login": "x"})):
                why = me("POST", f"/api/v1/{path}", want=400, account=NAME, **body)["error"]
                assert "in its log" not in why, why
                print("     ", why)

        if args.web_only:
            check("what is not installed is refused with a reason", refused)
        else:
            services(me)
            if args.online:
                wordpress(me)
        check("a suspended site is closed", lambda: boss("POST", "/api/v1/accounts/action", account=NAME, action="suspend", reason="test") and site()[0] in (403, 503))
        check("and open again", lambda: boss("POST", "/api/v1/accounts/action", account=NAME, action="resume") and any(site()[0] == 200 or time.sleep(0.2) for _ in range(30)))
    finally:
        if not args.keep:
            check("the account is deleted", lambda: boss("POST", "/api/v1/accounts/action", account=NAME, action="terminate") and not HOME.exists())
    print(f"{len(bad)} failed" if bad else "everything works")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
