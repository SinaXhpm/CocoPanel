"""Apps and containers on a server that deploy/install.sh has set up, used the
way a customer does: through the panel and the website.

Run as root on that server, which must be a disposable one with the Internet:

    python3 lab/installed_apps.py make ADMIN_PASSWORD --totp=SECRET [--mirrors=a,b]
    python3 lab/installed_apps.py check
    python3 lab/installed_apps.py write
    python3 lab/installed_apps.py backup
    python3 lab/installed_apps.py keep ADMIN_PASSWORD --totp=SECRET
    python3 lab/installed_apps.py kept

SECRET is what lab/installed_smoke.py prints. "make" creates an account with
a PHP site and its database, WordPress with MySQL from a Compose file, an
image built from a Dockerfile, two Node.js projects and a static site.
"check" looks whether all of it works and has its data: after a restart of
the server, after deploy/update.sh, and on another server after the account
moved there (take STATE along). "write" adds data that a later check expects,
and "backup" makes a backup to move and prints where it is. "keep", before
deploy/update.sh, makes an account with a PHP site and a Node.js app in the
way every version so far could, and "kept" checks them afterwards.
"""

import argparse
import http.client
import json
from pathlib import Path
import secrets
import time

import owner_panel_live as live
from sites_files_live import sh

STATE = Path("/root/lab-apps.json")
COMPOSE = """
services:
  wordpress:
    image: wordpress
    restart: always
    ports: ["8080:80"]
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_USER: exampleuser
      WORDPRESS_DB_PASSWORD: ${DB_PASSWORD}
      WORDPRESS_DB_NAME: exampledb
    volumes: ["wordpress:/var/www/html"]
  db:
    image: mysql:8.0
    restart: always
    environment:
      MYSQL_DATABASE: exampledb
      MYSQL_USER: exampleuser
      MYSQL_PASSWORD: ${DB_PASSWORD}
      MYSQL_RANDOM_ROOT_PASSWORD: '1'
    volumes: ["db:/var/lib/mysql"]
volumes: {wordpress: , db: }
"""
# Counts its visits in a file of the image's own user.
COUNTER = """
const fs = require('node:fs'), http = require('node:http');
http.createServer((req, res) => {
  let n = 0;
  try { n = Number(fs.readFileSync('/data/visits', 'utf8')); } catch {}
  if (req.url === '/hit') fs.writeFileSync('/data/visits', String(++n));
  res.end(JSON.stringify({ visits: n, secret: process.env.SECRET, uid: process.getuid() }));
}).listen(process.env.PORT);
"""
DOCKERFILE = """FROM node:24-slim
RUN mkdir /data && chown node:node /data
COPY server.js /srv/server.js
USER node
CMD ["node", "/srv/server.js"]
"""
# Two projects with a dependency and a build: one for a Node.js version of its
# own, one that only makes files.
MODERN = {
    "package.json": json.dumps({"name": "modern", "private": True, "dependencies": {"ms": "2.1.3"},
                                "scripts": {"build": "node build.js", "start": "node server.js"}}),
    "build.js": "require('node:fs').writeFileSync('built.json', JSON.stringify({ week: require('ms')('7 days'), node: process.version }));\n",
    "server.js": "const built = require('./built.json');\n"
                 "require('node:http').createServer((q, r) => r.end(JSON.stringify({ ...built, runs: process.version, secret: process.env.SECRET })))"
                 ".listen(process.env.PORT, process.env.HOST);\n",
}
DOCS = {
    "package.json": json.dumps({"name": "docs", "private": True, "scripts": {"build": "node build.js"}}),
    "build.js": "const fs = require('node:fs');\nfs.mkdirSync('dist', { recursive: true });\nfs.writeFileSync('dist/index.html', '<h1>The docs</h1>');\n",
}
CLASSIC = ("require('node:http').createServer((q, r) => r.end(JSON.stringify({ path: q.url, node: process.version, secret: process.env.SECRET })))"
           ".listen(process.env.PORT);\n")
SECRET = "p$ss \"w\" 'x' #1 \u00e9"


class Admin(live.Login):
    """The first admin's login, which wants a code as well."""

    def __init__(self, user, password, secret):
        for _ in range(4):
            r, body = live.https(2087, "POST", "/api/v1/auth/login",
                                 json.dumps({"username": user, "password": password, "totp_code": live.totp(secret, time.time())}),
                                 {"Content-Type": "application/json"})
            if r.status == 200:
                break
            # A code works once.
            time.sleep(30 - time.time() % 30 + 0.5)
        else:
            raise SystemExit(f"login {user}: {r.status} {body}")
        self.headers = {"Cookie": r.getheader("Set-Cookie").split(";")[0], "X-CSRF-Token": json.loads(body)["csrf_token"]}


def page(host, path="/", form=None):
    c = http.client.HTTPConnection("127.0.0.1", 80, timeout=60)
    try:
        c.request("POST" if form else "GET", path, form, {"Host": host, **({"Content-Type": "application/x-www-form-urlencoded"} if form else {})})
        r = c.getresponse()
        return r.status, r.read().decode(errors="replace")
    finally:
        c.close()


def wait_for(what, fn, seconds=60):
    """The first answer of fn that is not empty."""
    until, last = time.monotonic() + seconds, None
    while True:
        try:
            if last := fn():
                return last
        except (OSError, ValueError, KeyError, IndexError) as e:
            last = f"{type(e).__name__}: {e}"
        if time.monotonic() > until:
            raise SystemExit(f"FAILED: {what} did not come: {str(last)[:600]}")
        time.sleep(0.5)


def said(what, ok=True, detail=""):
    if not ok:
        raise SystemExit(f"FAILED: {what}: {detail}")
    print("ok  ", what, flush=True)


class Account:
    def __init__(self, state):
        self.state = state
        self.name, self.domain = state["account"], state["domain"]
        live.PANEL_PORT = 2087
        self.boss = Admin(state["admin"], state["password"], state["totp"])

    def api(self, method, url, /, **body):
        if method == "GET":
            return self.boss("GET", url)
        return self.boss(method, url, account=self.name, **body)

    def put(self, path, text):
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            self.api("POST", "/api/v1/files/action", op="mkdir", path="/".join(parts[:i]), want=None)
        r, body = self.boss.raw("PUT", f"/api/v1/files/content?account={self.name}&path={path}", text.encode())
        assert r.status == 200, (path, r.status, body)

    def job(self, name, action, *args, seconds=600):
        started = time.monotonic()
        self.api("POST", "/api/v1/apps/action", name=name, action=action, **({"args": list(args)} if args else {}))
        which = "run" if action in ("run", "fix-ownership") else "install"

        def ended():
            got = self.api("GET", f"/api/v1/apps/{which}?account={self.name}&name={name}")
            return not got["running"] and got
        got = wait_for(f"the end of {action} {name}", ended, seconds)
        if got["exit"] != 0:
            raise SystemExit(f"FAILED: {action} {name}: exit {got['exit']}\n{got['log'][-3000:]}")
        return time.monotonic() - started, got["log"]

    def save(self, app):
        return self.api("POST", "/api/v1/apps", op="save", app=app)

    def apps(self):
        return {a["name"]: a for a in self.api("GET", f"/api/v1/apps?account={self.name}")["apps"]}


def make(args):
    state = {"admin": args.admin, "password": args.password, "totp": args.totp, "account": args.account, "domain": args.account + ".example",
             "visits": 0, "posts": [], "secret": SECRET}
    if args.mirrors:
        policy = Path("/etc/coco/agent.json")
        settings = json.loads(policy.read_text())
        settings["RegistryMirrors"] = {"docker.io": args.mirrors.split(",")}
        policy.write_text(json.dumps(settings, indent=2))
    me = Account(state)
    name, domain = me.name, me.domain
    state["plan"] = args.plan
    plan = me.boss("GET", "/api/v1/plans")["plans"][args.plan]
    if not plan.get("MaxContainers"):
        # Plans saved before containers came have none, until an admin says so.
        plan["MaxContainers"], plan["MaxContainerStorageMiB"] = 8, 5120
        me.boss("POST", "/api/v1/plans", name=args.plan, plan=plan)
        said(f"the plan {args.plan} allows containers now")
    me.boss("POST", "/api/v1/accounts", want=201, account=name, domain=domain, plan=args.plan, password=secrets.token_urlsafe(16))
    for sub in ("blog", "count", "modern", "docs"):
        me.api("POST", "/api/v1/domains", action="add", domain=f"{sub}.{domain}", kind="subdomain", docroot_rel=f"public_html/{sub}", php_version="8.4")
    said(f"the account {name} on the plan {args.plan}, with four subdomains")

    # What any customer has: a PHP page that reads a database.
    db = me.api("POST", "/api/v1/databases", op="add", name="site", engine="mariadb")
    me.put("public_html/index.php", f"<?php $db = new mysqli('localhost', '{db['database']['name']}', '{db['password']}', '{db['database']['name']}');"
                                    "$db->query('CREATE TABLE IF NOT EXISTS notes (text VARCHAR(99))');"
                                    "if (isset($_POST['add'])) { $s = $db->prepare('INSERT INTO notes VALUES (?)'); $s->execute([$_POST['add']]); }"
                                    "echo 'notes:'; foreach ($db->query('SELECT text FROM notes') as $r) echo ' ', $r['text'];")
    wait_for("the PHP site", lambda: page(domain)[1].startswith("notes:"))

    password = secrets.token_urlsafe(12)
    made = me.api("POST", "/api/v1/apps/compose", name="blog", domain=f"blog.{domain}", file=COMPOSE, variables={"DB_PASSWORD": password})
    assert made["app"]["port"] == 80 and [s["name"] for s in made["app"]["services"]] == ["db"], made
    me.save(made["app"])
    me.put("apps/count/Dockerfile", DOCKERFILE)
    me.put("apps/count/server.js", COUNTER)
    me.save({"name": "count", "kind": "container", "root": "apps/count", "domain": f"count.{domain}", "enabled": True, "port": 3000,
             "env": {"SECRET": SECRET}, "volumes": [{"from": "data", "to": "/data"}], "limits": {"memory_mib": 128, "cpu_percent": 50, "processes": 40}})
    for rel, text in MODERN.items():
        me.put(f"apps/modern/{rel}", text)
    me.save({"name": "modern", "kind": "node", "root": "apps/modern", "domain": f"modern.{domain}", "enabled": True, "version": "24", "env": {"SECRET": SECRET}})
    for rel, text in DOCS.items():
        me.put(f"apps/docs/{rel}", text)
    me.save({"name": "docs", "kind": "static", "root": "apps/docs", "domain": f"docs.{domain}", "enabled": True})
    me.put("apps/classic/server.js", CLASSIC)
    me.save({"name": "classic", "kind": "node", "root": "apps/classic", "startup": "server.js", "domain": domain, "path": "/api", "enabled": True,
             "env": {"SECRET": SECRET}})
    for app in ("count", "modern", "docs", "blog"):
        took, _ = me.job(app, "install")
        said(f"install {app}: {took:.0f}s")

    blog = f"blog.{domain}"
    wait_for("WordPress with its database", lambda: 'name="weblog_title"' in page(blog, "/wp-admin/install.php?step=1")[1], 240)
    status, text = page(blog, "/wp-admin/install.php?step=2", "weblog_title=Lab+blog&user_name=owner&admin_password=lab-only-Pa55word"
                        "&admin_password2=lab-only-Pa55word&pw_weak=1&admin_email=owner%40example.test&blog_public=0")
    assert "Success" in text, (status, text[-1500:])
    STATE.touch(0o600)
    STATE.write_text(json.dumps(state))
    write(state, me)
    check(state, me)


def write(state, me=None):
    """New data everywhere, for the next check to find."""
    me = me or Account(state)
    post = f"Post {len(state['posts']) + 1} {secrets.token_hex(4)}"
    # A command in a container of the app's own: its code, its database.
    me.job("blog", "run", "php", "-r", "require '/var/www/html/wp-load.php'; $id = wp_insert_post(['post_title' => $argv[1], 'post_status' => 'publish',"
           " 'post_content' => 'Written by a command.']); exit($id ? 0 : 3);", post)
    state["posts"].append(post)
    assert page(me.domain, "/", f"add=note-{len(state['posts'])}")[0] == 200
    for _ in range(3):
        assert page(f"count.{me.domain}", "/hit")[0] == 200
        state["visits"] += 1
    STATE.write_text(json.dumps(state))
    said(f"new data: \"{post}\", {state['visits']} visits")


def unit(name, *properties):
    out = sh("systemctl", "show", "-p", ",".join(properties), "--", name).stdout
    return dict(line.split("=", 1) for line in out.splitlines())


def check(state, me=None):
    me = me or Account(state)
    domain, home = me.domain, Path("/home") / me.name
    wait_for("the PHP site", lambda: page(domain)[0] == 200)
    notes = page(domain)[1]
    said("the PHP site and its database", notes == "notes:" + "".join(f" note-{i + 1}" for i in range(len(state["posts"]))), notes[:300])

    body = wait_for("the blog", lambda: page(f"blog.{domain}")[0] == 200 and page(f"blog.{domain}")[1], 180)
    said("WordPress with MySQL has every post", "Lab blog" in body and all(p in body for p in state["posts"]), body[:500])

    got = wait_for("the counter", lambda: json.loads(page(f"count.{domain}")[1]))
    said("the image of a Dockerfile has its count and variables", got == {"visits": state["visits"], "secret": state["secret"], "uid": 1000}, got)
    page(f"count.{domain}", "/hit")
    got = json.loads(page(f"count.{domain}")[1])
    said("and can write to its file", got["visits"] == state["visits"] + 1, got)
    state["visits"] += 1
    STATE.write_text(json.dumps(state))

    got = wait_for("the Node.js 24 project", lambda: json.loads(page(f"modern.{domain}")[1]))
    said("a project with its own Node.js version", got["week"] == 7 * 86400000 and got["runs"].startswith("v24.") and got["secret"] == state["secret"], got)
    got = wait_for("the Node.js project", lambda: json.loads(page(domain, "/api/x")[1]))
    said("a project on the server's Node.js", got["path"] == "/api/x" and got["node"].startswith("v20.") and got["secret"] == state["secret"], got)
    said("the static site", page(f"docs.{domain}") == (200, "<h1>The docs</h1>"), page(f"docs.{domain}"))

    apps = me.apps()
    said("the panel lists all five", sorted(apps) == ["blog", "classic", "count", "docs", "modern"]
         and all(a["state"] == "active" for n, a in apps.items() if n != "docs"), {n: (a.get("state"), a.get("reason")) for n, a in apps.items()})
    plan = me.boss("GET", "/api/v1/plans")["plans"][state["plan"]]
    limits = {n: unit(f"coco-acct-{me.name}-{n}.slice", "MemoryMax", "TasksMax", "CPUQuotaPerSecUSec", "ActiveState") for n in ("blog", "count", "modern", "classic")}
    mine = limits.pop("count")
    said("the counter runs in the limits it was given", mine == {"MemoryMax": str(128 << 20), "TasksMax": "40", "CPUQuotaPerSecUSec": "500ms", "ActiveState": "active"}, mine)
    said("every other app in limits below its plan's", all(int(l["MemoryMax"]) == plan["MemoryHighMiB"] << 20 and int(l["TasksMax"]) < plan["TasksMax"]
                                                           and l["ActiveState"] == "active" for l in limits.values()), limits)
    uid = home.stat().st_uid
    owners = {rel: (home / rel).stat().st_uid for rel in ("apps/blog/volumes/db/ibdata1", "apps/blog/volumes/wordpress/wp-config.php", "apps/count/data/visits")}
    said("files of the containers' users are theirs, with IDs nobody else has", all(o >= 100000 for o in owners.values()) and len(set(owners.values())) == 3, owners)
    ranges = [l.split(":") for l in Path("/etc/subuid").read_text().splitlines()]
    first = next(int(r[1]) for r in ranges if r[0] == me.name)
    said("out of the account's own range", all(first <= o < first + 65536 for o in owners.values()), (first, owners))
    others = sh("ps", "-eo", "uid,args").stdout.splitlines()[1:]
    roots = [l for l in others if l.split()[0] == "0" and any(x in l for x in ("conmon", "mysqld", "apache2", "/srv/server.js"))]
    said("nothing of the account runs as root", not roots and uid >= 40000, roots)


def backup(state):
    me = Account(state)
    before = {b["id"] for b in me.api("GET", f"/api/v1/backups?account={me.name}")["backups"]}
    me.api("POST", "/api/v1/backups", format="coco", want=202)

    def made():
        new = [b for b in me.api("GET", f"/api/v1/backups?account={me.name}")["backups"] if b["id"] not in before]
        return new and (new[0].get("status") or {}).get("state") in ("done", "failed") and new[0]
    b = wait_for("the backup", made, 300)
    path = Path("/var/backups/coco") / me.name / b["id"] / str(b["file"])
    said(f"the backup {b['id']}, {b['bytes'] >> 20} MiB", b["status"]["state"] == "done" and path.is_file(), b)
    print(path)


KEPT = Path("/root/lab-kept.json")


def keep(args):
    state = {"admin": args.admin, "password": args.password, "totp": args.totp, "account": "keeper", "domain": "keeper.example"}
    me = Account(state)
    me.boss("POST", "/api/v1/accounts", want=201, account=me.name, domain=me.domain, plan=args.plan, password=secrets.token_urlsafe(16))
    me.put("public_html/index.php", "<?php echo 'kept ', PHP_VERSION;")
    me.put("apps/hello/server.js", CLASSIC)
    me.save({"name": "hello", "kind": "node", "root": "apps/hello", "startup": "server.js", "domain": me.domain, "path": "/hello", "enabled": True,
             "env": {"SECRET": SECRET}})
    KEPT.touch(0o600)
    KEPT.write_text(json.dumps(state))
    kept(state, me)


def kept(state, me=None):
    me = me or Account(state)
    said("its PHP site", wait_for("the site", lambda: page(me.domain)[1].startswith("kept 8.")))
    got = wait_for("the Node.js app", lambda: json.loads(page(me.domain, "/hello/x")[1]))
    said("its Node.js app", got["path"] == "/hello/x" and got["secret"] == SECRET, got)
    said("which the panel lists as running", me.apps()["hello"]["state"] == "active", me.apps())


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("step", choices=["make", "check", "write", "backup", "keep", "kept"])
    p.add_argument("password", nargs="?")
    p.add_argument("--totp", help="the admin's two-factor secret")
    p.add_argument("--admin", default="admin")
    p.add_argument("--account", default="mover")
    p.add_argument("--plan", default="pro")
    p.add_argument("--mirrors", default="", help="mirrors of Docker Hub, for a server that does not reach it")
    args = p.parse_args()
    if args.step == "make":
        make(args)
    elif args.step == "keep":
        keep(args)
    elif args.step == "kept":
        kept(json.loads(KEPT.read_text()))
    else:
        {"check": check, "write": write, "backup": backup}[args.step](json.loads(STATE.read_text()))
    print("everything works")


if __name__ == "__main__":
    main()
