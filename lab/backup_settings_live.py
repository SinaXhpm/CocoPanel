"""Live test of settings in account backups, through the whole chain: panel,
agent, backup helper and web servers.

Run as root in a disposable Debian 13 system with systemd, nginx, php8.4-fpm,
openssl, acl, quota, e2fsprogs, git and python3, and the binaries built from
this tree:

    python3 backup_settings_live.py COCO_AGENT COCO_FILES COCO_PANEL COCO_ACCOUNT_ID COCO_BACKUP

It makes the account of owner_panel_live.py and removes everything again.
There is no mail server here: a mailbox's filters are followed into the
backup, and back to the agent, which then misses the mailbox.
"""

import argparse
import base64
import json
from pathlib import Path
import shutil
import sys
import time
from urllib.parse import parse_qs, urlparse

import owner_panel_live as owner
import sites_files_live as base
from owner_panel_live import D, HOME, PASSWORD, Login
from sites_files_live import PANEL, WORK, ok, sh, web

FOLDER_PASSWORD = "Folder-pass-77"
FILTERS = {"Rules": [{"Field": "subject", "Op": "contains", "Value": "invoice", "Action": "move", "Target": "Bills"}]}
SITE = {"max_upload_mib": 200, "www": "bare", "php.memory_limit": 256}


def panel_data(sql, *values):
    """Changes the panel's database as the panel's own user."""
    code = ("import json,sqlite3,sys\nq=json.load(sys.stdin)\nd=sqlite3.connect(q['db'],timeout=20)\n"
            "r=d.execute(q['sql'],q['values']).fetchall(); d.commit(); print(json.dumps(r))")
    q = {"db": str(next((WORK / "panel").glob("*.sqlite3"))), "sql": sql, "values": values}
    return json.loads(sh(sys.executable, "-c", code, user=PANEL, text=json.dumps(q)).stdout)


def admin_page(password=None):
    head = {"Authorization": "Basic " + base64.b64encode(f"eve:{password}".encode()).decode()} if password else {}
    r, body = web("dora.example", "/admin/", headers=head)
    return r.status, body


def job(dora, backup, kind):
    """Waits for a backup job and returns it."""
    for _ in range(300):
        listed = dora("GET", f"/api/v1/backups?account={D}")["backups"]
        found = next((b for b in listed if b["id"] == backup), {}).get(kind)
        if found and found["state"] in ("done", "failed"):
            ok(f"{kind} of the backup ends well", found["state"] == "done", found)
            return found
        time.sleep(0.2)
    raise SystemExit(f"FAILED: {kind} of {backup} does not end")


def prepare(dora):
    base.put(D, "public_html/index.php", "<?php echo 'shop';")
    base.put(D, "public_html/admin/index.html", "secret page")
    dora("POST", "/api/v1/settings", account=D, set=SITE)
    dora("POST", "/api/v1/web/settings", account=D, domain="dora.example", deny_ips=["192.0.2.0/24"], error_pages=[{"code": 404, "path": "/lost.html"}],
         protected_dirs=[{"path": "/admin", "realm": "Staff", "users": [{"name": "eve", "password": FOLDER_PASSWORD}]}])
    asks = admin_page(), admin_page(FOLDER_PASSWORD)
    ok("the folder asks for its password", asks[0][0] == 401 and asks[1] == (200, "secret page"), (asks, (WORK / "front.log").read_text()[-800:]))
    git = ("git", "-C", HOME / "repos/site", "-c", "user.name=Dora", "-c", "user.email=dora@dora.example")
    sh("git", "init", "-q", "-b", "main", HOME / "repos/site", user=D)
    base.put(D, "repos/site/index.php", "<?php echo 'from git';")
    sh(*git, "add", ".", user=D)
    sh(*git, "commit", "-q", "-m", "Ship it", user=D)
    repo = {"id": "a1b2c3d4e5f6", "path": "repos/site", "url": "https://git.example.org/site.git", "branch": "main", "target": "public_html",
            "auto_deploy": True, "hook_hash": "ab" * 32}
    panel_data("INSERT INTO panel_meta(key, value) VALUES(?, ?)", f"git_repos:{D}", json.dumps([repo]))
    panel_data("INSERT INTO mail_filters(email, account, filters_json, updated_at) VALUES(?,?,?,0)", "info@dora.example", D, json.dumps(FILTERS))


def wipe(dora):
    """As on a server that only got the files."""
    dora("POST", "/api/v1/settings", account=D, set={}, reset=list(SITE))
    dora("POST", "/api/v1/web/settings", account=D, domain="dora.example", deny_ips=[], error_pages=[], protected_dirs=[])
    panel_data("DELETE FROM panel_meta WHERE key=?", f"git_repos:{D}")
    panel_data("DELETE FROM mail_filters WHERE account=?", D)
    ok("everything is back to the defaults", admin_page() == (200, "secret page") and web("www.dora.example")[0].status == 200
       and not dora("GET", f"/api/v1/git?account={D}")["repos"])


def restore(dora, backup):
    dora("POST", "/api/v1/backups/restore", want=202, account=D, backup_id=backup, mode="inspect")
    job(dora, backup, "inspect")
    plan = dora("GET", f"/api/v1/backups/plan?account={D}&backup_id={backup}")
    report = plan["report"]
    ok("the report names what is in the backup, without secrets", report["sites"] == ["dora.example"] and report["mail_filters"] == ["info@dora.example"]
       and report["git_repos"] == ["repos/site"] and "$6$rounds" not in json.dumps(plan) and "invoice" not in json.dumps(plan), plan)
    out = dora("POST", "/api/v1/backups/settings", want=None, account=D, backup_id=backup)
    for _ in range(200):
        if not out.get("running"):
            break
        time.sleep(0.2)
        out = dora("GET", f"/api/v1/backups/settings?account={D}", want=None)
    went = {(x["part"], x["name"]): x.get("error", "ok") for x in out["settings"]}
    ok("each setting is put back or says why not", went == {("sites", "dora.example"): "ok", ("protection", "dora.example"): "ok",
                                                           ("filters", "info@dora.example"): "no such mailbox in this account", ("git", "repos/site"): "ok"}, out)
    now = {x["name"]: x["value"] for g in dora("GET", f"/api/v1/settings?account={D}")["groups"] for x in g["settings"]}
    ok("the site's settings are the old ones", all(now[k] == v for k, v in SITE.items()) and web("www.dora.example")[0].status == 301, now)
    ok("the folder takes its old password again", admin_page()[0] == 401 and admin_page("wrong")[0] == 401 and admin_page(FOLDER_PASSWORD) == (200, "secret page"))
    shown = dora("GET", f"/api/v1/web/settings?account={D}&domain=dora.example")["settings"]
    ok("the panel shows the protection", shown["protected_dirs"][0]["users"] == [{"name": "eve"}] and shown["deny_ips"] == ["192.0.2.0/24"], shown)
    repos = dora("GET", f"/api/v1/git?account={D}")["repos"]
    ok("the repository is listed with its commit and webhook", len(repos) == 1 and repos[0]["subject"] == "Ship it" and repos[0]["webhook"] and repos[0]["auto_deploy"], repos)


def cleanup():
    sh("systemctl", "stop", "coco-labmgmt.service", "coco-labpanel.socket", "coco-labpanel.service", check=False)
    base.A = D
    base.cleanup()


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("agent", "files", "panel", "ids", "backup"):
        p.add_argument(name, type=Path)
    args = p.parse_args()
    base.need_fresh_system()
    try:
        # The backup helper runs as the account's user, so it needs a place
        # that user can read.
        base.setup(args.agent.resolve(), args.files.resolve(), BackupDir=f"{WORK}/backups", BackupStagingDir=f"{WORK}/staging",
                   BackupBin=str(args.backup.resolve()), PanelBin=f"{WORK}/coco-panel", PanelStateDir=f"{WORK}/panel")
        owner.start_panel(args.panel.resolve(), args.ids.resolve())
        boss = Login("boss", PASSWORD)
        uri = boss("POST", "/api/v1/auth/totp/setup")["otpauth_uri"]
        boss("POST", "/api/v1/auth/totp/enable", code=owner.totp(parse_qs(urlparse(uri).query)["secret"][0], time.time()))
        boss("POST", "/api/v1/accounts", want=201, account=D, domain="dora.example", plan="lab", password=PASSWORD)
        dora = Login(D, PASSWORD)
        prepare(dora)
        backup = dora("POST", "/api/v1/backups", want=202, account=D, format="coco")["job"]["job"]
        status = job(dora, backup, "status")
        ok("nothing is missing in the backup", not status.get("warnings"), status)
        wipe(dora)
        restore(dora, backup)
        # Without the panel's program the backup still works, and says so.
        shutil.move(WORK / "coco-panel", WORK / "away")
        second = dora("POST", "/api/v1/backups", want=202, account=D, format="coco")["job"]["job"]
        said = " ".join(job(dora, second, "status").get("warnings", []))
        shutil.move(WORK / "away", WORK / "coco-panel")
        ok("a panel that does not answer is a warning, not a failure", "mail filters and Git repositories are not in this backup" in said, said)
        print(f"{len(base.passed)} checks passed")
    except SystemExit:
        print(sh("journalctl", "-u", "coco-labpanel.service", "-u", "coco-labagent@*", "-n", "30", "--no-pager", "-o", "cat", check=False).stdout)
        raise
    finally:
        cleanup()


if __name__ == "__main__":
    main()
