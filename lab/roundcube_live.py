"""Use the Debian Roundcube package against the private mail fixture."""
from contextlib import ExitStack, closing
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor
from mail_live import ROOT, DOMAIN, has_listener, port, stop, wait_for


class HiddenFields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("type") == "hidden" and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value", "")


def check(imap_port, smtp_port):
    work = ROOT / "roundcube"
    work.mkdir()
    data = work / "data"
    data.mkdir(mode=0o700)
    shutil.chown(data, "www-data", "www-data")
    db = data / "webmail.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript(Path("/usr/share/roundcube/SQL/sqlite.initial.sql").read_text())
    shutil.chown(db, "www-data", "www-data")
    (work / "defaults.inc.php").symlink_to("/etc/roundcube/defaults.inc.php")
    config = work / "config.inc.php"
    config.write_text(f"""<?php
$config['db_dsnw'] = 'sqlite:///{db}';
$config['imap_host'] = '127.0.0.1:{imap_port}';
$config['smtp_host'] = '127.0.0.1:{smtp_port}';
$config['smtp_user'] = '';
$config['smtp_pass'] = '';
$config['des_key'] = '{secrets.token_hex(12)}';
$config['temp_dir'] = '{data}';
$config['log_dir'] = '{data}';
$config['plugins'] = [];
""")
    shutil.chown(config, group="www-data")
    config.chmod(0o640)
    fpm = work / "fpm.conf"
    fpm.write_text(f"""[global]
error_log = {work}/fpm.log
[webmail]
user = www-data
group = www-data
listen = {work}/fpm.sock
listen.owner = www-data
pm = ondemand
pm.max_children = 2
env[ROUNDCUBE_CONFIG_DIR] = {work}
""")
    http_port = port()
    nginx = work / "nginx.conf"
    nginx.write_text(f"""user www-data;
pid {work}/nginx.pid;
error_log {work}/nginx.log;
events {{}}
http {{ access_log off; include /etc/nginx/mime.types;
server {{ listen 127.0.0.1:{http_port}; root /var/lib/roundcube/public_html; index index.php;
    location = /index.php {{ include /etc/nginx/fastcgi_params;
        fastcgi_param SCRIPT_FILENAME /var/lib/roundcube/public_html/index.php;
        fastcgi_pass unix:{work}/fpm.sock;
    }}
    location ~ [.]php {{ return 404; }}
}} }}
""")
    with ExitStack() as cleanup:
        worker = subprocess.Popen(["php-fpm8.4", "-F", "-y", fpm])
        cleanup.callback(stop, worker)
        wait_for(lambda: (work / "fpm.sock").is_socket(), "Roundcube PHP-FPM socket")
        proxy = subprocess.Popen(["nginx", "-c", nginx, "-g", "daemon off;"])
        cleanup.callback(stop, proxy)
        wait_for(lambda: has_listener(http_port), "Roundcube nginx listener")
        url = f"http://127.0.0.1:{http_port}/"
        for box in ("info", "other"):
            browser = build_opener(HTTPCookieProcessor(CookieJar()))
            def page(path, body=None):
                with browser.open(url + path, data=body, timeout=30) as resp:
                    return resp.read().decode()
            fields = HiddenFields()
            fields.feed(page(""))
            if not fields.fields.get("_token"):
                raise RuntimeError("Roundcube did not render a login token")
            fields.fields.update(_task="login", _action="login", _user=f"{box}@{DOMAIN}", _pass="local-test")
            inbox = page("?_task=login", urlencode(fields.fields).encode())
            if "task-mail" not in inbox:
                raise RuntimeError(f"Roundcube did not open the {box} inbox")
            message = page("?_task=mail&_action=show&_mbox=INBOX&_uid=1")
            visible = "synthetic round-trip marker" in message
            if visible != (box == "info"):
                raise RuntimeError(f"unexpected message visibility in Roundcube for {box}")
            if box == "info":
                recipient_browser = browser
        # Compose from the second session, then read the result in the first.
        with browser.open(url + "?_task=mail&_action=compose", timeout=30) as resp:
            compose = HiddenFields()
            compose.feed(resp.read().decode())
            compose_id = parse_qs(urlsplit(resp.geturl()).query)["_id"][0]
        compose.fields.update(_task="mail", _action="send", _id=compose_id, _from=f"other@{DOMAIN}", _to=f"info@{DOMAIN}",
                              _subject="Webmail delivery", _message="Roundcube submission marker", _is_html="0")
        receipt = page("?_task=mail&_action=send", urlencode(compose.fields).encode())
        if "sent_successfully" not in receipt:
            error = next((line[:240] for line in receipt.splitlines() if "display_message(" in line), "")
            raise RuntimeError(f"Roundcube did not confirm SMTP submission. {error}")
        def received():
            with recipient_browser.open(url + "?_task=mail&_action=show&_mbox=INBOX&_uid=2", timeout=30) as resp:
                return "Roundcube submission marker" in resp.read().decode()
        wait_for(received, "Roundcube-submitted message in the recipient session")
        print("PASS: Roundcube authenticated two isolated inboxes, submitted over SMTP and read the delivery over IMAP")
