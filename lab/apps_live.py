"""Live test of Node.js, Rust and Laravel apps and of static sites through the
root agent on Debian 13.

Run as root in a disposable guest: python3 apps_live.py PATH_TO_COCO_AGENT.
Needs nginx, php8.4-fpm, nodejs, npm, cargo, nftables and quota, and works
offline. With --backup=PATH_TO_COCO_BACKUP it also takes the apps through an
account backup and back. With --laravel it installs a real Laravel project
from Packagist instead. Real Next.js and others are in containers_live.py.
Laravel Octane is tried where deploy/frankenphp/frankenphp.sh has run.

WSL does not do for the port checks: in mirrored mode it routes 127.0.0.1 past
the loopback interface. A systemd-nspawn container with --private-network does.
"""

import contextlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time

from agent_systemd_live import http_get, send_request
from quota_smoke import command

ALICE, BOB = 45000, 45001
PORTS = range(12000, 15000)

RUST_MAIN = r"""
use std::io::{Read, Write};
fn main() {
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    // What Rocket and Leptos read by themselves matches PORT.
    assert_eq!(var("PORT"), var("ROCKET_PORT"));
    assert_eq!(var("LEPTOS_SITE_ADDR"), format!("{}:{}", var("ROCKET_ADDRESS"), var("PORT")));
    let listener = std::net::TcpListener::bind((var("HOST"), var("PORT").parse::<u16>().unwrap())).unwrap();
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let mut head = [0u8; 4096];
        let n = stream.read(&mut head).unwrap_or(0);
        let path = String::from_utf8_lossy(&head[..n]).split(' ').nth(1).unwrap_or("").to_string();
        let body = format!("rust {path} port={} greeting={} args={:?} version=VERSION", var("PORT"),
            var("GREETING"), std::env::args().skip(1).collect::<Vec<_>>());
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    }
}
"""

RUST_WORKER = r"""
fn main() {
    loop {
        std::fs::write("worker.beat", std::env::args().nth(1).unwrap_or_default()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}
"""

# Stands in for a Laravel project: the same files, entry points and commands.
ARTISAN = r"""<?php
[$dir, $cmd] = [__DIR__, $argv[1] ?? ''];
if ($cmd === '--no-interaction') { $cmd = $argv[2]; }
$log = fn (string $f, string $s) => file_put_contents("$dir/storage/$f", "$s\n", FILE_APPEND);
switch ($cmd) {
    case 'queue:work':
        pcntl_async_signals(true);
        // --busy: a job that takes longer than anyone waits for.
        pcntl_signal(SIGTERM, function () use ($log, $argv) {
            $log('queue.log', 'stopped ' . getmypid());
            if (!in_array('--busy', $argv)) { exit(0); }
        });
        $log('queue.log', 'working ' . getmypid() . ' ' . implode(' ', array_slice($argv, 2)));
        while (true) { sleep(1); }
    case 'schedule:run':
        $log('schedule.log', 'run');
        // As runInBackground() does: a task that outlives schedule:run.
        exec('(sleep 2; echo background >> ' . escapeshellarg("$dir/storage/schedule.log") . ') > /dev/null 2>&1 &');
        exit(0);
    case 'reverb:start':
        $o = getopt('', ['host:', 'port:'], $rest) ?: [];
        parse_str(str_replace('--', '', implode('&', array_slice($argv, 2))), $o);
        $s = stream_socket_server("tcp://{$o['host']}:{$o['port']}");
        while ($c = stream_socket_accept($s, -1)) {
            $line = fgets($c);
            fwrite($c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nreverb " . explode(' ', $line)[1]);
            fclose($c);
        }
        exit(0);
    case 'about':
        echo 'app folder ', getcwd() === $dir ? 'yes' : 'no', ', home ', getenv('HOME'), ', args ', json_encode(array_slice($argv, 2)), "\n";
        exit(0);
    default:
        echo "no such command\n";
        exit(3);
}
"""

INDEX = r"""<?php
echo json_encode(['app' => 'laravel', 'uri' => $_SERVER['REQUEST_URI'], 'q' => $_GET,
    'script' => $_SERVER['SCRIPT_NAME'], 'uid' => posix_getuid(), 'php' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION]);
"""


FRANKENPHP = Path("/usr/local/lib/coco/frankenphp")

# Takes requests as Laravel Octane's worker does, without Laravel.
OCTANE_WORKER = r"""<?php
$n = 0;
$answer = function () use (&$n) {
    if ($_SERVER['REQUEST_URI'] === '/exit') { exit(3); }
    if ($_SERVER['REQUEST_URI'] === '/error') { throw new Exception('secret detail'); }
    echo json_encode(['n' => ++$n, 'uri' => $_SERVER['REQUEST_URI'], 'ip' => $_SERVER['REMOTE_ADDR'],
        'https' => $_SERVER['HTTPS'], 'uid' => posix_getuid(), 'octane' => getenv('LARAVEL_OCTANE'),
        'upload' => ini_get('upload_max_filesize'), 'tmp' => sys_get_temp_dir(), 'homes' => count(scandir(dirname(getenv('HOME')))) - 2]);
};
while (frankenphp_handle_request($answer)) {}
"""


def unit_state(unit):
    return subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", unit],
                          text=True, capture_output=True, check=True).stdout.strip()


def wait_for(what, check, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        try:
            last = check()
            if last:
                return last
        except (AssertionError, OSError, KeyError, ValueError) as e:
            last = repr(e)
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out: {what}; last seen: {last}")
        time.sleep(0.2)


def python_as(uid, code, *args):
    return subprocess.run([sys.executable, "-c", code, *map(str, args)], text=True, capture_output=True,
                          user=uid, group=uid, extra_groups=[])


CONNECT = """
import socket, sys
s = socket.socket(); s.settimeout(1.5)
try:
    s.connect(("127.0.0.1", int(sys.argv[1]))); print("connected")
except socket.timeout: print("timeout")
except OSError as e: print(type(e).__name__)
"""

# Takes a port and keeps it, listening or only bound.
SQUAT = """
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
if sys.argv[2] == "listen": s.listen()
print("up", flush=True); time.sleep(60)
"""


class Lab:
    def __init__(self, work, executable, backup_bin, policy=None, plan=None, disk_gib=3, disk_in=None):
        self.work, self.executable, self.backup_bin = work, executable, backup_bin
        self.policy, self.plan, self.disk_gib = policy or {}, plan or {}, disk_gib
        # A folder for the homes' disk image, or a spare block device.
        self.device = disk_in if disk_in and Path(disk_in).is_block_device() else None
        self.image = Path(self.device or Path(disk_in or work) / "disk.img")
        self.panel = pwd.getpwnam("nobody")
        self.mount, self.units = work / "home", []
        self.gen = {"alice": 1, "bob": 1}
        self.sock = str(work / "agent.sock")

    def setup(self):
        work, mount = self.work, self.mount
        subprocess.run(["systemctl", "reset-failed", "coco-*"], capture_output=True)  # an earlier run's
        mount.mkdir()
        image = self.image
        if not self.device:
            with image.open("xb") as disk:
                disk.truncate(self.disk_gib << 30)
        command("mkfs.ext4", "-q", "-F", "-O", "quota,project", "-E", "quotatype=prjquota", image)
        command("mount", "-o", "prjquota" if self.device else "loop,prjquota", image, mount)
        volume = subprocess.check_output(["findmnt", "-n", "-o", "UUID", "--target", mount], text=True).strip()
        link = Path("/dev/disk/by-uuid") / volume
        if subprocess.run(["systemctl", "is-active", "--quiet", "systemd-udevd.service"]).returncode:
            link.parent.mkdir(parents=True, exist_ok=True)  # a container has no udev
            source = subprocess.check_output(["findmnt", "-n", "-o", "SOURCE", "--target", mount], text=True).strip()
            with contextlib.suppress(FileExistsError):  # or its host has
                link.symlink_to(source)
        wait_for("the volume's device link", link.exists, 10)
        for name in ("customer-sites", "account-nginx", "php-fpm"):
            (work / name).mkdir(mode=0o755)
        web_access = work / "web-access"
        web_access.mkdir(mode=0o711)
        os.chown(web_access, self.panel.pw_uid, self.panel.pw_gid)
        conf = work / "customer.conf"
        conf.write_text(f"user www-data;\npid {work}/customer-nginx.pid;\nerror_log {work}/customer-error.log warn;\n"
                        f"events {{}}\nhttp {{ access_log off; include {work}/customer-sites/*.conf; }}\n")
        self.unit("/etc/systemd/system/coco-test-customer-nginx.service",
                  f"[Service]\nExecStart=/usr/sbin/nginx -g \"daemon off;\" -c {conf}\nExecReload=/bin/kill -HUP $MAINPID\n")
        policy = work / "agent.json"
        policy.write_text(json.dumps({
            "PanelUID": self.panel.pw_uid, "VolumeUUID": volume, "HomeBase": str(mount),
            "CustomerNginxDir": str(work / "customer-sites"), "AccountNginxDir": str(work / "account-nginx"),
            "PhpFpmDir": str(work / "php-fpm"), "WebAccessDir": str(web_access), "TlsDir": str(work / "tls"),
            "SshdDropinDir": str(work / "sshd.d"), "AppsEnvDir": str(work / "apps-env"),
            "BackupDir": str(work / "backups"), "BackupStagingDir": str(work / "backup-staging"),
            "BackupBin": self.backup_bin or "/usr/local/bin/coco-backup",
            "AppPortsFile": str(work / "app-ports.nft"), "CustomerNginxUnit": "coco-test-customer-nginx.service",
            "CustomerNginxConf": str(conf), "CustomerHttpPort": 18080, "CustomerHttpsPort": 18443, "ManageServices": True,
            "UIDRange": {"First": ALICE, "Last": ALICE + 99}, "ProjectRange": {"First": 105000, "Last": 105099},
            "PhpVersions": ["8.4"], "Plans": {"starter": {
                "DiskMiB": 1200, "Inodes": 100000, "MemoryMaxMiB": 2048, "MemoryHighMiB": 1792, "CPUQuotaPercent": 400,
                "TasksMax": 256, "PhpBudgetMiB": 512, "PhpReserveMiB": 64, "PhpWorkerMiB": 64, "PhpConcurrencyCap": 4,
                "IOWriteMiBps": 0, "IOReadMiBps": 0, "IOReadIOPS": 0, "IOWriteIOPS": 0, "MaxShell": "sftp", **self.plan}},
            **self.policy,
        }))
        policy.chmod(0o600)
        self.unit("/run/systemd/system/coco-lab-agent.socket",
                  f"[Socket]\nListenStream={self.sock}\nSocketUser={self.panel.pw_name}\nSocketMode=0600\nAccept=yes\n")
        self.unit("/run/systemd/system/coco-lab-agent@.service",
                  f"[Service]\nExecStart={self.executable} -policy {policy} -state {work}/state\n"
                  "StandardInput=socket\nStandardOutput=socket\nStandardError=journal\nUMask=0077\n")
        command("systemctl", "daemon-reload")
        command("systemctl", "start", "coco-test-customer-nginx.service", "coco-lab-agent.socket")
        for name, uid in (("alice", ALICE), ("bob", BOB)):
            self.ok({"Action": "create-account", "Account": name, "Owner": "seller", "UID": uid, "Project": uid + 60000,
                     "Domain": f"{name}.example.test", "Plan": "starter", "PhpVersion": "8.4", "Generation": 1})

    def unit(self, path, text):
        Path(path).write_text(text)
        self.units.append(Path(path))

    def call(self, req):
        out, _ = send_request(self.sock, req, self.panel).communicate(timeout=60)
        return json.loads(out)

    def ok(self, req):
        reply = self.call(req)
        assert reply.get("ok"), (req["Action"], req.get("Verb"), reply)
        return reply.get("details") or {}

    def apps(self, account, apps, expect=True):
        self.gen[account] += 1
        reply = self.call({"Action": "configure-apps", "Account": account, "Owner": "seller", "Apps": apps,
                           "Generation": self.gen[account]})
        assert reply.get("ok") is expect, reply
        return reply

    def act(self, account, name, verb, *args):
        return self.ok({"Action": "app-action", "Account": account, "Owner": "seller", "Name": name, "Verb": verb,
                        "Args": list(args), "Generation": self.gen[account]})

    def job(self, account, name, verb, *args, seconds=60, status=None):
        self.act(account, name, verb, *args)
        status = wait_for(f"{verb} of {name}", lambda: (s := self.act(account, name, f"{status or verb}-status"))
                          and not s["running"] and s, seconds)
        return status["exit"], status["log"]

    def backup_job(self, backup, kind, request):
        """Runs a backup job to its end and returns its status."""
        self.gen["alice"] += 1
        job = self.ok({"Account": "alice", "Owner": "seller", "Generation": self.gen["alice"], **request})["job"]

        def done():
            listed = self.ok({"Action": "list-backups", "Account": "alice", "Owner": "seller", "WithResult": job,
                              "Generation": self.gen["alice"] + 1})["backups"]
            status = next(b for b in listed if b["id"] == job)[kind]
            return status["state"] in ("done", "failed") and status
        status = wait_for(f"{kind} of backup {backup or job}", done, 60)
        assert status["state"] == "done", status
        return job, status

    def put(self, uid, rel, text):
        home = self.mount / {ALICE: "alice", BOB: "bob"}[uid]
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        folder = path.parent
        os.chown(path, uid, uid)
        while folder != home:
            os.chown(folder, uid, uid)
            folder = folder.parent

    def close(self):
        for name in ("alice", "bob"):
            if self.gen.get(name) and Path(self.sock).exists():  # the set-up got that far
                self.call({"Action": "terminate-account", "Account": name, "Owner": "seller", "Generation": 999})
        subprocess.run(["systemctl", "stop", "coco-lab-agent.socket", "coco-test-customer-nginx.service"], check=False)
        subprocess.run(["systemctl", "disable", "--now", "coco-app-ports.service"], check=False, capture_output=True)
        subprocess.run(["nft", "delete", "table", "inet", "coco_apps"], check=False, capture_output=True)
        Path("/etc/systemd/system/coco-app-ports.service").unlink(missing_ok=True)
        for u in self.units:
            u.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["umount", self.mount], check=False)
        if not self.device:
            self.image.unlink(missing_ok=True)


def get(path, host="alice.example.test"):
    return http_get(host, 18080, path)


def page(path, host="alice.example.test"):
    """A page that must be there; what came instead shows in the error."""
    status, body = get(path, host)
    if status != 200:
        raise ValueError(f"{status} {body[:200]}")
    return status, body


# A framework in miniature: its build leaves a server where Nuxt and other
# Nitro projects have theirs.
NODE_BUILD = r"""
const fs = require('fs');
const out = process.argv[2];
fs.rmSync(out, {recursive: true, force: true});
if (fs.existsSync('broken')) { console.error('this build is broken'); process.exit(3); }
const version = fs.readFileSync('version', 'utf8').trim();
if (out === 'site') {
  fs.mkdirSync('site/guide', {recursive: true});
  fs.writeFileSync('site/index.html', 'home ' + version);
  fs.writeFileSync('site/guide/index.html', 'guide ' + version);
  fs.writeFileSync('site/about.html', 'about ' + version);
  fs.writeFileSync('site/app.js', 'js ' + version);
  fs.writeFileSync('site/.env', 'SECRET');
  if (fs.existsSync('with404')) fs.writeFileSync('site/404.html', 'not here ' + version);
  process.exit(0);
}
fs.mkdirSync(out + '/server', {recursive: true});
fs.writeFileSync(out + '/server/index.mjs', `
import http from 'node:http';
import v8 from 'node:v8';
const kept = [];
http.createServer((req, res) => {
  if (req.url === '/hog') setInterval(() => kept.push(Buffer.alloc(16 << 20, 1)), 10);
  res.end(JSON.stringify({version: '${version}', url: req.url, host: process.env.HOST, greeting: process.env.GREETING,
    built: '${process.env.GREETING} ${process.env.NODE_ENV}', heap: v8.getHeapStatistics().heap_size_limit >> 20}));
}).listen(process.env.PORT, process.env.HOST, () => console.log('up'));
`);
"""


def check_node(lab):
    def project(root, version, out, start):
        package = {"name": "x", "version": "1.0.0", "private": True, "scripts": {"build": f"node build.js {out}", "start": start}}
        for rel, text in {"package.json": json.dumps(package), "build.js": NODE_BUILD, "version": version}.items():
            lab.put(ALICE, f"apps/{root}/{rel}", text)
    # "start" is a development server here, as many frameworks have it.
    project("front", "1", ".output", "vite dev")
    front = {"Name": "front", "Kind": "node", "Root": "apps/front", "Domain": "alice.example.test",
             "Env": {"GREETING": "hello"}, "Limits": {"MemoryMiB": 128}}
    lab.apps("alice", [front])
    wait_for("what to do", lambda: lab.act("alice", "front", "status")["Reason"] == "there is nothing to start yet: run install")
    code, log = lab.job("alice", "front", "install")
    assert code == 0, log
    shown = json.loads(wait_for("the Node.js app", lambda: page("/x"))[1])
    assert shown["version"] == "1" and shown["host"] == "127.0.0.1" and shown["built"] == "hello production", shown
    # Node.js sizes itself by the app's limit (its least is 256 MiB), not by
    # the server, where it would take some GiB.
    assert shown["heap"] < 300, shown
    assert "Starting: node .output/server/index.mjs" in "\n".join(lab.act("alice", "front", "logs")["lines"])

    lab.put(ALICE, "apps/front/broken", "")
    lab.put(ALICE, "apps/front/version", "2")
    code, log = lab.job("alice", "front", "install")
    assert code not in (0, None) and "this build is broken" in log, log
    lab.act("alice", "front", "restart")
    assert json.loads(wait_for("the old version", lambda: page("/"))[1])["version"] == "1"
    (lab.mount / "alice/apps/front/broken").unlink()
    # Changes to other accounts reload systemd while the job runs.
    lab.act("alice", "front", "install")
    command("systemctl", "daemon-reload")
    assert lab.act("alice", "front", "install-status")["running"], "the job ended too soon to see"
    wait_for("version 2", lambda: json.loads(page("/")[1])["version"] == "2", 60)
    assert not (lab.mount / "alice/apps/front/.coco-before").exists()
    print("PASS: a Node.js framework: built and started by what it leaves, a failed build taken back", flush=True)

    # An install cut off by a suspension starts nothing and is taken back.
    lab.put(ALICE, "apps/front/coco-build.sh", "rm -rf .output; echo halfway; sleep 120\n")
    lab.act("alice", "front", "install")
    wait_for("the build", lambda: "halfway" in lab.act("alice", "front", "install-status")["log"])
    for verb in ("suspend", "resume"):
        lab.gen["alice"] += 1
        lab.ok({"Action": f"{verb}-account", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"],
                **({"Reason": "test"} if verb == "suspend" else {})})
        if verb == "suspend":
            time.sleep(3)
            states = [unit_state(f"coco-{u}-alice-front.service") for u in ("app", "install")]
            assert "active" not in states and "activating" not in states, states
    assert json.loads(wait_for("version 2 after it", lambda: page("/"))[1])["version"] == "2"
    status = lab.act("alice", "front", "install-status")
    assert not status["running"] and status["exit"] is None, status
    (lab.mount / "alice/apps/front/coco-build.sh").unlink()
    print("PASS: an install that a suspension cuts off starts nothing, and the old version comes back", flush=True)

    try:
        get("/hog")
    except OSError:
        pass
    status = wait_for("the memory limit", lambda: (s := lab.act("alice", "front", "status"))["Usage"]["out_of_memory"] and s)
    assert status["Usage"]["memory_limit_mib"] == 128 and status["Usage"]["memory_peak_bytes"] <= 129 << 20, status
    wait_for("the app after its memory ran out", lambda: page("/"))
    assert unit_state("coco-web-alice.service") == "active"
    print("PASS: an app over its memory limit starts again by itself", flush=True)

    project("docs", "1", "site", "")
    docs = {"Name": "docs", "Kind": "static", "Root": "apps/docs", "Startup": "site", "Domain": "alice.example.test", "Path": "/docs"}
    lab.apps("alice", [front, docs])
    code, log = lab.job("alice", "docs", "install")
    assert code == 0 and "The site is served from site." in log, log
    for path, want in {"/docs/": "home 1", "/docs/guide": "guide 1", "/docs/guide/": "guide 1", "/docs/about": "about 1",
                       "/docs/app.js": "js 1", "/docs/any/route": "home 1"}.items():
        assert get(path) == (200, want), (path, get(path))
    assert get("/docs/.env")[0] == 404 and get("/docs")[0] == 301 and json.loads(get("/other")[1])["url"] == "/other"
    assert lab.act("alice", "docs", "status")["ActiveState"] == "active"
    # With a page for it, an address that is not there is not there.
    lab.put(ALICE, "apps/docs/with404", "")
    lab.put(ALICE, "apps/docs/version", "2")
    assert lab.job("alice", "docs", "install")[0] == 0
    assert get("/docs/any/route") == (404, "not here 2") and get("/docs/") == (200, "home 2")
    lab.put(ALICE, "apps/docs/broken", "")
    code, log = lab.job("alice", "docs", "install")
    assert code not in (0, None) and get("/docs/") == (200, "home 2"), log
    copies = [p.name for p in (lab.mount / "alice/apps/docs").glob(".coco-site-*")]
    assert len(copies) == 1, copies
    lab.apps("alice", [])
    left = [p.name for p in Path("/etc/systemd/system").glob("*alice-front*")] + [p.name for p in (lab.work / "apps-env").glob("alice-*")]
    assert not left and get("/docs/")[0] == 404, left
    print("PASS: a static site: pages, its own 404, a failed build and its removal", flush=True)


def check_rust(lab):
    rust = {"Name": "api", "Kind": "rust", "Root": "apps/api", "Startup": "shop-api", "Domain": "alice.example.test",
            "Path": "/api", "Env": {"GREETING": "hello \"lab\" $HOME"}, "Args": ["start", "50% $PORT"],
            "Workers": [{"Name": "jobs", "Run": ["shop-worker", "beat"]}]}
    lab.put(ALICE, "apps/api/Cargo.toml", '[package]\nname = "shop"\nversion = "0.1.0"\nedition = "2021"\n'
            '[[bin]]\nname = "shop-api"\npath = "src/api.rs"\n[[bin]]\nname = "shop-worker"\npath = "src/worker.rs"\n')
    lab.put(ALICE, "apps/api/src/api.rs", RUST_MAIN.replace("VERSION", "1"))
    lab.put(ALICE, "apps/api/src/worker.rs", RUST_WORKER)
    lab.apps("alice", [rust])
    code, log = lab.job("alice", "api", "run", "shop-worker")
    assert code not in (0, None), (code, log)
    # One install builds the app's program and its worker's.
    code, log = lab.job("alice", "api", "install", seconds=120)
    assert code == 0, log
    # A good build starts the app; nobody pressed restart.
    status, body = wait_for("the Rust app", lambda: page("/api/x?y=1"))
    port = int(body.split("port=")[1].split()[0])
    assert port in PORTS and body.startswith("rust /api/x?y=1 "), body
    assert 'greeting=hello "lab" $HOME' in body and 'args=["start", "50% $PORT"]' in body, body
    assert get("/apix")[0] == 404
    wait_for("the worker", lambda: (lab.mount / "alice/apps/api/worker.beat").read_text() == "beat")
    print(f"PASS: cargo build, start after install, settings and arguments intact, worker, port {port}", flush=True)

    # Only alice (and root) reach the port.
    assert python_as(ALICE, CONNECT, port).stdout.strip() == "connected"
    assert python_as(BOB, CONNECT, port).stdout.strip() == "ConnectionRefusedError"
    rules = subprocess.check_output(["nft", "list", "table", "inet", "coco_apps"], text=True)
    assert f"{port} . {ALICE}" in rules and 'iifname != "lo"' in rules, rules

    def squat(how):
        p = subprocess.Popen([sys.executable, "-c", SQUAT, str(port), how], user=BOB, group=BOB, extra_groups=[],
                             stdout=subprocess.PIPE, text=True)
        assert p.stdout.readline().strip() == "up"
        return p
    # While alice's app is stopped, bob takes its port: he answers nobody,
    # and loses the port when the app starts again.
    for how in ("listen", "bind"):
        lab.act("alice", "api", "stop")
        wait_for("the app to stop", lambda: unit_state("coco-app-alice-api.service") == "inactive")
        p = squat(how)
        assert python_as(ALICE, CONNECT, port).stdout.strip() != "connected"
        lab.act("alice", "api", "start")
        wait_for(f"the app after bob's process ({how})", lambda: page("/api/"), 15)
        assert p.wait(5) == -9, "bob's process was not ended"
    ended = subprocess.check_output(["journalctl", "-t", "coco-app-ports", "-o", "cat", "--no-pager"], text=True)
    assert f"uid {BOB} occupied port {port} of uid {ALICE}" in ended, ended
    # Without its rules an app does not open its port; they come back with the service.
    command("nft", "delete", "table", "inet", "coco_apps")
    subprocess.run(["systemctl", "restart", "coco-app-alice-api.service"], capture_output=True)
    assert python_as(ALICE, CONNECT, port).stdout.strip() != "connected"
    command("systemctl", "restart", "coco-app-ports.service")
    wait_for("the app with its rules back", lambda: page("/api/"))
    print("PASS: nobody else connects to the app's port or answers on it, and it frees itself at a start", flush=True)

    # A failed build leaves the running version alone; a good one replaces it.
    lab.put(ALICE, "apps/api/src/api.rs", "fn main() { broken }")
    code, log = lab.job("alice", "api", "install")
    assert code not in (0, None) and "broken" in log and get("/api/")[1].endswith("version=1"), log
    lab.put(ALICE, "apps/api/src/api.rs", RUST_MAIN.replace("VERSION", "2"))
    # The project's own steps replace the usual ones.
    lab.put(ALICE, "apps/api/coco-build.sh", "echo own steps; cargo build --release --locked\n")
    code, log = lab.job("alice", "api", "install")
    assert code == 0 and log.startswith("own steps\n"), log
    wait_for("version 2", lambda: get("/api/")[1].endswith("version=2"))
    assert f"port={port} " in get("/api/")[1], "the app keeps its port"
    # A program built elsewhere runs without Cargo.toml.
    program = lab.mount / "bob/apps/bot/bin/server"
    lab.put(BOB, "apps/bot/bin/server", "")
    shutil.copyfile(lab.mount / "alice/apps/api/target/release/shop-api", program)
    program.chmod(0o600)
    lab.apps("bob", [{"Name": "bot", "Kind": "rust", "Root": "apps/bot", "Startup": "bin/server",
                      "Domain": "bob.example.test"}])
    code, log = lab.job("bob", "bot", "install")
    assert code == 0 and "runs as uploaded" in log, log
    other = wait_for("bob's app", lambda: page("/", "bob.example.test"))[1]
    assert f"port={port} " not in other, other
    print("PASS: failed builds change nothing, rebuilds replace the app, uploaded programs run", flush=True)
    return rust


def check_laravel(lab, rust):
    site = {"Name": "site", "Kind": "laravel", "Root": "apps/site", "Domain": "alice.example.test", "Scheduler": True,
            "Websockets": True, "Workers": [{"Name": "queue", "Run": ["queue:work", "--tries=3"], "Processes": 2}]}
    root = lab.mount / "alice/apps/site"
    for rel, text in {"artisan": ARTISAN, "public/index.php": INDEX, "public/robots.txt": "robots",
                      "public/extra.php": "<?php echo 'extra ran';", "public/storage/shell.php": "<?php echo 'shell ran';",
                      ".env": "APP_KEY=secret\n", "storage/logs/laravel.log": "[2026-12-19] production.ERROR: sample\n"}.items():
        lab.put(ALICE, f"apps/site/{rel}", text)
    # The reason of a refusal reaches the panel in words.
    bad = lab.apps("alice", [rust, {**site, "Php": "7.4"}], expect=False)
    assert bad["error"] == "PHP 7.4 is not installed on this server", bad
    lab.apps("alice", [rust, site])
    shown = json.loads(wait_for("the Laravel page", lambda: page("/users/5?tab=a"))[1])
    assert shown == {"app": "laravel", "uri": "/users/5?tab=a", "q": {"tab": "a"}, "script": "/index.php",
                    "uid": ALICE, "php": "8.4"}, shown
    assert json.loads(get("/")[1])["uri"] == "/" and get("/robots.txt") == (200, "robots")
    for hidden in ("/extra.php", "/storage/shell.php", "/.env"):
        status, body = get(hidden)
        assert status == 404 and "ran" not in body and "secret" not in body, (hidden, status, body)
    assert get("/api/")[0] == 200, "the Rust app answers beside it"
    wait_for("the WebSocket server", lambda: get("/app/key") == (200, "reverb /app/key"))
    queue = wait_for("two queue workers", lambda: (t := (root / "storage/queue.log").read_text()).count("working") == 2 and t)
    assert "--tries=3" in queue
    print("PASS: Laravel pages, static files, hidden files, WebSockets and queue workers", flush=True)

    status = lab.act("alice", "site", "status")
    parts = {u["Name"]: u["ActiveState"] for u in status["Units"]}
    assert status["ActiveState"] == "active", status
    assert parts == {"queue-1": "active", "queue-2": "active", "websockets": "active", "schedule": "active"}, parts
    log = root / "storage/schedule.log"
    if not log.exists():
        command("systemctl", "start", "coco-app-alice-site_schedule.service")
    # schedule:run ends at once; the task it left in the background does not die with it.
    wait_for("the scheduler and its background task", lambda: {"run", "background"} <= set(log.read_text().split()))
    code, text = lab.job("alice", "site", "run", "about", "a b", "$HOME", "100%")
    assert code == 0 and text.startswith(f'app folder yes, home {lab.mount}/alice, args ["a b","$HOME","100%"]'), text
    assert lab.job("alice", "site", "run", "nope")[0] == 3
    logs = lab.act("alice", "site", "logs")
    assert "production.ERROR: sample" in logs["laravel"], logs
    print("PASS: status of every part, scheduler with background tasks, artisan commands, logs", flush=True)

    # One worker fewer and no scheduler: only those units go.
    lab.apps("alice", [rust, {**site, "Scheduler": False, "Workers": [{"Name": "queue", "Run": ["queue:work"]}]}])
    units = Path("/etc/systemd/system")
    left = sorted(p.name for p in units.glob("coco-app-alice-site*"))
    assert left == ["coco-app-alice-site_queue-1.service", "coco-app-alice-site_websockets.service"], left
    wait_for("a worker that stops by itself", lambda: "stopped" in (root / "storage/queue.log").read_text())

    def running(uid):
        return subprocess.run(["pgrep", "-u", str(uid)], capture_output=True, text=True).stdout.split()
    # A worker in the middle of a job cannot hold up a suspension.
    lab.apps("alice", [rust, {**site, "Workers": [{"Name": "queue", "Run": ["queue:work", "--busy"]}]}])
    wait_for("a busy worker", lambda: "--busy" in (root / "storage/queue.log").read_text())
    lab.gen["alice"] += 1
    lab.ok({"Action": "suspend-account", "Account": "alice", "Owner": "seller", "Reason": "test", "Generation": lab.gen["alice"]})
    assert get("/")[0] == 403 and not running(ALICE), running(ALICE)
    lab.gen["alice"] += 1
    lab.ok({"Action": "resume-account", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"]})
    wait_for("everything after resuming", lambda: get("/api/")[0] == 200 and get("/app/x")[0] == 200 and get("/")[0] == 200)
    print("PASS: removed parts stop, suspension stops everything, resuming brings it back", flush=True)

    # Without apps the domain is the account's own folder again.
    lab.put(ALICE, "public_html/hello.txt", "own folder")
    lab.apps("alice", [])
    assert get("/hello.txt") == (200, "own folder") and get("/api/")[0] == 404
    assert not list(units.glob("coco-app-alice-*")) and not list((lab.work / "apps-env").glob("alice-*"))
    assert f". {ALICE}" not in (lab.work / "app-ports.nft").read_text()
    print("PASS: deleting the apps leaves no unit, setting or port behind", flush=True)


def check_octane(lab):
    """A project that stays in memory, served by FrankenPHP."""
    site = {"Name": "fast", "Kind": "laravel", "Root": "apps/fast", "Domain": "alice.example.test", "Octane": True}
    if not FRANKENPHP.exists():
        bad = lab.apps("alice", [site], expect=False)
        assert "no FrankenPHP" in bad["error"], bad
        print("PASS: Octane is refused without FrankenPHP\n"
              "SKIP: Octane itself: run deploy/frankenphp/frankenphp.sh first", flush=True)
        return
    unit = "coco-app-alice-fast.service"
    for rel, text in {"public/index.php": "<?php echo 'FPM';", "public/robots.txt": "robots",
                      "public/extra.php": "<?php echo 'extra ran';", ".env": "APP_KEY=secret\n"}.items():
        lab.put(ALICE, f"apps/fast/{rel}", text)
    lab.apps("alice", [site])
    wait_for("the reason why it does not run", lambda: "run install" in (lab.act("alice", "fast", "status")["Reason"] or ""))
    # Octane's file for "public" is copied there at the start.
    for rel, text in {"src/Commands/stubs/frankenphp-worker.php": OCTANE_WORKER, "bin/frankenphp-worker.php": "<?php\n"}.items():
        lab.put(ALICE, f"apps/fast/vendor/laravel/octane/{rel}", text)
    lab.act("alice", "fast", "start")
    shown = json.loads(wait_for("the page", lambda: page("/a%20b?q=1"))[1])
    assert shown["uri"] == "/a%20b?q=1" and shown["ip"] == "127.0.0.1" and shown["https"] == "", shown
    assert shown["uid"] == ALICE and shown["homes"] == 1 and shown["octane"] == "1", shown
    assert shown["upload"] == "64M" and shown["tmp"] == f"{lab.mount}/alice/tmp", shown
    assert json.loads(page("/")[1])["uri"] == "/" and json.loads(page("/index.php/x")[1])["uri"] == "/x"
    assert max(json.loads(page("/")[1])["n"] for _ in range(10)) > 1, "the project does not stay in memory"
    assert get("/robots.txt") == (200, "robots")
    for hidden in ("/extra.php", "/frankenphp-worker.php", "/.env"):
        status, body = get(hidden)
        assert status == 404 and "ran" not in body and "secret" not in body, (hidden, status, body)
    # One request that ends badly does not end the others, and tells nothing.
    pid = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit], text=True)
    assert "secret detail" not in get("/error")[1]
    get("/exit")
    wait_for("the page after it", lambda: page("/"))
    assert subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit], text=True) == pid
    socket = "/run/coco-accounts/alice/app-fast.sock"
    assert (os.stat(socket).st_mode & 0o777, os.stat(socket).st_uid) == (0o600, ALICE)
    listening = subprocess.check_output(["ss", "-Hltnp"], text=True)
    assert "frankenphp" not in listening, listening
    assert lab.act("alice", "fast", "status")["ActiveState"] == "active"
    lab.act("alice", "fast", "restart")
    wait_for("the page after a restart", lambda: page("/"))
    # Turned off, the same project's pages come from PHP-FPM.
    lab.apps("alice", [{**site, "Octane": False}])
    wait_for("PHP-FPM", lambda: page("/")[1] == "FPM")
    assert unit_state(unit) == "inactive" and not Path(f"/etc/systemd/system/{unit}").exists()
    lab.apps("alice", [])
    print("PASS: Octane: pages from memory, files, hidden files, errors, socket, restart, and back to PHP-FPM", flush=True)


# From the panel's form of an app, which backups have, to the agent's.
def for_agent(app):
    out = {k.capitalize(): v for k, v in app.items() if v not in (None, [], False) and k != "workers"}
    if app["workers"]:
        out["Workers"] = [{k.capitalize(): v for k, v in w.items()} for w in app["workers"]]
    return out


def check_backup(lab, rust):
    """An account's apps come back from a backup of it, files and settings."""
    home = lab.mount / "alice"
    site = {"Name": "site", "Kind": "laravel", "Root": "apps/site", "Startup": "", "Domain": "alice.example.test", "Path": "/",
            "Env": {}, "Enabled": True, "Scheduler": True, "Workers": [{"Name": "queue", "Run": ["queue:work", "--tries=3"], "Processes": 1}]}
    # The worker of the last stage still has its job to finish, and takes a
    # minute and a half. Changes to the account do not wait for it.
    queue = "coco-app-alice-site_queue-1.service"
    assert unit_state(queue) == "deactivating", unit_state(queue)
    started = time.monotonic()
    lab.apps("alice", [rust, site])
    assert unit_state(queue) == "deactivating" and time.monotonic() - started < 15
    command("systemctl", "kill", "--signal=KILL", queue)
    wait_for("the new worker", lambda: unit_state(queue) == "active")
    wait_for("both apps", lambda: page("/api/") and "laravel" in page("/")[1])
    backup, status = lab.backup_job(None, "status", {"Action": "start-backup", "Format": "coco"})
    # There is no panel here to ask for the rest of the settings.
    assert [w for w in status.get("warnings", []) if "the panel did not answer" not in w] == [], status
    _, other = lab.backup_job(None, "status", {"Action": "start-backup", "Format": "cpanel"})
    assert any(w.endswith("set these up again after a restore: api, site") for w in other.get("warnings", [])), other

    # What deploy/update.sh does at its end leaves apps alone that run as they
    # should, and starts none that its owner turned off.
    parts = ("coco-app-alice-api.service", "coco-app-alice-api_jobs-1.service", queue)
    pids = lambda: [subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", u], text=True).strip() for u in parts]
    had, work = pids(), lab.work
    assert "0" not in had, had
    for enabled in (True, False):
        lab.apps("alice", [{**rust, "Enabled": enabled}, site])
        had = pids()
        command(lab.executable, "-policy", work / "agent.json", "-state", work / "state", "-reconcile")
        time.sleep(3)  # restarts are only queued
        assert pids() == had and (had[0] != "0") is enabled, (enabled, had, pids())
    lab.apps("alice", [rust, site])
    wait_for("the app turned on again", lambda: page("/api/"))
    print("PASS: a reconcile restarts no running app and starts none that is off", flush=True)

    # Newer files on disk and an older program still running: a restore puts
    # the backup's files back and the running app starts again with them.
    before = [subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", u], text=True)
              for u in ("coco-app-alice-api.service", queue)]
    lab.put(ALICE, "apps/site/public/index.php", "<?php echo 'changed';")
    wait_for("the changed page", lambda: page("/")[1] == "changed")
    _, status = lab.backup_job(backup, "restore", {"Action": "start-restore", "BackupId": backup, "Mode": "unpack"})
    wait_for("the page of the backup", lambda: "laravel" in page("/")[1])
    wait_for("the restored app", lambda: page("/api/"))
    wait_for("a new start of what ran", lambda: unit_state(queue) == "active" and all(
        a != b for a, b in zip(before, [subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", u], text=True)
                                        for u in ("coco-app-alice-api.service", queue)])))

    # Everything gone, as on a new server.
    lab.apps("alice", [])
    shutil.rmtree(home / "apps")
    assert get("/api/")[0] == 404
    _, status = lab.backup_job(backup, "inspect", {"Action": "start-restore", "BackupId": backup, "Mode": "inspect"})
    found = status["result"]["bundle"]["apps"]
    assert [a["name"] for a in found] == ["api", "site"] and found[0]["env"] == rust["Env"], found
    assert rust["Env"]["GREETING"] not in json.dumps(status["result"]["planner_inputs"]), "a variable in the report"
    lab.backup_job(backup, "restore", {"Action": "start-restore", "BackupId": backup, "Mode": "unpack"})
    assert get("/api/")[0] == 404, "a restore of files sets up no app by itself"
    lab.apps("alice", [for_agent(a) for a in found])
    _, body = wait_for("the Rust app from the backup", lambda: page("/api/y"))
    assert body.startswith("rust /api/y ") and 'greeting=hello "lab" $HOME' in body and 'args=["start", "50% $PORT"]' in body, body
    wait_for("the Laravel app from the backup", lambda: "laravel" in page("/")[1])
    for unit in (queue, "coco-app-alice-api_jobs-1.service", "coco-app-alice-site_schedule.timer"):
        wait_for(unit, lambda: unit_state(unit) == "active")
    lab.apps("alice", [])
    print("PASS: apps come back from a backup with their files, settings and parts", flush=True)

    # A restore that a restart of the server cut off can be repeated.
    record = lab.work / "backups/alice" / backup / "restore.json"
    record.write_text(json.dumps({**json.loads(record.read_text()), "state": "running", "started": int(time.time()) - 90}))
    listed = lab.ok({"Action": "list-backups", "Account": "alice", "Owner": "seller", "Generation": lab.gen["alice"] + 1})["backups"]
    cut = next(b for b in listed if b["id"] == backup)["restore"]
    assert cut["state"] == "failed" and "cut off" in cut["error"], cut
    lab.backup_job(backup, "restore", {"Action": "start-restore", "BackupId": backup, "Mode": "unpack"})
    print("PASS: a restore that was cut off is reported as failed and runs again", flush=True)


def check_real_laravel(lab):
    """A new project from Packagist, as "install" makes it in an empty folder."""
    lab.apps("alice", [{"Name": "new", "Kind": "laravel", "Root": "apps/new", "Domain": "alice.example.test",
                        "Scheduler": True, "Workers": [{"Name": "queue", "Run": ["queue:work", "--max-time=3600"]}]}])
    started = time.monotonic()
    code, log = lab.job("alice", "new", "install", seconds=600)
    assert code == 0, log[-3000:]
    status, body = wait_for("the new site", lambda: page("/"))
    assert "Laravel" in body, body[:400]
    env = (lab.mount / "alice/apps/new/.env").read_text()
    assert "APP_ENV=production\n" in env and "APP_DEBUG=false\n" in env and "APP_KEY=base64:" in env
    code, text = lab.job("alice", "new", "run", "migrate:status")
    assert code == 0 and "create_users_table" in text, text
    code, text = lab.job("alice", "new", "run", "down")
    assert code == 0 and get("/")[0] == 503, text
    assert lab.job("alice", "new", "run", "up")[0] == 0 and get("/")[0] == 200
    assert unit_state("coco-app-alice-new_queue-1.service") == "active"
    print(f"PASS: a real Laravel project, installed in {time.monotonic() - started:.0f}s, "
          f"{json.loads((lab.mount / 'alice/apps/new/composer.json').read_text())['require']['laravel/framework']}", flush=True)
    if not FRANKENPHP.exists():
        print("SKIP: Laravel Octane: run deploy/frankenphp/frankenphp.sh first", flush=True)
        return
    fast = {"Name": "fast", "Kind": "laravel", "Root": "apps/fast", "Domain": "bob.example.test", "Octane": True}
    lab.apps("bob", [fast])
    code, log = lab.job("bob", "fast", "install", seconds=600)
    assert code == 0 and "Laravel Framework" in log, log[-3000:]
    status, body = wait_for("the new site with Octane", lambda: page("/", "bob.example.test"))
    assert "Laravel" in body and unit_state("coco-app-bob-fast.service") == "active", body[:400]
    # A project without Octane is told so, and its site stays as it was.
    lab.apps("alice", [{"Name": "new", "Kind": "laravel", "Root": "apps/new", "Domain": "alice.example.test", "Octane": True}])
    code, log = lab.job("alice", "new", "install", seconds=600)
    assert code == 1 and "does not have Laravel Octane" in log, log[-3000:]
    print("PASS: a real Laravel project with Octane", flush=True)


def main(executable, real, backup_bin):
    if not Path("/run/systemd/system").is_dir():
        print("SKIP: needs systemd as PID 1")
        return
    with tempfile.TemporaryDirectory(prefix="coco-apps-live-", dir="/run") as temp:
        work = Path(temp)
        work.chmod(0o711)
        lab = Lab(work, executable, backup_bin)
        try:
            lab.setup()
            if real:
                check_real_laravel(lab)
            else:
                check_node(lab)
                rust = check_rust(lab)
                check_laravel(lab, rust)
                check_octane(lab)
                if backup_bin:
                    check_backup(lab, rust)
        except BaseException:
            for log in sorted(lab.mount.glob("*/logs/*error.log")):
                print(f"--- {log.relative_to(lab.mount)}\n" + "\n".join(log.read_text().splitlines()[-8:]), flush=True)
            raise
        finally:
            lab.close()
    print("PASS: Node.js, Rust and Laravel apps and static sites, live")


if __name__ == "__main__":
    helper = [a.removeprefix("--backup=") for a in sys.argv[2:] if a.startswith("--backup=")]
    main(str(Path(sys.argv[1]).resolve()), "--laravel" in sys.argv[2:], str(Path(helper[0]).resolve()) if helper else None)
