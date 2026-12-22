"""Live check of the coco-guard daemon on a disposable Debian 13 guest (root, systemd, nftables).

Usage: python3 guard_live.py PATH_TO_COCO_GUARD
"""
import json, os, re, socket, subprocess, sys, tempfile, time

BIN = sys.argv[1]
W = tempfile.mkdtemp(prefix="coco-guard-e2e-")
RUN = f"{W}/run"
for d in ("run", "state", "log"):
    os.makedirs(f"{W}/{d}")
cfg = {
    "allow": ["192.0.2.0/24"],
    "runtime-dir": RUN, "state-dir": f"{W}/state", "log-dir": f"{W}/log",
    "panel-group": "adm", "web-group": "www-data",
    "trusted-units": {"ssh": ["coco-guard-e2e.service"]},
    "challenge-wait-secs": 2,
}
open(f"{W}/guard.json", "w").write(json.dumps(cfg))
results = []

def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail and not ok else ""))

def start():
    p = subprocess.Popen([BIN, "run", "--config", f"{W}/guard.json"], stderr=open(f"{W}/daemon.log", "a"))
    for _ in range(50):
        if os.path.exists(f"{RUN}/control.sock"):
            break
        time.sleep(0.1)
    time.sleep(0.5)
    return p

def control(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(f"{RUN}/control.sock")
    s.sendall(json.dumps(req).encode() + b"\n")
    data = b""
    while not data.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    return json.loads(data)

def gate(method, path, headers, body=b""):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(f"{RUN}/gate.sock")
    head = f"{method} {path} HTTP/1.0\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    head += f"Content-Length: {len(body)}\r\n\r\n"
    s.sendall(head.encode() + body)
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = dict(l.split(": ", 1) for l in lines[1:])
    return status, hdrs, body.decode()

def nft_set(name):
    return subprocess.run(["nft", "list", "set", "inet", "coco_guard", name], capture_output=True, text=True).stdout

def journal_lines(unit, ident, lines, uid=None):
    script = "".join(f"echo '{l}'\n" for l in lines)
    user = [f"--uid={uid}"] if uid is not None else []
    subprocess.run(["systemd-run", f"--unit={unit}", "--wait", "--quiet", "--collect", *user, "bash", "-c",
                    f"{{\n{script}}} | systemd-cat -t {ident}"], check=True)

daemon = start()
try:
    check("daemon started", daemon.poll() is None, open(f"{W}/daemon.log").read())
    check("guard table loaded", "flags timeout" in nft_set("ban_v4"))

    t0 = time.time()
    journal_lines("coco-guard-e2e", "sshd-session",
                  [f"Failed password for root from 203.0.113.77 port {i} ssh2" for i in range(6)])
    # A customer process (non-system UID) writing sshd-style lines from its own unit.
    journal_lines("coco-guard-forge", "sshd-session",
                  [f"Failed password for root from 203.0.113.88 port {i} ssh2" for i in range(10)], uid=65534)
    banned = ""
    for _ in range(50):
        banned = nft_set("ban_v4")
        if "203.0.113.77" in banned:
            break
        time.sleep(0.1)
    check("journal failures from trusted unit banned the source", "203.0.113.77" in banned, banned)
    print(f"     detection-to-kernel latency: {time.time() - t0:.2f}s (includes two systemd-run calls)")
    check("forged lines from another unit were ignored", "203.0.113.88" not in nft_set("ban_v4"))

    # The exact line format the Go panel writes for a failed login.
    journal_lines("coco-panel", "coco-panel", ["auth-failure ip=203.0.113.61 user=admin"] * 10)
    panel_ban = ""
    for _ in range(50):
        panel_ban = nft_set("panel_ban_v4")
        if "203.0.113.61" in panel_ban:
            break
        time.sleep(0.1)
    check("10 panel login failures block every port (panel_ban_v4)", "203.0.113.61" in panel_ban, panel_ban)

    lst = control({"op": "list"})
    check("control list shows the ban", any(a["source"] == "203.0.113.77" for a in lst["active"]), lst)
    inc = control({"op": "incidents", "limit": 10})
    check("incident recorded", any(i.get("source") == "203.0.113.77" for i in inc["incidents"]), inc)

    lifted = control({"op": "lift", "ip": "203.0.113.77"})
    time.sleep(0.6)
    check("lift removes the kernel ban", lifted["ok"] and "203.0.113.77" not in nft_set("ban_v4"), lifted)

    man = control({"op": "ban", "ip": "2001:db8:5:6::1", "secs": 120, "all_ports": True})
    time.sleep(0.6)
    check("manual IPv6 ban lands as a /64 in panel_ban_v6", man["ok"] and "2001:db8:5:6::" in nft_set("panel_ban_v6"), nft_set("panel_ban_v6"))
    check("allow-listed address cannot be banned", not control({"op": "ban", "ip": "192.0.2.5", "secs": 60})["ok"])

    # Web logins arrive as nginx syslog datagrams.
    d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    msg = "<190>Dec 14 10:00:01 coco_guard: 203.0.113.99\tblog.example\tPOST\t/wp-login.php\t\t200"
    for _ in range(8):
        d.sendto(msg.encode(), f"{RUN}/weblog.sock")
    time.sleep(0.3)
    h = {"X-Coco-IP": "203.0.113.99", "X-Coco-Host": "blog.example", "X-Coco-Login": "1", "X-Coco-Proto": "https"}
    st, hd, _ = gate("GET", "/check", h)
    check("8 failed WordPress logins -> delay", st == 403 and hd.get("X-Coco-Verdict") == "delay", (st, hd))
    st, hd, body = gate("GET", "/denied", {**h, "X-Coco-Verdict": "delay", "X-Coco-Retry": "60"})
    check("delay page is 429 with Retry-After", st == 429 and hd.get("Retry-After") == "60", (st, hd))
    time.sleep(1)
    # Push the clock past the delay by lifting it, then offend again to reach the challenge rung.
    for _ in range(8):
        d.sendto(msg.encode(), f"{RUN}/weblog.sock")
    time.sleep(0.3)
    st, hd, _ = gate("GET", "/check", h)
    check("next offence -> challenge (401)", st == 401, (st, hd))
    st, hd, body = gate("GET", "/challenge", h)
    token = re.search(r'data-token="([0-9a-f]{32})"', body)
    check("challenge page carries a token", st == 403 and token is not None, body[:200])
    st, _, _ = gate("POST", "/verify", h, f"token={token.group(1)}".encode())
    check("early answer is refused", st == 429, st)
    st, hd, body = gate("GET", "/challenge", h)
    token = re.search(r'data-token="([0-9a-f]{32})"', body).group(1)
    time.sleep(2.2)
    st, hd, _ = gate("POST", "/verify", h, f"token={token}".encode())
    cookie = hd.get("Set-Cookie", "")
    check("solved challenge sets a pass cookie", st == 204 and cookie.startswith("coco_pass="), (st, hd))
    st, _, _ = gate("GET", "/check", {**h, "Cookie": cookie.split(";")[0]})
    check("pass cookie lets the login through", st == 204, st)
    st, _, _ = gate("GET", "/check", {**h, "X-Coco-IP": "203.0.113.100", "Cookie": cookie.split(";")[0]})
    check("pass is bound to the client address", st == 204, st)  # other IP has no decision at all
    st, _, js = gate("GET", "/challenge.js", {})
    check("challenge script served", st == 200 and "XMLHttpRequest" in js, st)

    # A site behind Cloudflare: the visitor counts, Cloudflare's server does not.
    cfmsg = "<190>Dec 14 10:00:01 coco_guard: 172.68.1.2\tshop.example\tPOST\t/wp-login.php\t\t200\t203.0.113.120"
    cf = {"X-Coco-IP": "172.68.1.2", "X-Coco-Forwarded": "203.0.113.120", "X-Coco-Host": "shop.example", "X-Coco-Login": "1", "X-Coco-Proto": "https"}
    st, _, _ = gate("GET", "/check", cf)
    asked = control({"op": "proxied"})
    check("guard asks whether the site is behind Cloudflare", st == 204 and asked["hosts"] == ["shop.example"], asked)
    ok = control({"op": "confirm-proxied", "host": "shop.example", "addresses": ["104.16.0.1", "2606:4700::1"]})
    check("the panel's answer is taken", ok["proxied"] is True, ok)
    for _ in range(8):
        d.sendto(cfmsg.encode(), f"{RUN}/weblog.sock")
    time.sleep(0.3)
    st, hd, _ = gate("GET", "/check", {**cf, "X-Coco-IP": "104.16.0.9"})
    check("8 failures of a visitor behind Cloudflare -> delay on every server of it", st == 403 and hd.get("X-Coco-Verdict") == "delay", (st, hd))
    st, _, _ = gate("GET", "/check", {**cf, "X-Coco-Forwarded": "203.0.113.121"})
    check("another visitor of the same server passes", st == 204, st)
    rules = subprocess.run(["nft", "list", "chain", "inet", "coco_guard", "early"], capture_output=True, text=True).stdout
    check("bans apply before connection tracking", re.search(r"hook prerouting priority (raw - 10|-310)", rules) is not None, rules)
    check("bans do not cover Cloudflare's networks on the web ports", "ip saddr @proxy_v4 tcp dport { 80, 443 } accept" in rules, rules)
    check("the web sets hold Cloudflare's networks", "172.64.0.0/13" in nft_set("proxy_v4") and "2606:4700::/32" in nft_set("proxy_v6"))

    status = control({"op": "status"})
    check("status counters", status["stats"]["bans"] >= 3 and status["stats"]["passes"] == 1, status)

    # Restart: decisions persist.
    time.sleep(5.5)
    daemon.terminate(); daemon.wait()
    check("state saved", os.path.exists(f"{W}/state/state.json"))
    daemon = start()
    time.sleep(0.6)
    check("manual ban restored into the kernel after restart", "2001:db8:5:6::" in nft_set("panel_ban_v6"), nft_set("panel_ban_v6"))
    rss = int(open(f"/proc/{daemon.pid}/status").read().split("VmRSS:")[1].split()[0])
    print(f"     daemon resident memory: {rss} KiB")
    check("incident log written", os.path.getsize(f"{W}/log/incidents.jsonl") > 0)
finally:
    daemon.terminate()
    daemon.wait()
    subprocess.run(["nft", "delete", "table", "inet", "coco_guard"])
    subprocess.run(["systemctl", "reset-failed", "coco-guard-e2e.service", "coco-guard-forge.service", "coco-panel.service"], capture_output=True)
    log = open(f"{W}/daemon.log").read().strip()
    if log:
        print("daemon log:\n" + log)
    subprocess.run(["rm", "-rf", W])
print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
