"""Live mail test for a DISPOSABLE Debian 13 guest (it rewrites Postfix,
Dovecot and Rspamd settings). Install postfix, dovecot-imapd, dovecot-lmtpd,
dovecot-sieve, unbound, dns-root-data and Rspamd (from Rspamd's repository),
copy deploy/mail/ the way deploy/install.sh does, put adios-backup in
/usr/local/bin, then run as root:  ADIOS_DISPOSABLE_GUEST=1 python3 mail_spam_live.py

It checks:
- a cPanel mailbox restored by adios-backup keeps its folders, flags, IMAP
  UIDs and UIDVALIDITY in Dovecot 2.4, and its spam folder becomes Junk;
- Dovecot LMTP files Rspamd-marked spam into Junk through Sieve;
- the AdiosPanel Rspamd rule: owner and admin block lists (refused), allow
  lists (only with SPF or DKIM), IP blocks, map changes without a reload;
- Spamhaus DBL answers through the local Unbound resolver;
- per-account spam thresholds; and the whole SMTP -> Postfix -> Rspamd
  milter -> Dovecot LMTP chain.
"""
import imaplib, io, json, os, re, smtplib, socket, subprocess, sys, tarfile, time

os.environ["LC_ALL"] = "C.UTF-8"
if os.environ.get("ADIOS_DISPOSABLE_GUEST") != "1" or os.geteuid() != 0:
    sys.exit("run only as root in a disposable guest: ADIOS_DISPOSABLE_GUEST=1 python3 mail_spam_live.py")

FAILS = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -- {detail}"))
    if not ok:
        FAILS.append(name)


def sh(*cmd, inp=None, ok=True):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=isinstance(inp, str) or inp is None)
    if ok and r.returncode != 0:
        raise RuntimeError(f"{cmd}: {r.stderr}")
    return r


def wait_port(port, host="127.0.0.1", t=60):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection((host, port), 1).close()
            return True
        except OSError:
            time.sleep(0.5)
    return False


# ---------- Dovecot: migrated mailbox ----------
UID = 41001
pw = sh("doveadm", "pw", "-s", "SHA512-CRYPT", "-p", "secret").stdout.strip()
crypt = pw.removeprefix("{SHA512-CRYPT}")
subprocess.run(["rm", "-rf", "/home/bob"])
os.makedirs("/home/bob", exist_ok=True)
with open("/etc/dovecot/adios-users", "w") as f:
    f.write(f"info@example.com:{pw}:{UID}:{UID}::/home/bob::userdb_mail_driver=maildir userdb_mail_path=/home/bob/mail/example.com/info userdb_mail_inbox_path=/home/bob/mail/example.com/info\n")
    f.write(f"info@junky.example:{pw}:{UID + 1}:{UID + 1}::/home/carol::userdb_mail_driver=maildir userdb_mail_path=/home/carol/mail/junky.example/info userdb_mail_inbox_path=/home/carol/mail/junky.example/info\n")
# Exactly as adios-agent leaves it. Python would write it world-readable,
# which hid for a while that Dovecot's own user could not read it at all.
sh("chown", "root:dovecot", "/etc/dovecot/adios-users")
sh("chmod", "0640", "/etc/dovecot/adios-users")
subprocess.run(["rm", "-rf", "/home/carol"])
os.makedirs("/home/carol/mail/junky.example/info", exist_ok=True)
sh("chown", "-R", f"{UID + 1}:{UID + 1}", "/home/carol")

box = "cpmove-bob/homedir/mail/example.com/info/"
files = {
    "cpmove-bob/version": "pkgacct version: 10\n",
    "cpmove-bob/cp/bob": "DNS=example.com\nOWNER=root\n",
    "cpmove-bob/userdata/main": "---\nmain_domain: example.com\n",
    "cpmove-bob/userdata/example.com": "---\ndocumentroot: /home/bob/public_html\n",
    "cpmove-bob/homedir/etc/example.com/shadow": f"info:{crypt}:19000::::::\n",
    "cpmove-bob/homedir/etc/example.com/passwd": "info:x:1001:1001::/home/bob/mail/example.com/info:/home/bob\n",
    box + "cur/1700000000.M1.host:2,RS": "From: a@x.example\nSubject: inbox one\n\nhi\n",
    box + "new/1700000001.M2.host": "From: a@x.example\nSubject: inbox two\n\nhi\n",
    box + "dovecot-uidlist": "3 V1700000000 N3 G0123456789abcdef0123456789abcdef\n1 :1700000000.M1.host\n2 :1700000001.M2.host\n",
    box + "subscriptions": "Sent\nspam\nArchive.2024\n",
    box + "dovecot.index": "garbage from the old server",
    box + "maildirsize": "1048576S\n9999999 99\n",
    box + ".Sent/cur/1700000002.M3.host:2,S": "From: info@example.com\nSubject: sent\n\nhi\n",
    box + ".Sent/dovecot-uidlist": "3 V1700000005 N8 G1123456789abcdef0123456789abcdef\n7 :1700000002.M3.host\n",
    box + ".Sent/maildirfolder": "",
    box + ".Archive.2024/cur/1700000003.M4.host:2,FS": "From: a@x.example\nSubject: archived\n\nhi\n",
    box + ".spam/new/1700000004.M5.host": "From: s@spam.example\nSubject: old spam\n\nbuy\n",
}
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tf:
    for name, body in files.items():
        data = body.encode()
        ti = tarfile.TarInfo(name)
        ti.size, ti.mtime, ti.mode = len(data), 1700000000, 0o600
        tf.addfile(ti, io.BytesIO(data))
os.makedirs("/tmp/dumps", exist_ok=True)
rep = json.loads(sh("/usr/local/bin/adios-backup", "unpack", "--home", "/home/bob", "--dumps", "/tmp/dumps", inp=buf.getvalue()).stdout)
check("unpack renamed the spam folder", rep["mail_fix"].get("junk_renamed") == ["info@example.com"], rep.get("mail_fix"))
check("unpack dropped Dovecot caches", rep["mail"]["cache_dropped"] == 2, rep["mail"])
sh("chown", "-R", f"{UID}:{UID}", "/home/bob")
print("subscriptions after unpack:", repr(open("/home/bob/mail/example.com/info/subscriptions").read()))

with open("/etc/dovecot/local.conf", "w") as f:
    f.write("""# test only
protocols = imap lmtp sieve
listen = 127.0.0.1
ssl = no
auth_allow_cleartext = yes
log_path = /var/log/dovecot-test.log
service managesieve-login {
  inet_listener sieve {
    port = 14190
  }
}
service imap-login {
  inet_listener imap {
    port = 10143
  }
  inet_listener imaps {
    port = 0
  }
}
""")
# As the installer does: `postfix check` creates Postfix's spool folders,
# where Dovecot puts its LMTP socket.
open("/etc/postfix/main.cf", "w").write("compatibility_level = 3.6\n")
sh("postfix", "check", ok=False)
conf = sh("doveconf", "-n", ok=False)
check("doveconf accepts the AdiosPanel drop-in", conf.returncode == 0, conf.stderr[-400:])
# Filters and autoreply rendered by adios-agent-core (sieve::render_sieve,
# `cargo test -- --ignored write_sieve_samples`), placed as the agent does.
SIEVE = "/tmp/adios-sieve"
have_sieve = os.path.exists(SIEVE + "/always.sieve")
if have_sieve:
    for name in ("sample.sieve", "always.sieve"):
        r = sh("sievec", f"{SIEVE}/{name}", f"/tmp/{name}.svbin", ok=False)
        check(f"Pigeonhole compiles the rendered {name}", r.returncode == 0, r.stderr[-400:])
    d = "/home/bob/.sieve/info@example.com"
    os.makedirs(d, exist_ok=True)
    sh("cp", f"{SIEVE}/always.sieve", d + "/adios.sieve")
    if os.path.lexists("/home/bob/.sieve/info@example.com.sieve"):
        os.remove("/home/bob/.sieve/info@example.com.sieve")
    os.symlink("info@example.com/adios.sieve", "/home/bob/.sieve/info@example.com.sieve")
    sh("chown", "-R", "-h", f"{UID}:{UID}", "/home/bob/.sieve")
else:
    print("SKIP mailbox filters -- no rendered scripts in " + SIEVE)
sh("sievec", "/etc/dovecot/sieve/adios-spam.sieve")
dove = subprocess.Popen(["dovecot", "-F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    check("dovecot listens", wait_port(10143))
    m = imaplib.IMAP4("127.0.0.1", 10143)
    m.login("info@example.com", "secret")
    typ, lst = m.list()
    lst = [x.decode() for x in lst]
    print("LIST:", lst)
    names = {re.search(r'"([^"]+)"$|(\S+)$', x).group(1) or re.search(r'(\S+)$', x).group(1): x for x in lst}
    for want, flag in [("INBOX.Sent", "\\Sent"), ("INBOX.Junk", "\\Junk"), ("INBOX.Archive.2024", None), ("INBOX.Drafts", "\\Drafts"), ("INBOX.Trash", "\\Trash")]:
        line = names.get(want, "")
        check(f"folder {want}" + (f" is {flag}" if flag else ""), line and (flag is None or flag in line), lst)
    check("no spam folder left", not any("spam" in x.lower() for x in lst), lst)
    typ, _ = m.select("INBOX")
    uv = m.untagged_responses.get("UIDVALIDITY", [b""])[0].decode()
    check("INBOX keeps its UIDVALIDITY", uv == "1700000000", uv)
    typ, data = m.uid("FETCH", "1:*", "(FLAGS)")
    got = " ".join(x.decode() for x in data if x)
    check("INBOX keeps UIDs and flags", re.search(r"UID 1 FLAGS \(.*\\Answered.*\\Seen|UID 1 FLAGS \(.*\\Seen.*\\Answered", got) and "UID 2" in got, got)
    m.select("INBOX.Sent")
    typ, data = m.uid("FETCH", "1:*", "(FLAGS)")
    got = " ".join(x.decode() for x in data if x)
    check("Sent keeps UID 7", "UID 7" in got, got)
    typ, cnt = m.select("INBOX.Junk")
    check("old spam is in Junk", cnt[0] == b"1", cnt)
    typ, subs = m.lsub()
    subs = " ".join(x.decode() for x in subs)
    check("Junk is subscribed", "INBOX.Junk" in subs, subs)
    print("LSUB:", subs)
    print("subscriptions file:", repr(open("/home/bob/mail/example.com/info/subscriptions").read()))
    check("no stray .INBOX folder", not os.path.exists("/home/bob/mail/example.com/info/.INBOX"), os.listdir("/home/bob/mail/example.com/info"))
    m.logout()

    # LMTP: Rspamd-marked spam goes to Junk, other mail to INBOX.
    for spam in (True, False):
        msg = "From: x@sender.example\r\nTo: info@example.com\r\nSubject: lmtp {}\r\n{}\r\nbody\r\n".format(spam, "X-Spam: Yes\r\n" if spam else "")
        with smtplib.LMTP("/run/dovecot/lmtp") as l:
            l.sendmail("x@sender.example", ["info@example.com"], msg)
    m = imaplib.IMAP4("127.0.0.1", 10143)
    m.login("info@example.com", "secret")
    _, j = m.select("INBOX.Junk", readonly=True)
    _, i = m.select("INBOX", readonly=True)
    check("LMTP: spam filed into Junk", j[0] == b"2", j)
    check("LMTP: other mail in INBOX", i[0] == b"3", i)
    m.logout()

    if have_sieve:
        # The mailbox's own rules run after the spam rule.
        def lmtp(frm, subject, body="hello"):
            msg = f"From: {frm}\r\nTo: info@example.com\r\nSubject: {subject}\r\nMessage-ID: <f{time.time_ns()}@x.example>\r\n\r\n{body}\r\n"
            with smtplib.LMTP("/run/dovecot/lmtp") as l:
                l.sendmail(frm, ["info@example.com"], msg)
        lmtp("boss@corp.example", "filter move")
        lmtp("a@x.example", "invoice 42 filter copy")
        lmtp("someone@noise.example", "filter discard")
        lmtp("list@x.example", "filter read", "click to unsubscribe")
        m = imaplib.IMAP4("127.0.0.1", 10143)
        m.login("info@example.com", "secret")
        def find(box, subject):
            if m.select(box, readonly=True)[0] != "OK":
                return []
            return m.search(None, "SUBJECT", f'"{subject}"')[1][0].split()
        check("filter: moved to Work", len(find("INBOX.Work", "filter move")) == 1 and not find("INBOX", "filter move"))
        check("filter: copied to Finance.2026 and kept in INBOX", len(find("INBOX.Finance.2026", "filter copy")) == 1 and len(find("INBOX", "filter copy")) == 1)
        check("filter: discarded", not find("INBOX", "filter discard"))
        ids = find("INBOX", "filter read")
        flags = m.fetch(ids[0], "(FLAGS)")[1][0].decode() if ids else ""
        check("filter: marked as read", "\\Seen" in flags, flags)
        m.logout()
        # The autoreply went out through sendmail (Postfix's maildrop queue).
        drops = subprocess.run(["sh", "-c", "cat /var/spool/postfix/maildrop/* 2>/dev/null"], capture_output=True).stdout
        check("autoreply sent", b"Away until Monday" in drops and b"auto-replied" in drops.lower(), drops[:200])
        # ManageSieve (Roundcube, mail apps) sees the panel's script as active.
        import base64
        ms = socket.create_connection(("127.0.0.1", 14190), 5)
        f = ms.makefile("rb")
        def until_ok():
            lines = []
            while True:
                line = f.readline().decode(errors="replace").strip()
                lines.append(line)
                if line.startswith(("OK", "NO", "BYE")) or not line:
                    return lines
        until_ok()
        ms.sendall(b'AUTHENTICATE "PLAIN" "' + base64.b64encode(b"\0info@example.com\0secret") + b'"\r\n')
        auth = until_ok()
        ms.sendall(b"LISTSCRIPTS\r\n")
        listing = until_ok()
        ms.sendall(b"LOGOUT\r\n")
        ms.close()
        check("ManageSieve lists the panel's script as active", auth[-1].startswith("OK") and any('"adios" ACTIVE' in x for x in listing), (auth, listing))
finally:
    dove.terminate()
    dove.wait(10)

# ---------- Rspamd ----------
os.makedirs("/etc/rspamd/adios", exist_ok=True)
maps = {
    "user-block.map": "# test\nexample.com|spammer@bad.example\nexample.com|@blocked.example\n",
    "user-allow.map": "# test\nexample.com|@gmail.com\n",
    "global-block.map": "# test\n@evil.example\n",
    "global-allow.map": "# test\n",
    "global-block-ip.map": "# test\n192.0.2.66\n198.51.100.0/24\n",
    "dkim-selectors.map": "# AdiosPanel: managed by adios-agent\njunky.example s2026\n",
}
for n, t in maps.items():
    open("/etc/rspamd/adios/" + n, "w").write(t)
# As rendered by adios-agent (render_rspamd_account_conf, render_spam_filter).
open("/etc/rspamd/local.d/adios_acct_carol.conf", "w").write(
    '# AdiosPanel spam settings for account carol\nadios_acct_carol {\n\tpriority = medium;\n\trcpt = ["@strict.example"];\n'
    '\tapply {\n\t\tactions {\n\t\t\treject = 40.0;\n\t\t\t"add header" = 30.0;\n\t\t\tgreylist = 999.0;\n\t\t}\n\t}\n}\n')
open("/etc/rspamd/local.d/adios_acct_dave.conf", "w").write(
    '# AdiosPanel spam settings for account dave\nadios_acct_dave {\n\tpriority = medium;\n\trcpt = ["@junky.example"];\n'
    '\tapply {\n\t\tactions {\n\t\t\treject = 50.0;\n\t\t\t"add header" = 0.1;\n\t\t\tgreylist = 999.0;\n\t\t}\n\t}\n}\n')
open("/etc/rspamd/local.d/rbl.conf", "w").write(
    '# AdiosPanel: managed by adios-agent\nrbls {\n  adios_spamcop {\n    symbol = "RBL_SPAMCOP";\n    rbl = "bl.spamcop.net";\n'
    '    checks = ["from"];\n    ipv6 = false;\n  }\n}\n')
open("/etc/rspamd/local.d/rbl_group.conf", "w").write(
    '# AdiosPanel: managed by adios-agent\nsymbols {\n  "RBL_SPAMCOP" {\n    weight = 2.0;\n    description = "SpamCop";\n  }\n}\n')
os.makedirs("/var/lib/unbound", exist_ok=True)
sh("chown", "-R", "unbound:unbound", "/var/lib/unbound")
# What unbound.service runs before starting (needs dns-root-data).
sh("/usr/libexec/unbound-helper", "root_trust_anchor_update", ok=False)
check("Unbound has the DNSSEC root key", os.path.exists("/var/lib/unbound/root.key"))
uc = sh("unbound-checkconf", ok=False)
check("unbound-checkconf with the AdiosPanel drop-in", uc.returncode == 0, uc.stdout + uc.stderr)
unb = subprocess.Popen(["unbound", "-d"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
dump = sh("rspamadm", "configdump", "options", ok=False).stdout
check("Rspamd uses the local resolver on port 5335", "127.0.0.1:5335" in dump, dump[:300])
ct = sh("rspamadm", "configtest", ok=False)
check("rspamadm configtest", ct.returncode == 0, (ct.stdout + ct.stderr)[-800:])
dump = sh("rspamadm", "configdump", "settings", ok=False).stdout
check("per-account settings are loaded", "adios_acct_carol" in dump, dump[-400:])
dump = sh("rspamadm", "configdump", "rbl", ok=False).stdout
check("extra blocklist merged with the stock ones", "bl.spamcop.net" in dump and "zen.spamhaus.org" in dump, dump[:300])
os.makedirs("/run/rspamd", exist_ok=True)
sh("chown", "_rspamd:_rspamd", "/run/rspamd", "/var/lib/rspamd")
rsp = subprocess.Popen(["rspamd", "-f", "-u", "_rspamd", "-g", "_rspamd"], stdout=open("/tmp/rspamd.out", "w"), stderr=subprocess.STDOUT)
try:
    check("rspamd starts", wait_port(11333, t=120), open("/tmp/rspamd.out").read()[-800:])
    time.sleep(2)
    warm = True

    def scan(frm, rcpts, ip="203.0.113.9", hdr_from=None, body="Hello, see you tomorrow.\n", helo="mail.sender.example", mime=False):
        hdr_from = hdr_from or frm
        msg = (f"From: {hdr_from}\nTo: {rcpts[0]}\nSubject: Meeting notes\nDate: Mon, 14 Dec 2026 10:00:00 +0000\n"
               f"Message-ID: <t{time.time_ns()}@sender.example>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n{body}")
        cmd = ["rspamc", "-h", "127.0.0.1:11333", "--ip", ip, "--helo", helo, "--from", frm]
        for r in rcpts:
            cmd += ["--rcpt", r]
        if mime:
            return sh(*cmd, "--mime", inp=msg).stdout
        out = sh(*cmd, "-j", inp=msg).stdout
        return json.loads(out)

    def syms(r):
        return set(r.get("symbols", {}))

    # A fresh validating resolver is slow at first; wait until lookups settle.
    t0 = time.time()
    while time.time() - t0 < 120:
        w = syms(scan("someone@gmail.com", ["info@example.com"], ip="209.85.220.41", helo="mail-sor-f41.google.com", body="http://dbltest.com/\n"))
        if "R_SPF_ALLOW" in w and any(x.startswith("DBL_") for x in w) and not any(x.endswith("DNSFAIL") for x in w):
            break
        time.sleep(3)
    print(f"resolver warm after {time.time() - t0:.0f}s")
    r = scan("spammer@bad.example", ["info@example.com"])
    check("owner block refuses the sender", r["action"] == "reject" and "ADIOS_USER_BLOCK" in syms(r), (r["action"], sorted(syms(r))))
    r = scan("news@mail.blocked.example", ["info@example.com"])
    check("owner domain block covers subdomains", r["action"] == "reject", r["action"])
    r = scan("ok@bad.example", ["info@example.com"], hdr_from="Spammer <spammer@bad.example>")
    check("owner block also matches the From header", r["action"] == "reject", r["action"])
    r = scan("friend@bad.example", ["info@example.com"])
    check("other senders of that domain pass", r["action"] != "reject" and not syms(r) & {"ADIOS_USER_BLOCK", "ADIOS_GLOBAL_BLOCK"}, (r["action"], sorted(syms(r))))
    r = scan("spammer@bad.example", ["info@example.com", "x@other.example"])
    forced = json.dumps(r.get("messages", {}))
    check("block for one of two recipients only scores", "Sender blocked" not in forced and "ADIOS_USER_BLOCK_PARTIAL" in syms(r) and "ADIOS_USER_BLOCK" not in syms(r), (r["action"], forced, sorted(syms(r))))
    r = scan("spammer@bad.example", ["x@other.example"])
    check("block applies only to the owner's domains", "ADIOS_USER_BLOCK" not in syms(r), sorted(syms(r)))
    r = scan("a@x.example", ["info@example.com"], ip="192.0.2.66")
    check("admin IP block", r["action"] == "reject" and "ADIOS_GLOBAL_BLOCK" in syms(r), (r["action"], sorted(syms(r))))
    r = scan("a@x.example", ["info@example.com"], ip="198.51.100.7")
    check("admin network block", r["action"] == "reject", r["action"])
    r = scan("a@deep.sub.evil.example", ["info@example.com"])
    check("admin domain block", r["action"] == "reject" and "ADIOS_GLOBAL_BLOCK" in syms(r), (r["action"], sorted(syms(r))))
    # Allow list: only with SPF passing for the matched address.
    r = scan("someone@gmail.com", ["info@example.com"], ip="209.85.220.41", helo="mail-sor-f41.google.com")
    check("allowed sender with SPF pass", "R_SPF_ALLOW" in syms(r) and "ADIOS_USER_ALLOW" in syms(r), sorted(syms(r)))
    r = scan("someone@gmail.com", ["info@example.com"])
    check("forged allowed sender gets no bonus", "ADIOS_USER_ALLOW" not in syms(r), sorted(syms(r)))
    # Public blocklists through the local resolver.
    r = scan("a@x.example", ["info@example.com"], body="Visit http://dbltest.com/ now\n")
    s = syms(r)
    if any(x.endswith("DNSFAIL") or x.endswith("_FAIL") for x in s) and not any(x.startswith("DBL_") for x in s):
        print("SKIP Spamhaus DBL answers through our resolver -- DNS lookups failed on this network")
    else:
        check("Spamhaus DBL answers through our resolver", any(x.startswith("DBL_") and "BLOCKED" not in x for x in s), sorted(s))
    check("Spamhaus does not refuse our resolver", not any("BLOCKED" in x for x in s), sorted(s))
    # Per-account spam slider.
    # strict.example adds the header from 30 points, junky.example from 0.1.
    r1 = scan("a@x.example", ["x@strict.example"])
    r2 = scan("a@x.example", ["x@junky.example"])
    check("per-account thresholds apply by recipient domain", r1["action"] not in ("add header", "reject") and r2["action"] == "add header", (r1["action"], r1.get("score"), r2["action"], r2.get("score")))
    out = scan("a@x.example", ["info@junky.example"], mime=True)
    check("spam is marked with X-Spam: Yes", re.search(r"^X-Spam: Yes", out, re.M | re.I) is not None, out[:600])
    # Map changes apply without a reload.
    with open("/etc/rspamd/adios/user-block.map", "a") as f:
        f.write("example.com|late@bad.example\n")
    t0, ok = time.time(), False
    while time.time() - t0 < 150:
        if "ADIOS_USER_BLOCK" in syms(scan("late@bad.example", ["info@example.com"])):
            ok = True
            break
        time.sleep(3)
    check(f"list change applies without reload ({time.time() - t0:.0f}s)", ok)

    # Full chain: SMTP -> Postfix -> Rspamd milter -> Dovecot LMTP -> Sieve.
    # A test certificate, a base main.cf, then the installer's own script.
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mx.test.example",
       "-keyout", "/etc/ssl/adios-test.key", "-out", "/etc/ssl/adios-test.crt")
    open("/etc/postfix/main.cf", "w").write(
        "compatibility_level = 3.6\nmyhostname = mx.test.example\ninet_interfaces = 127.0.0.1\ninet_protocols = ipv4\n"
        "maillog_file = /var/log/postfix-test.log\nsmtpd_tls_cert_file = /etc/ssl/adios-test.crt\n"
        "smtpd_tls_key_file = /etc/ssl/adios-test.key\nsmtpd_tls_security_level = may\n")
    sh("bash", "/tmp/adios-postfix.sh")
    # Server-wide maps as adios-agent renders them (render_combined_postfix_maps).
    maps = {
        "_all.domains": "example.com OK\njunky.example OK\n",
        "_all.vmailbox": "info@example.com example.com/info/\ninfo@junky.example junky.example/info/\n",
        "_all.valias": "sales@example.com info@example.com\n",
        "_all.senders": "info@example.com info@example.com\nsales@example.com info@example.com\n@example.com info@example.com\n"
                        "info@junky.example info@junky.example\n@junky.example info@junky.example\n",
    }
    for name, text in maps.items():
        open("/etc/postfix/adios/" + name, "w").write("# AdiosPanel: managed by adios-agent\n" + text)
        sh("postmap", "hash:/etc/postfix/adios/" + name)
    os.makedirs("/var/lib/rspamd/dkim", exist_ok=True)
    sh("rspamadm", "dkim_keygen", "-d", "example.com", "-s", "default", "-k", "/var/lib/rspamd/dkim/example.com.default.key")
    sh("rspamadm", "dkim_keygen", "-d", "junky.example", "-s", "s2026", "-k", "/var/lib/rspamd/dkim/junky.example.s2026.key")
    # A certificate for example.com and the SNI files as adios-agent renders
    # them (render_mail_hosts): mail.<domain> and <domain>.
    os.makedirs("/etc/adios/tls/example.com", exist_ok=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mail.example.com",
       "-addext", "subjectAltName=DNS:mail.example.com,DNS:example.com",
       "-keyout", "/etc/adios/tls/example.com/privkey.pem", "-out", "/etc/adios/tls/example.com/fullchain.pem")
    tls = "/etc/adios/tls/example.com/"
    sni = "".join(f"{n} {tls}privkey.pem {tls}fullchain.pem\n" for n in ("mail.example.com", "example.com"))
    open("/etc/postfix/adios/_all.sni", "w").write("# AdiosPanel: managed by adios-agent\n" + sni)
    sh("postmap", "-F", "hash:/etc/postfix/adios/_all.sni")
    open("/etc/dovecot/adios-sni.conf", "w").write("# AdiosPanel: managed by adios-agent\n" + "".join(
        f"local_name {n} {{\n  ssl_server_cert_file = {tls}fullchain.pem\n  ssl_server_key_file = {tls}privkey.pem\n}}\n"
        for n in ("mail.example.com", "example.com")))
    # TLS for the test Dovecot: the default certificate, and IMAPS on 10993.
    with open("/etc/dovecot/local.conf", "a") as f:
        f.write("ssl = yes\nssl_server_cert_file = /etc/ssl/adios-test.crt\nssl_server_key_file = /etc/ssl/adios-test.key\n"
                "service imap-login {\n  inet_listener imaps {\n    port = 10993\n  }\n}\n")
    sh("chown", "-R", "_rspamd:_rspamd", "/var/lib/rspamd/dkim")
    pc = sh("postfix", "check", ok=False)
    check("postfix check", pc.returncode == 0, pc.stderr)
    dove = subprocess.Popen(["dovecot", "-F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sh("postfix", "start")
    try:
        check("postfix and the LMTP socket are up", wait_port(25) and wait_port(10143) and os.path.exists("/var/spool/postfix/private/dovecot-lmtp"))

        def smtp(frm, to, subject):
            msg = (f"From: {frm}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: Mon, 14 Dec 2026 10:00:00 +0000\r\n"
                   f"Message-ID: <c{time.time_ns()}@sender.example>\r\n\r\nSee you tomorrow.\r\n")
            try:
                with smtplib.SMTP("127.0.0.1", 25, timeout=60) as c:
                    c.sendmail(frm, [to], msg)
                return "sent"
            except smtplib.SMTPResponseException as e:
                return f"{e.smtp_code} {e.smtp_error.decode(errors='replace')}"
            except smtplib.SMTPRecipientsRefused as e:
                return str(e.recipients)

        res = smtp("spammer@bad.example", "info@example.com", "chain blocked")
        check("SMTP: blocked sender refused with 5xx", res.startswith("5") and "blocked" in res.lower(), res)
        res = smtp("a@x.example", "info@junky.example", "chain spam")
        check("SMTP: spam accepted", res == "sent", res)
        res = smtp("a@x.example", "info@example.com", "chain normal")
        check("SMTP: normal mail accepted", res == "sent", res)

        def count(user, box, subject):
            m = imaplib.IMAP4("127.0.0.1", 10143)
            m.login(user, "secret")
            m.select(box, readonly=True)
            _, d = m.search(None, "SUBJECT", f'"{subject}"')
            m.logout()
            return len(d[0].split())

        t0, got = time.time(), (0, 0)
        while time.time() - t0 < 60:
            got = (count("info@junky.example", "INBOX.Junk", "chain spam"), count("info@example.com", "INBOX", "chain normal"))
            if got == (1, 1):
                break
            time.sleep(2)
        check("SMTP: spam filed into Junk by Sieve", got[0] == 1, got)
        check("SMTP: normal mail in INBOX", got[1] == 1, got)
        check("SMTP: blocked mail never stored", count("info@example.com", "INBOX", "chain blocked") == 0)
        # A mail app with a wrong password (logged for the Mail Doctor).
        try:
            imaplib.IMAP4("127.0.0.1", 10143).login("info@example.com", "wrong-password")
            refused = False
        except imaplib.IMAP4.error:
            refused = True
        check("IMAP: wrong password refused", refused)

        # Hosted domains, aliases and unknown addresses come from the maps.
        res = smtp("a@x.example", "sales@example.com", "chain alias")
        check("SMTP: mail to an alias accepted", res == "sent", res)
        res = smtp("a@x.example", "nobody@example.com", "chain unknown")
        check("SMTP: unknown mailbox refused", res.startswith("{'nobody@example.com': (550"), res)
        res = smtp("a@x.example", "someone@elsewhere.example", "chain relay")
        check("SMTP: relaying without login refused, even from this server", "relay access denied" in res.lower(), res)

        def submit(user, frm, to, subject, login=True):
            msg = (f"From: {frm}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: Mon, 14 Dec 2026 10:00:00 +0000\r\n"
                   f"Message-ID: <s{time.time_ns()}@example.com>\r\n\r\nSent from a mail app.\r\n")
            try:
                with smtplib.SMTP("127.0.0.1", 587, timeout=60) as c:
                    c.starttls(context=__import__("ssl")._create_unverified_context())
                    if login:
                        c.login(user, "secret")
                    c.sendmail(frm, [to], msg)
                return "sent"
            except smtplib.SMTPResponseException as e:
                return f"{e.smtp_code} {e.smtp_error.decode(errors='replace')}"
            except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused) as e:
                return str(e)

        check("submission (587) is up", wait_port(587))
        res = submit("info@example.com", "info@example.com", "x@elsewhere.example", "app no login", login=False)
        check("587: sending without login refused", res != "sent", res)
        res = submit("info@example.com", "info@example.com", "info@junky.example", "app signed")
        check("587: logged-in mail app can send", res == "sent", res)
        res = submit("info@example.com", "sales@example.com", "info@junky.example", "app alias")
        check("587: may send as an alias of the same account", res == "sent", res)
        res = submit("info@example.com", "info@junky.example", "info@example.com", "app spoof")
        check("587: may not send as another account's address", "not owned by user" in res, res)

        def fetch(user, subject):
            m = imaplib.IMAP4("127.0.0.1", 10143)
            m.login(user, "secret")
            for box in ("INBOX", "INBOX.Junk"):
                m.select(box, readonly=True)
                _, d = m.search(None, "SUBJECT", f'"{subject}"')
                if d[0].split():
                    _, data = m.fetch(d[0].split()[0], "(RFC822)")
                    m.logout()
                    return data[0][1].decode(errors="replace")
            m.logout()
            return ""

        t0, signed, alias = time.time(), "", 0
        while time.time() - t0 < 60 and not (signed and alias):
            signed = signed or fetch("info@junky.example", "app signed")
            alias = alias or count("info@example.com", "INBOX", "chain alias")
            time.sleep(2)
        check("alias delivered to its mailbox", alias == 1, alias)
        check("mail from a mail app is DKIM-signed", re.search(r"^DKIM-Signature:.*d=example\.com;.*s=default", signed, re.M | re.S) is not None, signed[:500])

        # The spam guard's hold list holds a mailbox's outgoing mail.
        open("/etc/postfix/adios_sender_access", "w").write("info@example.com HOLD Outbound mail held by AdiosPanel spam check for test\n")
        sh("postmap", "hash:/etc/postfix/adios_sender_access")
        time.sleep(1)
        res = submit("info@example.com", "info@example.com", "info@junky.example", "app held")
        held = sh("postqueue", "-j", ok=False).stdout
        # SNI: each mail hostname gets its domain's certificate.
        def subject(args):
            out = subprocess.run(["sh", "-c", "openssl s_client " + args + " </dev/null 2>/dev/null | openssl x509 -noout -subject"],
                                 capture_output=True, text=True).stdout
            return out.strip()
        check("dovecot IMAPS is up", wait_port(10993))
        for name, args in [("587", "-starttls smtp -connect 127.0.0.1:587"), ("IMAPS", "-connect 127.0.0.1:10993")]:
            got = subject(args + " -servername mail.example.com")
            check(f"{name}: mail.example.com gets its own certificate (SNI)", "mail.example.com" in got, got)
            got = subject(args)
            check(f"{name}: other names get the default certificate", "mx.test.example" in got, got)
        # DKIM: a domain whose account chose its own selector.
        sent = smtplib.SMTP("127.0.0.1", 587, timeout=60)
        sent.starttls(context=__import__("ssl")._create_unverified_context())
        sent.login("info@junky.example", "secret")
        sent.sendmail("info@junky.example", ["info@example.com"],
                      "From: info@junky.example\r\nTo: info@example.com\r\nSubject: selector test\r\n"
                      f"Date: Mon, 14 Dec 2026 10:00:00 +0000\r\nMessage-ID: <k{time.time_ns()}@junky.example>\r\n\r\nhi\r\n")
        sent.quit()
        t0, signed2 = time.time(), ""
        while time.time() - t0 < 60 and not signed2:
            signed2 = fetch("info@example.com", "selector test")
            time.sleep(2)
        check("own DKIM selector is used", re.search(r"^DKIM-Signature:.*d=junky\.example;.*s=s2026", signed2, re.M | re.S) is not None, signed2[:500])

        check("held mailbox: mail accepted but held", res == "sent" and '"queue_name": "hold"' in held, (res, held[:300]))
        sh("postsuper", "-d", "ALL", "hold", ok=False)
        open("/etc/postfix/adios_sender_access", "w").write("")
        sh("postmap", "hash:/etc/postfix/adios_sender_access")
    finally:
        sh("postfix", "stop", ok=False)
        dove.terminate()
        dove.wait(10)
finally:
    rsp.terminate()
    unb.terminate()
    rsp.wait(20)

print("RESULT", "OK" if not FAILS else "FAILED: " + ", ".join(FAILS))
