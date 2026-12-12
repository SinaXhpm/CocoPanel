"""Root-only loopback Postfix report delivery test for the Debian mail guest."""
from contextlib import ExitStack, closing
from email.message import EmailMessage
import gzip
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import smtplib
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

from mail_live import ROOT, DOMAIN, command, configure_postfix, has_listener, port, wait_for


def check(binary, maps):
    with ExitStack() as cleanup:
        ROOT.mkdir(mode=0o755)
        cleanup.callback(shutil.rmtree, ROOT)
        executable_dir = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir="/opt", prefix="adios-report-")))
        executable_dir.chmod(0o755)
        panel = executable_dir / "adios-panel"
        shutil.copyfile(binary, panel)
        panel.chmod(0o755)
        state = ROOT / "state"
        state.mkdir(mode=0o700)
        shutil.chown(state, user="nobody")
        subprocess.run(["runuser", "-u", "nobody", "--", panel, "bootstrap", "-state", state,
                        "-username", "fixture"], env=dict(os.environ, ADIOS_PANEL_PASSWORD=secrets.token_urlsafe(24)),
                       check=True, stdout=subprocess.DEVNULL)
        db = state / "panel.sqlite3"
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("INSERT INTO managed_accounts(account, owner, domain, plan, shell, generation) "
                         "VALUES ('alice','seller',?,'basic','none',1)", (DOMAIN,))
            conn.commit()
        smtp_port = port()
        conf = configure_postfix(maps, smtp_port, ROOT)
        recipients = [f"dmarc@{DOMAIN}", f"tlsrpt@{DOMAIN}"]
        map_type = command("postconf", "-h", "default_database_type").strip()
        with (conf / "mailboxes").open("a") as mailboxes:
            for address in recipients:
                mailboxes.write(f"\n{address} accepted\n")
        command("postmap", f"{map_type}:{conf}/mailboxes")
        (conf / "transports").write_text("".join(f"{r} report:alice\n" for r in recipients))
        command("postmap", f"{map_type}:{conf}/transports")
        with (conf / "main.cf").open("a") as main:
            main.write(f"transport_maps = {map_type}:{conf}/transports\nreport_destination_recipient_limit = 1\n")
        with (conf / "master.cf").open("a") as master:
            master.write(f"report unix - n n - 2 pipe\n  user=nobody argv={panel} ingest-mail-report "
                         f"-state {state} -account=${{nexthop}} -recipient=${{recipient}}\n")
        command("postfix", "-c", conf, "start")
        cleanup.callback(command, "postfix", "-c", conf, "stop")
        wait_for(lambda: has_listener(smtp_port), "private SMTP listener")
        xml = (f"<feedback><report_metadata><org_name>Fixture</org_name><report_id>d1</report_id></report_metadata>"
               f"<policy_published><domain>{DOMAIN}</domain></policy_published><record><row><count>3</count>"
               "<policy_evaluated><dkim>pass</dkim></policy_evaluated></row></record></feedback>")
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("report.xml", xml)
        tls = {"organization-name": "Fixture", "report-id": "t1", "policies": [{
            "policy": {"policy-domain": DOMAIN},
            "summary": {"total-successful-session-count": 7, "total-failure-session-count": 2}}]}
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=30) as smtp:
            for address, subtype, payload in [(recipients[0], "zip", archive.getvalue()),
                    (recipients[1], "tlsrpt+gzip", gzip.compress(json.dumps(tls).encode()))]:
                msg = EmailMessage()
                msg["From"] = "reporter@example.test"
                msg["To"] = "ignored-header@neighbor.example.test"
                msg.set_content("Aggregate report attached.")
                msg.add_attachment(payload, maintype="application", subtype=subtype)
                smtp.send_message(msg, from_addr="", to_addrs=[address])
        def received():
            with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
                return conn.execute("SELECT account, domain, report_id, total_count, pass_count, fail_count "
                                    "FROM dmarc_reports ORDER BY report_id").fetchall() == [
                    ("alice", DOMAIN, "d1", 3, 3, 0), ("alice", DOMAIN, "t1", 9, 7, 2)]
        wait_for(received, "both SMTP reports in the panel database", timeout=90)
        print("PASS: Postfix delivered zipped DMARC and gzipped TLS-RPT reports to the scoped panel collector")


if __name__ == "__main__":
    check(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text()))
