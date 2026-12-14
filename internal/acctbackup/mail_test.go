package acctbackup

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// unpack reads an archive into a fresh home and prepares its mailboxes, as
// `adios-backup unpack` does.
func unpack(t *testing.T, arc []byte) (*ReadResult, MailFix, map[string]string, string) {
	t.Helper()
	home, dumps := t.TempDir(), t.TempDir()
	sink, err := NewSink(home, dumps)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	res, err := Read(bytes.NewReader(arc), ReadOptions{Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	fix, err := sink.NormalizeMail()
	if err != nil {
		t.Fatal(err)
	}
	return res, fix, readTree(t, home), home
}

func TestCPanelMailFoldersFlagsAndUIDs(t *testing.T) {
	box := "cpmove-bob/homedir/mail/example.com/info/"
	arc := gz(t, mkTar(t,
		file("cpmove-bob/version", "pkgacct version: 10\n"),
		file("cpmove-bob/cp/bob", "DNS=example.com\nOWNER=root\n"),
		file("cpmove-bob/userdata/main", "---\nmain_domain: example.com\n"),
		file("cpmove-bob/userdata/example.com", "---\ndocumentroot: /home/bob/public_html\n"),
		file("cpmove-bob/homedir/etc/example.com/shadow", "info:"+sha512Hash+":19000::::::\n"),
		file("cpmove-bob/homedir/etc/example.com/passwd", "info:x:1001:1001::/home/bob/mail/example.com/info:/home/bob\n"),
		// INBOX with a read+answered message, UIDs and keywords.
		file(box+"cur/1700000000.M1.host"+mdFlags("RS"), "Subject: inbox\n\nhi"),
		file(box+"new/1700000001.M2.host", "Subject: new\n\nhi"),
		file(box+"dovecot-uidlist", "3 V1700000000 N3 G0\n1 1700000000.M1.host\n2 1700000001.M2.host\n"),
		file(box+"dovecot-keywords", "0 $Forwarded\n"),
		file(box+"subscriptions", "V\t2\n\nSent\nspam\nspam.old\nArchive.2024\n"),
		file(box+"maildirsize", "1048576S\n2048 2\n"),
		file(box+"dovecot.index", "index"),
		file(box+"dovecot.index.cache", "cache"),
		file(box+"dovecot.list.index.log", "log"),
		// Folders, a nested folder and the spam folder with a subfolder.
		file(box+".Sent/cur/1700000002.M3.host"+mdFlags("S"), "Subject: sent\n\nhi"),
		file(box+".Sent/dovecot-uidlist", "3 V1700000005 N2 G0\n1 1700000002.M3.host\n"),
		file(box+".Sent/maildirfolder", ""),
		file(box+".Sent/dovecot.index.log", "log"),
		file(box+".Archive.2024/cur/1700000003.M4.host"+mdFlags("FS"), "Subject: archived\n\nhi"),
		file(box+".spam/new/1700000004.M5.host", "Subject: spam\n\nbuy"),
		file(box+".spam.old/cur/1700000005.M6.host"+mdFlags("S"), "Subject: old spam\n\nbuy"),
		// The account's own mailbox, and a mailbox in mdbox format.
		file("cpmove-bob/homedir/mail/cur/1700000006.M7.host"+mdFlags("S"), "Subject: default\n\nhi"),
		file("cpmove-bob/homedir/mail/example.com/old/storage/m.1", "mdbox data"),
		file("cpmove-bob/homedir/mail/example.com/old/dovecot.map.index", "map"),
		// SpamAssassin sender lists.
		file("cpmove-bob/homedir/.spamassassin/user_prefs", strings.Join([]string{
			"# user prefs",
			"required_score 4.5",
			"whitelist_from *@partner.example friend@Example.org boss@corp.example",
			"welcomelist_from news@lists.example",
			"whitelist_from_rcvd alerts@bank.example mail.bank.example",
			"unwhitelist_from boss@corp.example",
			"blacklist_from spammer@bad.example *.evil.example",
			"blocklist_from bad2.example",
			"whitelist_from spammer@bad.example",
		}, "\n")),
	))
	res, fix, tree, home := unpack(t, arc)
	b := res.Bundle

	md := "mail/example.com/info/"
	for _, keep := range []string{
		md + "cur/1700000000.M1.host" + mdFlags("RS"), // flags live in the file name
		md + "new/1700000001.M2.host",
		md + "dovecot-uidlist", md + "dovecot-keywords",
		md + ".Sent/cur/1700000002.M3.host" + mdFlags("S"), md + ".Sent/dovecot-uidlist", md + ".Sent/maildirfolder",
		md + ".Archive.2024/cur/1700000003.M4.host" + mdFlags("FS"),
		md + ".Junk/new/1700000004.M5.host", md + ".Junk.old/cur/1700000005.M6.host" + mdFlags("S"),
		".spamassassin/user_prefs",
	} {
		if _, ok := tree[keep]; !ok {
			t.Fatalf("missing %s in %v", keep, keys(tree))
		}
	}
	if tree[md+"dovecot-uidlist"] != "3 V1700000000 N3 G0\n1 1700000000.M1.host\n2 1700000001.M2.host\n" {
		t.Fatal("IMAP UIDs must be kept exactly")
	}
	for p := range tree {
		base := filepath.Base(p)
		if strings.HasPrefix(base, "dovecot.index") || strings.HasPrefix(base, "dovecot.list.index") || base == "maildirsize" {
			t.Fatalf("Dovecot cache file restored: %s", p)
		}
		if strings.Contains(p, "/.spam") {
			t.Fatalf("spam folder not renamed: %s", p)
		}
	}
	for _, d := range []string{md + "tmp", md + ".Sent/new", md + ".Sent/tmp", md + ".Junk/cur", md + ".Archive.2024/new"} {
		if fi, err := os.Stat(filepath.Join(home, filepath.FromSlash(d))); err != nil || !fi.IsDir() {
			t.Fatalf("missing Maildir folder %s", d)
		}
	}
	if got := tree[md+"subscriptions"]; got != "V\t2\n\nSent\nJunk\nJunk.old\nArchive.2024\n" {
		t.Fatalf("subscriptions: %q", got)
	}
	if !reflect.DeepEqual(fix.JunkRenamed, []string{"info@example.com"}) || fix.DirsCreated == 0 {
		t.Fatalf("mail fix: %+v", fix)
	}

	m := res.Mail
	if m.Mailboxes != 2 || m.Folders != 4 || m.Messages != 6 || m.CacheDropped != 5 || m.DefaultMailbox != 1 ||
		!reflect.DeepEqual(m.Mdbox, []string{"old@example.com"}) {
		t.Fatalf("mail summary: %+v", m)
	}

	wantAllow := []string{"@partner.example", "alerts@bank.example", "friend@example.org", "news@lists.example"}
	wantBlock := []string{"@bad2.example", "spammer@bad.example"}
	if !reflect.DeepEqual(b.MailAllow, wantAllow) || !reflect.DeepEqual(b.MailBlock, wantBlock) {
		t.Fatalf("sender lists: allow=%v block=%v", b.MailAllow, b.MailBlock)
	}
	warn := strings.Join(b.Warnings, "\n")
	for _, w := range []string{"*.evil.example", "required score 4.5", "~/mail) holds 1 messages", "old@example.com uses Dovecot's mdbox"} {
		if !strings.Contains(warn, w) {
			t.Fatalf("warning %q missing in:\n%s", w, warn)
		}
	}

	// The lists survive an AdiosPanel backup and restore.
	var out bytes.Buffer
	if _, err := Write(&out, WriteOptions{Product: ProductNative, Bundle: &b, HomeDir: home}); err != nil {
		t.Fatal(err)
	}
	again, _, tree2, _ := unpack(t, out.Bytes())
	if !reflect.DeepEqual(again.Bundle.MailAllow, wantAllow) || !reflect.DeepEqual(again.Bundle.MailBlock, wantBlock) {
		t.Fatalf("lists lost in an AdiosPanel backup: %+v", again.Bundle)
	}
	if _, ok := tree2[md+".Junk/new/1700000004.M5.host"]; !ok {
		t.Fatal("mail lost in an AdiosPanel backup")
	}
}

func TestDirectAdminSpamFolderBecomesJunk(t *testing.T) {
	arc := gz(t, mkTar(t,
		file("backup/user.conf", "username=dave\ndomain=dave.example\nusertype=user\ncreator=admin\n"),
		file("backup/dave.example/email.passwd", "info:"+sha512Hash+"\n"),
		file("imap/dave.example/info/Maildir/cur/1700000000.M1.host"+mdFlags("S"), "Subject: hi\n\nhi"),
		file("imap/dave.example/info/Maildir/.INBOX.spam/new/1700000001.M2.host", "Subject: spam\n\nbuy"),
		file("imap/dave.example/info/Maildir/.Junk/cur/1700000002.M3.host"+mdFlags("S"), "Subject: junk\n\nbuy"),
		file("imap/dave.example/sales/Maildir/.INBOX.spam/new/1700000003.M4.host", "Subject: spam\n\nbuy"),
	))
	_, fix, tree, _ := unpack(t, arc)
	// info already has .Junk, so its spam folder stays as it is.
	for _, p := range []string{
		"mail/dave.example/info/.INBOX.spam/new/1700000001.M2.host",
		"mail/dave.example/info/.Junk/cur/1700000002.M3.host" + mdFlags("S"),
		"mail/dave.example/sales/.Junk/new/1700000003.M4.host",
	} {
		if _, ok := tree[p]; !ok {
			t.Fatalf("missing %s in %v", p, keys(tree))
		}
	}
	if !reflect.DeepEqual(fix.JunkRenamed, []string{"sales@dave.example"}) {
		t.Fatalf("renamed: %v", fix.JunkRenamed)
	}
}

func TestNormalizeSender(t *testing.T) {
	for in, want := range map[string]string{
		"User@Example.COM": "user@example.com", "*@example.com": "@example.com", "@example.com": "@example.com",
		"example.com": "@example.com", "*.example.com": "", "*@*.example.com": "", "a*b@example.com": "",
		"x@y": "", "": "", "bad domain.com": "", "first.last+tag@sub.example.org": "first.last+tag@sub.example.org",
	} {
		if got := NormalizeSender(in); got != want {
			t.Errorf("NormalizeSender(%q) = %q, want %q", in, got, want)
		}
	}
	b := Bundle{Account: "a", PrimaryDomain: "a.example", Domains: []Domain{{Name: "a.example", Kind: KindMain}}, MailBlock: []string{"Bad@Example.com"}}
	if b.Validate() == nil {
		t.Fatal("unnormalized list entry accepted")
	}
}

// mdFlags is the Maildir info suffix; Windows test runs use "_" for ":".
func mdFlags(f string) string {
	if strings.Contains(mdName, ":") {
		return ":2," + f
	}
	return "_2," + f
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
