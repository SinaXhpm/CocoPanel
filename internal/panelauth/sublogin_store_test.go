package panelauth

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

const subPass = "Mailbox-pass-1"

func openSubLoginStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	for _, a := range []ManagedAccount{
		{Account: "alice", Owner: "seller1", Domain: "alice.example"},
		{Account: "bob", Owner: "seller2", Domain: "bob.example"},
	} {
		a.Plan, a.Shell, a.Gen = "starter", "sftp", 3
		if err := st.UpsertManagedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertMailbox(ctx, MailboxRecord{Email: "info@" + a.Domain, Account: a.Account, Owner: a.Owner, Domain: a.Domain}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

// turnOn keeps a password for the login and turns it on.
func turnOn(t *testing.T, st *Store, kind, name, account string) {
	t.Helper()
	ctx := context.Background()
	if err := st.SetSubLoginPassword(ctx, kind, name, account, subPass, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSubLoginEnabled(ctx, kind, name, account, true); err != nil {
		t.Fatal(err)
	}
}

func subSignIn(t *testing.T, st *Store, name string) string {
	t.Helper()
	tok, _, err := st.SubLogin(context.Background(), name, subPass, netip.MustParseAddr("203.0.113.7"), time.Now())
	if err != nil {
		t.Fatalf("sign in %s: %v", name, err)
	}
	return tok
}

func sessionAlive(st *Store, tok string) bool {
	_, err := st.ValidateSession(context.Background(), tok, time.Now())
	return err == nil
}

func TestSubLoginSignsInOnlyWhenTurnedOn(t *testing.T) {
	st := openSubLoginStore(t)
	ctx := context.Background()
	peer := netip.MustParseAddr("203.0.113.7")
	now := time.Now()
	const box = "info@alice.example"

	if _, _, err := st.SubLogin(ctx, box, subPass, peer, now); !errors.Is(err, ErrNoSubLogin) {
		t.Fatalf("no login yet: %v", err)
	}
	// A password panel logins cannot have is not kept, so there is nothing
	// to turn on.
	if err := st.SetSubLoginPassword(ctx, RoleMailbox, box, "alice", "short", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, box, "alice", true); !errors.Is(err, ErrSubLoginNoPassword) {
		t.Fatalf("turned on without a kept password: %v", err)
	}
	if err := st.SetSubLoginPassword(ctx, RoleMailbox, "Info@Alice.example", "alice", subPass, ""); err != nil {
		t.Fatal(err)
	}
	// Kept, but off until the account's owner turns it on.
	if _, _, err := st.SubLogin(ctx, box, subPass, peer, now); !errors.Is(err, ErrNoSubLogin) {
		t.Fatalf("signed in while off: %v", err)
	}
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, box, "bob", true); err == nil {
		t.Fatal("another account turned the login on")
	}
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, box, "alice", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SubLogin(ctx, box, "Wrong-password-1", peer, now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong password: %v", err)
	}
	tok, sess, err := st.SubLogin(ctx, "INFO@alice.example", subPass, peer, now)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Username != box || sess.Role != RoleMailbox || sess.Owner != "alice" || !sess.TOTPVerified || sess.MFASetupRequired {
		t.Fatalf("session: %+v", sess)
	}
	got, err := st.ValidateSession(ctx, tok, now)
	if err != nil || got.Username != box || got.Role != RoleMailbox || got.Owner != "alice" || got.MFASetupRequired {
		t.Fatalf("stored session: %+v %v", got, err)
	}
	if acct, err := st.ActiveSubLoginAccount(ctx, RoleMailbox, box, "alice"); err != nil || acct.Account != "alice" {
		t.Fatalf("active: %+v %v", acct, err)
	}
	for _, c := range []struct{ kind, account string }{{RoleMailbox, "bob"}, {RoleFTP, "alice"}} {
		if _, err := st.ActiveSubLoginAccount(ctx, c.kind, box, c.account); err == nil {
			t.Fatalf("active as %s of %s", c.kind, c.account)
		}
	}

	// Audits name the login's kind.
	rows, err := st.db.Query("SELECT role, status FROM audit_log WHERE actor=? AND action='login' ORDER BY seq", box)
	if err != nil {
		t.Fatal(err)
	}
	var audits []string
	for rows.Next() {
		var role, status string
		_ = rows.Scan(&role, &status)
		audits = append(audits, role+" "+status)
	}
	rows.Close()
	if len(audits) != 2 || audits[0] != "mailbox denied-password" || audits[1] != "mailbox ok" {
		t.Fatalf("audits: %q", audits)
	}

	// A suspended account's logins stop.
	acct, _ := st.GetManagedAccount(ctx, "alice")
	acct.Suspended = true
	_ = st.UpsertManagedAccount(ctx, acct)
	if _, _, err := st.SubLogin(ctx, box, subPass, peer, now); !errors.Is(err, ErrAccountSuspended) {
		t.Fatalf("suspended: %v", err)
	}
	if _, err := st.ActiveSubLoginAccount(ctx, RoleMailbox, box, "alice"); err == nil {
		t.Fatal("active while suspended")
	}
	acct.Suspended = false
	_ = st.UpsertManagedAccount(ctx, acct)
	if _, err := st.ActiveSubLoginAccount(ctx, RoleMailbox, box, "alice"); err != nil {
		t.Fatal(err)
	}
	// So does a mailbox that went away.
	if err := st.DeleteMailbox(ctx, "alice", box); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ActiveSubLoginAccount(ctx, RoleMailbox, box, "alice"); err == nil {
		t.Fatal("active without its mailbox")
	}
	_ = st.DeleteManagedAccount(ctx, "alice")
	if _, err := st.ActiveSubLoginAccount(ctx, RoleMailbox, box, "alice"); err == nil {
		t.Fatal("active without its account")
	}
}

func TestSubLoginLocksOutLikeOtherLogins(t *testing.T) {
	st := openSubLoginStore(t)
	ctx := context.Background()
	peer := netip.MustParseAddr("203.0.113.7")
	now := time.Now()
	const box = "info@alice.example"
	turnOn(t, st, RoleMailbox, box, "alice")

	for i := 1; i < 5; i++ {
		if _, _, err := st.SubLogin(ctx, box, "Wrong-password-1", peer, now); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if _, _, err := st.SubLogin(ctx, box, "Wrong-password-1", peer, now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("fifth failure: %v", err)
	}
	if _, _, err := st.SubLogin(ctx, box, subPass, peer, now.Add(29*time.Second)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("right password while locked: %v", err)
	}
	if l, _ := st.ListSubLogins(ctx, "alice"); len(l) != 1 || !l[0].Locked {
		t.Fatalf("listed: %+v", l)
	}
	if _, _, err := st.SubLogin(ctx, box, subPass, peer, now.Add(31*time.Second)); err != nil {
		t.Fatalf("after the lock: %v", err)
	}
	// A sign-in clears the count.
	if _, _, err := st.SubLogin(ctx, box, "Wrong-password-1", peer, now.Add(32*time.Second)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("count not cleared: %v", err)
	}
}

func TestSubLoginPasswordChanges(t *testing.T) {
	st := openSubLoginStore(t)
	ctx := context.Background()
	const box = "info@alice.example"
	turnOn(t, st, RoleMailbox, box, "alice")
	a, b := subSignIn(t, st, box), subSignIn(t, st, box)

	// A new password keeps the login on and ends its other sessions.
	if err := st.SetSubLoginPassword(ctx, RoleMailbox, box, "alice", "Another-pass-2", a); err != nil {
		t.Fatal(err)
	}
	if !sessionAlive(st, a) || sessionAlive(st, b) {
		t.Fatal("sessions after a password change")
	}
	if !st.CheckSubLoginPassword(ctx, RoleMailbox, box, "Another-pass-2") || st.CheckSubLoginPassword(ctx, RoleMailbox, box, subPass) {
		t.Fatal("kept password")
	}
	for _, c := range []struct{ kind, name string }{{RoleFTP, box}, {RoleMailbox, "nobody@alice.example"}} {
		if st.CheckSubLoginPassword(ctx, c.kind, c.name, "Another-pass-2") {
			t.Fatalf("checked %s %s", c.kind, c.name)
		}
	}
	// One the panel cannot keep turns it off.
	if err := st.SetSubLoginPassword(ctx, RoleMailbox, box, "alice", "short", ""); err != nil {
		t.Fatal(err)
	}
	if sessionAlive(st, a) {
		t.Fatal("session kept without a password")
	}
	if l, _ := st.ListSubLogins(ctx, "alice"); len(l) != 1 || l[0].Enabled || l[0].HasPassword {
		t.Fatalf("listed: %+v", l)
	}
	if _, _, err := st.SubLogin(ctx, box, "short", netip.MustParseAddr("203.0.113.7"), time.Now()); !errors.Is(err, ErrNoSubLogin) {
		t.Fatalf("signed in without a kept password: %v", err)
	}

	// A name that now belongs to another account starts off there.
	turnOn(t, st, RoleMailbox, box, "alice")
	c := subSignIn(t, st, box)
	if err := st.SetSubLoginPassword(ctx, RoleMailbox, box, "bob", subPass, ""); err != nil {
		t.Fatal(err)
	}
	if sessionAlive(st, c) {
		t.Fatal("session kept after the name moved")
	}
	if l, _ := st.ListSubLogins(ctx, "alice"); len(l) != 0 {
		t.Fatalf("alice still lists %+v", l)
	}
	if l, _ := st.ListSubLogins(ctx, "bob"); len(l) != 1 || l[0].Enabled || !l[0].HasPassword || l[0].Account != "bob" {
		t.Fatalf("bob lists %+v", l)
	}

	// Turning it off ends its sessions.
	turnOn(t, st, RoleMailbox, box, "bob")
	d := subSignIn(t, st, box)
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, box, "bob", false); err != nil {
		t.Fatal(err)
	}
	if sessionAlive(st, d) {
		t.Fatal("session kept after turning the login off")
	}
}

func TestSubLoginNames(t *testing.T) {
	st := openSubLoginStore(t)
	ctx := context.Background()
	const box = "info@alice.example"

	// Only name@domain signs in this way.
	for _, name := range []string{"deploy", "@alice.example", "deploy@"} {
		_ = st.SetSubLoginPassword(ctx, RoleFTP, name, "alice", subPass, "")
		if err := st.SetSubLoginEnabled(ctx, RoleFTP, name, "alice", true); err == nil {
			t.Fatalf("turned %q on", name)
		}
	}
	if err := st.SetSubLoginPassword(ctx, "user", box, "alice", subPass, ""); err == nil {
		t.Fatal("kept a password for another kind of login")
	}
	// A mailbox and an FTP account of the same name: one of them signs in.
	turnOn(t, st, RoleMailbox, box, "alice")
	_ = st.SetSubLoginPassword(ctx, RoleFTP, box, "alice", subPass, "")
	if err := st.SetSubLoginEnabled(ctx, RoleFTP, box, "alice", true); !errors.Is(err, ErrSubLoginTaken) {
		t.Fatalf("second login of a name: %v", err)
	}
	// Ordinary logins cannot have @; one from before that rule keeps its name.
	if _, err := st.CreateUser(ctx, "admin@alice.example", RoleUser, "seller1", "Password-1234!", ""); err == nil {
		t.Fatal("created an ordinary login with @")
	}
	if _, err := st.db.Exec("INSERT INTO users(username, role, owner, password_hash, created_at) VALUES('old@alice.example', 'user', 'seller1', '', 0)"); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSubLoginPassword(ctx, RoleMailbox, "old@alice.example", "alice", subPass, "")
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, "old@alice.example", "alice", true); !errors.Is(err, ErrSubLoginTaken) {
		t.Fatalf("took an ordinary login's name: %v", err)
	}
}

func TestSubLoginsGoWithTheirAccount(t *testing.T) {
	st := openSubLoginStore(t)
	ctx := context.Background()
	const box, ftp, bobBox = "info@alice.example", "deploy@alice.example", "info@bob.example"
	turnOn(t, st, RoleMailbox, box, "alice")
	turnOn(t, st, RoleFTP, ftp, "alice")
	turnOn(t, st, RoleMailbox, bobBox, "bob")
	a, f, b := subSignIn(t, st, box), subSignIn(t, st, ftp), subSignIn(t, st, bobBox)
	if _, err := st.CreateUser(ctx, "alice", RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	owner, _, err := st.Login(ctx, "alice", "Password-1234!", "", netip.MustParseAddr("203.0.113.7"), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Suspension ends the account's sub sessions, not its owner's.
	if err := st.RevokeAccountSubSessions(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if sessionAlive(st, a) || sessionAlive(st, f) || !sessionAlive(st, b) || !sessionAlive(st, owner) {
		t.Fatal("sessions after revoking alice's")
	}
	a, f = subSignIn(t, st, box), subSignIn(t, st, ftp)
	if err := st.RevokeSubLoginSessions(ctx, RoleFTP, "DEPLOY@alice.example"); err != nil {
		t.Fatal(err)
	}
	if !sessionAlive(st, a) || sessionAlive(st, f) {
		t.Fatal("sessions after revoking the FTP login's")
	}
	// A new FTP list drops the FTP logins only.
	if err := st.DeleteSubLogins(ctx, "alice", RoleFTP); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListSubLogins(ctx, "alice"); len(l) != 1 || l[0].Kind != RoleMailbox {
		t.Fatalf("after dropping FTP logins: %+v", l)
	}
	if all, _ := st.ListSubLogins(ctx, ""); len(all) != 2 {
		t.Fatalf("every login: %+v", all)
	}
	// Termination drops them all.
	if err := st.DeleteSubLogins(ctx, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListSubLogins(ctx, "alice"); len(l) != 0 || sessionAlive(st, a) || !sessionAlive(st, b) || !sessionAlive(st, owner) {
		t.Fatalf("after termination: %+v", l)
	}
	if err := st.DeleteSubLogin(ctx, RoleMailbox, "INFO@bob.example"); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListSubLogins(ctx, ""); len(l) != 0 || sessionAlive(st, b) {
		t.Fatalf("after deleting bob's: %+v", l)
	}
}

func TestSubRolesSeeNoAccounts(t *testing.T) {
	st := openSubLoginStore(t)
	ctx := context.Background()
	for _, role := range []string{RoleMailbox, RoleFTP, ""} {
		if accts, err := st.ListManagedAccounts(ctx, role, "alice"); err != nil || len(accts) != 0 {
			t.Fatalf("%q lists accounts %+v %v", role, accts, err)
		}
		if boxes, err := st.ListMailboxes(ctx, role, "alice", ""); err != nil || len(boxes) != 0 {
			t.Fatalf("%q lists mailboxes %+v %v", role, boxes, err)
		}
	}
	if boxes, _ := st.ListMailboxes(ctx, RoleUser, "alice", ""); len(boxes) != 1 {
		t.Fatalf("the account lists %+v", boxes)
	}
}
