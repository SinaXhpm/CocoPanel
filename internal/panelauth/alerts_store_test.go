package panelauth

import (
	"context"
	"testing"
)

// A database from before owner alerts opens, keeps its alerts and gives its
// logins alert mail.
func TestAlertTablesUpgrade(t *testing.T) {
	st, dir := openTestStore(t)
	ctx := context.Background()
	if _, err := st.CreateUser(ctx, "alice", RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"ALTER TABLE alerts DROP COLUMN account",
		"ALTER TABLE alerts DROP COLUMN owner_title",
		"ALTER TABLE alerts DROP COLUMN owner_detail",
		"ALTER TABLE users DROP COLUMN alert_mail",
		"DROP TABLE alert_notices",
		"DROP TABLE alert_mails",
		`INSERT INTO alerts(key, severity, title, detail, opened_at, last_seen, last_notified)
			VALUES('quota:alice', 'warning', 'Account alice has used 91% of its disk space', '', 100, 200, 100)`,
	} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st.Close()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	open, err := st.OpenAlerts(ctx)
	if err != nil || len(open) != 1 || open[0].Key != "quota:alice" || open[0].Account != "" || open[0].OwnerTitle != "" {
		t.Fatalf("the old alert: %+v %v", open, err)
	}
	if u, err := st.GetUser(ctx, "alice"); err != nil || !u.AlertMail {
		t.Fatalf("the old login: %+v %v", u, err)
	}
	if err := st.SaveAlertNotices(ctx, "alice", []AlertNotice{{AlertID: open[0].ID, Severity: "warning", ToldAt: 300}}, nil, 300); err != nil {
		t.Fatal(err)
	}
	if n, err := st.AlertNotices(ctx); err != nil || len(n) != 1 || n[0].Username != "alice" {
		t.Fatalf("notices: %+v %v", n, err)
	}
	if err := st.SetAlertMail(ctx, "alice", false); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.GetUser(ctx, "alice"); u.AlertMail {
		t.Fatal("alert mail is still on")
	}
	if err := st.SetAlertMail(ctx, "nobody", false); err != ErrUnknownUser {
		t.Fatalf("an unknown login: %v", err)
	}
}

// An alert names an account only while the account exists, so a later
// account of the same name never inherits it.
func TestAlertAccountNeedsTheAccount(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	alice := ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example.test", Plan: "starter", Shell: "sftp", Domains: "[]", Databases: "[]", DNSZones: "[]"}
	if err := st.UpsertManagedAccount(ctx, alice); err != nil {
		t.Fatal(err)
	}
	a := Alert{Key: "quota:alice", Severity: "warning", Title: "Account alice has used 91% of its disk space", OpenedAt: 10, LastSeen: 10, LastNotified: 10,
		Account: "alice", OwnerTitle: "Your account has used 91% of its disk space", OwnerDetail: "Old backups."}
	var err error
	if a.ID, err = st.InsertAlert(ctx, a); err != nil {
		t.Fatal(err)
	}
	ghost := Alert{Key: "quota:ghost", Severity: "warning", Title: "Account ghost has used 91% of its disk space", OpenedAt: 10, LastSeen: 10, LastNotified: 10, Account: "ghost"}
	if _, err := st.InsertAlert(ctx, ghost); err != nil {
		t.Fatal(err)
	}
	account := func() map[string]Alert {
		t.Helper()
		open, err := st.OpenAlerts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Alert{}
		for _, x := range open {
			out[x.Key] = x
		}
		return out
	}
	if got := account(); got["quota:alice"].Account != "alice" || got["quota:alice"].OwnerTitle != a.OwnerTitle || got["quota:ghost"].Account != "" {
		t.Fatalf("stored: %+v", got)
	}
	if err := st.SaveAlertNotices(ctx, "alice", []AlertNotice{{AlertID: a.ID, Severity: "warning", ToldAt: 10}}, nil, 10); err != nil {
		t.Fatal(err)
	}
	// A round that still thinks the account exists writes after it is gone.
	if err := st.DeleteManagedAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	a.LastSeen = 20
	if err := st.UpdateAlert(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := account(); got["quota:alice"].Account != "" {
		t.Fatalf("an alert went to an account that is gone: %+v", got["quota:alice"])
	}
	// Terminating takes the alerts away for good, with what was told.
	if err := st.UpsertManagedAccount(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAlert(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := st.DetachAccountAlerts(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if got := account(); got["quota:alice"].Account != "" || got["quota:alice"].OwnerTitle != "" || got["quota:alice"].OwnerDetail != "" {
		t.Fatalf("after detaching: %+v", got["quota:alice"])
	}
	if n, _ := st.AlertNotices(ctx); len(n) != 0 {
		t.Fatalf("notices after detaching: %+v", n)
	}
}

func TestAlertNoticesAndMailCounts(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	for _, name := range []string{"alice", "bob"} {
		if _, err := st.CreateUser(ctx, name, RoleUser, "seller1", "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertManagedAccount(ctx, ManagedAccount{Account: name, Owner: "seller1", Domain: name + ".example.test", Plan: "starter", Shell: "sftp",
			Domains: "[]", Databases: "[]", DNSZones: "[]"}); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(key, account string, resolvedAt int64) int64 {
		t.Helper()
		id, err := st.InsertAlert(ctx, Alert{Key: key, Severity: "warning", Title: key, OpenedAt: 100, LastSeen: 100, LastNotified: 100, Account: account})
		if err != nil {
			t.Fatal(err)
		}
		if resolvedAt > 0 {
			if err := st.UpdateAlert(ctx, Alert{ID: id, Severity: "warning", Title: key, LastSeen: 100, LastNotified: 100, ResolvedAt: resolvedAt, Account: account}); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	open := insert("quota:alice", "alice", 0)
	solved := insert("traffic:alice", "alice", 5000)
	quiet := insert("quota:bob", "bob", 4000)
	old := insert("cert:alice.example.test", "alice", 50)
	for _, at := range []int64{1000, 2000} {
		if err := st.SaveAlertNotices(ctx, "alice", []AlertNotice{{AlertID: open, Severity: "warning", ToldAt: at}, {AlertID: solved, Severity: "warning", ToldAt: at}}, nil, at); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := st.AlertMailsSince(ctx, "alice", 0); n != 2 {
		t.Fatalf("mails: %d", n)
	}
	if n, _ := st.AlertMailsSince(ctx, "alice", 1000); n != 1 {
		t.Fatalf("mails after 1000: %d", n)
	}
	// A mail an hour after the first forgets it.
	if err := st.SaveAlertNotices(ctx, "alice", nil, nil, 4600); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.AlertMailsSince(ctx, "alice", 0); n != 2 {
		t.Fatalf("mails after an hour: %d", n)
	}
	if err := st.SaveAlertNotices(ctx, "bob", []AlertNotice{{AlertID: old, Severity: "warning", ToldAt: 10}}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.AlertMailsSince(ctx, "bob", 0); n != 0 {
		t.Fatalf("a save without a mail counted one: %d", n)
	}
	got, err := st.NoticedSolvedAlerts(ctx)
	if err != nil || len(got) != 2 || got[0].ID != old || got[1].ID != solved {
		t.Fatalf("solved and told: %+v %v", got, err)
	}
	if res, err := st.ResolvedAccountAlertsSince(ctx, 1000, []string{"alice"}); err != nil || len(res) != 1 || res[0].ID != solved {
		t.Fatalf("alice's solved alerts: %+v %v", res, err)
	}
	if res, _ := st.ResolvedAccountAlertsSince(ctx, 1000, []string{"alice", "bob"}); len(res) != 2 || res[1].ID != quiet {
		t.Fatalf("both accounts: %+v", res)
	}
	if res, _ := st.ResolvedAccountAlertsSince(ctx, 0, nil); len(res) != 0 {
		t.Fatalf("no accounts: %+v", res)
	}
	// Dropping a notice; pruning what is gone; deleting a login.
	if err := st.SaveAlertNotices(ctx, "alice", nil, []int64{solved}, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneAlerts(ctx, 100); err != nil {
		t.Fatal(err)
	}
	notices, _ := st.AlertNotices(ctx)
	if len(notices) != 1 || notices[0].AlertID != open || notices[0].ToldAt != 2000 {
		t.Fatalf("after dropping and pruning: %+v", notices)
	}
	if err := st.PruneAlerts(ctx, 2500); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.AlertMailsSince(ctx, "alice", 0); n != 1 {
		t.Fatalf("mails after pruning: %d", n)
	}
	if err := st.DeleteUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.AlertNotices(ctx); len(n) != 0 {
		t.Fatalf("notices of a deleted login: %+v", n)
	}
	if n, _ := st.AlertMailsSince(ctx, "alice", 0); n != 0 {
		t.Fatalf("mails of a deleted login: %d", n)
	}
}
