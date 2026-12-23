package panelauth

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// tablesWith lists the tables that have a column, with one made-up row of
// name in each: the test then sees what a deletion leaves behind, also in
// tables added later.
func tablesWith(t *testing.T, st *Store, column, name string) []string {
	t.Helper()
	ctx := context.Background()
	rows, err := st.db.QueryContext(ctx, `SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c
		WHERE m.type='table' AND c.name=? ORDER BY m.name`, column)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	for _, table := range tables {
		cols, err := st.db.QueryContext(ctx, "SELECT name, type FROM pragma_table_info(?)", table)
		if err != nil {
			t.Fatal(err)
		}
		var names, marks []string
		var args []any
		for cols.Next() {
			var c, typ string
			if err := cols.Scan(&c, &typ); err != nil {
				t.Fatal(err)
			}
			names, marks = append(names, c), append(marks, "?")
			switch {
			case c == column:
				args = append(args, name)
			case strings.HasPrefix(typ, "INT"), typ == "REAL":
				args = append(args, len(name)) // the ids differ by name
			case typ == "BLOB":
				args = append(args, []byte("of "+name))
			default:
				args = append(args, "of "+name)
			}
		}
		cols.Close()
		if _, err := st.db.ExecContext(ctx, fmt.Sprintf("INSERT OR IGNORE INTO %s(%s) VALUES(%s)", table,
			strings.Join(names, ","), strings.Join(marks, ",")), args...); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if countRows(t, st, table, column, name) != 1 {
			t.Fatalf("%s: no row to delete", table)
		}
	}
	return tables
}

func countRows(t *testing.T, st *Store, table, column, name string) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s=?", table, column), name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The name of a deleted account can be used again, by another customer: what
// the panel kept under the name must be gone by then.
func TestDeletedAccountLeavesNothing(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	tables := tablesWith(t, st, "account", "alice")
	tablesWith(t, st, "account", "bob")
	if err := st.DeleteManagedAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	// A table that is not here must be emptied by DeleteManagedAccount.
	elsewhere := map[string]string{
		"account_addresses": "DeleteAccountAddress",
		"acme_dns_records":  "the panel, once the records are gone at the DNS host",
		"alerts":            "DetachAccountAlerts: they stay with the admins",
		"backup_uploads":    "the panel, with their files",
		"migration_runs":    "nobody: the server's own record, which no account reads",
		"sub_logins":        "DeleteSubLogins, with their sessions",
		"upstream_blocks":   "the panel, once the rules are gone at Cloudflare",
		"web_disks":         "DeleteWebDisk",
	}
	for name := range elsewhere {
		if !slices.Contains(tables, name) {
			t.Errorf("%s has no accounts any more: take it off the list", name)
		}
	}
	for _, table := range tables {
		if n := countRows(t, st, table, "account", "alice"); n != 0 && elsewhere[table] == "" {
			t.Errorf("%s keeps %d row(s) of a deleted account", table, n)
		}
		if countRows(t, st, table, "account", "bob") != 1 {
			t.Errorf("%s lost another account's row", table)
		}
	}
}

// The same for logins: a later one of the same name starts with nothing.
func TestDeletedLoginLeavesNothing(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	tables := tablesWith(t, st, "username", "alice")
	tablesWith(t, st, "username", "bob")
	if err := st.DeleteUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		// Uploads go with their account; a Web Disk login is no panel login.
		if n := countRows(t, st, table, "username", "alice"); n != 0 && table != "backup_uploads" && table != "web_disks" {
			t.Errorf("%s keeps %d row(s) of a deleted login", table, n)
		}
		if countRows(t, st, table, "username", "bob") != 1 {
			t.Errorf("%s lost another login's row", table)
		}
	}
}

// What a deleted login used of the assistant still counts for the server, and
// not for the next login of its name.
func TestDeletedLoginsAIUse(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	for _, name := range []string{"alice", "bob"} {
		if _, err := st.CreateUser(ctx, name, RoleUser, "seller1", "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
		if err := st.AddAIUsage(ctx, name, "2026-12", AIUsage{Requests: 1, Units: 40}); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteUser(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	logins, total, err := st.AIUsageByLogin(ctx, "2026-12")
	if err != nil || total.Units != 80 || len(logins) != 1 || logins[deletedLogins].Requests != 2 {
		t.Fatalf("usage: %v %+v %v", logins, total, err)
	}
	if ValidLoginName(deletedLogins) {
		t.Fatal("a login could have this name")
	}
}

// What an older release left behind goes once, and only that.
func TestForgetDeletedAccounts(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	acct := ManagedAccount{Account: "bob", Owner: "seller1", Domain: "bob.example.test", Plan: "starter", Shell: "sftp", Domains: "[]", Databases: "[]", DNSZones: "[]"}
	if err := st.UpsertManagedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, "bob", RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	conversation := map[string]string{}
	add := func() {
		t.Helper()
		for _, name := range []string{"alice", "bob"} {
			id := NewAIID()
			conversation[name] = id
			for _, err := range []error{
				st.UpsertMailbox(ctx, MailboxRecord{Email: "info@" + name + ".example.test", Account: name, Owner: "seller1", Domain: name + ".example.test"}),
				st.CreateAIConversation(ctx, AIConversation{ID: id, Username: name, Role: RoleUser, Title: "t", Status: "idle", CreatedAt: 1, UpdatedAt: 1}),
			} {
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.AppendAIMessage(ctx, id, "user", "private"); err != nil {
				t.Fatal(err)
			}
		}
	}
	left := func(name string) [3]int {
		return [3]int{countRows(t, st, "mailboxes", "account", name), countRows(t, st, "ai_conversations", "username", name),
			countRows(t, st, "ai_messages", "conversation", conversation[name])}
	}
	add()
	if err := st.ForgetDeletedAccounts(ctx); err != nil {
		t.Fatal(err)
	}
	if left("alice") != [3]int{} || left("bob") != [3]int{1, 1, 1} {
		t.Fatalf("left: %v and %v", left("alice"), left("bob"))
	}
	add()
	if err := st.ForgetDeletedAccounts(ctx); err != nil {
		t.Fatal(err)
	}
	if left("alice") != [3]int{1, 1, 1} {
		t.Fatalf("it ran twice: %v", left("alice"))
	}
}

// Every connection has the settings, not only the first one: without
// foreign_keys a deleted conversation leaves its messages behind.
func TestSettingsOnEveryConnection(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	var conns []*sql.Conn
	for i := range 4 {
		c, err := st.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		for pragma, want := range map[string]int{"foreign_keys": 1, "secure_delete": 1, "synchronous": 2, "busy_timeout": 5000} {
			var got int
			if err := c.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil || got != want {
				t.Errorf("connection %d: %s is %d (%v), not %d", i+1, pragma, got, err, want)
			}
		}
	}
	for _, c := range conns {
		c.Close()
	}
}
