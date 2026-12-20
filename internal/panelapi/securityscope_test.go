package panelapi

import "testing"

// Whose a guard record is. The guard names one login or one host per record,
// and either can belong to a neighbour, so every case here is a case where a
// tenant would otherwise read another tenant's security record.
func TestAccountForTarget(t *testing.T) {
	idx := securityIndex{
		accounts: map[string]bool{"alice": true, "alice_wp": true, "bob": true},
		domains: map[string]string{
			"alice.example":      "alice",
			"shop.alice.example": "bob",
			"bob.example":        "bob",
		},
	}
	for _, c := range []struct{ target, want string }{
		{"alice", "alice"},
		{"ALICE", "alice"},
		{" alice ", "alice"},
		// A database user or an FTP sub-account is `<account>_<something>`,
		// but a login that is an account's own name is that account's.
		{"alice_backup", "alice"},
		{"alice_wp", "alice_wp"},
		{"alice_wp_db", "alice_wp"},
		{"carol_db", ""},
		// Sites, including a subdomain nobody registered separately.
		{"alice.example", "alice"},
		{"www.alice.example", "alice"},
		{"shop.alice.example", "bob"},
		{"www.shop.alice.example", "bob"},
		{"example", ""},
		// Mailboxes, and a mailbox reached through a Dovecot master login.
		{"info@alice.example", "alice"},
		{"info@alice.example*adios-sso", "alice"},
		{"info@shop.alice.example", "bob"},
		{"info@carol.example", ""},
		// The server itself, or nothing at all.
		{"root", ""},
		{"", ""},
		{"   ", ""},
		{"*adios-sso", ""},
	} {
		if got := accountForTarget(c.target, idx); got != c.want {
			t.Errorf("accountForTarget(%q) = %q, want %q", c.target, got, c.want)
		}
	}
}
