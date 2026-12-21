package panelauth

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

func TestSHA512CryptHashes(t *testing.T) {
	// Ulrich Drepper's examples, as glibc writes them.
	for _, c := range []struct{ pw, hash string }{
		{"Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"Hello world!", "{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
	} {
		if !IsSHA512Crypt(c.hash) || !VerifyPanelPassword(c.pw, c.hash) || VerifyPanelPassword(c.pw+"x", c.hash) || !NeedsRehash(c.hash) {
			t.Fatalf("%s", c.hash)
		}
	}
	made, _ := agentclient.HashPasswordSHA512("Old-pass-123")
	if !VerifyPanelPassword("Old-pass-123", made) {
		t.Fatal(made)
	}
	sum := strings.Repeat("a", 86)
	for _, bad := range []string{
		"$6$rounds=900000$salt$" + sum, // too slow to try
		"$6$rounds=x$salt$" + sum,
		"$6$$" + sum,
		"$6$salt$short",
		"$6$salt$" + sum + "$x",
		"$1$salt$hash", "$y$j9T$salt$hash", "", "$6$",
	} {
		if IsSHA512Crypt(bad) || VerifyPanelPassword("Hello world!", bad) {
			t.Fatalf("took %q", bad)
		}
	}
}

// An account and its mailbox moved from another server sign in with their
// old passwords, which then become the panel's own hashes.
func TestLoginsWithPasswordsFromAnotherServer(t *testing.T) {
	st := openSubLoginStore(t)
	ctx, peer := context.Background(), netip.MustParseAddr("203.0.113.7")
	old, _ := agentclient.HashPasswordSHA512("Old-pass-123")
	if err := st.SetAccountLoginHash(ctx, "alice", "seller1", old); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAccountLoginHash(ctx, "bob", "seller2", "$1$salt$md5"); err == nil {
		t.Fatal("a hash the panel cannot check")
	}
	if _, _, err := st.Login(ctx, "alice", "wrong-pass-1", "", peer, time.Now()); err == nil {
		t.Fatal("a wrong password")
	}
	if _, _, err := st.Login(ctx, "alice", "Old-pass-123", "", peer, time.Now()); err != nil {
		t.Fatal(err)
	}
	var hash string
	_ = st.db.QueryRow("SELECT password_hash FROM users WHERE username='alice'").Scan(&hash)
	if !strings.HasPrefix(hash, "$argon2id$") || !st.CheckUserPassword(ctx, "alice", "Old-pass-123") {
		t.Fatalf("not replaced: %s", hash)
	}

	// A mailbox: its login can be turned on without a new password.
	if err := st.SetSubLoginHash(ctx, RoleMailbox, "info@alice.example", "alice", "{SHA512-CRYPT}"+old); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, "info@alice.example", "alice", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SubLogin(ctx, "info@alice.example", "Old-pass-123", peer, time.Now()); err != nil {
		t.Fatal(err)
	}
	// One the panel cannot check is kept as no password.
	if err := st.SetSubLoginHash(ctx, RoleMailbox, "info@bob.example", "bob", "$1$salt$md5"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSubLoginEnabled(ctx, RoleMailbox, "info@bob.example", "bob", true); err != ErrSubLoginNoPassword {
		t.Fatalf("turned on without a password: %v", err)
	}
}
