package panelauth

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestLoginNetworks(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	t0 := time.Unix(1_800_000_000, 0)
	note := func(user, ip string, at time.Time) bool {
		t.Helper()
		ok, err := st.NoteLoginNetwork(ctx, user, netip.MustParseAddr(ip), at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	rows := func(user string) int {
		t.Helper()
		var n int
		if err := st.db.QueryRow("SELECT COUNT(*) FROM login_networks WHERE username=?", user).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for ip, want := range map[string]string{"203.0.113.77": "203.0.113.0/24", "::ffff:203.0.113.9": "203.0.113.0/24", "2001:db8:1:2:ffff::1": "2001:db8:1:2::/64"} {
		if got := LoginNetwork(netip.MustParseAddr(ip)); got != want {
			t.Fatalf("network of %s: %s, want %s", ip, got, want)
		}
	}

	// The first sign-in only records.
	if note("ola", "203.0.113.5", t0) {
		t.Fatal("the first sign-in was noticed")
	}
	steps := []struct {
		ip     string
		notice bool
	}{
		{"203.0.113.200", false},        // same /24
		{"198.51.100.7", true},          // new network
		{"198.51.100.9", false},         // now known
		{"2001:db8:1:2::5", true},       // new /64
		{"2001:db8:1:2:ffff::1", false}, // same /64
		{"::ffff:203.0.113.9", false},   // IPv4 in IPv6 form
		{"2001:db8:1:3::1", true},       // third notice this hour
		{"192.0.2.1", false},            // a fourth is only recorded
		{"192.0.2.77", false},           // and is known from then on
	}
	for i, s := range steps {
		if got := note("ola", s.ip, t0.Add(time.Duration(i+1)*time.Minute)); got != s.notice {
			t.Fatalf("%s: notice %v, want %v", s.ip, got, s.notice)
		}
	}
	// An hour later notices go out again.
	if !note("ola", "100.64.0.1", t0.Add(75*time.Minute)) {
		t.Fatal("the hourly limit did not end")
	}
	// Each login has its own history.
	if note("max", "198.51.100.7", t0) {
		t.Fatal("another login's networks counted")
	}
	// A network unused for 90 days is new again, and the older ones go.
	later := t0.Add(91 * 24 * time.Hour)
	if !note("ola", "203.0.113.5", later) {
		t.Fatal("a network unused for 90 days was still known")
	}
	if note("ola", "203.0.113.5", later.Add(time.Minute)) || rows("ola") != 1 {
		t.Fatalf("old networks were kept: %d", rows("ola"))
	}

	// At most 50 networks per login; deleting the login forgets them.
	if _, err := st.CreateUser(ctx, "pat", RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		note("pat", fmt.Sprintf("10.0.%d.1", i), t0.Add(time.Duration(i)*time.Second))
	}
	if n := rows("pat"); n != 50 {
		t.Fatalf("pat keeps %d networks", n)
	}
	if !note("pat", "10.0.0.1", t0.Add(2*time.Hour)) {
		t.Fatal("the oldest network should have been dropped")
	}
	if err := st.DeleteUser(ctx, "pat"); err != nil || rows("pat") != 0 {
		t.Fatalf("delete: %v, %d networks left", err, rows("pat"))
	}
}
