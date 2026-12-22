package panelauth

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDNSTokenSealed(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	const token = "cfut_Abcdefghij0123456789Abcdefghij0123456789x"
	if _, ok, err := st.GetDNSToken(ctx, "cloudflare", "alice"); ok || err != nil {
		t.Fatalf("a token before any was saved: %v %v", ok, err)
	}
	if err := st.SaveDNSToken(ctx, "cloudflare", "alice", DNSToken{}); err == nil {
		t.Fatal("an empty token was saved")
	}
	saved := DNSToken{Token: token, Zones: []string{"alice.test"}, Domains: []string{"alice.test", "shop.alice.test"}}
	if err := st.SaveDNSToken(ctx, "cloudflare", "alice", saved); err != nil {
		t.Fatal(err)
	}
	raw, _ := st.GetMeta(ctx, "cloudflare:alice")
	if strings.Contains(raw, token) || !strings.Contains(raw, sealedPrefix) {
		t.Fatalf("token stored unsealed: %q", raw)
	}
	got, ok, err := st.GetDNSToken(ctx, "cloudflare", "alice")
	if err != nil || !ok || got.Token != token || !slices.Equal(got.Domains, saved.Domains) || got.UpdatedAt == 0 {
		t.Fatalf("read back: %v %v %+v", ok, err, got.Zones)
	}
	// A sealed token copied to another account cannot be opened there.
	_ = st.SetMeta(ctx, "cloudflare:bob", raw)
	if _, _, err := st.GetDNSToken(ctx, "cloudflare", "bob"); err == nil {
		t.Fatal("a token moved to another account was opened")
	}
	// Each provider has its own token, and a sealed token moved to another
	// provider cannot be opened there either.
	const doToken = "fake-digitalocean-token-0123456789abcdefghij"
	if _, ok, _ := st.GetDNSToken(ctx, "digitalocean", "alice"); ok {
		t.Fatal("alice's Cloudflare token showed as her DigitalOcean token")
	}
	_ = st.SetMeta(ctx, "dns_token:digitalocean:alice", raw)
	if _, _, err := st.GetDNSToken(ctx, "digitalocean", "alice"); err == nil {
		t.Fatal("a Cloudflare token moved to DigitalOcean was opened")
	}
	if err := st.SaveDNSToken(ctx, "digitalocean", "alice", DNSToken{Token: doToken, Domains: []string{"alice.test"}}); err != nil {
		t.Fatal(err)
	}
	doRaw, _ := st.GetMeta(ctx, "dns_token:digitalocean:alice")
	if doRaw == "" || strings.Contains(doRaw, doToken) {
		t.Fatalf("DigitalOcean token stored as %q", doRaw)
	}
	if got, ok, _ := st.GetDNSToken(ctx, "digitalocean", "alice"); !ok || got.Token != doToken {
		t.Fatal("the DigitalOcean token did not read back")
	}
	for _, p := range []string{"", "route53", "cloudflare:x"} {
		if _, _, err := st.GetDNSToken(ctx, p, "alice"); err == nil {
			t.Fatalf("provider %q accepted", p)
		}
		if err := st.SaveDNSToken(ctx, p, "alice", saved); err == nil {
			t.Fatalf("saved for provider %q", p)
		}
	}
	if err := st.DeleteDNSToken(ctx, "cloudflare", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.GetDNSToken(ctx, "cloudflare", "alice"); ok {
		t.Fatal("a removed token is still there")
	}
	if _, ok, _ := st.GetDNSToken(ctx, "digitalocean", "alice"); !ok {
		t.Fatal("removing the Cloudflare token removed the DigitalOcean one")
	}
}

func TestACMEDNSRecordNotes(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	r := ACMEDNSRecord{Account: "alice", Provider: "cloudflare", ZoneID: "z1", Name: "_acme-challenge.alice.test", Content: "v1"}
	id1, err := st.AddACMEDNSRecord(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Account, r.Content = "bob", "v2"
	if _, err := st.AddACMEDNSRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := st.SetACMEDNSRecordID(ctx, id1, "r1"); err != nil {
		t.Fatal(err)
	}
	mine, _ := st.ListACMEDNSRecords(ctx, "alice")
	if len(mine) != 1 || mine[0].ID != id1 || mine[0].RecordID != "r1" || mine[0].Content != "v1" || mine[0].Created == 0 {
		t.Fatalf("alice's notes: %+v", mine)
	}
	if all, _ := st.ListACMEDNSRecords(ctx, ""); len(all) != 2 {
		t.Fatalf("all notes: %+v", all)
	}
	// Notes go per provider, or all of an account's at once.
	r.Provider, r.Content = "digitalocean", "v3"
	_, _ = st.AddACMEDNSRecord(ctx, r)
	_ = st.DeleteACMEDNSRecords(ctx, "bob", "cloudflare")
	if bob, _ := st.ListACMEDNSRecords(ctx, "bob"); len(bob) != 1 || bob[0].Provider != "digitalocean" {
		t.Fatalf("bob's notes after removing his Cloudflare ones: %+v", bob)
	}
	_ = st.DeleteACMEDNSRecord(ctx, id1)
	_ = st.DeleteACMEDNSRecords(ctx, "bob", "")
	if all, _ := st.ListACMEDNSRecords(ctx, ""); len(all) != 0 {
		t.Fatalf("notes left: %+v", all)
	}
}
