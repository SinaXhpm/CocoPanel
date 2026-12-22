package panelauth

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
)

func TestAccountAddressStore(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	for _, n := range []string{"alice", "bob"} {
		if err := st.UpsertManagedAccount(ctx, ManagedAccount{Account: n, Owner: "seller1", Domain: n + ".example.test", Plan: "starter", Shell: "sftp", Domains: "[]", Databases: "[]", DNSZones: "[]"}); err != nil {
			t.Fatal(err)
		}
	}
	a := AccountAddress{Account: "alice", IPv4: "10.0.0.7", PublicIPv4: "203.0.113.5", IPv6: "2001:db8::5", Mail: true, State: AddressState{
		DNS:         []AddressDNS{{Domain: "alice.example.test", State: "updated"}},
		MailDomains: []string{"alice.example.test"}, Helo: "mail.alice.example.test", CheckedAt: 7}}
	if err := st.SaveAccountAddress(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := st.GetAccountAddress(ctx, "alice"); err != nil || !ok || !reflect.DeepEqual(got, a) {
		t.Fatalf("stored: %+v %v %v", got, ok, err)
	}
	if got, ok, err := st.GetAccountAddress(ctx, "bob"); err != nil || ok || got.Account != "bob" {
		t.Fatalf("an account without addresses: %+v %v %v", got, ok, err)
	}
	// Each of the three belongs to one account; an account may keep its own.
	for _, b := range []AccountAddress{{IPv4: a.IPv4, PublicIPv4: "203.0.113.6"}, {IPv4: "10.0.0.8", PublicIPv4: a.PublicIPv4}, {IPv6: a.IPv6}} {
		b.Account = "bob"
		if err := st.SaveAccountAddress(ctx, b); !errors.Is(err, ErrAddressTaken) {
			t.Fatalf("%+v: %v", b, err)
		}
	}
	a.IPv6, a.Mail, a.State = "", false, AddressState{}
	if err := st.SaveAccountAddress(ctx, a); err != nil {
		t.Fatal(err)
	}
	// Empty ones collide with nobody's.
	if err := st.SaveAccountAddress(ctx, AccountAddress{Account: "bob", IPv6: "2001:db8::5"}); err != nil {
		t.Fatal(err)
	}
	if l, err := st.ListAccountAddresses(ctx); err != nil || len(l) != 2 || !reflect.DeepEqual(l[0], a) {
		t.Fatalf("list: %+v %v", l, err)
	}
	// Work for an account that was deleted meanwhile takes no address.
	if err := st.DeleteManagedAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAccountAddress(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAccountAddress(ctx, a); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("an account that is gone: %v", err)
	}
	if l, _ := st.ListAccountAddresses(ctx); len(l) != 1 {
		t.Fatalf("list: %+v", l)
	}
}
