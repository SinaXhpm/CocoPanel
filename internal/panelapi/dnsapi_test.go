package panelapi

import (
	"context"
	"slices"
	"testing"
)

func TestDNSSettingsAndZones(t *testing.T) {
	e := newBillingEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")
	root := e.signIn(t, "root")

	// Without name servers, nothing gets a zone.
	if code, _ := seller.do("POST", "/api/v1/accounts", map[string]any{"account": "hank", "domain": "hank.example.test", "plan": "starter", "password": "Hank-pass-1"}); code != 201 {
		t.Fatal("create")
	}
	if n := len(e.calls("create-default-zone")); n != 0 {
		t.Fatalf("a zone without name servers: %d", n)
	}
	if code, _ := seller.do("POST", "/api/v1/dns/zone/default", map[string]any{"account": "hank", "domain": "hank.example.test"}); code != 409 {
		t.Fatal("a default zone without name servers")
	}

	for _, bad := range [][]string{{"ns1.host.example"}, {"ns1.host.example", "bad name"}, {"ns1.host.example", "10.0.0.1"}} {
		if code, _ := root.do("POST", "/api/v1/dns/settings", map[string]any{"nameservers": bad}); code != 400 {
			t.Fatalf("%v accepted", bad)
		}
	}
	if code, _ := root.do("POST", "/api/v1/dns/settings", map[string]any{"nameservers": []string{"NS1.host.example.", "ns2.host.example"}}); code != 200 {
		t.Fatal("server name servers")
	}
	if code, _ := seller.do("POST", "/api/v1/dns/settings", map[string]any{"nameservers": []string{"ns1.seller.example", "ns2.seller.example"}}); code != 200 {
		t.Fatal("reseller name servers")
	}
	code, out := seller.do("GET", "/api/v1/dns/settings", nil)
	if code != 200 || len(out["own_nameservers"].([]any)) != 2 || out["nameservers"].([]any)[0] != "ns1.host.example" {
		t.Fatalf("settings: %d %v", code, out)
	}

	// A reseller's new account uses the reseller's own name servers.
	if code, _ := seller.do("POST", "/api/v1/accounts", map[string]any{"account": "ivy", "domain": "ivy.example.test", "plan": "starter", "password": "Ivy-pass-12"}); code != 201 {
		t.Fatal("create ivy")
	}
	zones := e.calls("create-default-zone")
	if len(zones) != 1 || zones[0]["Domain"] != "ivy.example.test" || zones[0]["Owner"] != "seller1" {
		t.Fatalf("zone: %v", zones)
	}
	tpl := zones[0]["Template"].(map[string]any)
	if ns := toStrings(tpl["Nameservers"]); !slices.Equal(ns, []string{"ns1.seller.example", "ns2.seller.example"}) ||
		tpl["Ipv4"] != "203.0.113.10" || tpl["Ipv6"] != "2001:db8::10" || tpl["CaaIssuers"] != nil {
		t.Fatalf("template: %v", tpl)
	}

	// Addon domains get their own zone; subdomains live in their parent's.
	seller.do("POST", "/api/v1/domains", map[string]any{"action": "add", "account": "ivy", "domain": "ivy-shop.example.test", "kind": "addon"})
	seller.do("POST", "/api/v1/domains", map[string]any{"action": "add", "account": "ivy", "domain": "blog.ivy.example.test", "kind": "subdomain"})
	zones = e.calls("create-default-zone")
	if len(zones) != 2 || zones[1]["Domain"] != "ivy-shop.example.test" {
		t.Fatalf("domain zones: %v", zones)
	}

	// Accounts of resellers without their own use the server's.
	if code, _ := root.do("POST", "/api/v1/accounts", map[string]any{"account": "jack", "owner": "seller9", "domain": "jack.example.test", "plan": "starter", "password": "Jack-pass-1"}); code != 201 {
		t.Fatal("create jack")
	}
	zones = e.calls("create-default-zone")
	if ns := toStrings(zones[2]["Template"].(map[string]any)["Nameservers"]); ns[0] != "ns1.host.example" {
		t.Fatalf("server name servers not used: %v", ns)
	}

	// A zone that already exists is left alone.
	acct, _ := e.auth.GetManagedAccount(ctx, "ivy")
	acct.Domains = `["ivy-shop.example.test","taken.example.test"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	code, out = seller.do("POST", "/api/v1/dns/zone/default", map[string]any{"account": "ivy", "domain": "taken.example.test"})
	if code != 200 || out["created"] != false {
		t.Fatalf("existing zone: %d %v", code, out)
	}

	// CAA lists the authorities the panel uses, when it issues certificates.
	e.srv.cfg.ACMEChallengeDir = t.TempDir()
	if tpl, ok := e.srv.zoneTemplate(ctx, "seller1"); !ok || !slices.Equal(tpl.CaaIssuers, []string{"letsencrypt.org"}) {
		t.Fatalf("CAA: %+v", tpl)
	}

	// DNSSEC: the DS records for the registrar.
	code, out = seller.do("POST", "/api/v1/dns/dnssec", map[string]any{"account": "erin", "domain": "erin.example.test", "enabled": true})
	if code != 200 || len(out["ds"].([]any)) != 1 {
		t.Fatalf("dnssec on: %d %v", code, out)
	}
	if c := e.calls("configure-dnssec"); len(c) != 1 || c[0]["Enabled"] != true || c[0]["Account"] != "erin" {
		t.Fatalf("agent: %v", c)
	}
	code, out = seller.do("GET", "/api/v1/dns/dnssec?account=erin&domain=erin.example.test", nil)
	if code != 200 || out["enabled"] != true || out["ds"].([]any)[0] != "erin.example.test. IN DS 49900 13 2 4bf0ff32" {
		t.Fatalf("ds: %d %v", code, out)
	}
	if code, _ := seller.do("POST", "/api/v1/dns/dnssec", map[string]any{"account": "bob", "domain": "bob.example.test", "enabled": true}); code != 403 {
		t.Fatal("another reseller's zone")
	}
}
