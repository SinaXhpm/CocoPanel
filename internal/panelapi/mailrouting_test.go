package panelapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// flakyDNS fails every lookup, as an unreachable resolver does.
type flakyDNS struct{ fakeDNS }

func (flakyDNS) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}
}

func TestMailRouting(t *testing.T) {
	here := netip.MustParseAddr("203.0.113.10")
	dns := fakeDNS{
		mx: map[string][]*net.MX{
			"alice.example.test": {{Host: "mail.alice.example.test.", Pref: 10}},
			"shop.example.test":  {{Host: "backup.example.test.", Pref: 20}, {Host: "aspmx.mail.example.", Pref: 1}},
			"none.example.test":  {{Host: ".", Pref: 0}},
		},
		host: map[string][]string{
			"mail.alice.example.test": {"203.0.113.10"},
			"backup.example.test":     {"203.0.113.10"},
			"aspmx.mail.example":      {"198.51.100.20"},
		},
	}
	e := newCertEnv(t, Config{DoctorDNS: dns, LocalIPs: func() []netip.Addr { return []netip.Addr{here} }})
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["shop.example.test","none.example.test","new.example.test"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)

	for domain, want := range map[string]string{
		"alice.example.test": "local",  // its MX is this server
		"shop.example.test":  "remote", // the best MX is elsewhere; a backup MX here does not count
		"none.example.test":  "remote", // null MX: accepts no mail
		"new.example.test":   "local",  // no MX: mail goes to its own address
	} {
		if got, note, ok := e.srv.detectRoute(ctx, domain); !ok || got != want || note == "" {
			t.Fatalf("%s: %s %q %v", domain, got, note, ok)
		}
	}

	// The routine check moves "auto" domains that point elsewhere to remote.
	e.srv.refreshMailRoutes(ctx, time.Now())
	routes := e.actions("configure-mail-routing")
	if len(routes) != 2 {
		t.Fatalf("routing changes: %v", routes)
	}
	for _, r := range routes {
		if r["Remote"] != true || (r["Domain"] != "shop.example.test" && r["Domain"] != "none.example.test") {
			t.Fatalf("change: %v", r)
		}
	}
	e.srv.refreshMailRoutes(ctx, time.Now())
	if n := len(e.actions("configure-mail-routing")); n != 2 {
		t.Fatalf("an unchanged route was sent again: %d", n)
	}

	// The owner can force a mode; others cannot touch the domain.
	code, out := e.alice.do("POST", "/api/v1/email/routing", map[string]any{"account": "alice", "domain": "Shop.Example.Test", "mode": "local"})
	if code != 200 || out["route"].(map[string]any)["effective"] != "local" {
		t.Fatalf("set local: %d %v", code, out)
	}
	if last := e.actions("configure-mail-routing"); last[len(last)-1]["Remote"] != false {
		t.Fatalf("not applied: %v", last)
	}
	if code, _ := e.alice.do("POST", "/api/v1/email/routing", map[string]any{"account": "bob", "domain": "bob.example.test", "mode": "remote"}); code != 403 {
		t.Fatal("another account's domain")
	}
	if code, _ := e.alice.do("POST", "/api/v1/email/routing", map[string]any{"account": "alice", "domain": "bob.example.test", "mode": "remote"}); code != 400 {
		t.Fatal("a domain outside the account")
	}
	if code, _ := e.alice.do("POST", "/api/v1/email/routing", map[string]any{"account": "alice", "domain": "shop.example.test", "mode": "backup"}); code != 400 {
		t.Fatal("an unknown mode")
	}
	// A forced mode stays through the routine check.
	before := len(e.actions("configure-mail-routing"))
	e.srv.refreshMailRoutes(ctx, time.Now())
	if len(e.actions("configure-mail-routing")) != before {
		t.Fatal("the routine check overrode a forced mode")
	}
	_, out = e.alice.do("GET", "/api/v1/email/routing?account=alice", nil)
	if rs := out["routes"].([]any); len(rs) != 4 || rs[1].(map[string]any)["mode"] != "local" {
		t.Fatalf("list: %v", out)
	}

	// When DNS cannot answer, nothing moves.
	e.srv.cfg.DoctorDNS = flakyDNS{}
	r, _, _ := e.auth.GetMailRoute(ctx, "none.example.test")
	if r2, err := e.srv.applyRoute(ctx, r, time.Now()); err != nil || r2.Effective != "remote" {
		t.Fatalf("DNS failure moved a route: %+v %v", r2, err)
	}

	// The agent's refusal is reported and nothing is recorded.
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "configure-mail-routing" {
			return agentclient.Response{}, errors.New("domain does not belong to account")
		}
		return agentclient.Response{OK: true}, nil
	}
	code, out = e.alice.do("POST", "/api/v1/email/routing", map[string]any{"account": "alice", "domain": "new.example.test", "mode": "remote"})
	if code != 502 || !strings.Contains(out["error"].(string), "refused") {
		t.Fatalf("refusal: %d %v", code, out)
	}
	if _, found, _ := e.auth.GetMailRoute(ctx, "new.example.test"); found {
		if r, _, _ := e.auth.GetMailRoute(ctx, "new.example.test"); r.Effective == "remote" {
			t.Fatal("a refused change was recorded")
		}
	}

	// Routes of removed domains are forgotten.
	e.hook = nil
	acct, _ = e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `[]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	e.srv.cfg.DoctorDNS = dns
	e.srv.refreshMailRoutes(ctx, time.Now())
	if _, found, _ := e.auth.GetMailRoute(ctx, "shop.example.test"); found {
		t.Fatal("a removed domain kept its route")
	}
	_ = panelauth.DefaultMailRoute
}
