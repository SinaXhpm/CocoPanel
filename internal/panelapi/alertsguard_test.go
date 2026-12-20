package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func guardReplies(body string, err error) func(context.Context, string, any) (json.RawMessage, error) {
	return func(context.Context, string, any) (json.RawMessage, error) {
		if err != nil {
			return nil, err
		}
		return json.RawMessage(body), nil
	}
}

func TestGuardAlerts(t *testing.T) {
	now := time.Unix(1000, 0)
	collect := func(srv *Server) ([]alertCondition, bool) {
		var got []alertCondition
		unknown := srv.guardAlerts(context.Background(), now, func(key, sev, title, detail string) {
			got = append(got, alertCondition{Key: key, Severity: sev, Title: title, Detail: detail})
		})
		return got, unknown
	}

	// No guard on this server: nothing to say, and nothing left unchecked.
	srv, err := NewServer(Config{Auth: &panelauth.Store{}})
	if err != nil {
		t.Fatal(err)
	}
	if got, unknown := collect(srv); len(got) != 0 || unknown {
		t.Fatalf("no guard configured: %v %v", got, unknown)
	}

	// A guard that does not answer is itself the problem, and its earlier
	// alerts must not look solved while it is down.
	srv, err = NewServer(Config{Auth: &panelauth.Store{}, GuardSocket: "/run/g.sock",
		GuardCall: guardReplies("", errors.New("connection refused"))})
	if err != nil {
		t.Fatal(err)
	}
	got, unknown := collect(srv)
	if len(got) != 1 || got[0].Key != "guard" || got[0].Severity != "high" || !unknown {
		t.Fatalf("guard down: %v %v", got, unknown)
	}

	// What the guard is seeing now. A login under attack is high, a website
	// being hammered is a warning, and an unknown family still reports.
	srv, err = NewServer(Config{Auth: &panelauth.Store{}, GuardSocket: "/run/g.sock",
		GuardCall: guardReplies(`{"ok":true,"attacked":[`+
			`{"family":"mail","target":"info@alice.example.test","until":1600},`+
			`{"family":"cms-login","target":"bob.example.test","until":1060},`+
			`{"family":"quic","target":"alice.example.test","until":0},`+
			`{"family":"ssh","target":"","until":9000}]}`, nil)})
	if err != nil {
		t.Fatal(err)
	}
	got, unknown = collect(srv)
	if unknown {
		t.Fatal("the guard answered, so nothing is unchecked")
	}
	if len(got) != 3 {
		t.Fatalf("a nameless target is nobody's problem: %v", got)
	}
	want := []alertCondition{
		{Key: "guard:attacked:mail:info@alice.example.test", Severity: "high"},
		{Key: "guard:attacked:cms-login:bob.example.test", Severity: "warning"},
		{Key: "guard:attacked:quic:alice.example.test", Severity: "high"},
	}
	for i, w := range want {
		if got[i].Key != w.Key || got[i].Severity != w.Severity {
			t.Fatalf("alert %d: %+v, want %+v", i, got[i], w)
		}
	}
	if !strings.Contains(got[0].Title, "the mailbox login of info@alice.example.test") {
		t.Fatalf("title: %q", got[0].Title)
	}
	if !strings.Contains(got[0].Detail, "another 10 minutes") {
		t.Fatalf("detail: %q", got[0].Detail)
	}
	// A target whose strict period has already run out says nothing about
	// how long it lasts.
	if strings.Contains(got[2].Detail, "another") {
		t.Fatalf("expired target: %q", got[2].Detail)
	}
	if !strings.Contains(got[2].Title, "the login of alice.example.test") {
		t.Fatalf("unknown family: %q", got[2].Title)
	}
}

// A guard label reaches an alert key, the panel's own listing and a mail
// subject, so it stays printable and bounded even if the guard's own limit
// were ever lifted.
func TestSafeLabel(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"info@alice.example", "info@alice.example"},
		{"a\r\nSubject: free money", "a??Subject: free money"},
		{"a\x1b[31mb", "a?[31mb"},
		{strings.Repeat("x", 100), strings.Repeat("x", 64)},
		{"", ""},
	} {
		if got := safeLabel(c.in); got != c.want {
			t.Errorf("safeLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// An attack on an account's login is told to the account and to the reseller
// who owns it, each on its own, and the admin is left to the server's own
// channels.
func TestGuardAlertReachesOwnerAndReseller(t *testing.T) {
	e := newCertEnv(t, Config{GuardSocket: "/run/g.sock"})
	ctx := context.Background()
	if _, err := e.auth.CreateUser(ctx, "seller1", panelauth.RoleReseller, "root", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	_ = e.auth.SetUserEmail(ctx, "alice", "owner@alice.example.test")
	_ = e.auth.SetUserEmail(ctx, "seller1", "reseller@example.test")
	_ = e.auth.SetUserEmail(ctx, "root", "admin@example.test")

	e.srv.notifyOwners(ctx, alertReport{
		Opened: []panelauth.Alert{
			// alice holds the domain, so this mailbox is hers.
			{Key: "guard:attacked:mail:info@alice.example.test", Title: "Many addresses are trying the mailbox login of info@alice.example.test"},
			// Nobody's: the panel login of the server itself.
			{Key: "guard:attacked:panel:root", Title: "Many addresses are trying the panel login of root"},
			// bob's own site, and bob has no address on file.
			{Key: "guard:attacked:cms-login:bob.example.test", Title: "Many addresses are trying the website login of bob.example.test"},
		},
	})
	mails := e.actions("send-alert-mail")
	if len(mails) != 2 {
		t.Fatalf("one mail each for the account and its reseller, and none for root: %v", mails)
	}
	var to []string
	for _, m := range mails {
		list := m["To"].([]any)
		if len(list) != 1 {
			t.Fatalf("addresses must not be shown to each other: %v", m)
		}
		to = append(to, list[0].(string))
		if !strings.HasPrefix(m["Subject"].(string), "Your hosting account alice: ") {
			t.Fatalf("subject: %v", m)
		}
	}
	if strings.Join(to, ",") != "owner@alice.example.test,reseller@example.test" {
		t.Fatalf("recipients: %v", to)
	}
}
