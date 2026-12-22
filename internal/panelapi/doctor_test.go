package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

const goTraceMailJSON = `{"Action":"trace-mail","Account":"alice","Owner":"seller1","Address":"info@alice.example","Peer":"@gmail.com","Hours":24,"Generation":16}`

func TestTraceMailWireFormat(t *testing.T) {
	got, _ := json.Marshal(agentclient.TraceMailRequest{Action: "trace-mail", Account: "alice", Owner: "seller1",
		Address: "info@alice.example", Peer: "@gmail.com", Hours: 24, Generation: 16})
	if string(got) != goTraceMailJSON {
		t.Fatalf("wire format changed:\n got %s\nwant %s", got, goTraceMailJSON)
	}
}

type fakeDNS struct {
	mx   map[string][]*net.MX
	txt  map[string][]string
	host map[string][]string
	ns   map[string][]*net.NS
	ptr  map[string][]string
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	if v, ok := f.mx[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}
func (f fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := f.txt[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}
func (f fakeDNS) LookupAddr(_ context.Context, a string) ([]string, error) {
	if v, ok := f.ptr[a]; ok {
		return v, nil
	}
	return nil, notFound(a)
}
func (f fakeDNS) LookupHost(_ context.Context, n string) ([]string, error) {
	if v, ok := f.host[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}
func (f fakeDNS) LookupNS(_ context.Context, n string) ([]*net.NS, error) {
	if v, ok := f.ns[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}

// A trace as the agent reports it (coco_agent_core::mailtrace).
const fakeTrace = `{"address":"info@alice.example.test","lines_read":40,"truncated":false,
 "logins":[{"service":"login","ip":"192.0.2.77","count":4,"last":900,"reason":"wrong password"}],
 "messages":[
  {"ts":300,"queue_id":"6C3D4E5F6A","direction":"in","from":"spammer@bad.example","to":["info@alice.example.test"],"client":"unknown[198.51.100.5]","via":"internet","status":"rejected","reply":"5.7.1 Sender blocked by the recipient","results":[],"spam":null,
   "explanation":{"level":"fail","headline":"Refused: @bad.example is on the account's block list","detail":"","fix":"Remove it from the block list if this mail is wanted.","action":"unblock-sender","action_value":"@bad.example"}},
  {"ts":200,"queue_id":"7D4E5F6A7B","direction":"out","from":"info@alice.example.test","to":["bob@gmail.com"],"client":"","via":"mail-app","status":"sent","reply":"","results":[],"spam":null,
   "explanation":{"level":"ok","headline":"Delivered to bob@gmail.com's mail server","detail":"","fix":"","action":"fix-dns","action_value":""}}]}`

func TestMailDoctor(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example.test", "starter", "sftp", 3
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	_ = auth.UpsertMailbox(ctx, panelauth.MailboxRecord{Email: "info@alice.example.test", Account: "alice", Owner: "seller1", Domain: "alice.example.test"})
	pol := panelauth.DefaultMailPolicy("alice", "seller1")
	pol.Blocklist = []string{"@bad.example"}
	_ = auth.UpsertMailPolicy(ctx, pol)

	var agentReqs []string
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/coco-agent.sock", GuardSocket: "/run/guard.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			agentReqs = append(agentReqs, string(b))
			return agentclient.Response{OK: true, Details: json.RawMessage(fakeTrace)}, nil
		},
		GuardCall: func(_ context.Context, _ string, req any) (json.RawMessage, error) {
			if strings.Contains(mustJSON(req), `"192.0.2.77"`) {
				return json.RawMessage(`{"decision":{"scope":"service","reason":"bruteforce"}}`), nil
			}
			return json.RawMessage(`{"decision":null}`), nil
		},
		DoctorDNS: fakeDNS{
			mx:   map[string][]*net.MX{"alice.example.test": {{Host: "mx.elsewhere.example.", Pref: 10}}},
			host: map[string][]string{"mx.elsewhere.example": {"198.51.100.20"}},
			txt: map[string][]string{
				"alice.example.test":        {"v=spf1 ip4:203.0.113.10 ~all"},
				"_dmarc.alice.example.test": {"v=DMARC1; p=none"},
			},
		},
		BlocklistDNS: fakeDNS{host: map[string][]string{"10.113.0.203.zen.spamhaus.org.": {"127.0.0.2"}}},
		LocalIPs:     func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} },
	})
	alice := login(t, srv.Handler(), "alice", "Password-1234!", "")
	byID := func(out map[string]any) map[string]map[string]any {
		m := map[string]map[string]any{}
		for _, c := range out["checks"].([]any) {
			c := c.(map[string]any)
			m[c["id"].(string)] = c
		}
		return m
	}

	// Can't receive from a blocked sender, and MX points elsewhere.
	code, out := alice.do("POST", "/api/v1/email/doctor", map[string]any{"address": "Info@Alice.example.test", "problem": "receive", "other": "spammer@bad.example"})
	if code != 200 {
		t.Fatalf("doctor: %d %v", code, out)
	}
	c := byID(out)
	if c["blocked"]["level"] != "fail" || c["blocked"]["action"] != "unblock-sender" || c["mx"]["level"] != "fail" || c["mailbox"]["level"] != "ok" {
		t.Fatalf("receive checks: %v", out["checks"])
	}
	if c["login"]["action"] != "lift-ban" || c["login"]["action_value"] != "192.0.2.77" {
		t.Fatalf("a blocked mail app must offer to lift the block: %v", c["login"])
	}
	v := out["verdict"].(map[string]any)
	if v["level"] != "fail" || v["headline"] != "Found it: You blocked @bad.example" {
		t.Fatalf("verdict: %v", v)
	}
	if len(out["messages"].([]any)) != 2 || out["traced"] != true {
		t.Fatalf("messages: %v", out["messages"])
	}
	last := agentReqs[len(agentReqs)-1]
	if !strings.Contains(last, `"Address":"info@alice.example.test"`) || !strings.Contains(last, `"Peer":"spammer@bad.example"`) || !strings.Contains(last, `"Hours":24`) {
		t.Fatalf("agent request: %s", last)
	}

	// After unblocking, the old refusal is shown as resolved.
	if code, _ := alice.do("POST", "/api/v1/email/senders", map[string]any{"account": "alice", "list": "block", "remove": []string{"@bad.example"}}); code != 200 {
		t.Fatal("unblock failed")
	}
	_, out = alice.do("POST", "/api/v1/email/doctor", map[string]any{"address": "info@alice.example.test", "problem": "receive", "other": "spammer@bad.example"})
	first := out["messages"].([]any)[0].(map[string]any)["explanation"].(map[string]any)
	if first["level"] != "info" || !strings.Contains(first["headline"].(string), "now removed") || first["action"] != "" {
		t.Fatalf("resolved refusal: %v", first)
	}
	if v := out["verdict"].(map[string]any); strings.Contains(v["headline"].(string), "block list") {
		t.Fatalf("a fixed cause must not be the verdict: %v", v)
	}

	// Can't send: DKIM missing and this server's IP is listed.
	code, out = alice.do("POST", "/api/v1/email/doctor", map[string]any{"address": "info@alice.example.test", "problem": "send", "hours": 500})
	c = byID(out)
	if code != 200 || c["auth"]["level"] != "warn" || !strings.Contains(c["auth"]["title"].(string), "DKIM") || strings.Contains(c["auth"]["title"].(string), "SPF") {
		t.Fatalf("send auth check: %d %v", code, out["checks"])
	}
	// A listed server IP outranks the delivered message, but the login
	// block (another check) does not outrank what happened to real mail.
	if v := out["verdict"].(map[string]any); !strings.Contains(v["headline"].(string), "Spamhaus") {
		t.Fatalf("send verdict: %v", v)
	}
	if c["blocklist"]["level"] != "fail" || out["hours"].(float64) != 72 {
		t.Fatalf("blocklist check: %v hours=%v", c["blocklist"], out["hours"])
	}

	// A mailbox that does not exist, on the user's own domain.
	_, out = alice.do("POST", "/api/v1/email/doctor", map[string]any{"address": "sales@alice.example.test", "problem": "receive"})
	if byID(out)["mailbox"]["level"] != "fail" {
		t.Fatalf("missing mailbox: %v", out["checks"])
	}
	// Other people's domains and bad input are refused.
	for _, body := range []map[string]any{
		{"address": "info@bob.example.test", "problem": "receive"},
		{"address": "info@nowhere.example", "problem": "send"},
		{"address": "not-an-address", "problem": "send"},
		{"address": "info@alice.example.test", "problem": "both"},
		{"address": "info@alice.example.test", "problem": "receive", "other": "*.wild"},
	} {
		if code, _ := alice.do("POST", "/api/v1/email/doctor", body); code == 200 {
			t.Fatalf("accepted %v", body)
		}
	}
}

// The Mail Doctor asks Spamhaus as the hourly blocklist checks do: through
// DQS when the spam filter has a key, which it never shows. Why a check
// failed is told to admins only.
func TestMailDoctorSpamhausDQS(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	rootSecret, _ := auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	now, _ := panelauth.ComputeTOTP(rootSecret, time.Now())
	_ = auth.EnableTOTP(ctx, "root", now)
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	_ = auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example.test", Plan: "starter", Shell: "sftp", Gen: 3})
	_ = auth.UpsertMailbox(ctx, panelauth.MailboxRecord{Email: "info@alice.example.test", Account: "alice", Owner: "seller1", Domain: "alice.example.test"})
	const key = "abcdefghijklmnop1234567890"
	if err := auth.SaveSpamFilter(ctx, panelauth.SpamFilterSettings{DQSKey: key, DQSKeyGen: 1}); err != nil {
		t.Fatal(err)
	}
	zone := key + "." + dqsZone
	test, dq, pub := "2.0.0.127."+zone, "10.113.0.203."+zone, "10.113.0.203.zen.spamhaus.org."
	dns := &listsDNS{}
	dns.set(test, []string{"127.0.0.2", "127.0.0.4", "127.0.0.10"}, nil)
	dns.set(dq, []string{"127.0.0.4"}, nil)
	dns.set(pub, []string{"127.0.0.2"}, nil)
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/coco-agent.sock",
		ApplyAgent: func(context.Context, string, any) (agentclient.Response, error) {
			return agentclient.Response{}, errors.New("no agent in this test")
		},
		DoctorDNS: fakeDNS{}, BlocklistDNS: dns,
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} },
	})
	h := srv.Handler()
	alice := login(t, h, "alice", "Password-1234!", "")
	next, _ := panelauth.ComputeTOTP(rootSecret, time.Now().Add(30*time.Second))
	root := login(t, h, "root", "Password-1234!", next)
	check := func(who *testClient) map[string]any {
		t.Helper()
		code, out := who.do("POST", "/api/v1/email/doctor", map[string]any{"address": "info@alice.example.test", "problem": "send"})
		if raw := mustJSON(out); code != 200 || strings.Contains(raw, key) {
			t.Fatalf("doctor: %d %s", code, raw)
		}
		for _, c := range out["checks"].([]any) {
			if c := c.(map[string]any); c["id"] == "blocklist" {
				return c
			}
		}
		t.Fatalf("no blocklist check: %v", out["checks"])
		return nil
	}

	// Listed on DQS. The public list, which answers otherwise, is not asked.
	if c := check(alice); c["level"] != "fail" || !strings.Contains(c["detail"].(string), "XBL (127.0.0.4)") {
		t.Fatalf("DQS listing: %v", c)
	}
	if asked := dns.names(); !slices.Equal(asked, []string{test, dq}) {
		t.Fatalf("asked %v", asked)
	}

	// Spamhaus disabled the key: not checked, and no address is asked.
	dns.set(test, []string{"127.255.255.250"}, nil)
	before := len(dns.names())
	if c := check(alice); c["level"] != "info" || c["detail"] != nil {
		t.Fatalf("an owner is told why: %v", c)
	}
	if c := check(root); c["level"] != "info" || !strings.Contains(c["detail"].(string), "the DQS key is disabled") {
		t.Fatalf("admin: %v", c)
	}
	if asked := dns.names()[before:]; !slices.Equal(asked, []string{test, test}) {
		t.Fatalf("asked %v", asked)
	}

	// Without a key, the public list.
	_ = auth.SaveSpamFilter(ctx, panelauth.SpamFilterSettings{DQSKeyGen: 2})
	if c := check(alice); c["level"] != "fail" || !strings.Contains(c["detail"].(string), "SBL (127.0.0.2)") {
		t.Fatalf("public listing: %v", c)
	}
}

func TestListCovers(t *testing.T) {
	list := []string{"@bad.example", "one@x.example"}
	for sender, want := range map[string]string{
		"a@bad.example": "@bad.example", "a@mail.bad.example": "@bad.example", "@bad.example": "@bad.example",
		"@sub.bad.example": "@bad.example", "one@x.example": "one@x.example", "two@x.example": "", "a@notbad.example": "",
	} {
		if got, _ := listCovers(list, sender); got != want {
			t.Errorf("listCovers(%q) = %q, want %q", sender, got, want)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestPublicIPSetting(t *testing.T) {
	ips, err := ParseIPList(" 203.0.113.5, 2001:db8::5 ,,")
	if err != nil || len(ips) != 2 || ips[0].String() != "203.0.113.5" || ips[1].String() != "2001:db8::5" {
		t.Fatalf("ParseIPList: %v %v", ips, err)
	}
	if _, err := ParseIPList("203.0.113.5,mail.example"); err == nil {
		t.Fatal("a name is not an IP address")
	}
	got := LocalIPsWith(ips)()
	if !slices.Contains(got, netip.MustParseAddr("203.0.113.5")) {
		t.Fatalf("configured address missing: %v", got)
	}
}
