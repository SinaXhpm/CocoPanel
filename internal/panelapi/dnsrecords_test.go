package panelapi

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

// zoneAgent keeps one zone the way the real agent and PowerDNS do.
type zoneAgent struct{ records []map[string]any }

func (z *zoneAgent) answer(req map[string]any) (agentclient.Response, error) {
	switch req["Action"] {
	case "dns-zone-records":
		if req["Domain"] != "alice.example.test" {
			return agentclient.Response{}, &agentclient.Rejected{Reason: "this server does not keep the DNS zone of this domain"}
		}
		b, _ := json.Marshal(map[string]any{"records": z.records})
		return agentclient.Response{OK: true, Details: b}, nil
	case "configure-dns-zone":
		z.records = nil
		for line := range strings.Lines(req["ZoneText"].(string)) {
			f := strings.SplitN(strings.TrimSpace(line), " ", 5)
			ttl, _ := strconv.Atoi(f[1])
			r := map[string]any{"name": f[0], "ttl": ttl, "type": f[3], "value": f[4], "priority": nil}
			if f[3] == "MX" {
				prio, host, _ := strings.Cut(f[4], " ")
				r["priority"], _ = strconv.Atoi(prio)
				r["value"] = host
			}
			z.records = append(z.records, r)
		}
	}
	return agentclient.Response{OK: true}, nil
}

func TestDNSRecordsForOwners(t *testing.T) {
	e := newCertEnv(t, Config{})
	z := &zoneAgent{records: []map[string]any{
		{"name": "alice.example.test.", "ttl": 3600, "type": "SOA", "value": "ns1.lab.example hostmaster.alice.example.test 2026121901 3600 600 1209600 3600"},
		{"name": "alice.example.test.", "ttl": 3600, "type": "NS", "value": "ns1.lab.example."},
		{"name": "alice.example.test.", "ttl": 3600, "type": "A", "value": "203.0.113.10"},
		{"name": "alice.example.test.", "ttl": 3600, "type": "MX", "priority": 0, "value": "mail.alice.example.test."},
		{"name": "default._domainkey.alice.example.test.", "ttl": 3600, "type": "TXT", "value": `"v=DKIM1; k=rsa; p=` + strings.Repeat("A", 236) + `" "BBBB"`},
		{"name": "www.alice.example.test.", "ttl": 3600, "type": "CNAME", "value": "alice.example.test."},
		{"name": "odd.alice.example.test.", "ttl": 3600, "type": "TXT", "value": `"say \"hi\"; a\\b" "c"`},
	}}
	e.hook = z.answer
	do := func(body map[string]any) (int, map[string]any) {
		body["account"] = "alice"
		return e.alice.do("POST", "/api/v1/dns/records", body)
	}
	find := func(out map[string]any, name, kind string) map[string]any {
		for _, r := range out["records"].([]any) {
			if m := r.(map[string]any); m["name"] == name && m["type"] == kind {
				return m
			}
		}
		return nil
	}

	code, out := e.alice.do("GET", "/api/v1/dns/records?account=alice", nil)
	if code != 200 || len(out["records"].([]any)) != 7 || len(out["types"].([]any)) < 8 {
		t.Fatalf("list: %d %v", code, out)
	}
	dkim := find(out, "default._domainkey", "TXT")
	if dkim == nil || !strings.HasSuffix(dkim["value"].(string), "ABBBB") || strings.Contains(dkim["value"].(string), `"`) {
		t.Fatalf("a long TXT record: %v", dkim)
	}
	if find(out, "odd", "TXT")["value"] != `say "hi"; a\bc` {
		t.Fatalf("a TXT record with signs: %v", find(out, "odd", "TXT"))
	}
	if find(out, "@", "SOA")["fixed"] != true || find(out, "@", "MX")["priority"] != 0.0 || find(out, "www", "CNAME")["value"] != "alice.example.test" {
		t.Fatalf("records: %v", out)
	}

	// Each type, as people type it.
	for _, r := range []struct{ name, kind, value, want string }{
		{"shop", "a", " 203.0.113.11 ", "203.0.113.11"},
		{"shop.alice.example.test.", "AAAA", "2001:DB8::11", "2001:db8::11"},
		{"blog", "CNAME", "Sites.Example.NET.", "sites.example.net"},
		{"*", "A", "203.0.113.12", "203.0.113.12"},
		{"", "TXT", `"google-site-verification=abc"`, "google-site-verification=abc"},
		{"_sip._tcp", "SRV", "10 5 5060 sip.example.net", "10 5 5060 sip.example.net."},
		{"@", "CAA", "0 issue letsencrypt.org", `0 issue "letsencrypt.org"`},
		{"_25._tcp.mail", "TLSA", "3 1 1 " + strings.Repeat("ab", 32), "3 1 1 " + strings.Repeat("ab", 32)},
		{"@", "MX", "backup.example.net", "backup.example.net"},
	} {
		code, out := do(map[string]any{"op": "add", "name": r.name, "type": r.kind, "value": r.value})
		if code != 200 || out["record"].(map[string]any)["value"] != r.want {
			t.Fatalf("%v: %d %v", r, code, out)
		}
	}
	sent := e.actions("configure-dns-zone")
	text := sent[len(sent)-1]["ZoneText"].(string)
	for _, line := range []string{"default._domainkey.alice.example.test. 3600 IN TXT \"v=DKIM1; k=rsa; p=", "alice.example.test. 3600 IN MX 10 backup.example.net.", "*.alice.example.test. 3600 IN A 203.0.113.12", "alice.example.test. 3600 IN SOA ns1.lab.example",
		`odd.alice.example.test. 3600 IN TXT "say \"hi\"; a\\b" "c"`} {
		if !strings.Contains(text, line) {
			t.Fatalf("the zone lacks %q:\n%s", line, text)
		}
	}
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(line, "odd.") && slices.ContainsFunc(strings.Split(line, `"`), func(s string) bool { return len(s) > 255 }) {
			t.Fatalf("a piece of this is longer than DNS allows: %s", line)
		}
	}

	// What does not work is said before anything is sent.
	before := len(e.actions("configure-dns-zone"))
	for _, bad := range []map[string]any{
		{"op": "add", "name": "x", "type": "A", "value": "hello"}, {"op": "add", "name": "x", "type": "A", "value": "2001:db8::1"},
		{"op": "add", "name": "x", "type": "CNAME", "value": "203.0.113.1"}, {"op": "add", "name": "@", "type": "CNAME", "value": "a.example"},
		{"op": "add", "name": "shop", "type": "CNAME", "value": "a.example"}, {"op": "add", "name": "www", "type": "A", "value": "203.0.113.1"},
		{"op": "add", "name": "shop", "type": "A", "value": "203.0.113.11"}, {"op": "add", "name": "a b", "type": "A", "value": "203.0.113.1"},
		{"op": "add", "name": "x", "type": "TXT", "value": "a\n$INCLUDE /etc/passwd"}, {"op": "add", "name": "x", "type": "TXT", "value": `a"b"c\`},
		{"op": "add", "name": "x", "type": "SOA", "value": "x"}, {"op": "add", "name": "x", "type": "A", "value": "203.0.113.1", "ttl": 5},
		{"op": "add", "name": "x\n$INCLUDE", "type": "A", "value": "203.0.113.1"}, {"op": "add", "name": "x", "type": "SRV", "value": "1 2 sip.example"},
		{"op": "delete", "id": "nothing"}, {"op": "delete", "id": find(out, "@", "SOA")["id"]}, {"op": "delete", "id": find(out, "@", "NS")["id"]}, {"op": "burn"},
	} {
		if code, out := do(bad); code < 400 || out["error"] == "" {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if n := len(e.actions("configure-dns-zone")); n != before {
		t.Fatalf("%d of them were sent", n-before)
	}

	// Changing one thing keeps the rest of the record and the zone.
	_, out = e.alice.do("GET", "/api/v1/dns/records?account=alice&domain=alice.example.test", nil)
	count := len(out["records"].([]any))
	code, out = do(map[string]any{"op": "change", "id": find(out, "@", "A")["id"], "value": "203.0.113.99", "ttl": 300})
	if a := find(out, "@", "A"); code != 200 || a["value"] != "203.0.113.99" || a["ttl"] != 300.0 || len(out["records"].([]any)) != count {
		t.Fatalf("change: %d %v", code, out)
	}
	if code, out = do(map[string]any{"op": "delete", "id": find(out, "blog", "CNAME")["id"]}); code != 200 || find(out, "blog", "CNAME") != nil || len(out["records"].([]any)) != count-1 {
		t.Fatalf("delete: %d %v", code, out)
	}

	if code, _ := e.alice.do("GET", "/api/v1/dns/records?account=alice&domain=bob.example.test", nil); code != 400 {
		t.Fatal("another account's domain")
	}
	if code, _ := e.alice.do("GET", "/api/v1/dns/records?account=bob", nil); code != 403 {
		t.Fatal("another account")
	}
}
