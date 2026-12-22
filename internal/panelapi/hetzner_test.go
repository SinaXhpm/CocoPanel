package panelapi

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/acmeissue/acmetest"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Tokens the fake Hetzner knows.
const (
	hzTestToken = "fake-hetzner-token-alice-0123456789abcdefghij"
	// may read zones and records but not change them
	hzReadToken  = "fake-hetzner-token-reads-0123456789abcdefghij"
	hzWrongToken = "fake-hetzner-token-wrong-0123456789abcdefghij"
)

// hzNS are the name servers Hetzner assigns, as public DNS gives them.
var hzNS = []*net.NS{{Host: "hydrogen.ns.hetzner.com."}, {Host: "oxygen.ns.hetzner.com."}, {Host: "helium.ns.hetzner.de."}}

var hzValueRe = regexp.MustCompile(`^"[A-Za-z0-9_-]{16,128}"$`)

// fakeHetzner answers the parts of Hetzner's Cloud API the panel uses, as
// hcloud-go and lego's hetznerv1 provider use them: zones by name, TXT
// record sets by name, changes as actions to look at later.
type fakeHetzner struct {
	t     *testing.T
	srv   *httptest.Server
	mu    sync.Mutex
	zones map[string]string // name → mode
	// txt holds the values at each full name, as kept (quoted).
	txt     map[string][]string
	actions map[int64]*hzFakeAction
	next    int64
	calls   int
	posts   int
	down    bool
	// slow keeps an action running for this many looks.
	slow int
	// fail ends actions in an error, without the change.
	fail    bool
	publish func(name string, values []string)
}

type hzFakeAction struct {
	id      int64
	running int
	failed  bool
}

func (a *hzFakeAction) view() map[string]any {
	out := map[string]any{"id": a.id, "command": "add_rrset_records", "status": "success", "progress": 100, "error": nil}
	switch {
	case a.running > 0:
		out["status"], out["progress"] = "running", 0
	case a.failed:
		out["status"], out["error"] = "error", map[string]string{"code": "action_failed", "message": "the record set could not be changed"}
	}
	return out
}

func newFakeHetzner(t *testing.T, zones map[string]string) *fakeHetzner {
	f := &fakeHetzner{t: t, zones: zones, txt: map[string][]string{}, actions: map[int64]*hzFakeAction{}, next: 590000}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHetzner) url() string { return f.srv.URL + "/v1" }

func hzErr(w http.ResponseWriter, code int, id, msg string) {
	doReply(w, code, map[string]any{"error": map[string]any{"code": id, "message": msg, "details": map[string]any{}}})
}

func (f *fakeHetzner) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	for _, tok := range []string{hzTestToken, hzReadToken, hzWrongToken} {
		if strings.Contains(r.URL.String(), tok) || strings.Contains(string(body), tok) {
			f.t.Errorf("a token left the Authorization header: %s %s", r.URL, body)
		}
	}
	if f.down {
		hzErr(w, http.StatusServiceUnavailable, "unavailable", "service unavailable")
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token != hzTestToken && token != hzReadToken {
		// Echoes what it got; the panel must not pass it on.
		hzErr(w, http.StatusUnauthorized, "unauthorized", "unable to authenticate: "+token)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1")
	if id, ok := strings.CutPrefix(path, "/actions/"); ok && r.Method == http.MethodGet {
		n, _ := strconv.ParseInt(id, 10, 64)
		a := f.actions[n]
		if a == nil {
			hzErr(w, http.StatusNotFound, "not_found", "action not found")
			return
		}
		if a.running > 0 {
			a.running--
		}
		doReply(w, http.StatusOK, map[string]any{"action": a.view()})
		return
	}
	rest, ok := strings.CutPrefix(path, "/zones/")
	parts := strings.Split(rest, "/")
	mode, known := f.zones[parts[0]]
	if !ok || !known {
		hzErr(w, http.StatusNotFound, "not_found", "zone not found")
		return
	}
	zone := parts[0]
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		doReply(w, http.StatusOK, map[string]any{"zone": map[string]any{"id": 4711, "name": zone, "mode": mode, "status": "ok", "ttl": 3600,
			"authoritative_nameservers": map[string]any{
				"assigned":          []string{"hydrogen.ns.hetzner.com.", "oxygen.ns.hetzner.com.", "helium.ns.hetzner.de."},
				"delegated":         []string{"hydrogen.ns.hetzner.com.", "oxygen.ns.hetzner.com.", "helium.ns.hetzner.de."},
				"delegation_status": "valid",
			}}})
	case len(parts) >= 4 && parts[1] == "rrsets" && parts[3] == "TXT":
		rel := parts[2]
		full := rel + "." + zone
		switch {
		case r.Method == http.MethodGet && len(parts) == 4:
			values := f.txt[full]
			if len(values) == 0 {
				hzErr(w, http.StatusNotFound, "not_found", "rrset not found")
				return
			}
			recs := []map[string]string{}
			for _, v := range values {
				recs = append(recs, map[string]string{"value": v, "comment": ""})
			}
			doReply(w, http.StatusOK, map[string]any{"rrset": map[string]any{"id": rel + "/TXT", "name": rel, "type": "TXT", "ttl": 60, "records": recs, "zone": 4711}})
		case r.Method == http.MethodPost && len(parts) == 6 && parts[4] == "actions":
			f.posts++
			if token == hzReadToken {
				hzErr(w, http.StatusForbidden, "forbidden", "insufficient permissions for this token")
				return
			}
			var in struct {
				Records []struct {
					Value string `json:"value"`
				} `json:"records"`
				TTL *int `json:"ttl"`
			}
			if json.Unmarshal(body, &in) != nil || len(in.Records) == 0 ||
				slices.ContainsFunc(in.Records, func(x struct {
					Value string `json:"value"`
				}) bool {
					return !hzValueRe.MatchString(x.Value)
				}) {
				hzErr(w, http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'records'")
				return
			}
			switch parts[5] {
			case "add_records":
				if in.TTL == nil || *in.TTL != 60 {
					hzErr(w, http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'ttl'")
					return
				}
				if !f.fail {
					for _, x := range in.Records {
						f.txt[full] = append(f.txt[full], x.Value)
					}
				}
			case "remove_records":
				for _, x := range in.Records {
					if !slices.Contains(f.txt[full], x.Value) {
						hzErr(w, http.StatusUnprocessableEntity, "invalid_input", "record not found")
						return
					}
				}
				if !f.fail {
					f.txt[full] = slices.DeleteFunc(f.txt[full], func(v string) bool {
						return slices.ContainsFunc(in.Records, func(x struct {
							Value string `json:"value"`
						}) bool {
							return x.Value == v
						})
					})
				}
			default:
				hzErr(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			if f.publish != nil {
				f.publish(full, slices.Clone(f.txt[full]))
			}
			f.next++
			a := &hzFakeAction{id: f.next, running: f.slow, failed: f.fail}
			f.actions[a.id] = a
			doReply(w, http.StatusCreated, map[string]any{"action": a.view()})
		default:
			hzErr(w, http.StatusNotFound, "not_found", "not found")
		}
	default:
		hzErr(w, http.StatusNotFound, "not_found", "not found")
	}
}

// values lists what the records at the full name hold, as kept.
func (f *fakeHetzner) values(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.txt[name])
}

func (f *fakeHetzner) put(name string, values ...string) {
	f.mu.Lock()
	f.txt[name] = append(f.txt[name], values...)
	f.mu.Unlock()
}

func (f *fakeHetzner) set(fn func(f *fakeHetzner)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func (f *fakeHetzner) count() (calls, posts int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.posts
}

func TestHetznerClient(t *testing.T) {
	ctx := context.Background()
	if p := dnsProviderByID("hetzner"); p == nil || p.publishWait() != dnsPublishWait {
		t.Fatal("dnsProviderByID")
	}
	for _, bad := range []string{"", "short", "with space 0123456789abcdefghij"} {
		if checkHetznerToken(bad) == "" {
			t.Fatalf("%q accepted", bad)
		}
	}
	if checkHetznerToken(strings.Repeat("aZ09", 16)) != "" {
		t.Fatal("a token of Hetzner's shape was refused")
	}
	hz := newFakeHetzner(t, map[string]string{"alice.example.test": "primary", "copy.example.test": "secondary", "away.example.test": "primary"})
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}, HetznerAPI: hz.url(), DoctorDNS: fakeDNS{ns: map[string][]*net.NS{
		"alice.example.test": {{Host: "HYDROGEN.ns.hetzner.com"}, {Host: "oxygen.ns.hetzner.com."}, {Host: "helium.ns.hetzner.de."}},
		"copy.example.test":  hzNS,
		"away.example.test":  {{Host: "hydrogen.ns.hetzner.com."}, {Host: "ns1.elsewhere.example."}},
	}}})
	c := srv.hetznerClient(hzTestToken)
	c.pause = 5 * time.Millisecond
	// Only primary zones whose name servers are the ones Hetzner assigned.
	for name, want := range map[string]bool{"alice.example.test": true, "copy.example.test": false, "away.example.test": false, "none.example.test": false} {
		z, err := c.zone(ctx, name)
		if err != nil || (z != nil) != want || (z != nil && (z.ID != name || z.Name != name)) {
			t.Fatalf("%s: %+v %v", name, z, err)
		}
	}
	calls, _ := hz.count()
	v1, v2 := strings.Repeat("a", 43), strings.Repeat("b", 43)
	name := "_acme-challenge.shop.alice.example.test"
	for _, n := range []string{"../../actions/1", "Alice.example.test", "alice..example.test"} {
		if z, err := c.zone(ctx, n); z != nil || err != nil {
			t.Fatalf("%q: %+v %v", n, z, err)
		}
	}
	for _, n := range []string{"_acme-challenge.bob.example.test", "x/../../y.alice.example.test", "_acme-challenge.Shop.alice.example.test", "a?b.alice.example.test"} {
		if _, err := c.addTXT(ctx, "alice.example.test", n, v1); err == nil {
			t.Fatalf("%q was sent", n)
		}
	}
	if _, err := c.addTXT(ctx, "alice.example.test", name, `x" "y`); err == nil {
		t.Fatal("a value with quotes was sent")
	}
	for _, bad := range [][2]string{{"../x", "_acme-challenge/" + v1}, {"alice.example.test", "_acme-challenge"}, {"alice.example.test", "../x/" + v1},
		{"alice.example.test", "_acme-challenge/" + v1 + "/x"}, {"alice.example.test", ""}} {
		if err := c.deleteRecord(ctx, bad[0], bad[1]); err == nil {
			t.Fatalf("%v reached a URL", bad)
		}
	}
	if after, _ := hz.count(); after != calls {
		t.Fatalf("%d bad requests reached Hetzner", after-calls)
	}

	// A record goes in quoted, next to the owner's, once Hetzner has
	// carried out the change.
	hz.put(name, `"the owner's"`)
	hz.set(func(f *fakeHetzner) { f.slow = 2 })
	id, err := c.addTXT(ctx, "alice.example.test", name, v1)
	if err != nil || id != "_acme-challenge.shop/"+v1 || !slices.Equal(hz.values(name), []string{`"the owner's"`, `"` + v1 + `"`}) {
		t.Fatalf("add: %q %v %v", id, err, hz.values(name))
	}
	recs, err := c.txtRecords(ctx, "alice.example.test", name)
	if err != nil || len(recs) != 2 || recs[0].ID != "" || recs[1].ID != id || txtValue(recs[1].Content) != v1 {
		t.Fatalf("records: %+v %v", recs, err)
	}
	if recs, err := c.txtRecords(ctx, "alice.example.test", "_acme-challenge.alice.example.test"); err != nil || len(recs) != 0 {
		t.Fatalf("no records: %+v %v", recs, err)
	}
	// Removing takes only the panel's value.
	if err := c.deleteRecord(ctx, "alice.example.test", id); err != nil || !slices.Equal(hz.values(name), []string{`"the owner's"`}) {
		t.Fatalf("delete: %v %v", err, hz.values(name))
	}
	_, posts := hz.count()
	if err := c.deleteRecord(ctx, "alice.example.test", id); err != nil {
		t.Fatalf("a record already gone: %v", err)
	}
	if err := c.deleteRecord(ctx, "alice.example.test", "_acme-challenge.none/"+v1); err != nil {
		t.Fatalf("a name without records: %v", err)
	}
	if _, after := hz.count(); after != posts {
		t.Fatal("a change was sent for a record that is not there")
	}

	// A change that fails, or is not carried out in time, comes back as an
	// error, with the ID so the record can still be removed.
	hz.set(func(f *fakeHetzner) { f.slow, f.fail = 0, true })
	if id, err := c.addTXT(ctx, "alice.example.test", name, v2); err == nil || id == "" || err.Error() != "Hetzner: the record set could not be changed" {
		t.Fatalf("failed change: %q %v", id, err)
	}
	hz.set(func(f *fakeHetzner) { f.slow, f.fail = 1<<20, false })
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if id, err := c.addTXT(short, "alice.example.test", name, v2); err == nil || id == "" {
		t.Fatalf("slow change: %q %v", id, err)
	}
	hz.set(func(f *fakeHetzner) { f.slow = 0 })
	if err := c.deleteRecord(ctx, "alice.example.test", "_acme-challenge.shop/"+v2); err != nil || len(hz.values(name)) != 1 {
		t.Fatalf("delete after a slow change: %v %v", err, hz.values(name))
	}

	// Hetzner's reasons are shown, without the token.
	if _, err := srv.hetznerClient(hzWrongToken).zone(ctx, "alice.example.test"); !dnsAPIRefused(err) || err.Error() != "Hetzner: unable to authenticate: [token]" {
		t.Fatalf("a wrong token: %v", err)
	}
	if _, err := srv.hetznerClient(hzReadToken).addTXT(ctx, "alice.example.test", name, v1); !dnsAPIRefused(err) || !strings.Contains(err.Error(), "insufficient permissions") {
		t.Fatalf("a read-only token: %v", err)
	}
	// Answers that do not fit are refused.
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/rrsets/d/"):
			doReply(w, http.StatusCreated, map[string]any{"action": map[string]any{"id": 5, "status": "running"}})
		case r.URL.Path == "/actions/5":
			doReply(w, http.StatusOK, map[string]any{"action": map[string]any{"id": 6, "status": "success"}})
		case r.Method == http.MethodPost:
			doReply(w, http.StatusCreated, map[string]any{"action": map[string]any{"id": 0, "status": "running"}})
		case strings.Contains(r.URL.Path, "/rrsets/a/"):
			doReply(w, http.StatusOK, map[string]any{"rrset": map[string]any{"name": "b", "type": "TXT", "records": []any{}}})
		default:
			doReply(w, http.StatusOK, map[string]any{"rrset": map[string]any{"name": "c", "type": "MX", "records": []any{}}})
		}
	}))
	defer odd.Close()
	srv.cfg.HetznerAPI = odd.URL
	oc := srv.hetznerClient(hzTestToken)
	if _, err := oc.txtRecords(ctx, "alice.example.test", "a.alice.example.test"); err == nil || !strings.Contains(err.Error(), "other records") {
		t.Fatalf("another name: %v", err)
	}
	if _, err := oc.txtRecords(ctx, "alice.example.test", "c.alice.example.test"); err == nil || !strings.Contains(err.Error(), "other records") {
		t.Fatalf("another type: %v", err)
	}
	if _, err := oc.addTXT(ctx, "alice.example.test", name, v1); err == nil || !strings.Contains(err.Error(), "invalid action ID") {
		t.Fatalf("a bad action ID: %v", err)
	}
	oc.pause = time.Millisecond
	if _, err := oc.addTXT(ctx, "alice.example.test", "d.alice.example.test", v1); err == nil || !strings.Contains(err.Error(), "another action") {
		t.Fatalf("another action: %v", err)
	}
}

func TestHetznerChecks(t *testing.T) {
	hz := newFakeHetzner(t, map[string]string{"alice.example.test": "primary"})
	dns := &liveDNS{fakeDNS: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": hzNS}}, txt: map[string][]string{}}
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir(), HetznerAPI: hz.url(), DoctorDNS: dns, ACMEDNSWait: 300 * time.Millisecond,
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} }})
	ctx := context.Background()
	if code, out := e.alice.do("POST", "/api/v1/ssl/hetzner", map[string]any{"account": "alice", "token": hzWrongToken}); code != 400 ||
		!strings.Contains(out["error"].(string), "Hetzner: unable to authenticate") || !strings.Contains(out["error"].(string), "Read & Write") {
		t.Fatalf("a wrong token: %d %v", code, out)
	}
	hz.set(func(f *fakeHetzner) { f.down = true })
	if code, _ := e.alice.do("POST", "/api/v1/ssl/hetzner", map[string]any{"account": "alice", "token": hzTestToken}); code != 502 {
		t.Fatalf("Hetzner down: %d", code)
	}
	hz.set(func(f *fakeHetzner) { f.down = false })
	code, out := e.alice.do("POST", "/api/v1/ssl/hetzner", map[string]any{"account": "alice", "token": hzTestToken})
	if code != 200 || !slices.Equal(toStrings(out["domains"]), []string{"alice.example.test"}) {
		t.Fatalf("save: %d %v", code, out)
	}

	is := &acmeissue.Issuer{}
	if _, err := e.srv.planChecks(ctx, "alice", "alice.example.test", true, is); err != nil {
		t.Fatal(err)
	}
	d, ok := is.DNS.(*apiDNS)
	if !ok || d.p.id != "hetzner" || d.zone.ID != "alice.example.test" {
		t.Fatalf("plan: %T", is.DNS)
	}
	name := "_acme-challenge.alice.example.test"
	v1, v2 := strings.Repeat("a", 43), strings.Repeat("b", 43)
	if err := d.Present(ctx, "alice.example.test", []string{v1, v2}); err != nil {
		t.Fatal(err)
	}
	notes, _ := e.auth.ListACMEDNSRecords(ctx, "alice")
	if len(notes) != 2 || notes[1].RecordID != "_acme-challenge/"+v2 || len(hz.values(name)) != 2 {
		t.Fatalf("notes: %+v %v", notes, hz.values(name))
	}
	if err := d.wait(ctx, "alice.example.test", []string{v1, v2}); err == nil || !strings.Contains(err.Error(), "name servers must be Hetzner's") {
		t.Fatalf("wait: %v", err)
	}
	if err := d.CleanUp(ctx, "alice.example.test"); err != nil || len(hz.values(name)) != 0 {
		t.Fatalf("clean-up: %v %v", err, hz.values(name))
	}
	// What a stopped job left: one record with its ID, one without.
	hz.put(name, `"`+v1+`"`, `"`+v2+`"`, `"the owner's"`)
	_, _ = e.auth.AddACMEDNSRecord(ctx, panelauth.ACMEDNSRecord{Account: "alice", Provider: "hetzner", ZoneID: "alice.example.test", RecordID: "_acme-challenge/" + v1, Name: name, Content: v1})
	_, _ = e.auth.AddACMEDNSRecord(ctx, panelauth.ACMEDNSRecord{Account: "alice", Provider: "hetzner", ZoneID: "alice.example.test", Name: name, Content: v2})
	if left := e.srv.sweepDNSHost(ctx, "alice", dnsProviderByID("hetzner"), e.srv.hetznerClient(hzTestToken)); len(left) != 0 ||
		!slices.Equal(hz.values(name), []string{`"the owner's"`}) {
		t.Fatalf("sweep: %v %v", left, hz.values(name))
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes after the sweep: %+v", notes)
	}
}

// TestHetznerWithPebble gets a wildcard certificate checked over DNS at a
// fake Hetzner that publishes into Pebble's DNS. Every record is removed.
func TestHetznerWithPebble(t *testing.T) {
	p := acmetest.Start(t, t.TempDir())
	ctx := context.Background()
	dns := &liveDNS{fakeDNS: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": hzNS}}, txt: map[string][]string{}}
	hz := newFakeHetzner(t, map[string]string{"alice.example.test": "primary"})
	hz.publish = func(name string, values []string) {
		for i, v := range values {
			values[i] = txtValue(v)
		}
		dns.mu.Lock()
		dns.txt[name] = values
		dns.mu.Unlock()
		domain := strings.TrimPrefix(name, "_acme-challenge.")
		if len(values) == 0 {
			_ = acmetest.TXT{}.CleanUp(ctx, domain)
			return
		}
		_ = acmetest.TXT{}.Present(ctx, domain, values)
	}
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(),
		ACMEHTTPClient:   p.Client,
		ACMECatalog:      []acmeissue.CA{{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true, Steps: "test"}},
		DoctorDNS:        dns,
		ACMEDNSWait:      2 * time.Second,
		HetznerAPI:       hz.url(),
		LocalIPs:         func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	})
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}
	if code, out := e.alice.do("POST", "/api/v1/ssl/hetzner", map[string]any{"account": "alice", "token": hzTestToken}); code != 200 {
		t.Fatalf("token: %d %v", code, out)
	}
	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test", "wildcard": true}); code != 202 {
		t.Fatalf("wildcard: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	rec, _, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	if rec.State != "ok" || !rec.Wildcard || !slices.Equal(rec.Names, []string{"alice.example.test", "*.alice.example.test"}) {
		t.Fatalf("wildcard record: %+v", rec)
	}
	if left := hz.values("_acme-challenge.alice.example.test"); len(left) != 0 {
		t.Fatalf("records left at Hetzner: %v", left)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes left: %+v", notes)
	}
}
