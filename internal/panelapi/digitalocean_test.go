package panelapi

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/acmeissue/acmetest"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Tokens the fake DigitalOcean knows.
const (
	doTestToken = "fake-digitalocean-token-alice-0123456789abcdefghij"
	// may read domains and records but not change them
	doReadToken  = "fake-digitalocean-token-reads-0123456789abcdefghij"
	doWrongToken = "fake-digitalocean-token-wrong-0123456789abcdefghij"
)

// doNS are DigitalOcean's name servers, as public DNS gives them.
var doNS = []*net.NS{{Host: "ns1.digitalocean.com."}, {Host: "ns2.digitalocean.com."}, {Host: "ns3.digitalocean.com."}}

// fakeDigitalOcean answers the parts of DigitalOcean's API (v2) the panel
// uses, as its OpenAPI description gives them: names in answers relative
// to the domain, the list filtered by the full name.
type fakeDigitalOcean struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	domains []string
	recs    map[int64]doFakeRecord
	next    int64
	calls   int
	created int
	down    bool
	// misfile puts new records under the full name inside the domain, as
	// if DigitalOcean took the relative name for a full one.
	misfile bool
	// publish, when set, gets a name's TXT values after every change.
	publish func(name string, values []string)
}

type doFakeRecord struct {
	domain string
	doRecord
}

func (r doFakeRecord) full() string { return r.Name + "." + r.domain }

func newFakeDigitalOcean(t *testing.T, domains ...string) *fakeDigitalOcean {
	f := &fakeDigitalOcean{t: t, domains: domains, recs: map[int64]doFakeRecord{}, next: 28448000}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDigitalOcean) url() string { return f.srv.URL + "/v2" }

func doReply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func doErr(w http.ResponseWriter, code int, id, msg string) {
	doReply(w, code, map[string]string{"id": id, "message": msg, "request_id": "4d9d8375-3c56-4925-a3e7-eb137fed17e9"})
}

func (f *fakeDigitalOcean) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	for _, tok := range []string{doTestToken, doReadToken, doWrongToken} {
		if strings.Contains(r.URL.String(), tok) || strings.Contains(string(body), tok) {
			f.t.Errorf("a token left the Authorization header: %s %s", r.URL, body)
		}
	}
	if f.down {
		doErr(w, http.StatusInternalServerError, "server_error", "Unexpected server-side error")
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token != doTestToken && token != doReadToken {
		// Echoes what it got; the panel must not pass it on.
		doErr(w, http.StatusUnauthorized, "unauthorized", "Unable to authenticate you: "+token)
		return
	}
	path, _ := strings.CutPrefix(r.URL.Path, "/v2/domains/")
	parts := strings.Split(path, "/")
	if !slices.Contains(f.domains, parts[0]) {
		doErr(w, http.StatusNotFound, "not_found", "The resource you requested could not be found.")
		return
	}
	domain := parts[0]
	if r.Method != http.MethodGet && token == doReadToken {
		doErr(w, http.StatusForbidden, "forbidden", "You are not authorized to perform this operation")
		return
	}
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		doReply(w, http.StatusOK, map[string]any{"domain": map[string]any{"name": domain, "ttl": 1800, "zone_file": "..."}})
	case r.Method == http.MethodGet && len(parts) == 2 && parts[1] == "records":
		q := r.URL.Query()
		out := []doRecord{}
		for _, rec := range f.sorted() {
			if rec.domain == domain && rec.Type == q.Get("type") && rec.full() == q.Get("name") {
				out = append(out, rec.doRecord)
			}
		}
		doReply(w, http.StatusOK, map[string]any{"domain_records": out, "links": map[string]any{}, "meta": map[string]int{"total": len(out)}})
	case r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "records":
		var in struct {
			Type string `json:"type"`
			Name string `json:"name"`
			Data string `json:"data"`
			TTL  int    `json:"ttl"`
		}
		if json.Unmarshal(body, &in) != nil || in.Type != "TXT" || in.TTL != 60 || !acmeValueRe.MatchString(in.Data) ||
			in.Name == "" || strings.HasSuffix(in.Name, ".") || strings.HasSuffix(in.Name, domain) {
			doErr(w, http.StatusUnprocessableEntity, "unprocessable_entity", "Name is invalid")
			return
		}
		f.created++
		if f.misfile {
			in.Name += "." + domain
		}
		doReply(w, http.StatusCreated, map[string]any{"domain_record": f.addLocked(domain, in.Name, in.Data)})
	case r.Method == http.MethodDelete && len(parts) == 3 && parts[1] == "records":
		id, _ := strconv.ParseInt(parts[2], 10, 64)
		rec, ok := f.recs[id]
		if !ok || rec.domain != domain {
			doErr(w, http.StatusNotFound, "not_found", "The resource you requested could not be found.")
			return
		}
		delete(f.recs, id)
		f.publishLocked(rec.full())
		w.WriteHeader(http.StatusNoContent)
	default:
		doErr(w, http.StatusNotFound, "not_found", "The resource you requested could not be found.")
	}
}

func (f *fakeDigitalOcean) addLocked(domain, rel, data string) doRecord {
	f.next++
	rec := doRecord{ID: f.next, Type: "TXT", Name: rel, Data: data}
	f.recs[rec.ID] = doFakeRecord{domain: domain, doRecord: rec}
	f.publishLocked(rel + "." + domain)
	return rec
}

// add puts a record in place as if the owner, or an earlier run, made it.
func (f *fakeDigitalOcean) add(domain, rel, data string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strconv.FormatInt(f.addLocked(domain, rel, data).ID, 10)
}

func (f *fakeDigitalOcean) sorted() []doFakeRecord {
	out := make([]doFakeRecord, 0, len(f.recs))
	for _, r := range f.recs {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b doFakeRecord) int { return int(a.ID - b.ID) })
	return out
}

func (f *fakeDigitalOcean) publishLocked(name string) {
	if f.publish == nil {
		return
	}
	f.publish(name, f.contentsLocked(name))
}

func (f *fakeDigitalOcean) contentsLocked(name string) []string {
	out := []string{}
	for _, r := range f.sorted() {
		if r.full() == name {
			out = append(out, r.Data)
		}
	}
	return out
}

// contents lists what the records at the full name hold, oldest first.
func (f *fakeDigitalOcean) contents(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.contentsLocked(name)
}

func (f *fakeDigitalOcean) count() (calls, records int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, len(f.recs)
}

func (f *fakeDigitalOcean) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

func noDOTokens(t *testing.T, what string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	for _, tok := range []string{doTestToken, doReadToken, doWrongToken} {
		if strings.Contains(string(raw), tok) {
			t.Fatalf("%s holds a DigitalOcean token: %s", what, raw)
		}
	}
}

// tempDNS fails NS lookups as a resolver that cannot reach the name
// servers does.
type tempDNS struct{ fakeDNS }

func (tempDNS) LookupNS(context.Context, string) ([]*net.NS, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}
}

func TestDigitalOceanClient(t *testing.T) {
	ctx := context.Background()
	if dnsProviderByID("digitalocean") == nil || dnsProviderByID("route53") != nil {
		t.Fatal("dnsProviderByID")
	}
	for _, p := range dnsProviders {
		if !slices.Contains(panelauth.DNSProviders, p.id) {
			t.Fatalf("%s cannot keep a token", p.id)
		}
	}
	for _, ok := range []string{doTestToken, "Abcdefghij-0123456789_abcdefghij012345678"} {
		if msg := checkDigitalOceanToken(ok); msg != "" {
			t.Fatalf("%s refused: %s", ok, msg)
		}
	}
	for _, bad := range []string{"", "short", "with space 0123456789abcdefghij", "line\n0123456789abcdefghij0123"} {
		if checkDigitalOceanToken(bad) == "" {
			t.Fatalf("%q accepted", bad)
		}
	}
	if !digitalOceanNS("NS1.DigitalOcean.com.") || digitalOceanNS("ns1.digitalocean.com.evil.example.") || digitalOceanNS("digitalocean.com.example.") {
		t.Fatal("digitalOceanNS")
	}
	if !sameRecordName("_acme-challenge", "_acme-challenge", "_acme-challenge.a.test") || !sameRecordName("_ACME-challenge.a.test.", "_acme-challenge", "_acme-challenge.a.test") ||
		sameRecordName("_acme-challenge.a.test", "_acme-challenge", "_acme-challenge.a.test") || sameRecordName("_acme-challenge.", "_acme-challenge", "_acme-challenge.a.test") {
		t.Fatal("sameRecordName")
	}
	if relName("example.test", "_acme-challenge.shop.example.test") != "_acme-challenge.shop" || relName("example.test", "example.test") != "" ||
		relName("example.test", "_acme-challenge.badexample.test") != "" || relName("../x", "a.../x") != "" {
		t.Fatal("relName")
	}

	dns := fakeDNS{ns: map[string][]*net.NS{"alice.example.test": doNS}}
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}, DoctorDNS: dns})
	client := func(base string) *doClient {
		srv.cfg.DigitalOceanAPI = base
		return srv.digitalOceanClient(doTestToken)
	}
	// A redirect is not followed, so the token goes nowhere else.
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()
	if _, err := client(redirect.URL).zone(ctx, "alice.example.test"); err == nil || elsewhere.Load() != 0 {
		t.Fatalf("redirect: %v, %d requests elsewhere", err, elsewhere.Load())
	}
	// An endless answer is cut off.
	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"domain":{"name":"`+strings.Repeat("a", 2<<20)+`"}}`)
	}))
	defer huge.Close()
	if _, err := client(huge.URL).zone(ctx, "alice.example.test"); err == nil || !strings.Contains(err.Error(), "unreadable answer") {
		t.Fatalf("huge answer: %v", err)
	}
	// IDs and names from an answer are checked before they are used, and
	// names that are not domain names never reach a URL.
	var asked atomic.Int32
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		switch {
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "bad-id"):
			doReply(w, http.StatusCreated, map[string]any{"domain_record": map[string]any{"id": -1, "type": "TXT", "name": "_acme-challenge", "data": strings.Repeat("a", 43)}})
		case r.Method == http.MethodPost:
			// Put under another name than asked.
			doReply(w, http.StatusCreated, map[string]any{"domain_record": map[string]any{"id": 77, "type": "TXT", "name": "_acme-challenge.alice.example.test.alice.example.test", "data": strings.Repeat("a", 43)}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/records"):
			doReply(w, http.StatusOK, map[string]any{"domain_records": []map[string]any{
				{"id": 0, "type": "TXT", "name": "_acme-challenge", "data": "x"},
				{"id": 5, "type": "A", "name": "_acme-challenge", "data": "x"},
				{"id": 6, "type": "TXT", "name": "www", "data": "x"},
				{"id": 7, "type": "TXT", "name": "_acme-challenge", "data": "kept"},
				{"id": 8, "type": "TXT", "name": "_acme-challenge.alice.example.test.", "data": "kept too"},
			}})
		default:
			doReply(w, http.StatusOK, map[string]any{"domain": map[string]any{"name": "other.example.test"}})
		}
	}))
	defer odd.Close()
	c := client(odd.URL)
	if z, err := c.zone(ctx, "alice.example.test"); z != nil || err != nil {
		t.Fatalf("a domain answered under another name was used: %+v %v", z, err)
	}
	asked.Store(0)
	for _, name := range []string{"../../account/keys", "Alice.example.test", "alice.example.test/records", "alice..example.test"} {
		if z, err := c.zone(ctx, name); z != nil || err != nil {
			t.Fatalf("%q: %+v %v", name, z, err)
		}
	}
	if err := c.deleteRecord(ctx, "../domains", "77"); err == nil {
		t.Fatal("a bad zone reached a URL")
	}
	if err := c.deleteRecord(ctx, "alice.example.test", "../77"); err == nil {
		t.Fatal("a bad record ID reached a URL")
	}
	if _, err := c.addTXT(ctx, "alice.example.test", "_acme-challenge.bob.example.test", strings.Repeat("a", 43)); err == nil {
		t.Fatal("a record outside the zone was sent")
	}
	if _, err := c.addTXT(ctx, "alice.example.test", "_acme-challenge.alice.example.test", `x" "y`); err == nil {
		t.Fatal("a value with quotes was sent")
	}
	if asked.Load() != 0 {
		t.Fatalf("%d bad requests reached DigitalOcean", asked.Load())
	}
	if id, err := c.addTXT(ctx, "bad-id.example.test", "_acme-challenge.bad-id.example.test", strings.Repeat("a", 43)); err == nil || id != "" {
		t.Fatalf("an invalid record ID was accepted: %q %v", id, err)
	}
	// A record made under another name comes back with its ID, so it can
	// be removed.
	if id, err := c.addTXT(ctx, "alice.example.test", "_acme-challenge.alice.example.test", strings.Repeat("a", 43)); err == nil || id != "77" {
		t.Fatalf("a record under another name: %q %v", id, err)
	}
	recs, err := c.txtRecords(ctx, "alice.example.test", "_acme-challenge.alice.example.test")
	if err != nil || len(recs) != 2 || recs[0].ID != "7" || recs[1].ID != "8" {
		t.Fatalf("records: %+v %v", recs, err)
	}
	// Text from an answer never carries the token, nor a part of it.
	for _, echo := range []string{doTestToken, doTestToken[:12], doTestToken[30:], strings.Repeat("x", 960) + doTestToken} {
		echoes := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			doErr(w, http.StatusUnauthorized, "unauthorized", "Unable to authenticate you: "+echo)
		}))
		_, err := client(echoes.URL).zone(ctx, "alice.example.test")
		echoes.Close()
		if !dnsAPIRefused(err) || !strings.HasPrefix(err.Error(), "DigitalOcean: ") {
			t.Fatalf("echo: %v", err)
		}
		for i := 0; i+8 <= len(doTestToken); i++ {
			if strings.Contains(err.Error(), doTestToken[i:i+8]) {
				t.Fatalf("part of the token in %q", err)
			}
		}
	}
	// An HTML error page is no reason to show.
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>bad gateway</html>")
	}))
	defer page.Close()
	if _, err := client(page.URL).zone(ctx, "alice.example.test"); err == nil || err.Error() != "DigitalOcean: unreadable answer (HTTP 502)" {
		t.Fatalf("an error page: %v", err)
	}

	// The domain counts only where public DNS asks DigitalOcean for it.
	do := newFakeDigitalOcean(t, "alice.example.test", "away.example.test", "mixed.example.test")
	srv.cfg.DigitalOceanAPI = do.url()
	srv.cfg.DoctorDNS = fakeDNS{ns: map[string][]*net.NS{
		"alice.example.test": doNS,
		"away.example.test":  {{Host: "ns1.elsewhere.example."}},
		"mixed.example.test": {{Host: "ns1.digitalocean.com."}, {Host: "ns1.elsewhere.example."}},
	}}
	dc := srv.digitalOceanClient(doTestToken)
	for name, want := range map[string]bool{"alice.example.test": true, "away.example.test": false, "mixed.example.test": false, "none.example.test": false} {
		z, err := dc.zone(ctx, name)
		if err != nil || (z != nil) != want || (z != nil && (z.ID != name || z.Name != name)) {
			t.Fatalf("%s: %+v %v", name, z, err)
		}
	}
	srv.cfg.DoctorDNS = tempDNS{}
	if _, err := srv.digitalOceanClient(doTestToken).zone(ctx, "alice.example.test"); err == nil || !strings.Contains(err.Error(), "name servers of alice.example.test") {
		t.Fatalf("name servers not found out: %v", err)
	}
}

func TestDigitalOceanTokenEndpoints(t *testing.T) {
	do := newFakeDigitalOcean(t, "alice.example.test", "bob.example.test", "away.example.org")
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"))
	dns := fakeDNS{ns: map[string][]*net.NS{"alice.example.test": doNS, "bob.example.test": doNS,
		"away.example.org": {{Host: "ns1.elsewhere.example."}}}}
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir(), DigitalOceanAPI: do.url(), CloudflareAPI: cf.url(), DoctorDNS: dns})
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["shop.alice.example.test","away.example.org"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	var answers []map[string]any
	call := func(c *testClient, method, path string, body any) (int, map[string]any) {
		code, out := c.do(method, path, body)
		answers = append(answers, out)
		return code, out
	}
	set := func(c *testClient, account, token string) (int, map[string]any) {
		return call(c, "POST", "/api/v1/ssl/digitalocean", map[string]any{"account": account, "token": token})
	}

	code, out := call(e.alice, "GET", "/api/v1/ssl/digitalocean?account=alice", nil)
	if code != 200 || out["set"] != false || len(out["domains"].([]any)) != 0 {
		t.Fatalf("before: %d %v", code, out)
	}
	for _, bad := range []map[string]any{
		{"account": "alice", "token": "with spaces 0123456789abcdefghij"},
		{"account": "alice"},
		{"account": "alice", "token": doTestToken, "remove": true},
	} {
		if code, out := call(e.alice, "POST", "/api/v1/ssl/digitalocean", bad); code != 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if calls, _ := do.count(); calls != 0 {
		t.Fatalf("DigitalOcean was asked about bad input: %d calls", calls)
	}
	if code, _ := set(e.alice, "bob", doTestToken); code != 403 {
		t.Fatalf("set on another tenant's account: %d", code)
	}
	if code, _ := call(e.alice, "GET", "/api/v1/ssl/digitalocean?account=bob", nil); code != 403 {
		t.Fatalf("read another tenant's account: %d", code)
	}

	// A token DigitalOcean refuses, with its reason and what a token needs.
	if code, out := set(e.alice, "alice", doWrongToken); code != 400 || !strings.Contains(out["error"].(string), "DigitalOcean: Unable to authenticate you") ||
		!strings.Contains(out["error"].(string), "domain:read") {
		t.Fatalf("a token DigitalOcean refuses: %d %v", code, out)
	}
	do.setDown(true)
	if code, out := set(e.alice, "alice", doTestToken); code != 502 {
		t.Fatalf("DigitalOcean down: %d %v", code, out)
	}
	do.setDown(false)
	if _, ok, _ := e.auth.GetDNSToken(ctx, "digitalocean", "alice"); ok {
		t.Fatal("a refused token was saved")
	}

	// alice.example.test and its subdomain are covered; away.example.org is
	// at DigitalOcean but its name servers are elsewhere.
	code, out = set(e.alice, "alice", " "+doTestToken+"\n")
	if code != 200 || out["set"] != true || !slices.Equal(toStrings(out["zones"]), []string{"alice.example.test"}) ||
		!slices.Equal(toStrings(out["domains"]), []string{"alice.example.test", "shop.alice.example.test"}) {
		t.Fatalf("save: %d %v", code, out)
	}
	if raw, _ := e.auth.GetMeta(ctx, "dns_token:digitalocean:alice"); raw == "" || strings.Contains(raw, doTestToken) {
		t.Fatalf("the token is not stored sealed: %q", raw)
	}
	// The read-only token is saved too: DigitalOcean does not say what a
	// token may change before it is tried.
	if code, _ := set(e.alice, "alice", doReadToken); code != 200 {
		t.Fatalf("a read-only token: %d", code)
	}
	// Cloudflare's token is a separate one.
	if code, _ := call(e.alice, "POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "token": cfTestToken}); code != 200 {
		t.Fatalf("Cloudflare token: %d", code)
	}
	code, out = call(e.alice, "POST", "/api/v1/ssl/digitalocean", map[string]any{"account": "alice", "remove": true})
	if code != 200 || out["set"] != false {
		t.Fatalf("remove: %d %v", code, out)
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "digitalocean", "alice"); ok {
		t.Fatal("the token is still saved")
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "alice"); !ok {
		t.Fatal("removing the DigitalOcean token removed the Cloudflare one")
	}
	// One refused, one while DigitalOcean was down, two saved; Cloudflare's
	// check counts on its own.
	if n := len(e.audits(t, "ssl-digitalocean")); n != 4 || len(e.audits(t, "ssl-digitalocean-remove")) != 1 || len(e.audits(t, "ssl-cloudflare")) != 1 {
		t.Fatalf("audits: %d", n)
	}
	audits, _ := e.auth.ListAudit(ctx, 200)
	noDOTokens(t, "an answer", answers)
	noDOTokens(t, "the audit log", audits)
	noDOTokens(t, "the agent's requests", e.agentLog())
}

func TestDigitalOceanChecks(t *testing.T) {
	do := newFakeDigitalOcean(t, "alice.example.test", "away.example.org", "both.example.net")
	cf := newFakeCloudflare(t, testZone("both.example.net", "active", "full"))
	dns := &liveDNS{fakeDNS: fakeDNS{
		host: map[string][]string{"alice.example.test": {"198.51.100.20"}},
		ns: map[string][]*net.NS{"alice.example.test": doNS, "both.example.net": doNS,
			"away.example.org": {{Host: "ns1.elsewhere.example."}}},
	}, txt: map[string][]string{}}
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(), DigitalOceanAPI: do.url(), CloudflareAPI: cf.url(), DoctorDNS: dns,
		ACMEDNSWait: 500 * time.Millisecond,
		LocalIPs:    func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} },
	})
	ctx := context.Background()
	plan := func(domain string, wildcard bool) ([]string, acmeissue.DNSSolver, error) {
		is := &acmeissue.Issuer{}
		names, err := e.srv.planChecks(ctx, "alice", domain, wildcard, is)
		return names, is.DNS, err
	}
	at := func(domain, provider, zone string) *apiDNS {
		t.Helper()
		names, dns, err := plan(domain, true)
		d, ok := dns.(*apiDNS)
		if err != nil || !ok || d.p.id != provider || d.zone.Name != zone || !slices.Equal(names, []string{domain, "*." + domain}) {
			t.Fatalf("%s: %v %T %v", domain, names, dns, err)
		}
		return d
	}
	local := func(domain string) {
		t.Helper()
		if _, dns, err := plan(domain, true); err != nil {
			t.Fatalf("%s: %v", domain, err)
		} else if _, ok := dns.(agentDNS); !ok {
			t.Fatalf("%s: checked with %T, not on this server", domain, dns)
		}
	}

	local("alice.example.test")
	if calls, _ := do.count(); calls != 0 {
		t.Fatalf("DigitalOcean was asked without a token: %d", calls)
	}
	_ = e.auth.SaveDNSToken(ctx, "digitalocean", "alice", panelauth.DNSToken{Token: doTestToken, Domains: []string{"alice.example.test", "shop.alice.example.test"}})
	d := at("shop.alice.example.test", "digitalocean", "alice.example.test")
	// Name servers elsewhere: the zone on this server is the one to use.
	local("away.example.org")
	// Both hosts have the domain: Cloudflare's is active and comes first.
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken, Domains: []string{"both.example.net"}})
	at("both.example.net", "cloudflare", "both.example.net")
	at("alice.example.test", "digitalocean", "alice.example.test")
	// Not pointing here and not a wildcard: also checked at DigitalOcean.
	if names, dns, err := plan("alice.example.test", false); err != nil || !slices.Equal(names, []string{"alice.example.test"}) {
		t.Fatalf("pointing elsewhere: %v %T %v", names, dns, err)
	} else if _, ok := dns.(*apiDNS); !ok {
		t.Fatalf("pointing elsewhere: checked with %T", dns)
	}

	// Records go next to the owner's, under the name relative to the zone.
	name := "_acme-challenge.shop.alice.example.test"
	do.add("alice.example.test", "_acme-challenge.shop", "owner's value")
	v1, v2 := strings.Repeat("a", 43), strings.Repeat("b", 43)
	if err := d.Present(ctx, "shop.alice.example.test", []string{v1, v2}); err != nil {
		t.Fatal(err)
	}
	if got := do.contents(name); !slices.Equal(got, []string{"owner's value", v1, v2}) {
		t.Fatalf("records: %v", got)
	}
	notes, _ := e.auth.ListACMEDNSRecords(ctx, "alice")
	if len(notes) != 2 || notes[0].Provider != "digitalocean" || notes[0].ZoneID != "alice.example.test" || notes[0].RecordID == "" {
		t.Fatalf("notes: %+v", notes)
	}
	// Public DNS does not show them here: the wait says where the name
	// servers must be, and the records still go.
	if err := d.wait(ctx, "shop.alice.example.test", []string{v1, v2}); err == nil || !strings.Contains(err.Error(), "name servers must be DigitalOcean's") {
		t.Fatalf("wait: %v", err)
	}
	if err := d.CleanUp(ctx, "shop.alice.example.test"); err != nil {
		t.Fatal(err)
	}
	if got := do.contents(name); !slices.Equal(got, []string{"owner's value"}) {
		t.Fatalf("after clean-up: %v", got)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 || len(e.srv.dnsHosts.live) != 0 {
		t.Fatalf("notes after clean-up: %+v", notes)
	}

	// A record DigitalOcean puts under another name fails the check, and is
	// still removed by its ID: it cannot be found at the name asked for.
	do.mu.Lock()
	do.misfile = true
	do.mu.Unlock()
	d = at("alice.example.test", "digitalocean", "alice.example.test")
	misfiled := "_acme-challenge.alice.example.test.alice.example.test"
	if err := d.Present(ctx, "alice.example.test", []string{v1}); err == nil || !strings.Contains(err.Error(), "differently than asked") {
		t.Fatalf("misfiled record: %v", err)
	}
	if got := do.contents(misfiled); !slices.Equal(got, []string{v1}) {
		t.Fatalf("misfiled: %v", got)
	}
	_ = d.CleanUp(ctx, "alice.example.test")
	if got := do.contents(misfiled); len(got) != 0 {
		t.Fatalf("a misfiled record was left: %v", got)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes after a misfiled record: %+v", notes)
	}
	do.mu.Lock()
	do.misfile = false
	do.mu.Unlock()

	// A token that may not add records: the check fails with the reason,
	// and nothing is left noted.
	_ = e.auth.SaveDNSToken(ctx, "digitalocean", "alice", panelauth.DNSToken{Token: doReadToken, Domains: []string{"alice.example.test"}})
	d = at("alice.example.test", "digitalocean", "alice.example.test")
	if err := d.Present(ctx, "alice.example.test", []string{v1}); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("read-only token: %v", err)
	}
	_ = d.CleanUp(ctx, "alice.example.test")
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes after a refused record: %+v", notes)
	}

	// DigitalOcean not answering: a covered domain fails with the reason.
	do.setDown(true)
	if _, _, err := plan("alice.example.test", true); err == nil || !strings.Contains(err.Error(), "DigitalOcean: Unexpected server-side error") {
		t.Fatalf("DigitalOcean down: %v", err)
	}
	do.setDown(false)
}

func TestDigitalOceanLeftovers(t *testing.T) {
	do := newFakeDigitalOcean(t, "alice.example.test")
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"))
	e := newCertEnv(t, Config{DigitalOceanAPI: do.url(), CloudflareAPI: cf.url(), DoctorDNS: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": doNS}}})
	ctx := context.Background()
	full := "_acme-challenge.alice.example.test"
	val := func(c string) string { return strings.Repeat(c, 43) }
	_ = e.auth.SaveDNSToken(ctx, "digitalocean", "alice", panelauth.DNSToken{Token: doTestToken, Domains: []string{"alice.example.test"}})
	do.add("alice.example.test", "_acme-challenge", "owner's value")
	// What a job stopped by a restart noted: a record with its ID, one whose
	// ID never came back, and one DigitalOcean never made.
	note := panelauth.ACMEDNSRecord{Account: "alice", Provider: "digitalocean", ZoneID: "alice.example.test", Name: full}
	r1 := do.add("alice.example.test", "_acme-challenge", val("a"))
	do.add("alice.example.test", "_acme-challenge", val("b"))
	for _, n := range []struct{ id, value string }{{r1, val("a")}, {"", val("b")}, {"", val("c")}} {
		note.RecordID, note.Content = n.id, n.value
		_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	}
	// A Cloudflare note of the same account is not DigitalOcean's business.
	cfID := cf.add(testZone("alice.example.test", "active", "full").ID, full, `"`+val("x")+`"`)
	_, _ = e.auth.AddACMEDNSRecord(ctx, panelauth.ACMEDNSRecord{Account: "alice", Provider: "cloudflare",
		ZoneID: testZone("alice.example.test", "active", "full").ID, RecordID: cfID, Name: full, Content: val("x")})

	left := e.srv.sweepDNSHost(ctx, "alice", dnsProviderByID("digitalocean"), e.srv.digitalOceanClient(doTestToken))
	if got := do.contents(full); len(left) != 0 || !slices.Equal(got, []string{"owner's value"}) {
		t.Fatalf("after the sweep: %v %v", left, got)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 1 || notes[0].Provider != "cloudflare" {
		t.Fatalf("notes after the sweep: %+v", notes)
	}
	// Without a Cloudflare token, its note is dropped by the periodic sweep;
	// a DigitalOcean note with the token there is swept.
	note.RecordID, note.Content = do.add("alice.example.test", "_acme-challenge", val("d")), val("d")
	_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	e.srv.renewDue(ctx, time.Now())
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 || !slices.Equal(do.contents(full), []string{"owner's value"}) {
		t.Fatalf("after the periodic sweep: %+v %v", notes, do.contents(full))
	}

	// Removing the DigitalOcean token leaves Cloudflare's notes alone.
	cfZone := testZone("alice.example.test", "active", "full").ID
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken, Domains: []string{"alice.example.test"}})
	cfID = cf.add(cfZone, full, `"`+val("y")+`"`)
	_, _ = e.auth.AddACMEDNSRecord(ctx, panelauth.ACMEDNSRecord{Account: "alice", Provider: "cloudflare", ZoneID: cfZone, RecordID: cfID, Name: full, Content: val("y")})
	if _, err := e.srv.forgetDNSToken(ctx, "alice", dnsProviderByID("digitalocean")); err != nil {
		t.Fatal(err)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 1 || notes[0].Provider != "cloudflare" {
		t.Fatalf("notes after removing the DigitalOcean token: %+v", notes)
	}

	// Terminating the account removes the tokens and what is left, at both.
	_ = e.auth.SaveDNSToken(ctx, "digitalocean", "alice", panelauth.DNSToken{Token: doTestToken, Domains: []string{"alice.example.test"}})
	note.RecordID, note.Content = do.add("alice.example.test", "_acme-challenge", val("e")), val("e")
	_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	_ = e.auth.SaveDNSToken(ctx, "digitalocean", "bob", panelauth.DNSToken{Token: doTestToken, Domains: []string{"bob.example.test"}})
	if code, out := e.root(t).do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "alice"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "digitalocean", "alice"); ok {
		t.Fatal("the token outlived its account")
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 || !slices.Equal(do.contents(full), []string{"owner's value"}) || len(cf.contents(full)) != 1 {
		t.Fatalf("left behind: %+v %v %v", notes, do.contents(full), cf.contents(full))
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "alice"); ok {
		t.Fatal("the Cloudflare token outlived its account")
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "digitalocean", "bob"); !ok {
		t.Fatal("another account's token went too")
	}
}

// TestDigitalOceanWithPebble gets a wildcard certificate checked over DNS
// at a fake DigitalOcean that publishes into Pebble's DNS. Every record is
// removed.
func TestDigitalOceanWithPebble(t *testing.T) {
	p := acmetest.Start(t, t.TempDir())
	ctx := context.Background()
	dns := &liveDNS{fakeDNS: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": doNS}}, txt: map[string][]string{}}
	do := newFakeDigitalOcean(t, "alice.example.test")
	do.publish = func(name string, values []string) {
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
		DigitalOceanAPI:  do.url(),
		LocalIPs:         func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	})
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}
	if code, out := e.alice.do("POST", "/api/v1/ssl/digitalocean", map[string]any{"account": "alice", "token": doTestToken}); code != 200 {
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
	if _, n := do.count(); n != 0 || do.created < 2 || len(e.actions("set-acme-challenge")) != 0 {
		t.Fatalf("%d records left at DigitalOcean, %d made; agent: %v", n, do.created, e.agentLog())
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes left: %+v", notes)
	}
	noDOTokens(t, "the agent's requests", e.agentLog())
}
