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

// Tokens the fake Linode knows.
const (
	lnTestToken = "fake-linode-token-alice-0123456789abcdefghij"
	// may read domains and records but not change them
	lnReadToken  = "fake-linode-token-reads-0123456789abcdefghij"
	lnWrongToken = "fake-linode-token-wrong-0123456789abcdefghij"
)

// lnNS are Linode's name servers, as public DNS gives them.
var lnNS = []*net.NS{{Host: "ns1.linode.com."}, {Host: "ns2.linode.com."}, {Host: "ns3.linode.com."}, {Host: "ns4.linode.com."}, {Host: "ns5.linode.com."}}

// fakeLinode answers the parts of Linode's API (v4) the panel uses, as its
// reference gives them: lists filtered by X-Filter and paged, record names
// kept relative to the domain, errors as {"errors": [{"reason"}]}.
type fakeLinode struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	domains []linodeDomain
	recs    map[int64]lnFakeRecord
	next    int64
	calls   int
	created int
	down    bool
	// misfile files a new record under another name than sent.
	misfile bool
	// perPage caps the records on a page below what was asked.
	perPage int
	publish func(name string, values []string)
}

type lnFakeRecord struct {
	domain string
	linodeRecord
}

func (r lnFakeRecord) full() string { return r.Name + "." + r.domain }

func newFakeLinode(t *testing.T, domains ...linodeDomain) *fakeLinode {
	f := &fakeLinode{t: t, domains: domains, recs: map[int64]lnFakeRecord{}, next: 31000000}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// lnDomain is an active primary domain at Linode.
func lnDomain(id int64, name string) linodeDomain {
	return linodeDomain{ID: id, Domain: name, Type: "master", Status: "active"}
}

func (f *fakeLinode) url() string { return f.srv.URL + "/v4" }

func lnErr(w http.ResponseWriter, code int, reasons ...string) {
	errs := []map[string]string{}
	for _, r := range reasons {
		errs = append(errs, map[string]string{"reason": r})
	}
	doReply(w, code, map[string]any{"errors": errs})
}

func (f *fakeLinode) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	for _, tok := range []string{lnTestToken, lnReadToken, lnWrongToken} {
		if strings.Contains(r.URL.String(), tok) || strings.Contains(string(body), tok) || strings.Contains(r.Header.Get("X-Filter"), tok) {
			f.t.Errorf("a token left the Authorization header: %s %s", r.URL, body)
		}
	}
	if f.down {
		lnErr(w, http.StatusInternalServerError, "Please try again later")
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token != lnTestToken && token != lnReadToken {
		// Echoes what it got; the panel must not pass it on.
		lnErr(w, http.StatusUnauthorized, "Invalid Token: "+token)
		return
	}
	var filter map[string]string
	_ = json.Unmarshal([]byte(r.Header.Get("X-Filter")), &filter)
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v4/domains"), "/")
	if r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "" {
		if len(filter) != 1 || filter["domain"] == "" {
			lnErr(w, http.StatusBadRequest, "the panel must filter the list by the domain's name")
			return
		}
		out := []linodeDomain{}
		for _, d := range f.domains {
			if d.Domain == filter["domain"] {
				out = append(out, d)
			}
		}
		doReply(w, http.StatusOK, map[string]any{"data": out, "page": 1, "pages": 1, "results": len(out)})
		return
	}
	var dom *linodeDomain
	if len(parts) >= 2 {
		for i := range f.domains {
			if strconv.FormatInt(f.domains[i].ID, 10) == parts[1] {
				dom = &f.domains[i]
			}
		}
	}
	if dom == nil {
		lnErr(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Method != http.MethodGet && token == lnReadToken {
		lnErr(w, http.StatusUnauthorized, "Your OAuth token is not authorized to use this endpoint.")
		return
	}
	switch {
	case r.Method == http.MethodGet && len(parts) == 2:
		doReply(w, http.StatusOK, dom)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[2] == "records":
		if len(filter) != 1 || filter["type"] != "TXT" {
			lnErr(w, http.StatusBadRequest, "the panel must filter the records by type")
			return
		}
		var all []linodeRecord
		for _, rec := range f.sorted() {
			if rec.domain == dom.Domain && rec.Type == "TXT" {
				all = append(all, rec.linodeRecord)
			}
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if size < 25 || size > 500 || page < 1 {
			lnErr(w, http.StatusBadRequest, "page_size must be from 25 to 500")
			return
		}
		if f.perPage > 0 {
			size = f.perPage
		}
		pages := max(1, (len(all)+size-1)/size)
		out := all[min(len(all), (page-1)*size):min(len(all), page*size)]
		doReply(w, http.StatusOK, map[string]any{"data": out, "page": page, "pages": pages, "results": len(all)})
	case r.Method == http.MethodPost && len(parts) == 3 && parts[2] == "records":
		var in struct {
			Type   string `json:"type"`
			Name   string `json:"name"`
			Target string `json:"target"`
			TTL    int    `json:"ttl_sec"`
		}
		if json.Unmarshal(body, &in) != nil {
			lnErr(w, http.StatusBadRequest, "Invalid JSON")
			return
		}
		rel, full := strings.CutSuffix(in.Name, "."+dom.Domain)
		if in.Type != "TXT" || in.TTL != 300 || !acmeValueRe.MatchString(in.Target) || !full || rel == "" {
			lnErr(w, http.StatusBadRequest, "name: Invalid record")
			return
		}
		f.created++
		if f.misfile {
			rel, _, _ = strings.Cut(rel, ".")
		}
		doReply(w, http.StatusOK, f.addLocked(dom.Domain, rel, in.Target))
	case r.Method == http.MethodDelete && len(parts) == 4 && parts[2] == "records":
		id, _ := strconv.ParseInt(parts[3], 10, 64)
		rec, ok := f.recs[id]
		if !ok || rec.domain != dom.Domain {
			lnErr(w, http.StatusNotFound, "Not found")
			return
		}
		delete(f.recs, id)
		f.publishLocked(rec.full())
		doReply(w, http.StatusOK, map[string]any{})
	default:
		lnErr(w, http.StatusNotFound, "Not found")
	}
}

func (f *fakeLinode) addLocked(domain, rel, target string) linodeRecord {
	f.next++
	rec := linodeRecord{ID: f.next, Type: "TXT", Name: rel, Target: target}
	f.recs[rec.ID] = lnFakeRecord{domain: domain, linodeRecord: rec}
	f.publishLocked(rel + "." + domain)
	return rec
}

// add puts a record in place as if the owner, or an earlier run, made it.
func (f *fakeLinode) add(domain, rel, target string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strconv.FormatInt(f.addLocked(domain, rel, target).ID, 10)
}

func (f *fakeLinode) sorted() []lnFakeRecord {
	out := make([]lnFakeRecord, 0, len(f.recs))
	for _, r := range f.recs {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b lnFakeRecord) int { return int(a.ID - b.ID) })
	return out
}

func (f *fakeLinode) publishLocked(name string) {
	if f.publish != nil {
		f.publish(name, f.contentsLocked(name))
	}
}

func (f *fakeLinode) contentsLocked(name string) []string {
	out := []string{}
	for _, r := range f.sorted() {
		if r.full() == name {
			out = append(out, r.Target)
		}
	}
	return out
}

// contents lists what the records at the full name hold, oldest first.
func (f *fakeLinode) contents(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.contentsLocked(name)
}

func (f *fakeLinode) count() (calls, records int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, len(f.recs)
}

func (f *fakeLinode) set(fn func(f *fakeLinode)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func TestLinodeClient(t *testing.T) {
	ctx := context.Background()
	if p := dnsProviderByID("linode"); p == nil || p.publishWait() != 30*time.Minute || dnsProviderByID("digitalocean").publishWait() != 2*time.Minute {
		t.Fatal("dnsProviderByID")
	}
	for _, ok := range []string{lnTestToken, strings.Repeat("0123456789abcdef", 4)} {
		if msg := checkLinodeToken(ok); msg != "" {
			t.Fatalf("%s refused: %s", ok, msg)
		}
	}
	for _, bad := range []string{"", "short", "with space 0123456789abcdefghij"} {
		if checkLinodeToken(bad) == "" {
			t.Fatalf("%q accepted", bad)
		}
	}
	if !linodeNS("NS5.Linode.com.") || linodeNS("ns1.linode.com.evil.example.") || linodeNS("linode.com.example.") {
		t.Fatal("linodeNS")
	}
	for _, c := range []struct {
		got  string
		want bool
	}{{"_acme-challenge.shop", true}, {"_ACME-challenge.shop.a.test", true}, {"_acme-challenge.shop.a.test.", true},
		{"_acme-challenge", false}, {"_acme-challenge.shop.a.test.a.test", false}, {"", false}} {
		if recordNamed(c.got, "_acme-challenge.shop", "_acme-challenge.shop.a.test") != c.want {
			t.Fatalf("recordNamed(%q)", c.got)
		}
	}

	ln := newFakeLinode(t, lnDomain(1234, "alice.example.test"), lnDomain(1235, "away.example.test"),
		linodeDomain{ID: 1236, Domain: "copy.example.test", Type: "slave", Status: "active"},
		linodeDomain{ID: 1237, Domain: "off.example.test", Type: "master", Status: "disabled"})
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}, LinodeAPI: ln.url(), DoctorDNS: fakeDNS{ns: map[string][]*net.NS{
		"alice.example.test": lnNS, "copy.example.test": lnNS, "off.example.test": lnNS,
		"away.example.test": {{Host: "ns1.linode.com."}, {Host: "ns1.elsewhere.example."}},
	}}})
	c := srv.linodeClient(lnTestToken)
	// Linode serves only active primary domains that public DNS asks it for.
	for name, want := range map[string]string{"alice.example.test": "1234", "away.example.test": "", "copy.example.test": "", "off.example.test": "", "none.example.test": ""} {
		z, err := c.zone(ctx, name)
		if err != nil || (z != nil) != (want != "") || (z != nil && (z.ID != want || z.Name != name)) {
			t.Fatalf("%s: %+v %v", name, z, err)
		}
	}
	calls, _ := ln.count()
	for _, name := range []string{"../../account", "Alice.example.test", "alice..example.test"} {
		if z, err := c.zone(ctx, name); z != nil || err != nil {
			t.Fatalf("%q: %+v %v", name, z, err)
		}
	}
	v1, v2, v3 := strings.Repeat("a", 43), strings.Repeat("b", 43), strings.Repeat("c", 43)
	if _, err := c.addTXT(ctx, "1234", "_acme-challenge.bob.example.test", v1); err == nil {
		t.Fatal("a record outside the domain was sent")
	}
	if _, err := c.addTXT(ctx, "1234", "_acme-challenge.alice.example.test", `x" "y`); err == nil {
		t.Fatal("a value with quotes was sent")
	}
	for _, bad := range [][2]string{{"../1234", "1"}, {"1234", "../1"}, {"01234", "1"}, {"1234", ""}} {
		if err := c.deleteRecord(ctx, bad[0], bad[1]); err == nil {
			t.Fatalf("%v reached a URL", bad)
		}
	}
	if after, _ := ln.count(); after != calls {
		t.Fatalf("%d bad requests reached Linode", after-calls)
	}

	// Records go in under the full name and come back relative.
	name := "_acme-challenge.shop.alice.example.test"
	ln.add("alice.example.test", "_acme-challenge.shop", "the owner's")
	id, err := c.addTXT(ctx, "1234", name, v1)
	if err != nil || !doRecordIDRe.MatchString(id) || !slices.Equal(ln.contents(name), []string{"the owner's", v1}) {
		t.Fatalf("add: %q %v %v", id, err, ln.contents(name))
	}
	// Lists are filtered and paged; a sweep starts from the domain's ID.
	ln.add("alice.example.test", "_acme-challenge", v2)
	ln.add("alice.example.test", "_acme-challenge.shop", v3)
	ln.set(func(f *fakeLinode) { f.perPage = 1 })
	fresh := srv.linodeClient(lnTestToken)
	recs, err := fresh.txtRecords(ctx, "1234", name)
	if err != nil || len(recs) != 3 || recs[1].ID != id || recs[2].Content != v3 {
		t.Fatalf("records: %+v %v", recs, err)
	}
	// At most four pages are read.
	for _, c := range "defg" {
		ln.add("alice.example.test", "_acme-challenge.shop", strings.Repeat(string(c), 43))
	}
	if recs, err := fresh.txtRecords(ctx, "1234", name); err != nil || len(recs) != 3 {
		t.Fatalf("records beyond four pages: %+v %v", recs, err)
	}
	ln.set(func(f *fakeLinode) { f.perPage = 0 })
	if err := c.deleteRecord(ctx, "1234", id); err != nil || slices.Contains(ln.contents(name), v1) {
		t.Fatalf("delete: %v %v", err, ln.contents(name))
	}
	if err := c.deleteRecord(ctx, "1234", id); err != nil {
		t.Fatalf("a record already gone: %v", err)
	}
	// A record Linode files under another name comes back with its ID.
	ln.set(func(f *fakeLinode) { f.misfile = true })
	if id, err := c.addTXT(ctx, "1234", name, v1); err == nil || id == "" || !strings.Contains(err.Error(), "differently than asked") {
		t.Fatalf("misfiled: %q %v", id, err)
	}
	ln.set(func(f *fakeLinode) { f.misfile = false })

	// Linode's reasons are shown, without the token.
	bad := srv.linodeClient(lnWrongToken)
	if _, err := bad.zone(ctx, "alice.example.test"); !dnsAPIRefused(err) || err.Error() != "Linode: Invalid Token: [token]" {
		t.Fatalf("a wrong token: %v", err)
	}
	if _, err := srv.linodeClient(lnReadToken).addTXT(ctx, "1234", name, v1); !dnsAPIRefused(err) || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("a read-only token: %v", err)
	}
	// An answer that does not fit is refused.
	var asked atomic.Int32
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		switch {
		case r.URL.Path == "/domains/77":
			doReply(w, http.StatusOK, linodeDomain{ID: 78, Domain: "alice.example.test"})
		case r.URL.Path == "/domains/79":
			doReply(w, http.StatusOK, linodeDomain{ID: 79, Domain: "../x"})
		case r.Method == http.MethodPost:
			doReply(w, http.StatusOK, linodeRecord{ID: -5, Type: "TXT", Name: "_acme-challenge", Target: v1})
		case r.URL.Path == "/domains":
			doReply(w, http.StatusOK, map[string]any{"data": []linodeDomain{{ID: 0, Domain: "alice.example.test", Type: "master", Status: "active"}}})
		default:
			lnErr(w, http.StatusBadRequest, "first", "", "second", "third", "fourth")
		}
	}))
	defer odd.Close()
	srv.cfg.LinodeAPI = odd.URL
	oc := srv.linodeClient(lnTestToken)
	if _, err := oc.txtRecords(ctx, "77", "_acme-challenge.alice.example.test"); err == nil || err.Error() != "Linode sent an invalid domain" {
		t.Fatalf("another domain: %v", err)
	}
	if _, err := oc.txtRecords(ctx, "79", "_acme-challenge.alice.example.test"); err == nil {
		t.Fatal("a bad domain name was used")
	}
	if _, err := oc.zone(ctx, "alice.example.test"); err == nil || !strings.Contains(err.Error(), "invalid domain ID") {
		t.Fatalf("a bad domain ID: %v", err)
	}
	oc.remember("80", "alice.example.test")
	if id, err := oc.addTXT(ctx, "80", "_acme-challenge.alice.example.test", v1); err == nil || id != "" {
		t.Fatalf("a bad record ID: %q %v", id, err)
	}
	if err := oc.deleteRecord(ctx, "80", "81"); err == nil || err.Error() != "Linode: first; second; third" {
		t.Fatalf("reasons: %v", err)
	}
}

func TestLinodeChecks(t *testing.T) {
	ln := newFakeLinode(t, lnDomain(1234, "alice.example.test"))
	dns := &liveDNS{fakeDNS: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": lnNS}}, txt: map[string][]string{}}
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir(), LinodeAPI: ln.url(), DoctorDNS: dns, ACMEDNSWait: 300 * time.Millisecond,
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} }})
	ctx := context.Background()

	// The token is checked with Linode and saved.
	if code, out := e.alice.do("POST", "/api/v1/ssl/linode", map[string]any{"account": "alice", "token": lnWrongToken}); code != 400 ||
		!strings.Contains(out["error"].(string), "Linode: Invalid Token") || !strings.Contains(out["error"].(string), "Domains scope") {
		t.Fatalf("a wrong token: %d %v", code, out)
	}
	code, out := e.alice.do("POST", "/api/v1/ssl/linode", map[string]any{"account": "alice", "token": lnTestToken})
	if code != 200 || !slices.Equal(toStrings(out["zones"]), []string{"alice.example.test"}) {
		t.Fatalf("save: %d %v", code, out)
	}
	if code, out := e.alice.do("GET", "/api/v1/ssl/linode?account=alice", nil); code != 200 || out["set"] != true {
		t.Fatalf("read: %d %v", code, out)
	}

	is := &acmeissue.Issuer{}
	names, err := e.srv.planChecks(ctx, "alice", "alice.example.test", true, is)
	d, ok := is.DNS.(*apiDNS)
	if err != nil || !ok || d.p.id != "linode" || d.zone.ID != "1234" || len(names) != 2 {
		t.Fatalf("plan: %v %T %v", names, is.DNS, err)
	}
	name := "_acme-challenge.alice.example.test"
	v1 := strings.Repeat("a", 43)
	if err := d.Present(ctx, "alice.example.test", []string{v1}); err != nil {
		t.Fatal(err)
	}
	notes, _ := e.auth.ListACMEDNSRecords(ctx, "alice")
	if len(notes) != 1 || notes[0].Provider != "linode" || notes[0].ZoneID != "1234" || notes[0].RecordID == "" {
		t.Fatalf("notes: %+v", notes)
	}
	if err := d.wait(ctx, "alice.example.test", []string{v1}); err == nil || !strings.Contains(err.Error(), "name servers must be Linode's") {
		t.Fatalf("wait: %v", err)
	}
	if err := d.CleanUp(ctx, "alice.example.test"); err != nil || len(ln.contents(name)) != 0 {
		t.Fatalf("clean-up: %v %v", err, ln.contents(name))
	}

	// What a stopped job left is swept with a fresh client, which learns
	// the domain's name from its ID.
	note := panelauth.ACMEDNSRecord{Account: "alice", Provider: "linode", ZoneID: "1234", Name: name, Content: v1}
	ln.add("alice.example.test", "_acme-challenge", v1)
	_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	if left := e.srv.sweepDNSHost(ctx, "alice", dnsProviderByID("linode"), e.srv.linodeClient(lnTestToken)); len(left) != 0 || len(ln.contents(name)) != 0 {
		t.Fatalf("sweep: %v %v", left, ln.contents(name))
	}
	if code, _ := e.alice.do("POST", "/api/v1/ssl/linode", map[string]any{"account": "alice", "remove": true}); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if n := len(e.audits(t, "ssl-linode")); n != 2 || len(e.audits(t, "ssl-linode-remove")) != 1 {
		t.Fatalf("audits: %d", n)
	}
	audits, _ := e.auth.ListAudit(ctx, 200)
	raw, _ := json.Marshal(audits)
	if strings.Contains(string(raw), "fake-linode-token") {
		t.Fatal("a token in the audit log")
	}
}

// TestLinodeWithPebble gets a wildcard certificate checked over DNS at a
// fake Linode that publishes into Pebble's DNS, which stands for Linode's
// name servers: the resolver here never shows the record, so the wait has
// to ask the name servers.
func TestLinodeWithPebble(t *testing.T) {
	p := acmetest.Start(t, t.TempDir())
	ctx := context.Background()
	hosts := map[string][]string{}
	for i, ns := range lnNS {
		hosts[strings.TrimSuffix(ns.Host, ".")] = []string{"192.0.2." + strconv.Itoa(50+i)}
	}
	dns := &liveDNS{fakeDNS: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": lnNS}, host: hosts}, txt: map[string][]string{}}
	ln := newFakeLinode(t, lnDomain(1234, "alice.example.test"))
	ln.publish = func(name string, values []string) {
		domain := strings.TrimPrefix(name, "_acme-challenge.")
		if len(values) == 0 {
			_ = acmetest.TXT{}.CleanUp(ctx, domain)
			return
		}
		_ = acmetest.TXT{}.Present(ctx, domain, values)
	}
	var asked atomic.Int32
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(),
		ACMEHTTPClient:   p.Client,
		ACMECatalog:      []acmeissue.CA{{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true, Steps: "test"}},
		DoctorDNS:        dns,
		ACMEDNSWait:      5 * time.Second,
		LinodeAPI:        ln.url(),
		LocalIPs:         func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
		NameServerDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			asked.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, "127.0.0.1:8053")
		},
	})
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}
	if code, out := e.alice.do("POST", "/api/v1/ssl/linode", map[string]any{"account": "alice", "token": lnTestToken}); code != 200 {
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
	if _, n := ln.count(); n != 0 || ln.created < 2 || asked.Load() == 0 {
		t.Fatalf("%d records left at Linode, %d made, name servers asked %d times", n, ln.created, asked.Load())
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes left: %+v", notes)
	}
}
