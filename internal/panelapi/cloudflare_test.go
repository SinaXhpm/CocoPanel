package panelapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/acmeissue/acmetest"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Tokens the fake Cloudflare knows.
const (
	cfTestToken = "cfut_Abcdefghij0123456789Abcdefghij0123456789x"
	// sees other.example only
	cfOtherToken = "cfut_Otherzones0123456789Abcdefghij0123456789x"
	// sees every zone but none of their records
	cfZoneToken  = "cfut_Zonesonly0123456789Abcdefghij0123456789x"
	cfWrongToken = "cfut_Wrongtoken0123456789Abcdefghij0123456789x"
)

func testZone(name, status, kind string) cfZone {
	sum := sha256.Sum256([]byte(name))
	return cfZone{ID: hex.EncodeToString(sum[:16]), Name: name, Status: status, Type: kind}
}

// fakeCloudflare answers the parts of Cloudflare's API the panel uses.
type fakeCloudflare struct {
	t     *testing.T
	srv   *httptest.Server
	mu    sync.Mutex
	zones []cfZone
	// sees lists the zones each known token can see.
	sees      map[string][]string
	noRecords map[string]bool
	recs      map[string]fakeRecord
	next      int
	calls     int
	created   int
	down      bool
	// rules are the IP Access rules by ID; noRules lists the tokens that may
	// not change them. writes counts the rules added and removed.
	rules   map[string]fakeRule
	noRules map[string]bool
	writes  int
	// publish, when set, gets a name's TXT values after every change.
	publish func(name string, values []string)
}

type fakeRecord struct {
	zone string
	cfRecord
}

func newFakeCloudflare(t *testing.T, zones ...cfZone) *fakeCloudflare {
	var all []string
	for _, z := range zones {
		all = append(all, z.Name)
	}
	f := &fakeCloudflare{t: t, zones: zones, recs: map[string]fakeRecord{},
		sees:      map[string][]string{cfTestToken: all, cfOtherToken: {"other.example"}, cfZoneToken: all},
		noRecords: map[string]bool{cfZoneToken: true}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCloudflare) url() string { return f.srv.URL + "/client/v4" }

func cfReply(w http.ResponseWriter, code int, result any, errs ...string) {
	list := []map[string]any{}
	for _, m := range errs {
		list = append(list, map[string]any{"code": 1000, "message": m})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": len(errs) == 0, "errors": list, "messages": []any{}, "result": result})
}

func (f *fakeCloudflare) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	for tok := range f.sees {
		if strings.Contains(r.URL.String(), tok) || strings.Contains(string(body), tok) {
			f.t.Errorf("a token left the Authorization header: %s %s", r.URL, body)
		}
	}
	if f.down {
		cfReply(w, http.StatusInternalServerError, nil, "Internal Server Error")
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	seen, known := f.sees[token]
	if !known {
		// Echoes what it got, as some APIs do; the panel must not pass it on.
		cfReply(w, http.StatusForbidden, nil, "Invalid access token "+token)
		return
	}
	path, _ := strings.CutPrefix(r.URL.Path, "/client/v4")
	if r.Method == http.MethodGet && path == "/zones" {
		out := []cfZone{}
		for _, z := range f.zones {
			if z.Name == r.URL.Query().Get("name") && slices.Contains(seen, z.Name) {
				out = append(out, z)
			}
		}
		cfReply(w, http.StatusOK, out)
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 5 && strings.Contains(path, "/firewall/access_rules/rules") {
		f.serveRules(w, r, token, parts, body)
		return
	}
	if len(parts) < 3 || parts[0] != "zones" || parts[2] != "dns_records" {
		cfReply(w, http.StatusNotFound, nil, "No route for that URI")
		return
	}
	i := slices.IndexFunc(f.zones, func(z cfZone) bool { return z.ID == parts[1] })
	if i < 0 || !slices.Contains(seen, f.zones[i].Name) || f.noRecords[token] {
		cfReply(w, http.StatusForbidden, nil, "Authentication error")
		return
	}
	zone := f.zones[i]
	switch {
	case r.Method == http.MethodPost && len(parts) == 3:
		var in struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Content string `json:"content"`
			TTL     int    `json:"ttl"`
		}
		if json.Unmarshal(body, &in) != nil || in.Type != "TXT" || in.TTL != 60 || len(in.Content) < 3 ||
			!strings.HasPrefix(in.Content, `"`) || !strings.HasSuffix(in.Content, `"`) || !strings.HasSuffix(in.Name, "."+zone.Name) {
			cfReply(w, http.StatusBadRequest, nil, "DNS Validation Error")
			return
		}
		f.created++
		cfReply(w, http.StatusOK, f.addLocked(zone.ID, in.Name, in.Content))
	case r.Method == http.MethodGet && len(parts) == 3:
		q := r.URL.Query()
		out := []cfRecord{}
		for _, rec := range f.sorted() {
			if rec.zone == zone.ID && rec.Type == q.Get("type") && rec.Name == q.Get("name") {
				out = append(out, rec.cfRecord)
			}
		}
		cfReply(w, http.StatusOK, out)
	case r.Method == http.MethodDelete && len(parts) == 4:
		rec, ok := f.recs[parts[3]]
		if !ok || rec.zone != zone.ID {
			cfReply(w, http.StatusNotFound, nil, "Record does not exist.")
			return
		}
		delete(f.recs, parts[3])
		f.publishLocked(rec.Name)
		cfReply(w, http.StatusOK, map[string]string{"id": parts[3]})
	default:
		cfReply(w, http.StatusMethodNotAllowed, nil, "Method not allowed")
	}
}

func (f *fakeCloudflare) addLocked(zoneID, name, content string) cfRecord {
	f.next++
	rec := cfRecord{ID: fmt.Sprintf("%032x", f.next), Type: "TXT", Name: name, Content: content}
	f.recs[rec.ID] = fakeRecord{zone: zoneID, cfRecord: rec}
	f.publishLocked(name)
	return rec
}

// add puts a record in place as if the owner, or an earlier run, made it.
func (f *fakeCloudflare) add(zoneID, name, content string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addLocked(zoneID, name, content).ID
}

func (f *fakeCloudflare) sorted() []fakeRecord {
	out := make([]fakeRecord, 0, len(f.recs))
	for _, r := range f.recs {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b fakeRecord) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (f *fakeCloudflare) publishLocked(name string) {
	if f.publish == nil {
		return
	}
	vals := []string{}
	for _, r := range f.sorted() {
		if r.Name == name {
			vals = append(vals, txtValue(r.Content))
		}
	}
	f.publish(name, vals)
}

// contents lists what the records at name hold, oldest first.
func (f *fakeCloudflare) contents(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, r := range f.sorted() {
		if r.Name == name {
			out = append(out, r.Content)
		}
	}
	return out
}

func (f *fakeCloudflare) count() (calls, records int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, len(f.recs)
}

func (f *fakeCloudflare) createdCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.created
}

func (f *fakeCloudflare) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

// noTokens fails when a Cloudflare token shows up in v.
func noTokens(t *testing.T, what string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	for _, tok := range []string{cfTestToken, cfOtherToken, cfZoneToken, cfWrongToken} {
		if strings.Contains(string(raw), tok) {
			t.Fatalf("%s holds a Cloudflare token: %s", what, raw)
		}
	}
}

func (e *certEnv) reseller(t *testing.T, name string) *testClient {
	ctx := context.Background()
	sec, err := e.auth.CreateUser(ctx, name, panelauth.RoleReseller, name, "Password-1234!", "")
	if err != nil {
		t.Fatal(err)
	}
	now, _ := panelauth.ComputeTOTP(sec, time.Now())
	if err := e.auth.EnableTOTP(ctx, name, now); err != nil {
		t.Fatal(err)
	}
	next, _ := panelauth.ComputeTOTP(sec, time.Now().Add(30*time.Second))
	return login(t, e.srv.Handler(), name, "Password-1234!", next)
}

func bearerDo(h http.Handler, token, method, path string, body any) (int, map[string]any) {
	var b bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, path, &b)
	r.RemoteAddr = "203.0.113.5:1"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestCloudflareTokenFormat(t *testing.T) {
	for _, ok := range []string{cfTestToken, "cfat_Abcdefghij0123456789Abcdefghij0123456789x",
		"Abcdefghij-0123456789_abcdefghij012345678"} {
		if msg := checkCloudflareToken(ok); msg != "" {
			t.Fatalf("%s refused: %s", ok, msg)
		}
	}
	for _, key := range []string{"0123456789abcdef0123456789abcdef01234", "cfk_Abcdefghij0123456789Abcdefghij0123456789x"} {
		if msg := checkCloudflareToken(key); !strings.Contains(msg, "Global API Key") {
			t.Fatalf("Global API Key %s: %q", key, msg)
		}
	}
	for _, bad := range []string{"", "short", "with space 0123456789abcdefghij", "quote\"0123456789abcdefghij", "line\n0123456789abcdefghij", strings.Repeat("a", 401)} {
		if checkCloudflareToken(bad) == "" {
			t.Fatalf("%q accepted", bad)
		}
	}
	if txtValue(`"abc"`) != "abc" || txtValue("abc") != "abc" || txtValue(`"`) != `"` {
		t.Fatal("txtValue")
	}
}

func TestCloudflareClientLimits(t *testing.T) {
	ctx := context.Background()
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}})
	client := func(base string) *cfClient {
		srv.cfg.CloudflareAPI = base
		return srv.cloudflareClient(cfTestToken)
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
		_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"`+strings.Repeat("a", 2<<20)+`"}]}`)
	}))
	defer huge.Close()
	if _, err := client(huge.URL).zone(ctx, "alice.example.test"); err == nil || !strings.Contains(err.Error(), "unreadable answer") {
		t.Fatalf("huge answer: %v", err)
	}
	// IDs from an answer are checked before they reach a URL.
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			cfReply(w, http.StatusOK, cfRecord{ID: "../../user/tokens"})
			return
		}
		cfReply(w, http.StatusOK, []cfZone{{ID: "../../accounts", Name: "alice.example.test", Status: "active", Type: "full"}})
	}))
	defer odd.Close()
	c := client(odd.URL)
	if z, err := c.zone(ctx, "alice.example.test"); z != nil || err != nil {
		t.Fatalf("a zone with a bad ID was used: %+v %v", z, err)
	}
	zid := testZone("alice.example.test", "active", "full").ID
	if _, err := c.addTXT(ctx, zid, "_acme-challenge.alice.example.test", strings.Repeat("a", 43)); err == nil {
		t.Fatal("a record ID with a path was accepted")
	}
	if err := c.deleteRecord(ctx, "../zones", zid); err == nil {
		t.Fatal("a bad zone ID reached a URL")
	}
	if _, err := c.addTXT(ctx, zid, "_acme-challenge.alice.example.test", `x" "y`); err == nil {
		t.Fatal("a value with quotes was sent")
	}
	// Text from an answer never carries the token, nor a part of it: the
	// whole token, its head, its tail, or a token cut off by the length limit.
	for _, echo := range []string{cfTestToken, cfTestToken[:12], cfTestToken[30:], strings.Repeat("x", 960) + cfTestToken} {
		echoes := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			cfReply(w, http.StatusForbidden, nil, "Invalid access token "+echo)
		}))
		_, err := client(echoes.URL).zone(ctx, "alice.example.test")
		echoes.Close()
		if !dnsAPIRefused(err) || !strings.HasPrefix(err.Error(), "Cloudflare: ") {
			t.Fatalf("echo: %v", err)
		}
		for i := 0; i+8 <= len(cfTestToken); i++ {
			if strings.Contains(err.Error(), cfTestToken[i:i+8]) {
				t.Fatalf("part of the token in %q", err)
			}
		}
	}
}

func TestCloudflareTokenEndpoints(t *testing.T) {
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"),
		testZone("bob.example.test", "active", "full"), testZone("other.example", "active", "full"))
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir(), CloudflareAPI: cf.url()})
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["shop.alice.example.test","away.example.org"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	var answers []map[string]any
	do := func(c *testClient, method, path string, body any) (int, map[string]any) {
		code, out := c.do(method, path, body)
		answers = append(answers, out)
		return code, out
	}
	set := func(c *testClient, account, token string) (int, map[string]any) {
		return do(c, "POST", "/api/v1/ssl/cloudflare", map[string]any{"account": account, "token": token})
	}

	code, out := do(e.alice, "GET", "/api/v1/ssl/cloudflare?account=alice", nil)
	if code != 200 || out["set"] != false || len(out["domains"].([]any)) != 0 {
		t.Fatalf("before: %d %v", code, out)
	}
	// Bad input is refused before Cloudflare is asked.
	for _, bad := range []map[string]any{
		{"account": "alice", "token": "0123456789abcdef0123456789abcdef01234"},
		{"account": "alice", "token": "with spaces 0123456789abcdefghij"},
		{"account": "alice"},
		{"account": "alice", "token": cfTestToken, "remove": true},
		{"account": "alice", "token": cfTestToken, "zone": "alice.example.test"},
	} {
		if code, out := do(e.alice, "POST", "/api/v1/ssl/cloudflare", bad); code != 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if calls, _ := cf.count(); calls != 0 {
		t.Fatalf("Cloudflare was asked about bad input: %d calls", calls)
	}
	// Other tenants' accounts are out of reach.
	if code, _ := set(e.alice, "bob", cfTestToken); code != 403 {
		t.Fatalf("set on another tenant's account: %d", code)
	}
	if code, _ := do(e.alice, "GET", "/api/v1/ssl/cloudflare?account=bob", nil); code != 403 {
		t.Fatalf("read another tenant's account: %d", code)
	}
	if code, _ := do(e.alice, "POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "bob", "remove": true}); code != 403 {
		t.Fatalf("remove on another tenant's account: %d", code)
	}
	if code, _ := set(e.alice, "nobody", cfTestToken); code != 404 {
		t.Fatalf("unknown account: %d", code)
	}

	// Tokens that do not help are refused with Cloudflare's reason.
	if code, out := set(e.alice, "alice", cfWrongToken); code != 400 || !strings.Contains(out["error"].(string), "Cloudflare: Invalid access token") {
		t.Fatalf("a token Cloudflare refuses: %d %v", code, out)
	}
	for _, tok := range []string{cfOtherToken, cfZoneToken} {
		if code, out := set(e.alice, "alice", tok); code != 400 || !strings.Contains(out["error"].(string), "Zone > DNS > Edit") {
			t.Fatalf("a token that reaches no domain: %d %v", code, out)
		}
	}
	cf.setDown(true)
	if code, out := set(e.alice, "alice", cfTestToken); code != 502 {
		t.Fatalf("Cloudflare down: %d %v", code, out)
	}
	cf.setDown(false)
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "alice"); ok {
		t.Fatal("a refused token was saved")
	}

	// The right token covers the domain and its subdomain; bob's zone is
	// not alice's business, and away.example.org is not at Cloudflare.
	code, out = set(e.alice, "alice", " "+cfTestToken+"\n")
	if code != 200 || out["set"] != true || !slices.Equal(toStrings(out["zones"]), []string{"alice.example.test"}) ||
		!slices.Equal(toStrings(out["domains"]), []string{"alice.example.test", "shop.alice.example.test"}) {
		t.Fatalf("save: %d %v", code, out)
	}
	code, out = do(e.alice, "GET", "/api/v1/ssl/cloudflare?account=alice", nil)
	if code != 200 || out["set"] != true || len(toStrings(out["domains"])) != 2 || out["updated_at"].(float64) == 0 {
		t.Fatalf("read: %d %v", code, out)
	}
	if raw, _ := e.auth.GetMeta(ctx, "cloudflare:alice"); strings.Contains(raw, cfTestToken) {
		t.Fatal("the token is stored in the clear")
	}
	// A read-only API token may look but not change.
	_, out = do(e.alice, "POST", "/api/v1/tokens", map[string]any{"name": "monitor", "read_only": true})
	ro, _ := out["token"].(string)
	if code, _ := bearerDo(e.srv.Handler(), ro, "GET", "/api/v1/ssl/cloudflare?account=alice", nil); code != 200 {
		t.Fatalf("read with a read-only token: %d", code)
	}
	if code, _ := bearerDo(e.srv.Handler(), ro, "POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "remove": true}); code != 403 {
		t.Fatalf("change with a read-only token: %d", code)
	}

	// Resellers manage the tokens of their own accounts only.
	seller := e.reseller(t, "seller2")
	if code, _ := do(seller, "GET", "/api/v1/ssl/cloudflare?account=alice", nil); code != 403 {
		t.Fatalf("a reseller read another reseller's account: %d", code)
	}
	if code, _ := do(seller, "POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "remove": true}); code != 403 {
		t.Fatalf("a reseller removed another reseller's token: %d", code)
	}
	if code, out := set(seller, "bob", cfTestToken); code != 200 || !slices.Equal(toStrings(out["domains"]), []string{"bob.example.test"}) {
		t.Fatalf("reseller's own account: %d %v", code, out)
	}

	code, out = do(e.alice, "POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "remove": true})
	if code != 200 || out["set"] != false {
		t.Fatalf("remove: %d %v", code, out)
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "alice"); ok {
		t.Fatal("the token is still saved")
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "bob"); !ok {
		t.Fatal("removing alice's token removed bob's")
	}

	audits, _ := e.auth.ListAudit(ctx, 200)
	// Three refused, one while Cloudflare was down, two saved.
	if len(e.audits(t, "ssl-cloudflare")) != 6 || len(e.audits(t, "ssl-cloudflare-remove")) != 1 {
		t.Fatalf("audits: %+v", audits)
	}
	noTokens(t, "an answer", answers)
	noTokens(t, "the audit log", audits)
	noTokens(t, "the agent's requests", e.agentLog())
}

func TestCloudflareTokenChecksLimited(t *testing.T) {
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"))
	e := newCertEnv(t, Config{CloudflareAPI: cf.url()})
	// Checks Cloudflare refused and checks it did not answer both count.
	for i := range dnsTokenChecksPerHour + 1 {
		want := 400
		cf.setDown(i%2 == 0)
		if i%2 == 0 {
			want = 502
		}
		if i == dnsTokenChecksPerHour {
			want = 429
		}
		code, out := e.alice.do("POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "token": cfWrongToken})
		if code != want {
			t.Fatalf("check %d: %d %v", i+1, code, out)
		}
	}
	if calls, _ := cf.count(); calls != dnsTokenChecksPerHour {
		t.Fatalf("Cloudflare asked %d times", calls)
	}
}

func TestCloudflareChecksChosen(t *testing.T) {
	cf := newFakeCloudflare(t,
		testZone("alice.example.test", "active", "full"),
		testZone("example.test", "active", "full"),
		testZone("shop.alice.example.test", "pending", "full"),
		testZone("partial.example.org", "active", "partial"))
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(),
		CloudflareAPI:    cf.url(),
		DoctorDNS: fakeDNS{host: map[string][]string{
			"alice.example.test":          {"104.16.1.1"},
			"www.alice.example.test":      {"104.16.1.1"},
			"mail.alice.example.test":     {"198.51.100.9"},
			"shop.alice.example.test":     {"203.0.113.10"},
			"www.shop.alice.example.test": {"203.0.113.10"},
		}},
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} },
	})
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["shop.alice.example.test","deep.shop.alice.example.test","partial.example.org","local.example.net"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	plan := func(domain string, wildcard bool) ([]string, acmeissue.DNSSolver, error) {
		is := &acmeissue.Issuer{}
		names, err := e.srv.planChecks(ctx, "alice", domain, wildcard, is)
		return names, is.DNS, err
	}
	local := func(domain string) {
		t.Helper()
		if _, dns, err := plan(domain, true); err != nil || dns == nil {
			t.Fatalf("%s: %v", domain, err)
		} else if _, ok := dns.(agentDNS); !ok {
			t.Fatalf("%s: checked with %T, not on this server", domain, dns)
		}
	}
	atCloudflare := func(domain string, wildcard bool, zone string, want ...string) {
		t.Helper()
		names, dns, err := plan(domain, wildcard)
		d, ok := dns.(*apiDNS)
		if err != nil || !ok || d.zone.Name != zone || !slices.Equal(names, want) {
			t.Fatalf("%s: %v %T %v", domain, names, dns, err)
		}
	}

	// Without a token nothing changes, and Cloudflare is not asked.
	local("alice.example.test")
	if _, _, err := plan("alice.example.test", false); err == nil || !strings.Contains(err.Error(), "points to 104.16.1.1") {
		t.Fatalf("a domain pointing elsewhere: %v", err)
	}
	if calls, _ := cf.count(); calls != 0 {
		t.Fatalf("Cloudflare was asked without a token: %d", calls)
	}

	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken, Zones: []string{"alice.example.test"},
		Domains: []string{"alice.example.test", "shop.alice.example.test", "deep.shop.alice.example.test"}})
	// Behind Cloudflare's proxy: www goes the same way and comes along,
	// mail points elsewhere and is left out.
	atCloudflare("alice.example.test", false, "alice.example.test", "alice.example.test", "www.alice.example.test")
	atCloudflare("alice.example.test", true, "alice.example.test", "alice.example.test", "*.alice.example.test")
	// A domain that points here keeps HTTP-01.
	if names, dns, err := plan("shop.alice.example.test", false); err != nil || dns != nil ||
		!slices.Equal(names, []string{"shop.alice.example.test", "www.shop.alice.example.test"}) {
		t.Fatalf("pointing here: %v %T %v", names, dns, err)
	}
	// The longest active zone holds a name: not the pending shop zone, not
	// the shorter example.test.
	atCloudflare("shop.alice.example.test", true, "alice.example.test", "shop.alice.example.test", "*.shop.alice.example.test")
	atCloudflare("deep.shop.alice.example.test", true, "alice.example.test", "deep.shop.alice.example.test", "*.deep.shop.alice.example.test")
	// A partial (CNAME) setup is not where public DNS looks; a domain not
	// at Cloudflare stays on this server.
	local("partial.example.org")
	local("local.example.net")

	// Cloudflare not answering: a covered domain fails with the reason,
	// any other goes on as before.
	cf.setDown(true)
	if _, _, err := plan("alice.example.test", true); err == nil || !strings.Contains(err.Error(), "Cloudflare: Internal Server Error") {
		t.Fatalf("Cloudflare down: %v", err)
	}
	local("local.example.net")
	cf.srv.Close()
	_, _, err := plan("alice.example.test", true)
	if err == nil || !strings.Contains(err.Error(), "Cloudflare did not answer") {
		t.Fatalf("Cloudflare unreachable: %v", err)
	}
	noTokens(t, "an error", err.Error())
}

func TestCloudflareRecordsRemoved(t *testing.T) {
	zone := testZone("alice.example.test", "active", "full")
	cf := newFakeCloudflare(t, zone)
	dns := &liveDNS{txt: map[string][]string{}}
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir(), CloudflareAPI: cf.url(), DoctorDNS: dns, ACMEDNSWait: 500 * time.Millisecond})
	ctx := context.Background()
	name := "_acme-challenge.alice.example.test"
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken, Domains: []string{"alice.example.test"}})
	// The owner's own record at the same name is never touched.
	cf.add(zone.ID, name, `"owner's value"`)

	d, err := e.srv.outsideDNS(ctx, "alice", "alice.example.test")
	if err != nil || d == nil || d.zone.ID != zone.ID {
		t.Fatalf("solver: %+v %v", d, err)
	}
	v1, v2 := strings.Repeat("a", 43), strings.Repeat("b", 43)
	if err := d.Present(ctx, "alice.example.test", []string{v1, v2}); err != nil {
		t.Fatal(err)
	}
	if got := cf.contents(name); !slices.Equal(got, []string{`"owner's value"`, `"` + v1 + `"`, `"` + v2 + `"`}) {
		t.Fatalf("records: %v", got)
	}
	notes, _ := e.auth.ListACMEDNSRecords(ctx, "alice")
	if len(notes) != 2 || notes[0].RecordID == "" || notes[0].ZoneID != zone.ID {
		t.Fatalf("notes: %+v", notes)
	}
	// Public DNS never shows them (the name servers are elsewhere): the
	// wait says so, and the records still go.
	err = d.wait(ctx, "alice.example.test", []string{v1, v2})
	if err == nil || !strings.Contains(err.Error(), "name servers must be Cloudflare's") {
		t.Fatalf("wait: %v", err)
	}
	if err := d.CleanUp(ctx, "alice.example.test"); err != nil {
		t.Fatal(err)
	}
	if got := cf.contents(name); !slices.Equal(got, []string{`"owner's value"`}) {
		t.Fatalf("after clean-up: %v", got)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 || len(e.srv.dnsHosts.live) != 0 {
		t.Fatalf("notes after clean-up: %+v", notes)
	}
	// Nothing is written outside the zone, and only check values are.
	if err := d.Present(ctx, "bob.example.test", []string{v1}); err == nil {
		t.Fatal("a record outside the zone")
	}
	if err := d.Present(ctx, "alice.example.test", []string{`x" "y`}); err == nil {
		t.Fatal("a value that is not a check value")
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes for refused records: %+v", notes)
	}
}

func TestCloudflareLeftoversRemoved(t *testing.T) {
	zone := testZone("alice.example.test", "active", "full")
	cf := newFakeCloudflare(t, zone)
	e := newCertEnv(t, Config{CloudflareAPI: cf.url()})
	ctx := context.Background()
	name := "_acme-challenge.alice.example.test"
	val := func(c string) string { return strings.Repeat(c, 43) }
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken, Domains: []string{"alice.example.test"}})
	cf.add(zone.ID, name, `"owner's value"`)
	// What a job stopped by a restart noted: a record with its ID, one whose
	// ID never came back, and one Cloudflare never made.
	note := panelauth.ACMEDNSRecord{Account: "alice", Provider: "cloudflare", ZoneID: zone.ID, Name: name}
	r1 := cf.add(zone.ID, name, `"`+val("a")+`"`)
	cf.add(zone.ID, name, `"`+val("b")+`"`)
	for _, n := range []struct{ id, value string }{{r1, val("a")}, {"", val("b")}, {"", val("c")}} {
		note.RecordID, note.Content = n.id, n.value
		_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	}
	// A running job's record is left to that job.
	note.RecordID, note.Content = cf.add(zone.ID, name, `"`+val("d")+`"`), val("d")
	running, _ := e.srv.noteDNSRecord(ctx, note)

	e.srv.renewDue(ctx, time.Now())
	if got := cf.contents(name); !slices.Equal(got, []string{`"owner's value"`, `"` + val("d") + `"`}) {
		t.Fatalf("after the sweep: %v", got)
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 1 || notes[0].ID != running {
		t.Fatalf("notes after the sweep: %+v", notes)
	}
	// Once that job is gone, a sweep removes what it left.
	e.srv.releaseDNSRecord(running)
	e.srv.renewDue(ctx, time.Now())
	if got := cf.contents(name); !slices.Equal(got, []string{`"owner's value"`}) {
		t.Fatalf("after the job: %v", got)
	}

	// Records the token can no longer remove are tried again, and
	// forgotten after a week.
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfZoneToken, Domains: []string{"alice.example.test"}})
	note.Content, note.RecordID = val("e"), cf.add(zone.ID, name, `"`+val("e")+`"`)
	_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	note.Content, note.RecordID, note.Created = val("f"), cf.add(zone.ID, name, `"`+val("f")+`"`), time.Now().Add(-8*24*time.Hour).Unix()
	_, _ = e.auth.AddACMEDNSRecord(ctx, note)
	left := e.srv.sweepDNSHost(ctx, "alice", dnsProviderByID("cloudflare"), e.srv.cloudflareClient(cfZoneToken))
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); !slices.Equal(left, []string{name}) || len(notes) != 1 || notes[0].Content != val("e") {
		t.Fatalf("records that cannot be removed: %v %+v", left, notes)
	}
	// Without a token nothing can remove them: the notes are dropped.
	_ = e.auth.DeleteDNSToken(ctx, "cloudflare", "alice")
	e.srv.renewDue(ctx, time.Now())
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
		t.Fatalf("notes without a token: %+v", notes)
	}
}

func TestCloudflareForgottenWithAccount(t *testing.T) {
	zone := testZone("alice.example.test", "active", "full")
	cf := newFakeCloudflare(t, zone)
	e := newCertEnv(t, Config{CloudflareAPI: cf.url()})
	ctx := context.Background()
	name := "_acme-challenge.alice.example.test"
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken, Domains: []string{"alice.example.test"}})
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "bob", panelauth.DNSToken{Token: cfTestToken, Domains: []string{"bob.example.test"}})
	value := strings.Repeat("a", 43)
	id := cf.add(zone.ID, name, `"`+value+`"`)
	_, _ = e.auth.AddACMEDNSRecord(ctx, panelauth.ACMEDNSRecord{Account: "alice", Provider: "cloudflare", ZoneID: zone.ID, RecordID: id, Name: name, Content: value})

	if code, out := e.root(t).do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "alice"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "alice"); ok {
		t.Fatal("the token outlived its account")
	}
	if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 || len(cf.contents(name)) != 0 {
		t.Fatalf("left behind: %+v %v", notes, cf.contents(name))
	}
	if _, ok, _ := e.auth.GetDNSToken(ctx, "cloudflare", "bob"); !ok {
		t.Fatal("another account's token went too")
	}
}

// TestCloudflareWithPebble gets certificates checked over DNS at a fake
// Cloudflare that publishes into Pebble's DNS: a domain behind Cloudflare's
// proxy, its wildcard, and a check the CA fails. Every record is removed.
func TestCloudflareWithPebble(t *testing.T) {
	p := acmetest.Start(t, t.TempDir())
	ctx := context.Background()
	dns := &liveDNS{fakeDNS: fakeDNS{host: map[string][]string{
		"alice.example.test":      {"104.16.1.1"},
		"www.alice.example.test":  {"104.16.1.1"},
		"mail.alice.example.test": {"127.0.0.1"},
	}}, txt: map[string][]string{}}
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"), testZone("example.org", "active", "full"))
	// toCA off: the record shows in the panel's DNS but never at the CA.
	var toCA atomic.Bool
	toCA.Store(true)
	cf.publish = func(name string, values []string) {
		dns.mu.Lock()
		dns.txt[name] = values
		dns.mu.Unlock()
		domain := strings.TrimPrefix(name, "_acme-challenge.")
		switch {
		case len(values) == 0:
			_ = acmetest.TXT{}.CleanUp(ctx, domain)
		case toCA.Load():
			_ = acmetest.TXT{}.Present(ctx, domain, values)
		}
	}
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(),
		ACMEHTTPClient:   p.Client,
		ACMECatalog:      []acmeissue.CA{{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true, Steps: "test"}},
		DoctorDNS:        dns,
		ACMEDNSWait:      2 * time.Second,
		CloudflareAPI:    cf.url(),
		LocalIPs:         func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	})
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}
	if code, out := e.alice.do("POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "token": cfTestToken}); code != 200 {
		t.Fatalf("token: %d %v", code, out)
	}
	clean := func(what string) {
		t.Helper()
		if _, n := cf.count(); n != 0 {
			t.Fatalf("%s: %d records left at Cloudflare", what, n)
		}
		if notes, _ := e.auth.ListACMEDNSRecords(ctx, ""); len(notes) != 0 {
			t.Fatalf("%s: notes left: %+v", what, notes)
		}
	}

	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 202 {
		t.Fatalf("issue: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	rec, _, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	if rec.State != "ok" || rec.CA != "pebble" || !slices.Equal(rec.Names, []string{"alice.example.test", "www.alice.example.test", "mail.alice.example.test"}) {
		t.Fatalf("record: %+v", rec)
	}
	clean("issued")
	if n := cf.createdCount(); n < 3 || len(e.actions("set-acme-challenge")) != 0 || len(e.actions("install-tls-certificate")) != 1 {
		t.Fatalf("%d records made at Cloudflare; agent: %v", n, e.agentLog())
	}

	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test", "wildcard": true}); code != 202 {
		t.Fatalf("wildcard: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	rec, _, _ = e.auth.GetTLSCert(ctx, "alice.example.test")
	if rec.State != "ok" || !rec.Wildcard || !slices.Equal(rec.Names, []string{"alice.example.test", "*.alice.example.test"}) {
		t.Fatalf("wildcard record: %+v", rec)
	}
	clean("wildcard")

	// The CA does not see the record: the check fails, and the records go.
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["shop.example.org"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	toCA.Store(false)
	e.srv.runIssue("alice", "shop.example.org", "alice")
	failed, _, _ := e.auth.GetTLSCert(ctx, "shop.example.org")
	if failed.State != "failed" || !strings.Contains(failed.LastError, "shop.example.org") {
		t.Fatalf("failed check: %+v", failed)
	}
	t.Logf("failed check: %s", failed.LastError)
	clean("failed check")
	certs, _ := e.auth.ListTLSCerts(ctx, "")
	noTokens(t, "a certificate record", certs)
	noTokens(t, "the agent's requests", e.agentLog())
}
