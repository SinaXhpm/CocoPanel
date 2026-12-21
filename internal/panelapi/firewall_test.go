package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// fakeFirewall plays the agent's side (cmd/coco-agent/src/firewall.rs):
// one change on trial at a time, refused when the admin allow list leaves
// the client out unless AcceptLockout, kept only for a client the rules
// let in. The trial lives here, not in the panel.
type fakeFirewall struct {
	mu        sync.Mutex
	committed map[string]any
	trial     map[string]any
	undone    map[string]any
	next      int
	refuse    string
	extra     map[string]any
	reqs      []map[string]any
}

func fwDetails(v map[string]any) (agentclient.Response, error) {
	b, _ := json.Marshal(v)
	return agentclient.Response{OK: true, Details: b}, nil
}

// shutOut reports whether the spec's admin allow list leaves ip out.
func shutOut(spec any, ip any) bool {
	m, _ := spec.(map[string]any)
	cidrs, _ := m["AdminAllowCidrs"].([]any)
	if len(cidrs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(fmt.Sprint(ip))
	if err != nil {
		return true
	}
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(fmt.Sprint(c)); err == nil && p.Contains(addr) {
			return false
		}
	}
	return true
}

func (f *fakeFirewall) answer(req map[string]any) (agentclient.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	refused := func(why string) (agentclient.Response, error) {
		return fwDetails(map[string]any{"refused": why})
	}
	switch req["Action"] {
	case "firewall-status":
		out := map[string]any{"committed": f.committed, "trial": f.trial, "last_undone": f.undone,
			"countries": nil, "managed": true, "trial_secs": 120, "now": time.Now().Unix()}
		for k, v := range f.extra {
			out[k] = v
		}
		return fwDetails(out)
	case "apply-firewall":
		if f.refuse != "" {
			return refused(f.refuse)
		}
		locked := req["ClientIp"] != nil && shutOut(req["Spec"], req["ClientIp"])
		if req["DryRun"] == true {
			return fwDetails(map[string]any{"dry_run": true, "warnings": []string{}, "lockout": locked})
		}
		if f.trial != nil {
			return fwDetails(map[string]any{"refused": "another firewall change is on trial; confirm or undo it first", "pending": f.trial["id"]})
		}
		if locked && req["AcceptLockout"] != true {
			return fwDetails(map[string]any{"refused": "this change would shut your address out of the panel", "lockout": true,
				"warnings": []string{"Under these rules your address could not open a new connection to the panel."}})
		}
		f.next++
		f.trial = map[string]any{"id": fmt.Sprintf("%016x", 0xabcdef00+f.next), "spec": req["Spec"], "deadline": time.Now().Unix() + 120}
		if l, ok := req["Label"].(string); ok {
			f.trial["label"] = l
		}
		return fwDetails(map[string]any{"trial": f.trial, "warnings": []string{}})
	case "confirm-firewall":
		if f.trial == nil || f.trial["id"] != req["Trial"] {
			return refused("this change is no longer on trial")
		}
		if shutOut(f.trial["spec"], req["ClientIp"]) {
			return refused("under the new rules your address could not open a new connection to the panel")
		}
		f.committed = map[string]any{"spec": f.trial["spec"], "label": f.trial["label"], "at": time.Now().Unix()}
		f.trial = nil
		return fwDetails(map[string]any{"confirmed": req["Trial"], "committed": f.committed})
	case "undo-firewall":
		if f.trial == nil || f.trial["id"] != req["Trial"] {
			return refused("this change is no longer on trial")
		}
		f.undoLocked("undone from the panel")
		return fwDetails(map[string]any{"undone": req["Trial"]})
	case "update-countries":
		return fwDetails(map[string]any{"started": true})
	}
	return agentclient.Response{OK: true}, nil
}

func (f *fakeFirewall) undoLocked(reason string) {
	f.undone = map[string]any{"id": f.trial["id"], "at": time.Now().Unix(), "reason": reason, "label": f.trial["label"]}
	f.trial = nil
}

// timerUndo is the trial's systemd timer running out.
func (f *fakeFirewall) timerUndo() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.undoLocked("not confirmed in time")
}

func (f *fakeFirewall) last(action string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.reqs) - 1; i >= 0; i-- {
		if f.reqs[i]["Action"] == action {
			return f.reqs[i]
		}
	}
	return nil
}

func (f *fakeFirewall) count(action string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.reqs {
		if r["Action"] == action {
			n++
		}
	}
	return n
}

func newFirewallEnv(t *testing.T) (*certEnv, *fakeFirewall) {
	e := newCertEnv(t, Config{})
	f := &fakeFirewall{}
	e.hook = f.answer
	return e, f
}

var officeSpec = map[string]any{"SshPort": 22, "AdminAllowCidrs": []string{"192.0.2.0/24"}, "TcpPorts": []int{25, 80, 443},
	"BlockedCountries": []string{"CN"}, "CountryScope": "logins", "RestrictOutboundSmtp": false}

func TestFirewallIsAdminOnly(t *testing.T) {
	e, f := newFirewallEnv(t)
	ctx := context.Background()
	h := e.srv.Handler()
	sec, _ := e.auth.CreateUser(ctx, "seller1", panelauth.RoleReseller, "seller1", "Password-1234!", "")
	totp, _ := panelauth.ComputeTOTP(sec, time.Now())
	if err := e.auth.EnableTOTP(ctx, "seller1", totp); err != nil {
		t.Fatal(err)
	}
	next, _ := panelauth.ComputeTOTP(sec, time.Now().Add(30*time.Second))
	seller := login(t, h, "seller1", "Password-1234!", next)
	calls := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/firewall", nil},
		{"POST", "/api/v1/firewall", map[string]any{"spec": officeSpec, "port": 2087}},
		{"POST", "/api/v1/firewall/confirm", map[string]any{"trial": "00112233445566aa", "port": 2087}},
		{"POST", "/api/v1/firewall/undo", map[string]any{"trial": "00112233445566aa"}},
		{"POST", "/api/v1/firewall/profiles", map[string]any{"name": "x", "spec": officeSpec}},
		{"POST", "/api/v1/firewall/profiles/delete", map[string]any{"name": "x"}},
		{"POST", "/api/v1/firewall/profiles/apply", map[string]any{"name": "x", "port": 2087}},
		{"POST", "/api/v1/firewall/countries/update", map[string]any{}},
		{"POST", "/api/v1/services", map[string]any{"kind": "firewall", "firewall": officeSpec}},
	}
	for _, c := range calls {
		for _, who := range []*testClient{e.alice, seller} {
			if code, out := who.do(c.method, c.path, c.body); code != 403 {
				t.Fatalf("%s %s by a non-admin: %d %v", c.method, c.path, code, out)
			}
		}
	}
	// Nor with an admin's API token: firewall changes need a signed-in admin.
	raw, err := e.auth.CreateAPIToken(ctx, "root", "ci", false, "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		body := ""
		if c.body != nil {
			b, _ := json.Marshal(c.body)
			body = string(b)
		}
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(body))
		r.RemoteAddr = "203.0.113.5:1"
		r.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s %s with a token: %d %s", c.method, c.path, w.Code, w.Body.String())
		}
	}
	if len(f.reqs) != 0 {
		t.Fatalf("the agent was asked: %v", f.reqs)
	}
	if code, out := e.root(t).do("GET", "/api/v1/firewall", nil); code != 200 {
		t.Fatalf("admin: %d %v", code, out)
	}
}

func TestFirewallChangesRunOnTrial(t *testing.T) {
	e, f := newFirewallEnv(t)
	root := e.root(t)

	// The port the browser uses is required: without it the agent could
	// not check that the admin keeps reaching the panel.
	if code, _ := root.do("POST", "/api/v1/firewall", map[string]any{"spec": officeSpec}); code != 400 {
		t.Fatalf("no port: %d", code)
	}
	// Unknown fields are refused.
	if code, _ := root.do("POST", "/api/v1/firewall", map[string]any{"spec": map[string]any{"OpenEverything": true}, "port": 2087}); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	if f.count("apply-firewall") != 0 {
		t.Fatal("a bad request reached the agent")
	}

	// 203.0.113.5 is not in the allow list: refused, with the reason.
	code, out := root.do("POST", "/api/v1/firewall", map[string]any{"spec": officeSpec, "port": 2087})
	if code != 409 || out["lockout"] != true || !strings.Contains(fmt.Sprint(out["error"]), "shut your address out") {
		t.Fatalf("lockout: %d %v", code, out)
	}
	req := f.last("apply-firewall")
	if req["ClientIp"] != "203.0.113.5" || req["ClientPort"] != float64(2087) || req["AcceptLockout"] != nil {
		t.Fatalf("sent %v", req)
	}
	if a := e.audits(t, "firewall-apply"); len(a) != 1 || a[0].Status != "refused" {
		t.Fatalf("audit: %+v", a)
	}
	// Accepted on purpose: on trial.
	code, out = root.do("POST", "/api/v1/firewall", map[string]any{"spec": officeSpec, "port": 2087, "accept_lockout": true})
	trial, _ := out["trial"].(map[string]any)
	id, _ := trial["id"].(string)
	if code != 200 || !trialIDRe.MatchString(id) {
		t.Fatalf("apply: %d %v", code, out)
	}
	spec := f.last("apply-firewall")["Spec"].(map[string]any)
	if spec["RestrictOutboundSmtp"] != false || spec["CountryScope"] != "logins" || fmt.Sprint(spec["BlockedCountries"]) != "[CN]" {
		t.Fatalf("spec sent: %v", spec)
	}
	if a := e.audits(t, "firewall-apply"); len(a) != 2 || a[0].Status != "on trial" || a[0].Target != "trial "+id || a[0].SourceIP != "203.0.113.5" {
		t.Fatalf("audit: %+v", a)
	}
	// One change at a time.
	if code, out := root.do("POST", "/api/v1/firewall", map[string]any{"spec": officeSpec, "port": 2087, "accept_lockout": true}); code != 409 || out["pending"] != id {
		t.Fatalf("second trial: %d %v", code, out)
	}

	// The panel restarts: the trial is the agent's, and still there.
	srv2, err := NewServer(e.srv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	again := &testClient{t: t, h: srv2.Handler(), cookie: root.cookie, csrf: root.csrf}
	code, out = again.do("GET", "/api/v1/firewall", nil)
	st, _ := out["status"].(map[string]any)
	if code != 200 || st["trial"].(map[string]any)["id"] != id || out["client_ip"] != "203.0.113.5" {
		t.Fatalf("after a panel restart: %d %v", code, out)
	}
	// From 203.0.113.5 the new rules cannot be kept: they shut it out.
	if code, out := again.do("POST", "/api/v1/firewall/confirm", map[string]any{"trial": id, "port": 2087}); code != 409 {
		t.Fatalf("confirm from outside: %d %v", code, out)
	}
	if c := f.last("confirm-firewall"); c["ClientIp"] != "203.0.113.5" || c["ClientPort"] != float64(2087) || c["Trial"] != id {
		t.Fatalf("confirm sent %v", c)
	}
	if a := e.audits(t, "firewall-confirm"); len(a) != 1 || a[0].Status != "refused" {
		t.Fatalf("audit: %+v", a)
	}
	// Nobody keeps them: the timer undoes them, and the panel's log says so
	// once, however often it looks.
	f.timerUndo()
	for range 2 {
		if code, _ := again.do("GET", "/api/v1/firewall", nil); code != 200 {
			t.Fatal(code)
		}
	}
	if a := e.audits(t, "firewall-undo"); len(a) != 1 || a[0].Actor != "system" || a[0].Status != "not confirmed in time" || a[0].Target != "trial "+id {
		t.Fatalf("undo audit: %+v", a)
	}
	if code, _ := again.do("POST", "/api/v1/firewall/confirm", map[string]any{"trial": id, "port": 2087}); code != 409 {
		t.Fatal("an undone trial was kept")
	}

	// Rules that let this address in can be kept.
	mine := map[string]any{"SshPort": 22, "AdminAllowCidrs": []string{"203.0.113.0/24"}, "TcpPorts": []int{80, 443}}
	code, out = again.do("POST", "/api/v1/firewall", map[string]any{"spec": mine, "port": 2087})
	id2, _ := out["trial"].(map[string]any)["id"].(string)
	if code != 200 || id2 == id {
		t.Fatalf("second apply: %d %v", code, out)
	}
	for _, bad := range []map[string]any{{"trial": id2}, {"trial": "../x", "port": 2087}, {"trial": strings.ToUpper(id2), "port": 2087}} {
		if code, _ := again.do("POST", "/api/v1/firewall/confirm", bad); code != 400 {
			t.Fatalf("confirm %v: %d", bad, code)
		}
	}
	if code, out := again.do("POST", "/api/v1/firewall/confirm", map[string]any{"trial": id2, "port": 2087}); code != 200 || out["committed"] == nil {
		t.Fatalf("confirm: %d %v", code, out)
	}
	if a := e.audits(t, "firewall-confirm"); len(a) != 3 || a[0].Status != "ok" || a[0].Target != "trial "+id2 || a[1].Status != "refused" {
		t.Fatalf("audit: %+v", a)
	}

	// An undo asked for in the panel is logged as the admin's, not again
	// as the system's.
	code, out = again.do("POST", "/api/v1/firewall", map[string]any{"spec": mine, "port": 2087})
	id3, _ := out["trial"].(map[string]any)["id"].(string)
	if code != 200 {
		t.Fatalf("third apply: %d %v", code, out)
	}
	if code, _ := again.do("POST", "/api/v1/firewall/undo", map[string]any{"trial": id3}); code != 200 {
		t.Fatal(code)
	}
	if code, _ := again.do("POST", "/api/v1/firewall/undo", map[string]any{"trial": id3}); code != 409 {
		t.Fatal("undone twice")
	}
	_, _ = again.do("GET", "/api/v1/firewall", nil)
	undos := e.audits(t, "firewall-undo")
	if len(undos) != 2 || undos[0].Actor != "root" || undos[0].Target != "trial "+id3 {
		t.Fatalf("undo audit: %+v", undos)
	}
	// A status read from before that undo cannot bring back the first.
	srv2.noteFirewallUndo(context.Background(), map[string]any{"last_undone": map[string]any{"id": id, "reason": "not confirmed in time"}})
	if n := len(e.audits(t, "firewall-undo")); n != 2 {
		t.Fatalf("an old undo was logged again: %d", n)
	}
}

func TestFirewallServicesPathRunsOnTrial(t *testing.T) {
	e, f := newFirewallEnv(t)
	root := e.root(t)
	code, out := root.do("POST", "/api/v1/services", map[string]any{"kind": "firewall", "firewall": map[string]any{"AdminPanelPort": 2443, "TcpPorts": []int{80, 443}}})
	if code != 200 || out["trial"] == nil {
		t.Fatalf("services: %d %v", code, out)
	}
	if req := f.last("apply-firewall"); req["ClientIp"] != "203.0.113.5" || req["ClientPort"] != float64(2443) {
		t.Fatalf("sent %v", req)
	}
}

func TestFirewallProfiles(t *testing.T) {
	e, f := newFirewallEnv(t)
	root := e.root(t)
	for _, bad := range []map[string]any{
		{"name": "", "spec": officeSpec},
		{"name": " lead", "spec": officeSpec},
		{"name": "a\x00b", "spec": officeSpec},
		{"name": strings.Repeat("x", 65), "spec": officeSpec},
		{"name": "ok"},
		{"name": "ok", "spec": map[string]any{"Bogus": 1}},
	} {
		if code, _ := root.do("POST", "/api/v1/firewall/profiles", bad); code != 400 {
			t.Fatalf("saved %v: %d", bad, code)
		}
	}
	// The agent checks a profile's rules before it is saved.
	f.refuse = "country codes are two capital letters (ISO 3166-1)"
	if code, out := root.do("POST", "/api/v1/firewall/profiles", map[string]any{"name": "bad", "spec": officeSpec}); code != 409 ||
		!strings.Contains(fmt.Sprint(out["error"]), "ISO 3166") {
		t.Fatalf("refused spec: %d %v", code, out)
	}
	f.refuse = ""
	if code, out := root.do("POST", "/api/v1/firewall/profiles", map[string]any{"name": "maintenance: office only", "spec": officeSpec}); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	check := f.last("apply-firewall")
	if check["DryRun"] != true || check["Label"] != "maintenance: office only" {
		t.Fatalf("check sent %v", check)
	}
	_, out := root.do("GET", "/api/v1/firewall", nil)
	list, _ := out["profiles"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["name"] != "maintenance: office only" || list[0].(map[string]any)["updated_by"] != "root" {
		t.Fatalf("profiles: %v", out["profiles"])
	}
	if spec := list[0].(map[string]any)["spec"].(map[string]any); spec["RestrictOutboundSmtp"] != false || fmt.Sprint(spec["AdminAllowCidrs"]) != "[192.0.2.0/24]" {
		t.Fatalf("kept spec: %v", spec)
	}

	// Switching to it runs on trial under its name.
	if code, _ := root.do("POST", "/api/v1/firewall/profiles/apply", map[string]any{"name": "nope", "port": 2087}); code != 404 {
		t.Fatal("unknown profile applied")
	}
	if code, _ := root.do("POST", "/api/v1/firewall/profiles/apply", map[string]any{"name": "maintenance: office only"}); code != 400 {
		t.Fatal("no port")
	}
	code, out := root.do("POST", "/api/v1/firewall/profiles/apply", map[string]any{"name": "maintenance: office only", "port": 2087})
	if code != 409 || out["lockout"] != true {
		t.Fatalf("lockout: %d %v", code, out)
	}
	code, out = root.do("POST", "/api/v1/firewall/profiles/apply", map[string]any{"name": "maintenance: office only", "port": 2087, "accept_lockout": true})
	if code != 200 {
		t.Fatalf("apply: %d %v", code, out)
	}
	req := f.last("apply-firewall")
	if req["Label"] != "maintenance: office only" || req["DryRun"] != nil || req["Spec"].(map[string]any)["CountryScope"] != "logins" {
		t.Fatalf("sent %v", req)
	}
	if a := e.audits(t, "firewall-apply"); len(a) != 2 || !strings.HasSuffix(a[0].Target, "(maintenance: office only)") || a[1].Target != "profile maintenance: office only" {
		t.Fatalf("audit: %+v", a)
	}

	// At most 32; replacing one of them is fine.
	for i := range panelauth.MaxFirewallProfiles - 1 {
		if code, _ := root.do("POST", "/api/v1/firewall/profiles", map[string]any{"name": fmt.Sprintf("p%02d", i), "spec": officeSpec}); code != 200 {
			t.Fatalf("profile %d: %d", i, code)
		}
	}
	if code, _ := root.do("POST", "/api/v1/firewall/profiles", map[string]any{"name": "one too many", "spec": officeSpec}); code != 409 {
		t.Fatal("33 profiles")
	}
	if code, _ := root.do("POST", "/api/v1/firewall/profiles", map[string]any{"name": "p00", "spec": map[string]any{"SshPort": 2222}}); code != 200 {
		t.Fatal("replacing a profile")
	}
	if code, _ := root.do("POST", "/api/v1/firewall/profiles/delete", map[string]any{"name": "p00"}); code != 200 {
		t.Fatal("delete")
	}
	if code, _ := root.do("POST", "/api/v1/firewall/profiles/delete", map[string]any{"name": "p00"}); code != 404 {
		t.Fatal("deleted twice")
	}
	if a := e.audits(t, "firewall-profile-delete"); len(a) != 1 || a[0].Target != "p00" {
		t.Fatalf("audit: %+v", a)
	}
}

func TestFirewallAlerts(t *testing.T) {
	e, f := newFirewallEnv(t)
	ctx := context.Background()
	st := panelauth.DefaultAlertSettings()
	fwAlerts := func() []alertCondition {
		conds, _ := e.srv.collectAlerts(ctx, st, time.Now())
		return slices.DeleteFunc(conds, func(c alertCondition) bool { return !strings.HasPrefix(c.Key, "firewall:") })
	}
	// No country blocked: a failed update is nobody's problem.
	f.extra = map[string]any{"update": map[string]any{"ok": false, "error": "the download timed out"}}
	if got := fwAlerts(); len(got) != 0 {
		t.Fatalf("without country blocks: %+v", got)
	}
	f.committed = map[string]any{"spec": map[string]any{"BlockedCountries": []string{"CN"}}}
	f.extra["countries"] = map[string]any{"release": "2026-11"}
	got := fwAlerts()
	if len(got) != 1 || got[0].Severity != "warning" || !strings.Contains(got[0].Detail, "2026-11") || !strings.Contains(got[0].Detail, "timed out") {
		t.Fatalf("failed update: %+v", got)
	}
	f.extra["update"] = map[string]any{"ok": true, "release": "2026-12"}
	if got := fwAlerts(); len(got) != 0 {
		t.Fatalf("after an update: %+v", got)
	}
	// Rules running without their blocks, or no data at all: high.
	f.committed["country_error"] = "the country data file is not root's"
	if got := fwAlerts(); len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Detail, "not root's") {
		t.Fatalf("country error: %+v", got)
	}
	delete(f.committed, "country_error")
	delete(f.extra, "countries")
	if got := fwAlerts(); len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Title, "missing") {
		t.Fatalf("no data: %+v", got)
	}
	// An agent that cannot say leaves the alert as it is.
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "firewall-status" {
			return agentclient.Response{}, fmt.Errorf("agent down")
		}
		return f.answer(req)
	}
	if _, unknown := e.srv.collectAlerts(ctx, st, time.Now()); !slices.Contains(unknown, "firewall:") {
		t.Fatalf("unknown: %v", unknown)
	}
	// The alert round copies an undo the agent made by itself.
	e.hook = f.answer
	f.trial = map[string]any{"id": "00000000000000ff", "label": "lockdown"}
	f.timerUndo()
	_, _ = e.srv.collectAlerts(ctx, st, time.Now())
	if a := e.audits(t, "firewall-undo"); len(a) != 1 || a[0].Target != "trial 00000000000000ff (lockdown)" {
		t.Fatalf("undo audit: %+v", a)
	}
}

// Everything a firewall request does not open is closed. Turning it on must
// not take the server's own services off the Internet.
func TestFirewallKeepsTheServicesOpen(t *testing.T) {
	e, f := newFirewallEnv(t)
	root := e.root(t)
	send := func(firewall map[string]any) map[string]any {
		t.Helper()
		code, out := root.do("POST", "/api/v1/services", map[string]any{"kind": "firewall", "firewall": firewall})
		trial, _ := out["trial"].(map[string]any)
		if code != 200 || trial == nil {
			t.Fatalf("%d %v", code, out)
		}
		// One change on trial at a time: keep this one.
		if code, out := root.do("POST", "/api/v1/firewall/confirm", map[string]any{"trial": trial["id"], "port": 2087}); code != 200 {
			t.Fatalf("confirm: %d %v", code, out)
		}
		return f.last("apply-firewall")
	}
	// As the panel's own form sends it.
	req := send(map[string]any{"SshPort": 22, "UserPanelPort": 2083, "AdminPanelPort": 2087, "WebmailPort": 2096, "RestrictOutboundSmtp": true})
	spec := req["Spec"].(map[string]any)
	open := map[float64]bool{}
	for _, p := range spec["TcpPorts"].([]any) {
		open[p.(float64)] = true
	}
	for _, p := range []float64{80, 443, 25, 465, 587, 993, 53, 21} {
		if !open[p] {
			t.Errorf("port %v would be closed", p)
		}
	}
	if jsonText(spec["UdpPorts"]) != "[53]" || spec["EnableFtpPassive"] != true {
		t.Fatalf("request: %v", req)
	}
	// Whoever names ports gets exactly those.
	spec = send(map[string]any{"SshPort": 22, "TcpPorts": []int{80, 443}})["Spec"].(map[string]any)
	if jsonText(spec["TcpPorts"]) != "[80,443]" || spec["UdpPorts"] != nil || spec["EnableFtpPassive"] != nil {
		t.Fatalf("named ports: %v", spec)
	}
	if code, _ := e.alice.do("POST", "/api/v1/services", map[string]any{"kind": "firewall", "firewall": map[string]any{"SshPort": 22}}); code != 403 {
		t.Fatal("an account owner changed the firewall")
	}
}
