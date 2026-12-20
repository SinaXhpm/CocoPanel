package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakePanel answers the commands and remembers what they asked.
type fakePanel struct {
	asked   []string
	answers map[string]string
}

func (p *fakePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	_, _ = b.ReadFrom(r.Body)
	line := r.Method + " " + r.URL.RequestURI() + " " + b.String()
	if as := r.Header.Get("X-Adios-User"); as != "" {
		line += " as " + as
	}
	p.asked = append(p.asked, strings.TrimSpace(line))
	a, ok := p.answers[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		a = `{"ok":false,"error":"no answer for ` + r.URL.Path + `"}`
	}
	fmt.Fprint(w, a)
}

// try runs a command against the panel and returns its output and status.
func (p *fakePanel) try(t *testing.T, in string, args ...string) (out, errs string, status int) {
	t.Helper()
	srv := httptest.NewServer(p)
	defer srv.Close()
	var o, e bytes.Buffer
	c := newCommands("", strings.NewReader(in), &o, &e)
	c.pause = 0
	c.http = &http.Client{Transport: toServer(srv.URL)}
	name, rest, ok := compatCommand(args)
	if !ok {
		t.Fatalf("%v is no command", args)
	}
	status = c.run(name, rest)
	return o.String(), e.String(), status
}

type toServer string

func (u toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host = strings.TrimPrefix(string(u), "http://")
	return http.DefaultTransport.RoundTrip(r)
}

func whmAnswer(data string) string {
	return `{"metadata":{"command":"x","version":1,"result":1,"reason":"OK"},"data":` + data + `}`
}

func TestCommandNames(t *testing.T) {
	for _, c := range []struct {
		args []string
		name string
		rest int
		ok   bool
	}{
		{[]string{"/usr/local/bin/whmapi1", "listaccts"}, "whmapi1", 1, true},
		{[]string{"/scripts/suspendacct", "alice"}, "suspendacct", 1, true},
		{[]string{"adios-panel", "uapi", "--user=alice"}, "uapi", 1, true},
		{[]string{"adios-panel", "scripts"}, "scripts", 0, true},
		{[]string{"adios-panel", "scripts", "whoowns", "x.test"}, "whoowns", 1, true},
		{[]string{"/usr/local/bin/adios-panel", "serve"}, "", 0, false},
		{[]string{"adios-panel", "migrate", "-from", "local"}, "", 0, false},
		{[]string{"adios-panel"}, "", 0, false},
		{nil, "", 0, false},
	} {
		name, rest, ok := compatCommand(c.args)
		if name != c.name || len(rest) != c.rest || ok != c.ok {
			t.Errorf("%v: %q %v %v", c.args, name, rest, ok)
		}
	}
	// The installer links every name this prints.
	out, _, status := (&fakePanel{}).try(t, "", "adios-panel", "scripts")
	names := strings.Fields(out)
	if status != 0 || !slices.Contains(names, "restartsrv_httpd") || !slices.Contains(names, "wwwacct") || len(names) != len(scriptCommands) {
		t.Error(status, names)
	}
	if _, errs, status := (&fakePanel{}).try(t, "", "adios-panel", "scripts", "nonsense"); status != 1 || !strings.Contains(errs, "no script nonsense") {
		t.Error(status, errs)
	}
}

func TestWHMAPIAndUAPICommands(t *testing.T) {
	p := &fakePanel{answers: map[string]string{
		"/json-api/listaccts":      whmAnswer(`{"acct":[{"user":"alice","suspended":0,"plan":"8.4","email":""}]}`),
		"/json-api/removeacct":     `{"metadata":{"command":"removeacct","result":0,"reason":"unknown account","version":1}}`,
		"/execute/Email/list_pops": `{"data":[{"email":"a@b.test"}],"errors":null,"messages":null,"metadata":{},"status":1,"warnings":null}`,
		"/execute/Email/add_pop":   `{"data":null,"errors":["it exists"],"messages":null,"metadata":{},"status":0,"warnings":null}`,
	}}
	out, _, status := p.try(t, "", "whmapi1", "listaccts", "search=a%40b", "want=100%!")
	want := "---\ndata:\n  acct:\n    -\n      email: \"\"\n      plan: \"8.4\"\n      suspended: 0\n      user: alice\nmetadata:\n  command: x\n  reason: OK\n  result: 1\n  version: 1\n"
	if out != want || status != 0 {
		t.Errorf("%d\n%s", status, out)
	}
	if got := p.asked[0]; got != "POST /json-api/listaccts api.version=1&search=a%40b&want=100%25%21" {
		t.Error(got)
	}
	out, _, status = p.try(t, "", "whmapi1", "--output=json", "removeacct", "user=x")
	var m map[string]any
	if json.Unmarshal([]byte(out), &m) != nil || status != 1 {
		t.Error(status, out)
	}
	out, _, status = p.try(t, "", "uapi", "--user=alice", "--output=json", "Email", "list_pops")
	if status != 0 || !strings.Contains(out, `"func":"list_pops"`) || !strings.Contains(out, `"result":{"data":[{"email":"a@b.test"}]`) {
		t.Error(status, out)
	}
	if got := p.asked[len(p.asked)-1]; !strings.HasSuffix(got, "as alice") {
		t.Error(got)
	}
	if _, _, status = p.try(t, "", "uapi", "--user", "alice", "Email", "add_pop", "email=a"); status != 1 {
		t.Error("a refused call ended well")
	}
	for _, args := range [][]string{
		{"uapi", "Email", "list_pops"}, {"uapi", "--user=alice", "Email"}, {"uapi", "--user=alice", "Email", "list_pops", "x"},
		{"whmapi1", "--output=xml", "listaccts"}, {"whmapi1", "--outptu=json", "listaccts"}, {"whmapi1", "listaccts", "a=1", "a=2"}, {"whmapi1", "nonsense"},
	} {
		if _, errs, status := p.try(t, "", args...); status != 1 || !strings.HasPrefix(errs, "Error: ") {
			t.Errorf("%v: %d %s", args, status, errs)
		}
	}
	if out, _, status := p.try(t, "", "uapi"); status != 0 || !strings.Contains(out, "Email list_pops") {
		t.Error(status, out)
	}
}

func TestAccountScripts(t *testing.T) {
	p := &fakePanel{answers: map[string]string{
		"/api/v1/accounts/action":  `{"ok":true}`,
		"/api/v1/accounts":         `{"ok":true}`,
		"/json-api/accountsummary": whmAnswer(`{"acct":[{"user":"alice","domain":"alice.test"}]}`),
		"/json-api/listpkgs":       whmAnswer(`{"pkg":[{"name":"starter"},{"name":"pro"}]}`),
		"/json-api/gethostname":    whmAnswer(`{"hostname":"web1.test"}`),
		"/json-api/getdomainowner": whmAnswer(`{"user":"alice"}`),
		"/json-api/restartservice": whmAnswer(`{}`),
		"/json-api/servicestatus":  whmAnswer(`{"service":[{"name":"nginx","running":1}]}`),
		"/api/v1/users":            `{"ok":true,"users":[{"username":"seller","role":"reseller"},{"username":"boss","role":"admin"}]}`,
		"/api/v1/users/login-link": `{"ok":true,"path":"/api/v1/auth/link?t=abc"}`,
	}}
	last := func() string { return p.asked[len(p.asked)-1] }
	if out, errs, status := p.try(t, "", "/scripts/suspendacct", "alice", "not paid"); status != 0 || out != "The account alice is suspended.\n" {
		t.Error(status, out, errs)
	}
	if got := last(); !strings.Contains(got, `"reason":"not paid"`) || !strings.Contains(got, `"action":"suspend"`) {
		t.Error(got)
	}
	if _, _, status := p.try(t, "", "da", "unsuspend-user", "--user=alice"); status != 0 || !strings.Contains(last(), `"action":"resume"`) {
		t.Error(status, last())
	}

	// Deleting asks for the account's name, unless --force is given.
	before := len(p.asked)
	if _, errs, status := p.try(t, "y\n", "/scripts/removeacct", "alice"); status != 1 || !strings.Contains(errs, "alice.test") || !strings.Contains(errs, "nothing was deleted") {
		t.Error(status, errs)
	}
	if len(p.asked) != before+1 {
		t.Error("it went on without an answer", p.asked[before:])
	}
	if _, _, status := p.try(t, "alice\n", "/scripts/killacct", "alice"); status != 0 || !strings.Contains(last(), `"action":"terminate","keep_dns":false`) {
		t.Error(status, last())
	}
	if _, _, status := p.try(t, "", "/scripts/removeacct", "--force", "--keepdns", "alice"); status != 0 || !strings.Contains(last(), `"keep_dns":true`) {
		t.Error(status, last())
	}
	before = len(p.asked)
	for _, args := range [][]string{{"removeacct", "--froce", "alice"}, {"removeacct", "--force=alice"}, {"removeacct"}, {"suspendacct"}, {"suspendacct", "a", "b", "1"}} {
		if _, _, status := p.try(t, "alice\n", args...); status != 1 {
			t.Errorf("%v went through", args)
		}
	}
	if len(p.asked) != before {
		t.Error("a wrong command reached the panel", p.asked[before:])
	}

	// A new account needs a plan when there are several.
	if _, errs, status := p.try(t, "", "/scripts/wwwacct", "new.test", "newbie"); status != 1 || !strings.Contains(errs, "--plan=NAME: starter, pro") {
		t.Error(status, errs)
	}
	out, _, status := p.try(t, "", "/scripts/wwwacct", "new.test", "newbie", "--plan=pro")
	if status != 0 || !strings.Contains(out, "shown only now") || !strings.Contains(out, "https://web1.test:2083") {
		t.Error(status, out)
	}
	if out, _, _ := p.try(t, "", "/scripts/wwwacct", "new.test", "newbie", "My-Password-1", "--plan=pro"); strings.Contains(out, "My-Password-1") {
		t.Error("a password the admin chose was printed")
	}
	if out, _, status := p.try(t, "", "/scripts/whoowns", "shop.test"); status != 0 || out != "alice\n" {
		t.Error(status, out)
	}
	if out, _, status := p.try(t, "", "/scripts/restartsrv_httpd"); status != 0 || out != "httpd (nginx) is running.\n" {
		t.Error(status, out)
	}
	before = len(p.asked)
	if _, _, status := p.try(t, "", "/scripts/restartsrv_httpd", "--status"); status != 0 || len(p.asked) != before+1 {
		t.Error("--status restarted the service", p.asked[before:])
	}
	if out, _, status := p.try(t, "", "whmlogin"); status != 0 || out != "https://web1.test:2087/api/v1/auth/link?t=abc\n" {
		t.Error(status, out)
	}
	if _, _, status := p.try(t, "", "/scripts/fixquotas"); status != 0 {
		t.Error("fixquotas", status)
	}
	if _, errs, status := p.try(t, "", "/scripts/upcp"); status != 1 || !strings.Contains(errs, "deploy/update.sh") {
		t.Error("upcp", status, errs)
	}
}

func TestPackageAccount(t *testing.T) {
	p := &fakePanel{answers: map[string]string{"/api/v1/backups": `{"ok":true,"job":{"job":"j1","state":"queued"},"backups":[{"id":"j0"},{"id":"j1","file":"cpmove-alice.tar.gz","status":{"state":"done"}}]}`}}
	out, errs, status := p.try(t, "", "/scripts/pkgacct", "alice")
	if status != 0 || !strings.HasSuffix(strings.TrimSpace(filepath.ToSlash(out)), "/var/backups/adios/alice/j1/cpmove-alice.tar.gz") {
		t.Error(status, out, errs)
	}
	if !strings.Contains(p.asked[0], `"format":"cpanel"`) {
		t.Error(p.asked[0])
	}
	p.answers["/api/v1/backups"] = `{"ok":true,"job":{"job":"j1"},"backups":[{"id":"j1","status":{"state":"failed","error":"the disk is full"}}]}`
	if _, errs, status := p.try(t, "", "/scripts/pkgacct", "alice"); status != 1 || !strings.Contains(errs, "the disk is full") {
		t.Error(status, errs)
	}
	dir := t.TempDir()
	src := filepath.Join(t.TempDir(), "a.tar.gz")
	if err := os.WriteFile(src, []byte("backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	to, err := copyTo(src, dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(to); string(b) != "backup" {
		t.Errorf("%q", b)
	}
	if _, err := copyTo(src, dir); err == nil {
		t.Error("a file was overwritten")
	}
}

func TestYAMLScalars(t *testing.T) {
	for v, want := range map[string]string{
		"alice": "alice", "alice.test": "alice.test", "/home/alice": "/home/alice", "a b": "a b",
		"": `""`, "12": `"12"`, "1.5": `"1.5"`, "0x1f": `"0x1f"`, "true": `"true"`, "No": `"No"`, "~": `"~"`, "- x": `"- x"`,
		"a: b": `"a: b"`, "a #b": `"a #b"`, "x:": `"x:"`, "a\nb": `"a\nb"`, "@x": `"@x"`, "*": `"*"`, " x": `" x"`, "2026-12-20": `"2026-12-20"`,
		"203.0.113.10": "203.0.113.10", "<b>": "<b>", ".inf": `".inf"`,
	} {
		if got := yamlScalar(v); got != want {
			t.Errorf("%q: %s, want %s", v, got, want)
		}
	}
	if got := toYAML(map[string]any{"a": []any{}, "b": map[string]any{}, "c": nil}); got != "---\na: []\nb: {}\nc: ~\n" {
		t.Error(got)
	}
}
