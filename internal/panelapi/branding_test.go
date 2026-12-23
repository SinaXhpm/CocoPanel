package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"strings"
	"testing"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func pngOf(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// sendImage puts raw bytes, as a browser sends a chosen file.
func (c *testClient) sendImage(path string, data []byte) (int, map[string]any) {
	r := httptest.NewRequest("PUT", path, bytes.NewReader(data))
	r.RemoteAddr = "203.0.113.5:1"
	r.AddCookie(c.cookie)
	r.Header.Set("X-CSRF-Token", c.csrf)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// open is a request without a login, to the panel under host.
func (e *billingEnv) open(host, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = host
	r.RemoteAddr = "203.0.113.9:1"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *billingEnv) signInPage(t *testing.T, host string) map[string]any {
	t.Helper()
	w := e.open(host, "/api/v1/branding")
	var out struct {
		Branding map[string]any `json:"branding"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatalf("%s: %d %s", host, w.Code, w.Body)
	}
	return out.Branding
}

func brandOf(t *testing.T, c *testClient) map[string]any {
	t.Helper()
	code, out := c.do("GET", "/api/v1/auth/me", nil)
	if code != 200 {
		t.Fatalf("me: %d %v", code, out)
	}
	return out["branding"].(map[string]any)
}

// brandEnv has erin's login (seller1's customer) and bob's (seller2's).
func newBrandEnv(t *testing.T) *billingEnv {
	e := newBillingEnv(t)
	e.srv.cfg.DoctorDNS = fakeDNS{host: map[string][]string{
		"panel.erin.example.test": {"203.0.113.10"}, "away.erin.example.test": {"198.51.100.1"}}}
	for _, u := range []struct{ name, owner string }{{"erin", "seller1"}, {"bob", "seller2"}} {
		if _, err := e.auth.CreateUser(context.Background(), u.name, panelauth.RoleUser, u.owner, "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
		if err := e.auth.SetUserEmail(context.Background(), u.name, u.name+"@mail.example.test"); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestBrandingIsShownToTheRightCustomers(t *testing.T) {
	e := newBrandEnv(t)
	seller, root := e.signIn(t, "seller1"), e.signIn(t, "root")
	erin, bob := login(t, e.h, "erin", "Password-1234!", ""), login(t, e.h, "bob", "Password-1234!", "")

	if b := brandOf(t, erin); b["name"] != "CocoPanel" || b["logo"] != "" || b["color"] != "" {
		t.Fatalf("without branding: %v", b)
	}
	if code, out := seller.do("GET", "/api/v1/branding/settings", nil); code != 200 || out["branding"] != nil {
		t.Fatalf("no branding yet: %d %v", code, out)
	}
	// A picture needs branding to belong to.
	if code, _ := seller.sendImage("/api/v1/branding/images/logo", pngOf(t, 8, 8)); code != 409 {
		t.Fatalf("a logo without branding: %d", code)
	}

	// The server's shows wherever no reseller has one.
	if code, out := root.do("POST", "/api/v1/branding/settings", map[string]any{"name": "Big Host", "support_url": "https://bighost.example/help"}); code != 200 {
		t.Fatalf("server branding: %d %v", code, out)
	}
	if code, _ := root.sendImage("/api/v1/branding/images/logo", pngOf(t, 9, 9)); code != 200 {
		t.Fatal("server logo")
	}
	for _, c := range []*testClient{erin, bob, seller, root} {
		if b := brandOf(t, c); b["name"] != "Big Host" || b["logo"] == "" {
			t.Fatalf("server branding: %v", b)
		}
	}

	// A reseller's is used whole: nothing of the server's shows next to it.
	code, out := seller.do("POST", "/api/v1/branding/settings", map[string]any{"name": " Müller Hosting ", "color": "#0A7F5C"})
	if code != 200 || out["reseller"] != "seller1" {
		t.Fatalf("reseller branding: %d %v", code, out)
	}
	for _, c := range []*testClient{erin, seller} {
		if b := brandOf(t, c); b["name"] != "Müller Hosting" || b["color"] != "#0a7f5c" || b["logo"] != "" || b["support_url"] != "" {
			t.Fatalf("reseller branding: %v", b)
		}
	}
	for _, c := range []*testClient{bob, root} {
		if b := brandOf(t, c); b["name"] != "Big Host" {
			t.Fatalf("another reseller's branding: %v", b)
		}
	}

	// An account's mailboxes and FTP logins see what the account sees.
	for _, role := range []string{panelauth.RoleMailbox, panelauth.RoleFTP} {
		for account, want := range map[string]string{"erin": "Müller Hosting", "bob": "Big Host"} {
			sess := panelauth.Session{Username: "x@" + account + ".example.test", Role: role, Owner: account}
			if b := e.srv.sessionBrand(context.Background(), sess); b.Name != want {
				t.Fatalf("a %s login of %s: %v", role, account, b)
			}
		}
	}

	// Customers have no say, and resellers none over others.
	for _, c := range []*testClient{erin, bob} {
		if code, _ := c.do("GET", "/api/v1/branding/settings", nil); code != 403 {
			t.Fatalf("a customer reads the settings: %d", code)
		}
		if code, _ := c.do("POST", "/api/v1/branding/settings", map[string]any{"name": "Mine"}); code != 403 {
			t.Fatalf("a customer sets branding: %d", code)
		}
		if code, _ := c.sendImage("/api/v1/branding/images/logo", pngOf(t, 8, 8)); code != 403 {
			t.Fatalf("a customer sets a logo: %d", code)
		}
	}
	for _, name := range []string{"seller2", "root"} {
		if code, _ := seller.do("POST", "/api/v1/branding/settings", map[string]any{"reseller": name, "name": "Mine"}); code != 403 {
			t.Fatalf("a reseller sets %s's: %d", name, code)
		}
		if code, _ := seller.do("DELETE", "/api/v1/branding/settings?reseller="+name, nil); code != 403 {
			t.Fatalf("a reseller removes %s's: %d", name, code)
		}
	}
	if code, _ := root.do("POST", "/api/v1/branding/settings", map[string]any{"reseller": "erin", "name": "x"}); code != 404 {
		t.Fatal("branding for a login that is no reseller")
	}
	if code, out := root.do("GET", "/api/v1/branding/settings?reseller=seller1", nil); code != 200 || out["branding"].(map[string]any)["name"] != "Müller Hosting" {
		t.Fatalf("an admin looks at a reseller's: %d %v", code, out)
	}

	// Removed: the server's again, then the panel's own name.
	if code, out := seller.do("DELETE", "/api/v1/branding/settings", nil); code != 200 || out["shown"].(map[string]any)["name"] != "Big Host" {
		t.Fatalf("remove: %d %v", code, out)
	}
	if code, _ := root.do("DELETE", "/api/v1/branding/settings", nil); code != 200 {
		t.Fatal("remove the server's")
	}
	if b := brandOf(t, erin); b["name"] != "CocoPanel" {
		t.Fatalf("after removing: %v", b)
	}
}

func TestBrandingSettingsAreChecked(t *testing.T) {
	e := newBrandEnv(t)
	seller, root := e.signIn(t, "seller1"), e.signIn(t, "root")
	for what, body := range map[string]map[string]any{
		"no name":              {"color": "#000000"},
		"a long name":          {"name": strings.Repeat("ä", 61)},
		"two lines":            {"name": "A\r\nBcc: x@evil.example"},
		"text turned around":   {"name": "A\u202eB"},
		"a colour name":        {"name": "A", "color": "red"},
		"style in a colour":    {"name": "A", "color_dark": "#000000;x"},
		"a script as support":  {"name": "A", "support_url": "javascript:alert(1)"},
		"support without TLS":  {"name": "A", "support_url": "http://a.example/"},
		"a login in the link":  {"name": "A", "support_url": "https://bank.example@evil.example/"},
		"a line in the link":   {"name": "A", "support_url": "https://a.example/\nx"},
		"a bad address":        {"name": "A", "support_email": "a@b\nx"},
		"a panel URL":          {"name": "A", "panel_host": "https://panel.erin.example.test"},
		"a panel IP":           {"name": "A", "panel_host": "203.0.113.10"},
		"an unknown field":     {"name": "A", "logo": "/x.png"},
		"an owner of the body": {"name": "A", "Owner": "seller2"},
	} {
		if code, out := seller.do("POST", "/api/v1/branding/settings", body); code != 400 {
			t.Errorf("%s: %d %v", what, code, out)
		}
	}

	// A panel address: in the reseller's own domains, nobody else's, and
	// never the server's name.
	for host, want := range map[string]int{
		"bob.example.test":              403,
		"panel.bob.example.test":        403,
		"notshop-erin.example.test":     403,
		"example.test":                  403,
		"web1.example.test":             409,
		"PANEL.erin.example.test.":      200,
		"my.shop-erin.example.test":     200,
		"deep.panel.erin.example.test":  200,
		"panel.erin.example.test:2083":  400,
		"panel.erin.example.test/admin": 400,
	} {
		if code, out := seller.do("POST", "/api/v1/branding/settings", map[string]any{"name": "A", "panel_host": host}); code != want {
			t.Errorf("%s: %d %v", host, code, out)
		}
	}
	if code, _ := seller.do("POST", "/api/v1/branding/settings", map[string]any{"name": "A", "panel_host": "panel.erin.example.test"}); code != 200 {
		t.Fatal("panel address")
	}
	if _, err := e.auth.CreateUser(context.Background(), "seller2", panelauth.RoleReseller, "seller2", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := root.do("POST", "/api/v1/branding/settings", map[string]any{"reseller": "seller2", "name": "B", "panel_host": "panel.erin.example.test"}); code != 409 {
		t.Fatalf("one address for two: %d", code)
	}
	if code, _ := root.do("POST", "/api/v1/branding/settings", map[string]any{"reseller": "seller2", "name": "B", "panel_host": "panel.elsewhere.example"}); code != 200 {
		t.Fatalf("an admin sets another address: %d", code)
	}
	if code, _ := root.do("POST", "/api/v1/branding/settings", map[string]any{"name": "Big Host", "panel_host": "panel.big.example"}); code != 400 {
		t.Fatalf("an address for the server's branding: %d", code)
	}

	// The sign-in page follows the address and says nothing about domains.
	for host, want := range map[string]string{
		"panel.erin.example.test:2083": "A", "PANEL.ERIN.example.test": "A", "panel.elsewhere.example": "B",
		"erin.example.test": "CocoPanel", "bob.example.test": "CocoPanel", "web1.example.test": "CocoPanel", "": "CocoPanel",
	} {
		b := e.signInPage(t, host)
		if b["name"] != want {
			t.Errorf("sign-in page of %q: %v", host, b)
		}
		if raw, _ := json.Marshal(b); strings.Contains(string(raw), "seller") || strings.Contains(string(raw), "panel_host") {
			t.Errorf("the sign-in page says whose it is: %s", raw)
		}
	}

	// It ends with the reseller's login.
	if code, _ := root.do("POST", "/api/v1/users/action", map[string]any{"username": "seller1", "action": "delete"}); code != 200 {
		t.Fatal("delete the reseller")
	}
	if b := e.signInPage(t, "panel.erin.example.test"); b["name"] != "CocoPanel" {
		t.Fatalf("branding of a deleted reseller: %v", b)
	}
}

func TestBrandPictures(t *testing.T) {
	e := newBrandEnv(t)
	seller := e.signIn(t, "seller1")
	if code, _ := seller.do("POST", "/api/v1/branding/settings", map[string]any{"name": "Seller"}); code != 200 {
		t.Fatal("branding")
	}
	const logo, icon = "/api/v1/branding/images/logo", "/api/v1/branding/images/icon"
	good := pngOf(t, 300, 80)
	for what, c := range map[string]struct {
		path string
		data []byte
		want int
	}{
		"svg":        {logo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), 400},
		"html":       {logo, []byte("<html><script>alert(1)</script>"), 400},
		"nothing":    {logo, nil, 400},
		"half a PNG": {logo, good[:len(good)/2], 400},
		"too wide":   {logo, pngOf(t, 2001, 2), 400},
		"too much":   {logo, pngOf(t, 1900, 1900), 400},
		"too heavy":  {logo, append(bytes.Clone(good), make([]byte, maxBrandImage)...), 413},
		"other kind": {"/api/v1/branding/images/banner", good, 404},
	} {
		if code, out := seller.sendImage(c.path, c.data); code != c.want {
			t.Errorf("%s: %d %v", what, code, out)
		}
	}

	pal := image.NewPaletted(image.Rect(0, 0, 4, 4), color.Palette{color.Black, color.White})
	var g, j bytes.Buffer
	if gif.Encode(&g, pal, nil) != nil || jpeg.Encode(&j, pal, nil) != nil {
		t.Fatal("encode")
	}
	for kind, data := range map[string][]byte{"image/gif": g.Bytes(), "image/jpeg": j.Bytes(), "image/png": good} {
		code, out := seller.sendImage(icon, data)
		if code != 200 {
			t.Fatalf("%s: %d %v", kind, code, out)
		}
		at := out["branding"].(map[string]any)["icon"].(string)
		w := e.open("web1.example.test", at)
		h := w.Header()
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) || h.Get("Content-Type") != kind || h.Get("X-Content-Type-Options") != "nosniff" ||
			!strings.Contains(h.Get("Content-Security-Policy"), "sandbox") || !strings.Contains(h.Get("Cache-Control"), "immutable") {
			t.Fatalf("%s: %d %v", kind, w.Code, h)
		}
	}
	code, out := seller.sendImage(logo, good)
	at := out["branding"].(map[string]any)["logo"].(string)
	if code != 200 || at == "" {
		t.Fatalf("logo: %d %v", code, out)
	}
	// Changing the settings keeps the pictures.
	if _, out := seller.do("POST", "/api/v1/branding/settings", map[string]any{"name": "Seller 2"}); out["branding"].(map[string]any)["logo"] != at {
		t.Fatalf("the logo went with a new name: %v", out)
	}
	if code, out := seller.do("DELETE", logo, nil); code != 200 || out["branding"].(map[string]any)["logo"] != "" || out["branding"].(map[string]any)["icon"] == "" {
		t.Fatalf("remove the logo: %d %v", code, out)
	}
	if w := e.open("", "/api/v1/branding/images/"+strings.Repeat("a", 64)); w.Code != 404 {
		t.Fatalf("an unknown picture: %d", w.Code)
	}
	if code, _ := seller.do("DELETE", "/api/v1/branding/settings", nil); code != 200 {
		t.Fatal("remove")
	}
	if w := e.open("", at); w.Code != 404 {
		t.Fatalf("a picture of removed branding: %d", w.Code)
	}
}

func TestBrandedMailAndSignIn(t *testing.T) {
	e := newBrandEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")
	reset := func(name string) map[string]any {
		t.Helper()
		before := len(e.calls("send-alert-mail"))
		if code, _ := e.post("/api/v1/auth/reset/request", map[string]any{"username": name}); code != 200 {
			t.Fatal("reset request")
		}
		mails := e.calls("send-alert-mail")
		if len(mails) != before+1 {
			t.Fatalf("%d mails", len(mails)-before)
		}
		return mails[before]
	}

	// Without branding a mail is as it was: an older agent takes it too.
	m := reset("erin")
	if _, named := m["FromName"]; named || strings.Contains(m["Body"].(string), "-- ") || !strings.Contains(m["Body"].(string), "https://web1.example.test:2083/?reset=") {
		t.Fatalf("a plain mail: %v", m)
	}

	set := func(host string) map[string]any {
		t.Helper()
		code, out := seller.do("POST", "/api/v1/branding/settings", map[string]any{"name": "Seller: Hosting", "support_url": "https://seller.example/help",
			"support_email": "help@seller.example", "panel_host": host})
		if code != 200 {
			t.Fatalf("branding: %d %v", code, out)
		}
		return out["branding"].(map[string]any)
	}
	// The link uses the reseller's address only once it works.
	if b := set("panel.erin.example.test"); !strings.Contains(b["panel_host_problem"].(string), "certificate") {
		t.Fatalf("an address the certificate lacks: %v", b)
	}
	m = reset("erin")
	if m["FromName"] != "Seller: Hosting" || !strings.HasSuffix(m["Body"].(string), "\n\n-- \nSeller: Hosting\nhelp@seller.example\nhttps://seller.example/help") ||
		!strings.Contains(m["Body"].(string), "https://web1.example.test:2083/?reset=") {
		t.Fatalf("a branded mail: %v", m)
	}
	if err := e.auth.SaveHostCert(ctx, panelauth.HostCert{State: "ok", Names: []string{"web1.example.test", "panel.erin.example.test", "away.erin.example.test"}}); err != nil {
		t.Fatal(err)
	}
	if b := set("away.erin.example.test"); !strings.Contains(b["panel_host_problem"].(string), "198.51.100.1") {
		t.Fatalf("an address that leads elsewhere: %v", b)
	}
	if m = reset("erin"); !strings.Contains(m["Body"].(string), "https://web1.example.test:2083/?reset=") {
		t.Fatalf("a reset link to another server: %v", m)
	}
	if b := set("panel.erin.example.test"); b["panel_host_problem"] != "" {
		t.Fatalf("an address that works: %v", b)
	}
	if m = reset("erin"); !strings.Contains(m["Body"].(string), "https://panel.erin.example.test:2083/?reset=") {
		t.Fatalf("the reseller's address: %v", m)
	}
	if m = reset("bob"); m["FromName"] != nil || !strings.Contains(m["Body"].(string), "https://web1.example.test:2083/?reset=") {
		t.Fatalf("another reseller's customer: %v", m)
	}

	// The authenticator app shows the name. A colon would end it.
	erin := login(t, e.h, "erin", "Password-1234!", "")
	code, out := erin.do("POST", "/api/v1/auth/totp/setup", nil)
	uri, err := url.Parse(out["otpauth_uri"].(string))
	if code != 200 || err != nil || uri.Path != "/Seller Hosting:erin" || uri.Query().Get("issuer") != "Seller Hosting" || strings.Contains(uri.RawQuery, "+") {
		t.Fatalf("2FA: %d %v", code, out)
	}
}

func TestMailSenderNames(t *testing.T) {
	for _, name := range []string{"CocoPanel", `Müller & "Söhne" <x@evil.example>`, "ホスティング株式会社" + strings.Repeat("長", 50), "a, b@c.example"} {
		raw := buildMail(mail.Address{Name: name, Address: "alerts@example.com"}, []string{"ops@example.com"}, "s", "t", "web1.example")
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		from, err := m.Header.AddressList("From")
		if err != nil || len(from) != 1 || from[0].Name != name || from[0].Address != "alerts@example.com" {
			t.Fatalf("%q: %v %v", name, from, err)
		}
	}
}
