package panelauth

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// The proxy's password is sealed in the database and never shown. An address
// that an older release saved with its password still works and is sealed the
// next time the settings are saved.
func TestAIProxyPassword(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const address, shown = "socks5://panel:pr0xy%40pass@proxy.example.com:1080", "socks5://panel:xxxxx@proxy.example.com:1080"
	if err := s.SetMeta(ctx, "ai_settings", `{"enabled":true,"proxy_url":"`+address+`"}`); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"an older release", "this one"} {
		a, err := s.GetAISettings(ctx)
		if err != nil || !a.Enabled || a.ProxyURL != address || a.ProxyShown != shown {
			t.Fatalf("saved by %s: %+v, %v", from, a, err)
		}
		if out, _ := json.Marshal(a); strings.Contains(string(out), "pr0xy") {
			t.Errorf("the settings show the password: %s", out)
		}
		if err := s.SaveAISettings(ctx, a); err != nil {
			t.Fatal(err)
		}
		if raw, _ := s.GetMeta(ctx, "ai_settings"); strings.Contains(raw, "pr0xy") {
			t.Errorf("the password is stored readable: %s", raw)
		}
	}
	for _, u := range []string{"", "http://proxy.example.com:3128", "http://panel@proxy.example.com:3128"} {
		if got := HidePassword(u); got != u {
			t.Errorf("%q is shown as %q", u, got)
		}
	}
}
