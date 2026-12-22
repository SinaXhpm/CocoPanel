package panelapi

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// brokenDNS does not answer for some names.
type brokenDNS struct {
	fakeDNS
	broken string
}

func (d brokenDNS) LookupHost(ctx context.Context, name string) ([]string, error) {
	if name == d.broken {
		return nil, errors.New("server misbehaving")
	}
	return d.fakeDNS.LookupHost(ctx, name)
}

func TestProxiedSites(t *testing.T) {
	e := newGuardAlertEnv(t,
		panelauth.ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example", Domains: `["shop.example"]`},
		panelauth.ManagedAccount{Account: "bob", Owner: "seller1", Domain: "bob.example", Domains: `["both.example"]`},
		panelauth.ManagedAccount{Account: "carol", Owner: "seller2", Domain: "carol.example", Domains: `["both.example"]`})
	srv := e.server(t, true)
	srv.cfg.DoctorDNS = brokenDNS{broken: "bob.example.", fakeDNS: fakeDNS{host: map[string][]string{
		"shop.example.":      {"104.16.0.1", "2606:4700::1"},
		"www.alice.example.": {"198.51.100.7"},
		"both.example.":      {"104.16.0.1"},
		"other.example.":     {"104.16.0.1"},
	}}}
	// Two batches: the second is asked for in the same round.
	e.guard.proxied = [][]string{
		{"shop.example", "www.alice.example", "bob.example", "gone.alice.example"},
		{"other.example", "both.example", "104.16.0.1"},
	}
	if err := srv.checkProxiedSites(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"shop.example":       "[104.16.0.1 2606:4700::1]",
		"www.alice.example":  "[198.51.100.7]",
		"gone.alice.example": "[]", // no address in DNS
		"other.example":      "[]", // no site of this server
		"both.example":       "[]", // two accounts list it
		"104.16.0.1":         "[]",
	}
	for host, addrs := range want {
		if got, ok := e.guard.answers[host]; !ok || fmt.Sprint(got) != addrs {
			t.Errorf("%s: %v, want %s", host, got, addrs)
		}
	}
	// DNS did not answer: neither does the panel.
	if len(e.guard.answers) != len(want) {
		t.Errorf("answers: %v", e.guard.answers)
	}

	// Nothing to look up, and a guard that is off or down.
	if err := srv.checkProxiedSites(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.guard.err = errors.New("connection refused")
	if err := srv.checkProxiedSites(context.Background()); err == nil {
		t.Fatal("no error from a guard that is down")
	}
	e.server(t, false).RunProxiedSites(context.Background()) // returns at once
}

// Blocks of one address on two sites behind Cloudflare are two blocks: each
// owner sees their own.
func TestBlocksOfOneSite(t *testing.T) {
	ix := accountIndex{
		accounts: map[string]panelauth.ManagedAccount{"alice": {Account: "alice", Owner: "s"}, "bob": {Account: "bob", Owner: "s"}},
		domains:  map[string]string{"alice.example": "alice", "bob.example": "bob"},
	}
	block := func(site string) string {
		row := `{"source":"172.68.1.2","decision":{"step":{"step":"ban","secs":900},"family":"cms-login","reason":"brute-force","until":1900}`
		if site != "" {
			row += `,"via":"edge","site":"` + site + `"`
		}
		return row + "}"
	}
	incident := func(site string) string {
		return `{"kind":"auth","at":1000,"reason":"brute-force","family":"cms-login","source":"172.68.1.2","via":"edge","target":"` + site +
			`","response":{"step":"ban","secs":900}}`
	}
	incidents := "[" + incident("alice.example") + "," + incident("bob.example") + "]"
	active := "[" + strings.Join([]string{block("alice.example"), block("bob.example"), block("")}, ",") + "]"
	for _, who := range []string{"alice", "bob"} {
		sc := &secScope{ix: ix, only: who}
		got, err := sc.active([]byte(active), []byte(incidents))
		if err != nil || len(got) != 1 || string(got[0]["site"]) != `"`+who+`.example"` {
			t.Errorf("%s: %v %s", who, err, fmt.Sprint(got))
		}
	}
	w := guardWatch{Told: map[string]int64{}, Pending: map[string]*guardNotice{}}
	in := guardIncident{At: 1000, Reason: "brute-force", Source: "172.68.1.2", Via: "edge"}
	w.queueNotice("alice", in, "alice.example (website login)", time.Unix(1_000_000, 0))
	if p := w.Pending["alice/brute-force"]; p == nil || fmt.Sprint(p.Sources) != "[172.68.1.2 (Cloudflare)]" {
		t.Errorf("notice: %+v", p)
	}
}
