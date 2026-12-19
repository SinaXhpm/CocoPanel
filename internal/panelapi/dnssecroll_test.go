package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// fakeZone is PowerDNS behind the agent for alice.example.test: its keys,
// with the rules the agent checks every key change against (dnssec.rs,
// plan_key_op), and a log of the changes.
type fakeZone struct {
	mu     sync.Mutex
	now    *time.Time
	parent *[]string // the parent's DS records, normalized
	signed bool
	keys   []dnssecKey
	next   uint32
	ops    []fakeKeyOp
	serial int
	// cut is a key change that is made but answered as failed, as when a
	// step is cut short.
	cut string
	// broken lists every moment the zone did not validate.
	broken []string
	timing dnssecKeys
}

type fakeKeyOp struct {
	at         time.Time
	op         string
	id, retire uint32
}

func newFakeZone(now *time.Time, parent *[]string) *fakeZone {
	return &fakeZone{now: now, parent: parent, timing: dnssecKeys{SOAMinimum: 3600, SOARefresh: 10800, MaxTTL: 86400}}
}

// dsOf is a key's DS record as the parent serves it.
func dsOf(id uint32) string { return fmt.Sprintf("%d 13 2 %064X", 1000+id, id) }

func (f *fakeZone) addKey(flags int, active bool) uint32 {
	f.next++
	k := dnssecKey{ID: f.next, Flags: flags, Algorithm: 13, Bits: 256, Tag: int(1000 + f.next), Active: active, Published: true, Type: "ZSK"}
	if flags == 257 {
		k.Type = "KSK"
		// The agent passes pdnsutil's DS lines on without its comments.
		k.DS = []string{"alice.example.test. IN DS " + dsOf(k.ID)}
	}
	f.keys = append(f.keys, k)
	return k.ID
}

func (f *fakeZone) find(id uint32) *dnssecKey {
	for i := range f.keys {
		if f.keys[i].ID == id {
			return &f.keys[i]
		}
	}
	return nil
}

func (f *fakeZone) activeSEP(except uint32) bool {
	for _, k := range f.keys {
		if k.Active && k.Flags == 257 && k.ID != except {
			return true
		}
	}
	return false
}

func (f *fakeZone) apply(op string, id, retire uint32) (uint32, error) {
	if retire != 0 && op != "activate" {
		return 0, errors.New("only activating a key retires another")
	}
	switch op {
	case "add-zsk", "add-ksk":
		if !f.activeSEP(0) {
			return 0, errors.New("the zone has no active key")
		}
		if len(f.keys) >= 6 {
			return 0, errors.New("the zone already has 6 keys")
		}
		flags := 256
		if op == "add-ksk" {
			flags = 257
		}
		return f.addKey(flags, false), nil
	}
	k := f.find(id)
	if k == nil {
		return 0, fmt.Errorf("the zone has no DNSSEC key %d", id)
	}
	switch op {
	case "activate":
		if !k.Published {
			return 0, errors.New("an unpublished key cannot sign")
		}
		if retire != 0 {
			old := f.find(retire)
			if old == nil || old.ID == k.ID {
				return 0, errors.New("bad key to retire")
			}
			if old.Flags == 257 && k.Flags != 257 && !f.activeSEP(old.ID) {
				return 0, errors.New("no active key with the SEP flag would be left")
			}
			old.Active = false
		}
		k.Active = true
	case "deactivate":
		if k.Active && !f.activeSEP(k.ID) {
			return 0, errors.New("the zone's last active key with the SEP flag cannot stop signing")
		}
		k.Active = false
	case "unpublish":
		if k.Active {
			return 0, errors.New("an active key cannot be unpublished")
		}
		k.Published = false
	case "remove":
		if k.Active {
			return 0, errors.New("an active key cannot be removed")
		}
		f.keys = slices.DeleteFunc(f.keys, func(x dnssecKey) bool { return x.ID == id })
	default:
		return 0, errors.New("unknown key change")
	}
	return 0, nil
}

// check notes when the zone would not validate: no active published key
// with the SEP flag, an active key left out of the DNSKEY records, or a
// parent whose DS records name no key that signs.
func (f *fakeZone) check(what string) {
	signs := false
	for _, k := range f.keys {
		if k.Active && !k.Published {
			f.broken = append(f.broken, what+": an active key is not published")
		}
		if k.Active && k.Flags == 257 && (len(*f.parent) == 0 || slices.Contains(*f.parent, dsOf(k.ID))) {
			signs = true
		}
	}
	if !signs {
		f.broken = append(f.broken, what+": no key the parent's DS names signs")
	}
}

func refusal(why string) (agentclient.Response, error) {
	return agentclient.Response{Error: why}, errors.New("agent operation rejected")
}

func (f *fakeZone) info(id uint32) agentclient.Response {
	z := f.timing
	z.Keys, z.ID = slices.Clone(f.keys), id
	raw, _ := json.Marshal(z)
	return agentclient.Response{OK: true, Details: raw}
}

func (f *fakeZone) sepDS() json.RawMessage {
	var ds []string
	for _, k := range f.keys {
		if k.Active && k.Flags == 257 {
			ds = append(ds, k.DS...)
		}
	}
	raw, _ := json.Marshal(map[string]any{"domain": "alice.example.test", "ds": ds})
	return raw
}

func (f *fakeZone) handle(req map[string]any) (agentclient.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch req["Action"] {
	case "configure-dnssec":
		if req["Enabled"] != true {
			f.keys, f.signed = nil, false
			return agentclient.Response{OK: true}, nil
		}
		if !f.signed {
			// secure(): a CSK, and a ZSK beside it.
			f.addKey(257, true)
			f.addKey(256, true)
			f.signed = true
		}
		return agentclient.Response{OK: true, Details: f.sepDS()}, nil
	case "dnssec-ds":
		if !f.signed {
			return refusal("DNSSEC is off for this domain")
		}
		return agentclient.Response{OK: true, Details: f.sepDS()}, nil
	case "dnssec-keys", "dnssec-key":
		if req["Account"] != "alice" || req["Owner"] != "seller1" || req["Domain"] != "alice.example.test" {
			return refusal("the domain's DNS zone is not hosted here")
		}
		if !f.signed {
			return refusal("DNSSEC is off for this domain")
		}
		if req["Action"] == "dnssec-keys" {
			return f.info(0), nil
		}
		op, _ := req["KeyOp"].(string)
		num := func(k string) uint32 { n, _ := req[k].(float64); return uint32(n) }
		id, retire := num("KeyId"), num("Retire")
		added, err := f.apply(op, id, retire)
		if err != nil {
			return refusal(err.Error())
		}
		f.serial++
		f.ops = append(f.ops, fakeKeyOp{at: *f.now, op: op, id: max(id, added), retire: retire})
		f.check(op)
		if f.cut == op {
			f.cut = ""
			return agentclient.Response{}, errors.New("agent did not confirm operation")
		}
		return f.info(added), nil
	}
	return agentclient.Response{OK: true}, nil
}

func (f *fakeZone) opsLog() []fakeKeyOp {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ops)
}

func (f *fakeZone) key(id uint32) (dnssecKey, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if k := f.find(id); k != nil {
		return *k, true
	}
	return dnssecKey{}, false
}

type rollEnv struct {
	*certEnv
	zone   *fakeZone
	now    time.Time
	parent []string
	pmu    sync.Mutex
}

func newRollEnv(t *testing.T) *rollEnv {
	r := &rollEnv{now: time.Now()}
	r.zone = newFakeZone(&r.now, &r.parent)
	r.certEnv = newCertEnv(t, Config{LookupDS: func(_ context.Context, d string) ([]string, error) {
		r.pmu.Lock()
		defer r.pmu.Unlock()
		if d != "alice.example.test" {
			return nil, nil
		}
		return slices.Clone(r.parent), nil
	}, RolloverClock: func() time.Time {
		r.zone.mu.Lock()
		defer r.zone.mu.Unlock()
		return r.now
	}})
	r.hook = r.zone.handle
	return r
}

func (r *rollEnv) setParent(ds ...string) {
	r.pmu.Lock()
	defer r.pmu.Unlock()
	r.parent = ds
}

func (r *rollEnv) dnssec(t *testing.T, on bool) {
	t.Helper()
	if code, out := r.alice.do("POST", "/api/v1/dns/dnssec", map[string]any{"account": "alice", "domain": "alice.example.test", "enabled": on}); code != 200 {
		t.Fatalf("dnssec %v: %d %v", on, code, out)
	}
}

// tick moves the clock and runs a round of rollovers.
func (r *rollEnv) tick(t *testing.T, d time.Duration) panelauth.DNSSECRollover {
	t.Helper()
	r.zone.mu.Lock()
	r.now = r.now.Add(d)
	r.zone.mu.Unlock()
	if err := r.srv.rollDNSSEC(context.Background(), r.now); err != nil {
		t.Logf("round at %v: %v", r.now, err)
	}
	row, _, err := r.auth.GetDNSSECRollover(context.Background(), "alice.example.test")
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// until runs rounds every step until done says so, for at most limit.
func (r *rollEnv) until(t *testing.T, step, limit time.Duration, done func(panelauth.DNSSECRollover) bool) panelauth.DNSSECRollover {
	t.Helper()
	for spent := time.Duration(0); spent <= limit; spent += step {
		if row := r.tick(t, step); done(row) {
			return row
		}
	}
	t.Fatalf("not done after %v", limit)
	return panelauth.DNSSECRollover{}
}

func (r *rollEnv) noBreaks(t *testing.T) {
	t.Helper()
	r.zone.mu.Lock()
	defer r.zone.mu.Unlock()
	if len(r.zone.broken) > 0 {
		t.Fatalf("the zone did not validate: %v", r.zone.broken)
	}
}

func TestDNSSECZSKRollover(t *testing.T) {
	e := newRollEnv(t)
	ctx := context.Background()
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	row, ok, _ := e.auth.GetDNSSECRollover(ctx, "alice.example.test")
	if !ok || row.Account != "alice" || row.Kind != "" {
		t.Fatalf("signing a zone follows its rollovers: %+v %v", row, ok)
	}
	// Nothing happens before the ZSK is 90 days old.
	if row = e.tick(t, 89*24*time.Hour); row.Kind != "" || len(e.zone.opsLog()) != 0 {
		t.Fatalf("a young ZSK rolled: %+v", row)
	}
	row = e.tick(t, 2*24*time.Hour)
	if row.Kind != "zsk" || row.Phase != "published" || row.OldKey != 2 || row.NewKey != 3 {
		t.Fatalf("the rollover did not start: %+v", row)
	}
	if k, _ := e.zone.key(3); k.Active || !k.Published || k.Flags != 256 {
		t.Fatalf("the new ZSK must be published, not signing: %+v", k)
	}
	added := e.now
	// The new key signs once caches can have its DNSKEY record (SOA
	// minimum 1h + 1h), and the old one stops.
	if row = e.tick(t, time.Hour); row.Phase != "published" {
		t.Fatalf("activated too early: %+v", row)
	}
	row = e.until(t, 10*time.Minute, 2*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Phase == "active" })
	ops := e.zone.opsLog()
	if last := ops[len(ops)-1]; last.op != "activate" || last.id != 3 || last.retire != 2 || last.at.Sub(added) < 2*time.Hour {
		t.Fatalf("activation: %+v", last)
	}
	if k, _ := e.zone.key(2); k.Active || !k.Published {
		t.Fatalf("the old ZSK stays published for what it signed: %+v", k)
	}
	activated := e.now
	// It goes once its signatures can no longer be in caches: two weeks
	// (more than the longest TTL) and the margin.
	if row = e.tick(t, 14*24*time.Hour); row.Phase != "active" {
		t.Fatalf("the old ZSK went too early: %+v", row)
	}
	row = e.until(t, 10*time.Minute, 2*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Kind == "" })
	if _, there := e.zone.key(2); there {
		t.Fatal("the old ZSK was not removed")
	}
	ops = e.zone.opsLog()
	if last := ops[len(ops)-1]; last.op != "remove" || last.id != 2 || last.at.Sub(activated) < 14*24*time.Hour+time.Hour {
		t.Fatalf("removal: %+v", last)
	}
	if row.ZSKSince != activated.Unix() || len(ops) != 3 || e.zone.serial != 3 {
		t.Fatalf("after the rollover: %+v, %d changes", row, len(ops))
	}
	e.noBreaks(t)
	// The next one is due 90 days after the new key began to sign.
	if row = e.tick(t, 60*24*time.Hour); row.Kind != "" {
		t.Fatalf("rolled again too soon: %+v", row)
	}
	if row = e.tick(t, 20*24*time.Hour); row.Kind != "zsk" || row.OldKey != 3 {
		t.Fatalf("the next rollover: %+v", row)
	}
}

func TestDNSSECRolloverSurvivesCutSteps(t *testing.T) {
	e := newRollEnv(t)
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	// The key is added, but the answer is lost: the next round finds it
	// and adds no second one.
	e.zone.cut = "add-zsk"
	row := e.tick(t, 91*24*time.Hour)
	if row.Kind != "zsk" || row.Phase != "publish" || row.LastError == "" {
		t.Fatalf("a cut step: %+v", row)
	}
	if row = e.tick(t, 30*time.Minute); row.Phase != "publish" {
		t.Fatalf("retried before the hour: %+v", row)
	}
	row = e.tick(t, 31*time.Minute)
	if row.Phase != "published" || row.NewKey != 3 || row.LastError != "" || len(e.zone.opsLog()) != 1 {
		t.Fatalf("the added key was not taken: %+v %v", row, e.zone.opsLog())
	}
	// The wait starts again, as when the key was added is not known.
	adopted := e.now
	e.zone.cut = "activate"
	row = e.until(t, 10*time.Minute, 3*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.LastError != "" })
	if ops := e.zone.opsLog(); ops[1].at.Sub(adopted) < 2*time.Hour {
		t.Fatalf("activated %v after it was found", ops[1].at.Sub(adopted))
	}
	// Activated already: the next round moves on without a change.
	row = e.tick(t, time.Hour+time.Minute)
	if row.Phase != "active" || row.LastError != "" || len(e.zone.opsLog()) != 2 {
		t.Fatalf("after a cut activation: %+v", row)
	}
	// A refused change waits and says why.
	e.zone.mu.Lock()
	e.zone.keys[1].Active = true
	e.zone.mu.Unlock()
	if row = e.tick(t, 15*24*time.Hour); row.Kind != "" || !strings.Contains(row.LastError, "keys changed") {
		t.Fatalf("an old ZSK signing again: %+v", row)
	}
	if _, there := e.zone.key(2); !there {
		t.Fatal("a ZSK that signs was removed")
	}
	e.noBreaks(t)

	// A restart loses nothing: a new server reads the same rows.
	e.zone.mu.Lock()
	e.zone.keys = slices.DeleteFunc(e.zone.keys, func(k dnssecKey) bool { return k.ID == 2 })
	e.zone.mu.Unlock()
	row = e.tick(t, 91*24*time.Hour)
	if row.Phase != "published" || row.OldKey != 3 {
		t.Fatalf("the next rollover: %+v", row)
	}
	srv, _ := NewServer(e.srv.cfg)
	e.srv = srv
	row = e.until(t, time.Hour, 16*24*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Kind == "" })
	if _, there := e.zone.key(3); there || row.LastError != "" {
		t.Fatalf("after a restart: %+v", row)
	}
	e.noBreaks(t)
}

func TestDNSSECRolloverStopsWhenKeysChange(t *testing.T) {
	e := newRollEnv(t)
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	e.tick(t, 91*24*time.Hour)
	// Someone removed the new key by hand: the rollover ends, keys as they
	// are, and tries again after a full period.
	e.zone.mu.Lock()
	e.zone.keys = slices.DeleteFunc(e.zone.keys, func(k dnssecKey) bool { return k.ID == 3 })
	e.zone.mu.Unlock()
	row := e.tick(t, 3*time.Hour)
	if row.Kind != "" || !strings.Contains(row.LastError, "keys changed") || row.ZSKSince != e.now.Unix() {
		t.Fatalf("keys changed by hand: %+v", row)
	}
	if k, _ := e.zone.key(2); !k.Active {
		t.Fatal("the old ZSK must go on signing")
	}
	// Two active ZSKs: no rollover, and the reason.
	e.zone.mu.Lock()
	e.zone.addKey(256, true)
	e.zone.mu.Unlock()
	if row = e.tick(t, 91*24*time.Hour); row.Kind != "" || !strings.Contains(row.LastError, "more than one active ZSK") {
		t.Fatalf("two ZSKs: %+v", row)
	}
	e.noBreaks(t)
}

func TestDNSSECCSKZoneGetsAZSK(t *testing.T) {
	e := newRollEnv(t)
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	// A zone signed before secure() added a ZSK has one key.
	e.zone.mu.Lock()
	e.zone.keys = e.zone.keys[:1]
	e.zone.mu.Unlock()
	row := e.tick(t, 91*24*time.Hour)
	if row.Kind != "zsk" || row.OldKey != 0 || row.NewKey != 3 {
		t.Fatalf("a CSK zone: %+v", row)
	}
	row = e.until(t, 10*time.Minute, 3*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Kind == "" })
	if k, _ := e.zone.key(1); !k.Active || len(e.zone.opsLog()) != 2 {
		t.Fatalf("the CSK keeps signing: %+v %v", k, e.zone.opsLog())
	}
	e.noBreaks(t)
}

func TestDNSSECKSKRollover(t *testing.T) {
	e := newRollEnv(t)
	ctx := context.Background()
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	if code, _ := e.alice.do("POST", "/api/v1/dns/dnssec/ksk", map[string]any{"account": "bob", "domain": "bob.example.test"}); code != 403 {
		t.Fatalf("another account's zone: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/dns/dnssec/ksk", map[string]any{"account": "alice", "domain": "bob.example.test"}); code != 409 {
		t.Fatalf("a zone of another account named under alice: %d", code)
	}
	if code, out := e.alice.do("POST", "/api/v1/dns/dnssec/ksk", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 200 || out["queued"] != false {
		t.Fatalf("ask for a KSK rollover: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/dns/dnssec/ksk", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 409 {
		t.Fatalf("asked twice: %d", code)
	}
	if len(e.audits(t, "dnssec-ksk-rollover")) != 1 {
		t.Fatal("not audited")
	}
	row := e.tick(t, time.Minute)
	if row.Kind != "ksk" || row.Phase != "published" || row.OldKey != 1 || row.NewKey != 3 || row.KSKWanted {
		t.Fatalf("the KSK rollover did not start: %+v", row)
	}
	row = e.until(t, 10*time.Minute, 3*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Phase == "active" })
	if k, _ := e.zone.key(1); !k.Active {
		t.Fatal("the old KSK must go on signing")
	}
	newDS := dsOf(3)
	if len(row.NewDS) != 1 || !strings.HasSuffix(row.NewDS[0], newDS) {
		t.Fatalf("the new DS: %v", row.NewDS)
	}
	// The owner sees the new DS, and is told by an alert.
	_, out := e.alice.do("GET", "/api/v1/dns/dnssec?account=alice&domain=alice.example.test", nil)
	view, _ := out["rollover"].(map[string]any)
	if view["kind"] != "ksk" || view["phase"] != "active" || len(view["new_ds"].([]any)) != 1 || view["new_ds_published"] != false {
		t.Fatalf("the owner's view: %v", out)
	}
	if _, hidden := view["last_error"]; hidden {
		t.Fatal("the owner sees the agent's errors")
	}
	alerts := func() []alertCondition {
		t.Helper()
		ix, _ := e.srv.loadAccountIndex(ctx)
		var got []alertCondition
		e.srv.dnssecAlerts(ctx, e.now, ix, func(c alertCondition) { got = append(got, c) })
		return got
	}
	if got := alerts(); len(got) != 1 || got[0].Key != "dnssec:alice.example.test:newds" || got[0].Account != "alice" ||
		got[0].Severity != "warning" || !strings.Contains(got[0].OwnerDetail, newDS) {
		t.Fatalf("the new DS alert: %+v", got)
	}
	// The registrar never gets it: both keys go on signing.
	row = e.tick(t, 30*24*time.Hour)
	for range 10 {
		row = e.tick(t, 7*time.Hour)
	}
	if row.Phase != "active" || len(e.zone.opsLog()) != 2 {
		t.Fatalf("without the parent's DS: %+v %v", row, e.zone.opsLog())
	}
	// It shows, then goes again before two days: the wait starts over.
	e.setParent(dsOf(1), newDS)
	row = e.tick(t, 7*time.Hour)
	if row.DSSeenAt == 0 {
		t.Fatalf("the new DS was not seen: %+v", row)
	}
	if got := alerts(); len(got) != 0 {
		t.Fatalf("alerts once the parent has the new DS: %+v", got)
	}
	row = e.tick(t, 24*time.Hour)
	e.setParent(dsOf(1))
	if row = e.tick(t, 7*time.Hour); row.DSSeenAt != 0 || row.Phase != "active" {
		t.Fatalf("the parent dropped the new DS: %+v", row)
	}
	e.setParent(dsOf(1), newDS)
	row = e.tick(t, 7*time.Hour)
	seen := time.Unix(row.DSSeenAt, 0)
	row = e.until(t, time.Hour, 3*24*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Phase == "retired" })
	ops := e.zone.opsLog()
	if last := ops[len(ops)-1]; last.op != "deactivate" || last.id != 1 || last.at.Sub(seen) < dsWait {
		t.Fatalf("the old KSK stopped signing %v after the DS showed: %+v", last.at.Sub(seen), last)
	}
	// Taken out of the DNSKEY records once nothing it signed is in caches.
	row = e.until(t, 6*time.Hour, 20*24*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Kind == "" })
	if k, _ := e.zone.key(1); k.Published || len(row.Stale) != 1 || row.Stale[0].ID != 1 {
		t.Fatalf("the old KSK: %+v, %+v", k, row)
	}
	// Kept while the parent serves its DS; removed two days after not.
	for range 8 {
		row = e.tick(t, 24*time.Hour)
	}
	if _, there := e.zone.key(1); !there || row.Stale[0].GoneAt != 0 {
		t.Fatalf("a key whose DS the parent serves was removed: %+v", row)
	}
	e.setParent(newDS)
	row = e.tick(t, 7*time.Hour)
	gone := time.Unix(row.Stale[0].GoneAt, 0)
	row = e.until(t, 6*time.Hour, 3*24*time.Hour, func(r panelauth.DNSSECRollover) bool { return len(r.Stale) == 0 })
	ops = e.zone.opsLog()
	if last := ops[len(ops)-1]; last.op != "remove" || last.id != 1 || last.at.Sub(gone) < dsWait {
		t.Fatalf("the old KSK was removed %v after its DS went: %+v", last.at.Sub(gone), last)
	}
	e.noBreaks(t)
}

func TestDNSSECKSKRolloverFollowsTheParentBack(t *testing.T) {
	e := newRollEnv(t)
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	if code, _ := e.alice.do("POST", "/api/v1/dns/dnssec/ksk", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 200 {
		t.Fatal("ask for a KSK rollover")
	}
	e.until(t, 10*time.Minute, 3*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Phase == "active" })
	e.setParent(dsOf(3))
	e.until(t, time.Hour, 4*24*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Phase == "retired" })
	// The registrar went back to the old DS: the old key signs again.
	e.setParent(dsOf(1))
	row := e.until(t, time.Hour, 8*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Phase == "active" })
	if k, _ := e.zone.key(1); !k.Active || !strings.Contains(row.LastError, "went back") {
		t.Fatalf("after the parent went back: %+v %+v", k, row)
	}
	e.noBreaks(t)
}

func TestDNSSECRolloverEndsWithTheZone(t *testing.T) {
	e := newRollEnv(t)
	ctx := context.Background()
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	if row := e.tick(t, 91*24*time.Hour); row.Phase != "published" {
		t.Fatalf("start: %+v", row)
	}
	// Turned off mid-rollover: the rollover goes, and nothing touches keys.
	e.dnssec(t, false)
	e.setParent()
	if _, ok, _ := e.auth.GetDNSSECRollover(ctx, "alice.example.test"); ok {
		t.Fatal("the rollover outlived DNSSEC")
	}
	n := len(e.zone.opsLog())
	if row := e.tick(t, 3*time.Hour); row.Domain != "" || len(e.zone.opsLog()) != n {
		t.Fatalf("after DNSSEC went off: %+v", row)
	}
	// On again: new keys, a new ZSK.
	e.dnssec(t, true)
	on := e.now
	if row := e.tick(t, time.Hour); row.Kind != "" || row.ZSKSince != on.Unix() {
		t.Fatalf("signed again: %+v", row)
	}
	// Turned off behind the panel's back: the agent says so, the row goes.
	e.zone.mu.Lock()
	e.zone.signed = false
	e.zone.mu.Unlock()
	if row := e.tick(t, 91*24*time.Hour); row.Domain != "" {
		t.Fatalf("a zone the agent no longer signs: %+v", row)
	}
	// A zone signed before rollovers were followed gets a rollover, its
	// ZSK counted as new; one restored by adios-panel migrate gets watched.
	e.zone.mu.Lock()
	e.zone.signed = true
	e.zone.mu.Unlock()
	if row := e.tick(t, time.Minute); row.Domain != "alice.example.test" || row.ZSKSince != e.now.Unix() {
		t.Fatalf("a watched zone without a rollover: %+v", row)
	}
	e.srv.unwatchDNSSEC(ctx, "alice.example.test")
	if _, ok, _ := e.auth.GetDNSSECRollover(ctx, "alice.example.test"); ok {
		t.Fatal("a zone that left keeps its rollover")
	}
	if err := e.auth.EnsureDNSSECRollover(ctx, "alice.example.test", "alice", e.now); err != nil {
		t.Fatal(err)
	}
	e.tick(t, time.Minute)
	if w := e.srv.readDNSSECWatch(ctx)["alice.example.test"]; !w.Signed || w.Account != "alice" {
		t.Fatalf("a rollover without a watch: %+v", w)
	}
	// A rollover of a zone its account does not list goes.
	if err := e.auth.EnsureDNSSECRollover(ctx, "bob.example.test", "alice", e.now); err != nil {
		t.Fatal(err)
	}
	e.tick(t, time.Minute)
	if _, ok, _ := e.auth.GetDNSSECRollover(ctx, "bob.example.test"); ok {
		t.Fatal("another account's zone")
	}
	for _, s := range e.agentLog() {
		if strings.Contains(s, "bob.example.test") {
			t.Fatalf("the agent was asked about another account's zone: %s", s)
		}
	}
	// The account terminated: its rollovers go.
	if err := e.auth.DeleteManagedAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if row := e.tick(t, time.Minute); row.Domain != "" {
		t.Fatalf("a terminated account's rollover: %+v", row)
	}
}

func TestDNSSECRolloverSettings(t *testing.T) {
	e := newRollEnv(t)
	root := e.root(t)
	if code, _ := e.alice.do("GET", "/api/v1/dns/dnssec/rollover", nil); code != 403 {
		t.Fatalf("a user read the rollover settings: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/dns/dnssec/rollover", map[string]any{"enabled": false, "zsk_days": 90}); code != 403 {
		t.Fatalf("a user changed the rollover settings: %d", code)
	}
	code, out := root.do("GET", "/api/v1/dns/dnssec/rollover", nil)
	if set, _ := out["settings"].(map[string]any); code != 200 || set["enabled"] != true || set["zsk_days"] != float64(90) {
		t.Fatalf("defaults: %d %v", code, out)
	}
	for _, days := range []int{29, 366} {
		if code, _ := root.do("POST", "/api/v1/dns/dnssec/rollover", map[string]any{"enabled": true, "zsk_days": days}); code != 400 {
			t.Fatalf("%d days: %d", days, code)
		}
	}
	e.dnssec(t, true)
	e.setParent(dsOf(1))
	if code, out := root.do("POST", "/api/v1/dns/dnssec/rollover", map[string]any{"enabled": true, "zsk_days": 30}); code != 200 || len(out["zones"].([]any)) != 1 {
		t.Fatalf("save: %d %v", code, out)
	}
	if row := e.tick(t, 31*24*time.Hour); row.Kind != "zsk" {
		t.Fatalf("30 days: %+v", row)
	}
	// Off: the rollover under way finishes, no new one starts, and owners
	// may still roll their KSK.
	if code, _ := root.do("POST", "/api/v1/dns/dnssec/rollover", map[string]any{"enabled": false, "zsk_days": 30}); code != 200 {
		t.Fatal("turn off")
	}
	if row := e.until(t, time.Hour, 16*24*time.Hour, func(r panelauth.DNSSECRollover) bool { return r.Kind == "" }); row.LastError != "" {
		t.Fatalf("the rollover under way: %+v", row)
	}
	if row := e.tick(t, 200*24*time.Hour); row.Kind != "" {
		t.Fatalf("a ZSK rolled while off: %+v", row)
	}
	if code, _ := e.alice.do("POST", "/api/v1/dns/dnssec/ksk", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 200 {
		t.Fatal("a KSK rollover while off")
	}
	if row := e.tick(t, time.Minute); row.Kind != "ksk" {
		t.Fatalf("the owner's KSK rollover while off: %+v", row)
	}
	if n := len(e.audits(t, "dnssec-rollover-settings")); n != 2 {
		t.Fatalf("%d settings audits", n)
	}
	e.noBreaks(t)
}

func TestMigrationImportsDNSSECKeysAfterTheirZone(t *testing.T) {
	e := newCertEnv(t, Config{})
	root := e.root(t)
	ctx := context.Background()
	key := map[string]any{"Flags": 257, "Algorithm": 13, "Active": true, "Published": true, "Private": "x"}
	run := func(ops ...map[string]any) int {
		all := []any{map[string]any{"Action": "create-account", "Account": "carol", "Owner": "root", "Domain": "carol.example.test", "Plan": "starter", "Generation": 1}}
		for _, op := range ops {
			all = append(all, op)
		}
		code, _ := root.do("POST", "/api/v1/migrations/execute", map[string]any{"run_id": "run-1", "account": "carol", "source_product": "adiospanel", "operations": all})
		return code
	}
	zone := map[string]any{"Action": "configure-dns-zone", "Account": "carol", "Owner": "root", "Domain": "carol.example.test", "Generation": 2}
	keys := map[string]any{"Action": "import-dnssec-keys", "Account": "carol", "Owner": "root", "Domain": "carol.example.test", "Keys": []any{key}, "Generation": 3}
	if code := run(keys, zone); code != 400 {
		t.Fatalf("keys before their zone: %d", code)
	}
	other := maps.Clone(keys)
	other["Domain"] = "alice.example.test"
	if code := run(zone, other); code != 400 {
		t.Fatalf("keys of a zone the plan does not restore: %d", code)
	}
	if code := run(zone, keys, keys); code != 400 {
		t.Fatalf("keys twice: %d", code)
	}
	for _, s := range e.agentLog() {
		if strings.Contains(s, "import-dnssec-keys") {
			t.Fatalf("a refused plan reached the agent: %s", s)
		}
	}
	if code := run(zone, keys); code != 200 {
		t.Fatalf("a plan with keys: %d", code)
	}
	if r, ok, _ := e.auth.GetDNSSECRollover(ctx, "carol.example.test"); !ok || r.Account != "carol" {
		t.Fatalf("the signed zone's rollover: %+v", r)
	}
	if w := e.srv.readDNSSECWatch(ctx)["carol.example.test"]; !w.Signed || w.Account != "carol" {
		t.Fatalf("the signed zone's watch: %+v", w)
	}
}
