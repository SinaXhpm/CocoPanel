package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Key rollovers of signed zones, as RFC 6781 (section 4.1) describes them,
// with the waits of RFC 7583. Each step is one key change, saved before
// and after it is made, and the agent refuses any single change that would
// break the zone (crates/coco-agent-core/src/dnssec.rs); every change
// raises the zone's serial and sends NOTIFY.
//
// The ZSK rolls by itself every ZSKDays days, by pre-publication: the new
// key is published, signs once every cache can have its DNSKEY record, and
// the old one is removed once no cache can hold what it signed.
//
// The key with the SEP flag (KSK or CSK) rolls only when the owner asks,
// by double signature, since the registrar must publish the new key's DS
// record: the new key signs beside the old one and the owner is told its
// DS record. The old key stops signing only once the parent has served
// the new DS for two days; if the parent never does, both keys go on
// signing. A retired key leaves the DNSKEY records, and is removed once
// the parent has not served its DS for two days.

const (
	rollInterval = 10 * time.Minute
	rollRetry    = time.Hour
	// dsWait is how long the parent must serve a DS record (or have
	// dropped one) before resolvers' caches can be taken to agree:
	// registries give DS records a TTL of a day or less.
	dsWait = 48 * time.Hour
	// sigLife: PowerDNS's signatures stay valid for up to two weeks, so a
	// key that stopped signing stays published at least that long.
	sigLife    = 14 * 24 * time.Hour
	rollMargin = time.Hour
	// Zones stepped per round; the others wait for the next.
	maxRollsPerRound = 20
	minZSKDays       = 30
	maxZSKDays       = 365
)

const keysChanged = "the zone's keys changed during the rollover, so it stopped"

// dnssecKey is one key of a signed zone, as the agent lists it.
type dnssecKey struct {
	ID        uint32   `json:"id"`
	Type      string   `json:"type"`
	Flags     int      `json:"flags"`
	Tag       int      `json:"tag"`
	Algorithm int      `json:"algorithm"`
	Bits      int      `json:"bits"`
	Active    bool     `json:"active"`
	Published bool     `json:"published"`
	DS        []string `json:"ds"`
}

// dnssecKeys is a signed zone's keys and the TTLs a rollover waits for
// (agent dnssec-keys and dnssec-key).
type dnssecKeys struct {
	Keys []dnssecKey `json:"keys"`
	// ID is the key dnssec-key just added.
	ID          uint32 `json:"id"`
	SOAMinimum  int64  `json:"soa_minimum"`
	SOARefresh  int64  `json:"soa_refresh"`
	MaxTTL      int64  `json:"max_ttl"`
	Secondaries bool   `json:"secondaries"`
}

func (z dnssecKeys) key(id uint32) (dnssecKey, bool) {
	for _, k := range z.Keys {
		if k.ID == id && id != 0 {
			return k, true
		}
	}
	return dnssecKey{}, false
}

func (z dnssecKeys) active(flags int) []dnssecKey {
	var out []dnssecKey
	for _, k := range z.Keys {
		if k.Active && k.Flags == flags {
			out = append(out, k)
		}
	}
	return out
}

func (z dnssecKeys) ids() []uint32 {
	out := []uint32{}
	for _, k := range z.Keys {
		out = append(out, k.ID)
	}
	return out
}

func (z dnssecKeys) refresh() time.Duration {
	if !z.Secondaries {
		return 0
	}
	return time.Duration(z.SOARefresh) * time.Second
}

// pubWait is how long caches may lack a key after it is published: the
// DNSKEY TTL (PowerDNS gives the SOA minimum, or less), and the SOA
// refresh for secondaries that missed the NOTIFY (RFC 7583, Ipub).
func (z dnssecKeys) pubWait() time.Duration {
	return time.Duration(z.SOAMinimum)*time.Second + z.refresh() + rollMargin
}

// retireWait is how long caches may hold what a key signed once it
// stopped: the zone's longest TTL, and no less than its signatures stay
// valid (RFC 7583, Iret).
func (z dnssecKeys) retireWait() time.Duration {
	return max(time.Duration(z.MaxTTL)*time.Second, sigLife) + z.refresh() + rollMargin
}

// sepDS is the DS records of the zone's active keys with the SEP flag.
func (z dnssecKeys) sepDS() []string {
	var out []string
	for _, k := range z.active(257) {
		out = append(out, normDSList(k.DS)...)
	}
	return out
}

func normDSList(lines []string) []string {
	var out []string
	for _, l := range lines {
		if n, ok := normalizeDS(l); ok {
			out = append(out, n)
		}
	}
	return out
}

// hasDS tells whether the parent serves one of a key's DS records.
func hasDS(parent, ds []string) bool {
	for _, d := range normDSList(ds) {
		if slices.Contains(parent, d) {
			return true
		}
	}
	return false
}

// keyCall asks the agent for a signed zone's keys (op "") or to change
// one. refused is the agent's reason when it said no.
func (s *Server) keyCall(ctx context.Context, acct panelauth.ManagedAccount, domain, op string, id, retire uint32) (z dnssecKeys, refused string, err error) {
	var req any = agentclient.DnssecKeysRequest{Action: "dnssec-keys", Account: acct.Account, Owner: acct.Owner, Domain: domain, Generation: acct.Gen}
	if op != "" {
		req = agentclient.DnssecKeyRequest{Action: "dnssec-key", Account: acct.Account, Owner: acct.Owner, Domain: domain,
			KeyOp: op, KeyID: id, Retire: retire, Generation: acct.Gen}
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, req)
	if err != nil {
		return z, resp.Error, err
	}
	if json.Unmarshal(resp.Details, &z) != nil {
		return z, "", errors.New("the agent's list of keys is malformed")
	}
	return z, "", nil
}

// zoneGone tells whether the agent refused because the zone is no longer
// a signed zone of the account.
func zoneGone(refused string) bool {
	return strings.Contains(refused, "DNSSEC is off") || strings.Contains(refused, "not hosted here") || refused == "unknown account"
}

func refusedReason(refused string, err error) string {
	if refused != "" {
		return refused
	}
	return err.Error()
}

// parentDS is the parent's DS records for a zone (normalized), from the
// DS checks' last look when it is recent. A new look also records the
// zone's own DS records for the alerts.
func (s *Server) parentDS(ctx context.Context, domain string, z dnssecKeys, now time.Time) ([]string, bool) {
	s.ds.mu.Lock()
	defer s.ds.mu.Unlock()
	if s.ds.checks == nil {
		s.ds.checks = map[string]dsCheck{}
	}
	if c, ok := s.ds.checks[domain]; ok && c.err == nil && now.Sub(c.at) >= 0 && now.Sub(c.at) < dsRecheck {
		return c.parent, true
	}
	c := dsCheck{at: now}
	if c.parent, c.err = s.lookupDS(ctx, domain); c.err == nil {
		c.ours = z.sepDS()
	}
	s.ds.checks[domain] = c
	return c.parent, c.err == nil
}

// noteKeys keeps the DS checks' copy of a zone's DS records current after
// a key change.
func (s *Server) noteKeys(domain string, z dnssecKeys) {
	s.ds.mu.Lock()
	defer s.ds.mu.Unlock()
	if c, ok := s.ds.checks[domain]; ok && c.err == nil {
		c.ours = z.sepDS()
		s.ds.checks[domain] = c
	}
}

func (s *Server) rollClock() time.Time {
	if s.cfg.RolloverClock != nil {
		return s.cfg.RolloverClock()
	}
	return time.Now()
}

// RunDNSSECRollovers steps key rollovers every few minutes until ctx ends.
func (s *Server) RunDNSSECRollovers(ctx context.Context) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.rollDNSSEC(ctx, s.rollClock()); err != nil {
			fmt.Fprintln(os.Stderr, "dnssec rollovers:", err)
		}
		t.Reset(rollInterval)
	}
}

// rollDNSSEC follows the signed zones and takes each rollover that is due
// a step further.
func (s *Server) rollDNSSEC(ctx context.Context, now time.Time) error {
	if s.agentReady() != nil {
		return nil
	}
	set, err := s.cfg.Auth.GetDNSSECRolloverSettings(ctx)
	if err != nil {
		return err
	}
	ix, err := s.loadAccountIndex(ctx)
	if err != nil {
		return err
	}
	// The rollovers before the watch: see syncRollovers.
	rows, err := s.cfg.Auth.ListDNSSECRollovers(ctx, "")
	if err != nil {
		return err
	}
	rows = s.syncRollovers(ctx, rows, s.readDNSSECWatch(ctx), ix, now)
	var due []panelauth.DNSSECRollover
	for _, r := range rows {
		if rollDue(r, set, now) {
			due = append(due, r)
		}
	}
	sort.SliceStable(due, func(i, j int) bool { return due[i].NextAt < due[j].NextAt })
	var errs []error
	for i, r := range due {
		if i == maxRollsPerRound || ctx.Err() != nil {
			break
		}
		if err := s.rollZone(ctx, r, ix.accounts[r.Account], set, now); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Domain, err))
		}
	}
	return errors.Join(errs...)
}

// syncRollovers matches the rollovers with the zones the DS checks watch.
// A signed zone gets a rollover (also one signed before rollovers were
// followed: its ZSK counts as new), a rollover's zone is watched (one
// signed by a restore outside the panel, coco-panel migrate, is not
// yet), and a rollover goes once its zone left the account or DNSSEC was
// turned off. A zone turned off has its rollover deleted before its watch
// says so, and a rollover made later than the watch's word is newer.
func (s *Server) syncRollovers(ctx context.Context, rows []panelauth.DNSSECRollover, watch map[string]dnssecWatch, ix accountIndex, now time.Time) []panelauth.DNSSECRollover {
	var out []panelauth.DNSSECRollover
	have := map[string]bool{}
	for _, r := range rows {
		have[r.Domain] = true
		w, watched := watch[r.Domain]
		switch {
		case !ix.owns(r.Account, r.Domain):
			_ = s.cfg.Auth.DeleteDNSSECRollover(ctx, r.Domain, r.Created)
			continue
		case !watched || w.Account != r.Account || (!w.Signed && r.Created/int64(time.Second) > w.Since):
			s.watchDNSSEC(ctx, r.Account, r.Domain, true, now)
		case !w.Signed:
			_ = s.cfg.Auth.DeleteDNSSECRollover(ctx, r.Domain, r.Created)
			continue
		}
		out = append(out, r)
	}
	for d, w := range watch {
		if !w.Signed || have[d] || !ix.owns(w.Account, d) {
			continue
		}
		if s.cfg.Auth.EnsureDNSSECRollover(ctx, d, w.Account, now) == nil {
			if r, ok, _ := s.cfg.Auth.GetDNSSECRollover(ctx, d); ok {
				out = append(out, r)
			}
		}
	}
	return out
}

func rollDue(r panelauth.DNSSECRollover, set panelauth.DNSSECRolloverSettings, now time.Time) bool {
	switch {
	case now.Unix() < r.NextAt:
		return false
	case r.Kind != "" || r.KSKWanted || len(r.Stale) > 0:
		return true
	}
	return set.Enabled && now.Unix() >= r.ZSKSince+int64(set.ZSKDays)*86400
}

// roll is one step of one zone's rollover.
type roll struct {
	s      *Server
	ctx    context.Context
	acct   panelauth.ManagedAccount
	r      panelauth.DNSSECRollover
	z      dnssecKeys
	parent []string
	// known tells whether the parent's DS records are known.
	known    bool
	now      time.Time
	clearKSK bool
}

// rollZone takes one zone's rollover a step further: at most one key
// change, saved with when to look again.
func (s *Server) rollZone(ctx context.Context, r panelauth.DNSSECRollover, acct panelauth.ManagedAccount, set panelauth.DNSSECRolloverSettings, now time.Time) error {
	x := &roll{s: s, ctx: ctx, acct: acct, r: r, now: now}
	z, refused, err := s.keyCall(ctx, acct, r.Domain, "", 0, 0)
	if err != nil {
		if zoneGone(refused) {
			return s.cfg.Auth.DeleteDNSSECRollover(ctx, r.Domain, r.Created)
		}
		return x.fail(errors.New(refusedReason(refused, err)), rollRetry)
	}
	x.z = z
	x.parent, x.known = s.parentDS(ctx, r.Domain, z, now)
	switch x.r.Kind + "/" + x.r.Phase {
	case "/":
		if did, err := x.cleanStale(); did || err != nil {
			return err
		}
		if x.r.KSKWanted {
			return x.startKSK()
		}
		if set.Enabled && now.Unix() >= x.r.ZSKSince+int64(set.ZSKDays)*86400 {
			return x.startZSK()
		}
		return x.save(dsRecheck)
	case "zsk/publish", "ksk/publish":
		return x.publish()
	case "zsk/published":
		return x.zskPublished()
	case "zsk/active":
		return x.zskActive()
	case "ksk/published":
		return x.kskPublished()
	case "ksk/active":
		return x.kskActive()
	case "ksk/retired":
		return x.kskRetired()
	}
	return x.stop("the rollover's state is unknown, so it stopped")
}

func (x *roll) save(wait time.Duration) error {
	x.r.NextAt = x.now.Add(max(wait, 0)).Unix()
	_, err := x.s.cfg.Auth.SaveDNSSECRollover(x.ctx, x.r, x.clearKSK)
	return err
}

// fail records why a step failed; it is tried again after wait.
func (x *roll) fail(err error, wait time.Duration) error {
	x.r.LastError = err.Error()
	if serr := x.save(wait); serr != nil {
		return serr
	}
	return err
}

// stop ends a rollover that cannot go on, leaving the keys as they are.
// A ZSK rollover is tried again after a full period.
func (x *roll) stop(why string) error {
	since := x.r.ZSKSince
	if x.r.Kind == "zsk" {
		since = x.now.Unix()
	}
	x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{ZSKSince: since, Stale: x.r.Stale, LastError: why}
	return x.save(rollRetry)
}

// change makes one key change; the zone's keys are read again with it.
func (x *roll) change(op string, id, retire uint32) error {
	z, refused, err := x.s.keyCall(x.ctx, x.acct, x.r.Domain, op, id, retire)
	if err != nil {
		return errors.New(refusedReason(refused, err))
	}
	x.z = z
	x.r.StepAt = x.now.Unix()
	x.s.noteKeys(x.r.Domain, z)
	return nil
}

// waited tells whether d has passed since unix time t.
func (x *roll) waited(t int64, d time.Duration) bool {
	return !x.now.Before(time.Unix(t, 0).Add(d))
}

func (x *roll) until(t int64, d time.Duration) time.Duration {
	return time.Unix(t, 0).Add(d).Sub(x.now)
}

func (x *roll) flags() int {
	if x.r.Kind == "ksk" {
		return 257
	}
	return 256
}

func (x *roll) startZSK() error {
	zsks := x.z.active(256)
	if len(zsks) > 1 {
		return x.fail(errors.New("the zone has more than one active ZSK, so its ZSK does not roll"), 24*time.Hour)
	}
	// A zone with one key (CSK) gets a ZSK beside it.
	var old uint32
	if len(zsks) == 1 {
		old = zsks[0].ID
	}
	x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{Kind: "zsk", Phase: "publish", OldKey: old,
		Before: x.z.ids(), StepAt: x.now.Unix(), ZSKSince: x.r.ZSKSince, Stale: x.r.Stale}
	if err := x.save(0); err != nil {
		return err
	}
	return x.add()
}

func (x *roll) startKSK() error {
	x.clearKSK = true
	ksks := x.z.active(257)
	if len(ksks) != 1 {
		return x.fail(errors.New("a KSK rollover needs exactly one active key with the SEP flag"), 0)
	}
	x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{Kind: "ksk", Phase: "publish", OldKey: ksks[0].ID,
		OldDS: ksks[0].DS, Before: x.z.ids(), StepAt: x.now.Unix(), ZSKSince: x.r.ZSKSince, Stale: x.r.Stale}
	if err := x.save(0); err != nil {
		return err
	}
	x.clearKSK = false
	return x.add()
}

// add publishes the new key, which signs once caches can have it.
func (x *roll) add() error {
	op := "add-zsk"
	if x.r.Kind == "ksk" {
		op = "add-ksk"
	}
	if err := x.change(op, 0, 0); err != nil {
		return x.fail(err, rollRetry)
	}
	k, ok := x.z.key(x.z.ID)
	if !ok || k.Flags != x.flags() || k.Active || !k.Published || slices.Contains(x.r.Before, k.ID) {
		return x.fail(errors.New("the agent did not list the new key"), rollRetry)
	}
	x.r.Phase, x.r.NewKey, x.r.LastError = "published", k.ID, ""
	return x.save(x.z.pubWait())
}

// oldIntact tells whether the key being replaced still signs as it did.
func (x *roll) oldIntact() bool {
	if x.r.Kind == "zsk" && x.r.OldKey == 0 {
		return true
	}
	k, ok := x.z.key(x.r.OldKey)
	return ok && k.Active && k.Flags == x.flags()
}

// publish adds the new key again after a failed or interrupted step: a
// key added since the step began is the new key, if it is the only one.
func (x *roll) publish() error {
	if !x.oldIntact() {
		return x.stop(keysChanged)
	}
	var extra []dnssecKey
	for _, k := range x.z.Keys {
		if !slices.Contains(x.r.Before, k.ID) {
			extra = append(extra, k)
		}
	}
	switch {
	case len(extra) == 0:
		return x.add()
	case len(extra) == 1 && extra[0].Flags == x.flags() && !extra[0].Active && extra[0].Published:
		// When it was published is not known: the wait starts now.
		x.r.Phase, x.r.NewKey, x.r.StepAt, x.r.LastError = "published", extra[0].ID, x.now.Unix(), ""
		return x.save(x.z.pubWait())
	}
	return x.stop(keysChanged)
}

func (x *roll) zskPublished() error {
	nk, ok := x.z.key(x.r.NewKey)
	old, hasOld := x.z.key(x.r.OldKey)
	if !ok || nk.Flags != 256 || !nk.Published || (x.r.OldKey != 0 && (!hasOld || old.Flags != 256)) {
		return x.stop(keysChanged)
	}
	if !nk.Active {
		if x.r.OldKey != 0 && !old.Active {
			return x.stop(keysChanged)
		}
		if !x.waited(x.r.StepAt, x.z.pubWait()) {
			return x.save(x.until(x.r.StepAt, x.z.pubWait()))
		}
	}
	// The new key signs; the old one stays published for what it signed.
	var retire uint32
	if hasOld && old.Active {
		retire = old.ID
	}
	if !nk.Active || retire != 0 {
		if err := x.change("activate", nk.ID, retire); err != nil {
			return x.fail(err, rollRetry)
		}
	}
	if x.r.OldKey == 0 {
		// A zone with one key: it goes on signing the DNSKEY records.
		x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{ZSKSince: x.now.Unix(), Stale: x.r.Stale}
		return x.save(0)
	}
	x.r.Phase, x.r.ActivatedAt, x.r.StepAt, x.r.LastError = "active", x.now.Unix(), x.now.Unix(), ""
	return x.save(x.z.retireWait())
}

func (x *roll) zskActive() error {
	nk, ok := x.z.key(x.r.NewKey)
	if !ok || !nk.Active {
		return x.stop(keysChanged)
	}
	if old, hasOld := x.z.key(x.r.OldKey); hasOld {
		if old.Active {
			return x.stop(keysChanged)
		}
		if !x.waited(x.r.StepAt, x.z.retireWait()) {
			return x.save(x.until(x.r.StepAt, x.z.retireWait()))
		}
		if err := x.change("remove", old.ID, 0); err != nil {
			return x.fail(err, rollRetry)
		}
	}
	x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{ZSKSince: x.r.ActivatedAt, Stale: x.r.Stale}
	return x.save(0)
}

func (x *roll) kskPublished() error {
	nk, ok := x.z.key(x.r.NewKey)
	if !ok || nk.Flags != 257 || !nk.Published || !x.oldIntact() {
		return x.stop(keysChanged)
	}
	if !nk.Active {
		if !x.waited(x.r.StepAt, x.z.pubWait()) {
			return x.save(x.until(x.r.StepAt, x.z.pubWait()))
		}
		if err := x.change("activate", nk.ID, 0); err != nil {
			return x.fail(err, rollRetry)
		}
		nk, _ = x.z.key(nk.ID)
	}
	// Both keys sign; the owner now gives the registrar the new DS.
	x.r.Phase, x.r.ActivatedAt, x.r.StepAt, x.r.DSSeenAt, x.r.LastError = "active", x.now.Unix(), x.now.Unix(), 0, ""
	x.r.NewDS = nk.DS
	return x.save(0)
}

// parentHasNew notes whether the parent serves the new key's DS: since
// when, or not (any more).
func (x *roll) parentHasNew() bool {
	if !x.known {
		return x.r.DSSeenAt != 0
	}
	if !hasDS(x.parent, x.r.NewDS) {
		x.r.DSSeenAt = 0
		return false
	}
	if x.r.DSSeenAt == 0 {
		x.r.DSSeenAt = x.now.Unix()
	}
	return true
}

func (x *roll) kskActive() error {
	nk, ok := x.z.key(x.r.NewKey)
	old, hasOld := x.z.key(x.r.OldKey)
	if !ok || !nk.Active || !hasOld || old.Flags != 257 {
		return x.stop(keysChanged)
	}
	if len(nk.DS) > 0 {
		x.r.NewDS = nk.DS
	}
	ready := x.parentHasNew() && x.known && x.waited(x.r.DSSeenAt, dsWait)
	switch {
	case !old.Active && ready:
		// Stopped already (the step was cut short before it was saved).
		x.r.Phase, x.r.StepAt = "retired", x.now.Unix()
		return x.save(0)
	case !old.Active:
		// The old key signs until the parent has served the new DS for
		// long enough.
		if err := x.change("activate", old.ID, 0); err != nil {
			return x.fail(err, rollRetry)
		}
		x.r.LastError = "the old key had stopped signing too early; it signs again"
		return x.save(dsRecheck)
	case ready:
		if err := x.change("deactivate", old.ID, 0); err != nil {
			return x.fail(err, rollRetry)
		}
		x.r.Phase, x.r.LastError = "retired", ""
		return x.save(0)
	}
	wait := dsRecheck
	if !x.known {
		wait = rollRetry
	}
	if d := x.until(x.r.DSSeenAt, dsWait); x.r.DSSeenAt != 0 && d > 0 {
		wait = min(wait, d)
	}
	return x.save(wait)
}

func (x *roll) kskRetired() error {
	nk, ok := x.z.key(x.r.NewKey)
	if !ok || !nk.Active || nk.Flags != 257 {
		return x.stop(keysChanged)
	}
	if len(nk.DS) > 0 {
		x.r.NewDS = nk.DS
	}
	old, hasOld := x.z.key(x.r.OldKey)
	if !hasOld {
		x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{ZSKSince: x.r.ZSKSince, Stale: x.r.Stale}
		return x.save(0)
	}
	hasNew := x.parentHasNew()
	switch {
	case old.Active:
		// Signing again (by hand): wait for the parent once more.
		x.r.Phase = "active"
		return x.save(0)
	case x.known && !hasNew && hasDS(x.parent, x.r.OldDS):
		// The parent went back to the old key's DS: the old key signs again.
		if !old.Published {
			return x.stop("the parent serves only the DS of a key taken out of the zone")
		}
		if err := x.change("activate", old.ID, 0); err != nil {
			return x.fail(err, rollRetry)
		}
		x.r.Phase, x.r.LastError = "active", "the parent went back to the old DS record, so the old key signs again"
		return x.save(dsRecheck)
	}
	at := time.Unix(x.r.StepAt, 0).Add(x.z.pubWait())
	if t := time.Unix(x.r.ActivatedAt, 0).Add(x.z.retireWait()); t.After(at) {
		at = t
	}
	if x.now.Before(at) || !hasNew || !x.known {
		wait := dsRecheck
		if d := at.Sub(x.now); d > 0 {
			wait = min(wait, d)
		}
		return x.save(wait)
	}
	if old.Published {
		if err := x.change("unpublish", old.ID, 0); err != nil {
			return x.fail(err, rollRetry)
		}
	}
	stale := append(slices.Clone(x.r.Stale), panelauth.StaleDNSSECKey{ID: old.ID, DS: x.r.OldDS})
	x.r.DNSSECRolloverState = panelauth.DNSSECRolloverState{ZSKSince: x.r.ZSKSince, Stale: stale}
	return x.save(dsRecheck)
}

// cleanStale removes a retired key once the parent has not served its DS
// for dsWait; a key used again, or gone, is no longer followed. At most
// one key goes per step; did tells whether one did.
func (x *roll) cleanStale() (did bool, err error) {
	var keep []panelauth.StaleDNSSECKey
	for _, st := range x.r.Stale {
		k, ok := x.z.key(st.ID)
		if !ok || k.Active || k.Published {
			continue
		}
		switch {
		case !x.known || did || err != nil:
		case hasDS(x.parent, st.DS):
			st.GoneAt = 0
		case st.GoneAt == 0:
			st.GoneAt = x.now.Unix()
		case x.waited(st.GoneAt, dsWait):
			if err = x.change("remove", st.ID, 0); err == nil {
				did = true
				continue
			}
		}
		keep = append(keep, st)
	}
	x.r.Stale = keep
	if err != nil {
		return true, x.fail(err, rollRetry)
	}
	if did {
		x.r.LastError = ""
		return true, x.save(dsRecheck)
	}
	return false, nil
}

// rolloverView is what the DNSSEC page shows of a zone's rollover.
func rolloverView(r panelauth.DNSSECRollover, set panelauth.DNSSECRolloverSettings, sess panelauth.Session) map[string]any {
	v := map[string]any{"kind": r.Kind, "phase": r.Phase, "ksk_wanted": r.KSKWanted, "zsk_since": r.ZSKSince,
		"auto": set.Enabled, "zsk_days": set.ZSKDays, "new_ds": []string{}}
	if set.Enabled {
		v["zsk_due"] = r.ZSKSince + int64(set.ZSKDays)*86400
	}
	if r.Kind == "ksk" && (r.Phase == "active" || r.Phase == "retired") {
		v["new_ds"], v["ds_seen_at"] = nonNil(r.NewDS), r.DSSeenAt
	}
	if sess.Role == panelauth.RoleAdmin {
		v["last_error"] = r.LastError
	} else {
		v["failing"] = r.LastError != ""
	}
	return v
}

// POST /api/v1/dns/dnssec/ksk {account, domain}: rolls the zone's key
// with the SEP flag. The owner then gives the registrar the new DS.
func (s *Server) handleRollDNSSECKSK(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Domain  string `json:"domain"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	domain := normDomain(body.Domain)
	row, found, err := s.cfg.Auth.GetDNSSECRollover(r.Context(), domain)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the rollover")
		return
	}
	if !found || row.Account != acct.Account {
		writeErr(w, http.StatusConflict, "DNSSEC is not on for this domain")
		return
	}
	if row.Kind == "ksk" || row.KSKWanted {
		writeErr(w, http.StatusConflict, "a KSK rollover is already under way")
		return
	}
	if ok, err := s.cfg.Auth.RequestDNSSECKSKRollover(r.Context(), domain, acct.Account); err != nil || !ok {
		writeErr(w, http.StatusConflict, "DNSSEC is not on for this domain")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dnssec-ksk-rollover", domain, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "queued": row.Kind != ""})
}

// GET /api/v1/dns/dnssec/rollover (admin): the settings, and where each
// signed zone's rollover stands.
func (s *Server) handleGetDNSSECRollover(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	s.writeDNSSECRollover(w, r)
}

func (s *Server) writeDNSSECRollover(w http.ResponseWriter, r *http.Request) {
	set, err := s.cfg.Auth.GetDNSSECRolloverSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the settings")
		return
	}
	rows, err := s.cfg.Auth.ListDNSSECRollovers(r.Context(), "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the rollovers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": set, "zones": rows})
}

// POST /api/v1/dns/dnssec/rollover {enabled, zsk_days} (admin). Turned
// off, no new ZSK rollover starts; those under way and KSK rollovers the
// owners asked for go on.
func (s *Server) handleSetDNSSECRollover(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body panelauth.DNSSECRolloverSettings
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if body.ZSKDays < minZSKDays || body.ZSKDays > maxZSKDays {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("a ZSK rolls every %d to %d days", minZSKDays, maxZSKDays))
		return
	}
	if err := s.cfg.Auth.SaveDNSSECRolloverSettings(r.Context(), body); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the settings")
		return
	}
	state := "off"
	if body.Enabled {
		state = fmt.Sprintf("every %d days", body.ZSKDays)
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dnssec-rollover-settings", "", peerIP(r).String(), "ok "+state)
	s.writeDNSSECRollover(w, r)
}
