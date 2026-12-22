package panelapi

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Blocks at Cloudflare. An account that saved a Cloudflare token may have
// the panel block, in its own zones there, the addresses the guard banned
// for attacks on that account: the ones its owner sees under Security, no
// others, so one customer never learns whom another, or the administrator,
// blocked. An address that attacked the server directly is blocked. One
// known only from Cloudflare's header (coco-guard: proxy.rs) was not proven,
// so Cloudflare asks its visitors for a browser check instead, and only in
// the zone of the site it attacked.

const (
	cfBlocksKey     = "cloudflare_blocks:"
	cfBlockMaxZones = 20
	cfBlockMaxRules = 500
	// Rules added or removed for one account in one round; Cloudflare takes
	// 1,200 requests in five minutes from one login.
	cfBlockPerRound = 60
	cfBlockZonesAge = 24 * time.Hour
	// foreignRule is the RemoteID of a block for which the owner already
	// has a rule of their own: it is left as it is, then and later.
	foreignRule = "-"
	// cfTrySource is an address that no visitor can have (RFC 5737).
	cfTrySource = "192.0.2.1"

	cfBlockNeeds = "the token needs the right to edit the zones' firewall as well (Zone > Firewall Services > Edit)"
)

// cfBlockZone is a zone at Cloudflare and the account's domains in it.
type cfBlockZone struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// holds tells whether a site of the account is in this zone.
func (z cfBlockZone) holds(site string) bool {
	return site == z.Name || strings.HasSuffix(site, "."+z.Name)
}

// cfBlockState is an account's setting and what came of it.
type cfBlockState struct {
	On bool `json:"on"`
	// Zones the blocks go to, and the account's domains they were found
	// for, at ZonesAt.
	Zones   []cfBlockZone `json:"zones"`
	Domains []string      `json:"domains"`
	ZonesAt int64         `json:"zones_at"`
	// SyncedAt is the last time the rules were as they should be.
	SyncedAt int64  `json:"synced_at"`
	Error    string `json:"error"`
}

func (s *Server) cloudflareBlockStates(ctx context.Context) (map[string]cfBlockState, error) {
	stored, err := s.cfg.Auth.MetaWithPrefix(ctx, cfBlocksKey)
	if err != nil {
		return nil, err
	}
	out := map[string]cfBlockState{}
	for key, raw := range stored {
		var st cfBlockState
		if json.Unmarshal([]byte(raw), &st) == nil {
			out[strings.TrimPrefix(key, cfBlocksKey)] = st
		}
	}
	return out, nil
}

func (s *Server) cloudflareBlockState(ctx context.Context, account string) (cfBlockState, bool, error) {
	var st cfBlockState
	raw, err := s.cfg.Auth.GetMeta(ctx, cfBlocksKey+account)
	if err != nil || raw == "" {
		return st, false, err
	}
	return st, true, json.Unmarshal([]byte(raw), &st)
}

func (s *Server) saveCloudflareBlockState(ctx context.Context, account string, st cfBlockState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.cfg.Auth.SetMeta(ctx, cfBlocksKey+account, string(raw))
}

// noteCloudflareBlocks changes an account's stored state, unless it was
// removed meanwhile.
func (s *Server) noteCloudflareBlocks(ctx context.Context, account string, change func(*cfBlockState)) {
	s.upstream.meta.Lock()
	defer s.upstream.meta.Unlock()
	if st, ok, err := s.cloudflareBlockState(ctx, account); err == nil && ok {
		change(&st)
		_ = s.saveCloudflareBlockState(ctx, account, st)
	}
}

// cfBlockZones finds the account's zones that its token reaches, at most
// cfBlockMaxZones.
func cfBlockZones(ctx context.Context, c *cfClient, acct panelauth.ManagedAccount) ([]cfBlockZone, error) {
	var zones []cfBlockZone
	cache := map[string]*dnsZone{}
	names := accountDomainNames(acct)
	for _, d := range names[:min(len(names), dnsAPIMaxDomains)] {
		z, err := zoneFor(ctx, c, d, cache)
		if err != nil {
			return nil, err
		}
		if z == nil {
			continue
		}
		i := slices.IndexFunc(zones, func(x cfBlockZone) bool { return x.ID == z.ID })
		if i < 0 {
			if len(zones) == cfBlockMaxZones {
				continue
			}
			zones = append(zones, cfBlockZone{ID: z.ID, Name: z.Name})
			i = len(zones) - 1
		}
		zones[i].Domains = append(zones[i].Domains, d)
	}
	return zones, nil
}

// cfWant is a rule that should be there.
type cfWant struct {
	zone, source, site, mode string
	until                    int64
}

func (w cfWant) key() [2]string { return [2]string{w.zone, w.source} }

const (
	cfModeBlock     = "block"
	cfModeChallenge = "managed_challenge"
)

// cloudflareWants lists the rules an account's zones should have. A ban
// counts when it was set by an attack on the account; the guard forgets why
// when it restarts, so one passed on before counts as long as it lasts.
func cloudflareWants(account string, zones []cfBlockZone, bans []upstreamBan, have []panelauth.UpstreamBlock, now time.Time) []cfWant {
	type ban struct{ source, site string }
	passed := map[ban]bool{}
	for _, r := range have {
		passed[ban{r.Source, r.Site}] = true
	}
	var out []cfWant
	at := map[[2]string]int{}
	for _, b := range bans {
		source := sourceText(b.Source)
		old := passed[ban{source, b.Site}]
		if !old && (b.Account != account || b.Until < now.Add(upstreamShortest).Unix()) {
			continue
		}
		mode := cfModeBlock
		if b.Site != "" {
			mode = cfModeChallenge
		}
		for _, z := range zones {
			if b.Site != "" && !z.holds(b.Site) {
				continue
			}
			w := cfWant{zone: z.ID, source: source, site: b.Site, mode: mode, until: b.Until}
			i, seen := at[w.key()]
			switch {
			case !seen:
				at[w.key()] = len(out)
				out = append(out, w)
			case out[i].mode == mode:
				if w.until > out[i].until {
					out[i] = w
				}
			case mode == cfModeBlock:
				out[i] = w
			}
		}
	}
	return out
}

// syncCloudflareBlocks makes the rules in an account's zones what the
// guard's bans say. known is false when the guard's list could not be read:
// then only what has ended goes. The caller holds s.upstream.sync.
func (s *Server) syncCloudflareBlocks(ctx context.Context, account string, bans []upstreamBan, known bool, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, upstreamSyncTime)
	defer cancel()
	st, ok, err := s.cloudflareBlockState(ctx, account)
	if err != nil || !ok {
		return err
	}
	err = s.syncCloudflareZones(ctx, account, &st, bans, known, now)
	// The time for Cloudflare may be up; the note must still be stored.
	nctx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	if err == nil && !st.On {
		if rows, lerr := s.cfg.Auth.ListUpstreamBlocks(nctx, panelauth.UpstreamCloudflare, account); lerr == nil && len(rows) == 0 {
			// It was turned off, but the panel stopped before all was gone.
			s.upstream.meta.Lock()
			defer s.upstream.meta.Unlock()
			return s.cfg.Auth.DeleteMeta(nctx, cfBlocksKey+account)
		}
	}
	s.noteCloudflareBlocks(nctx, account, func(cur *cfBlockState) {
		cur.Zones, cur.Domains, cur.ZonesAt = st.Zones, st.Domains, st.ZonesAt
		cur.Error = ""
		if err != nil {
			cur.Error = err.Error()
		} else {
			cur.SyncedAt = now.Unix()
		}
	})
	return err
}

func (s *Server) syncCloudflareZones(ctx context.Context, account string, st *cfBlockState, bans []upstreamBan, known bool, now time.Time) error {
	auth := s.cfg.Auth
	tok, ok, err := auth.GetDNSToken(ctx, "cloudflare", account)
	if err != nil {
		return errors.New("the account's Cloudflare token cannot be read")
	}
	have, err := auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, account)
	if err != nil {
		return errors.New("the list of blocks cannot be read")
	}
	if !ok {
		// Removing the token removes the rules first (forgetCloudflareBlocks);
		// nothing more can be done about what is still noted.
		for _, r := range have {
			_ = auth.DeleteUpstreamBlock(ctx, r.ID)
		}
		st.On = false
		return nil
	}
	c := s.cloudflareClient(tok.Token)
	if st.On {
		acct, err := auth.GetManagedAccount(ctx, account)
		if err != nil {
			return errors.New("the account cannot be read")
		}
		names := accountDomainNames(acct)
		if !slices.Equal(names, st.Domains) || now.Sub(time.Unix(st.ZonesAt, 0)) > cfBlockZonesAge {
			zones, err := cfBlockZones(ctx, c, acct)
			if err != nil {
				return err
			}
			st.Zones, st.Domains, st.ZonesAt = zones, names, now.Unix()
		}
	}
	var wants []cfWant
	switch {
	case !st.On:
	case known:
		wants = cloudflareWants(account, st.Zones, bans, have, now)
	default:
		for _, r := range have {
			if r.Until > now.Unix() {
				wants = append(wants, cfWant{zone: r.ZoneID, source: r.Source, site: r.Site, mode: r.Mode, until: r.Until})
			}
		}
	}

	left, first := cfBlockPerRound, error(nil)
	// closed are zones the token may not change, or no longer reaches.
	closed := map[string]bool{}
	// fail keeps the first error and tells whether to stop: Cloudflare
	// refusing one rule or one zone says nothing about the others, unless it
	// refuses the token or the pace.
	fail := func(zone string, err error) bool {
		if first == nil {
			first = err
			first = fmt.Errorf("%s: %w", cfZoneName(st.Zones, zone), err)
		}
		var ae *dnsAPIError
		if !dnsAPIRefused(err) || !errors.As(err, &ae) || ae.Status == http.StatusUnauthorized {
			return true
		}
		closed[zone] = ae.Status == http.StatusForbidden
		return false
	}
	kept := map[[2]string]bool{}
	for _, r := range have {
		if left == 0 {
			return first
		}
		if closed[r.ZoneID] {
			kept[[2]string{r.ZoneID, r.Source}] = true
			continue
		}
		i := slices.IndexFunc(wants, func(w cfWant) bool { return w.zone == r.ZoneID && w.source == r.Source && w.mode == r.Mode })
		if i >= 0 {
			w := wants[i]
			kept[w.key()] = true
			changed := r.Site != w.site || r.Until != w.until
			r.Site, r.Until = w.site, w.until
			if r.RemoteID == "" {
				// Noted, but the panel stopped before the answer came.
				left--
				if err := s.placeCloudflareRule(ctx, c, &r, true); err != nil {
					if fail(r.ZoneID, err) {
						return first
					}
					continue
				}
				changed = true
			}
			if changed {
				_ = auth.UpdateUpstreamBlock(ctx, r)
			}
			continue
		}
		left--
		if err := s.dropCloudflareRule(ctx, c, r, now); err != nil {
			// Still there, so nothing else for this address either.
			kept[[2]string{r.ZoneID, r.Source}] = true
			if fail(r.ZoneID, err) {
				return first
			}
		}
	}
	total := len(kept)
	for _, w := range wants {
		if kept[w.key()] || closed[w.zone] {
			continue
		}
		if left == 0 || total >= cfBlockMaxRules {
			break
		}
		left--
		total++
		r := panelauth.UpstreamBlock{Kind: panelauth.UpstreamCloudflare, Account: account, ZoneID: w.zone,
			Source: w.source, Site: w.site, Mode: w.mode, Note: cloudflareRuleNote(), Until: w.until, Created: now.Unix()}
		if r.ID, err = auth.AddUpstreamBlock(ctx, r); err != nil {
			return errors.New("a block could not be noted")
		}
		if err := s.placeCloudflareRule(ctx, c, &r, false); err != nil {
			if fail(r.ZoneID, err) {
				return first
			}
			continue
		}
		_ = auth.UpdateUpstreamBlock(ctx, r)
	}
	return first
}

// cloudflareRuleNote is what the owner reads next to a rule at Cloudflare.
// The end of it is the panel's mark, to find a rule whose ID never came.
func cloudflareRuleNote() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "Blocked by the hosting panel after attacks on logins; removed by itself (" + hex.EncodeToString(b[:]) + ")"
}

// placeCloudflareRule adds the rule of a noted block and sets its RemoteID.
// again looks first whether an earlier try got through.
func (s *Server) placeCloudflareRule(ctx context.Context, c *cfClient, r *panelauth.UpstreamBlock, again bool) error {
	source, ok := parseSource(r.Source)
	if !ok {
		return errors.New("invalid address of a block")
	}
	if again {
		id, _, err := findCloudflareRule(ctx, c, r, source)
		if err != nil {
			return err
		}
		if id != "" {
			r.RemoteID = id
			return nil
		}
	}
	id, err := c.addRule(ctx, r.ZoneID, r.Mode, source, r.Note)
	if err == nil {
		r.RemoteID = id
		return nil
	}
	var ae *dnsAPIError
	if dnsAPIRefused(err) && errors.As(err, &ae) && ae.Status != http.StatusUnauthorized && ae.Status != http.StatusForbidden {
		// Cloudflare takes one rule for an address. The owner's own stays.
		if _, others, ferr := findCloudflareRule(ctx, c, r, source); ferr == nil && others {
			r.RemoteID = foreignRule
			return nil
		}
	}
	return err
}

// findCloudflareRule looks for the rule of a noted block, and tells whether
// there are others for the same address.
func findCloudflareRule(ctx context.Context, c *cfClient, r *panelauth.UpstreamBlock, source netip.Prefix) (id string, others bool, err error) {
	rules, err := c.findRules(ctx, r.ZoneID, source)
	if err != nil {
		return "", false, err
	}
	for _, x := range rules {
		if x.Notes == r.Note {
			id = x.ID
		} else {
			others = true
		}
	}
	return id, others, nil
}

// dropCloudflareRule removes the rule of a noted block, then its note.
func (s *Server) dropCloudflareRule(ctx context.Context, c *cfClient, r panelauth.UpstreamBlock, now time.Time) error {
	err := func() error {
		id := r.RemoteID
		if id == "" {
			source, ok := parseSource(r.Source)
			if !ok {
				return nil
			}
			var err error
			if id, _, err = findCloudflareRule(ctx, c, &r, source); err != nil {
				return err
			}
		}
		if id == "" || id == foreignRule {
			return nil
		}
		return c.deleteRule(ctx, r.ZoneID, id)
	}()
	if err != nil && now.Sub(time.Unix(r.Created, 0)) < upstreamGiveUp {
		return err
	}
	return s.cfg.Auth.DeleteUpstreamBlock(ctx, r.ID)
}

// forgetCloudflareBlocks removes an account's rules while its token is still
// there, then the setting and the notes. It returns what it had to leave.
func (s *Server) forgetCloudflareBlocks(ctx context.Context, account string) []string {
	left := []string{}
	s.upstream.sync.Lock()
	defer s.upstream.sync.Unlock()
	// Stored as off, a round finishes what cannot be done now.
	s.upstream.meta.Lock()
	st, _, err := s.cloudflareBlockState(ctx, account)
	if st.On = false; err == nil {
		err = s.saveCloudflareBlockState(ctx, account, st)
	}
	s.upstream.meta.Unlock()
	if err != nil {
		return left
	}
	// Several rounds of cfBlockPerRound, as long as there is time.
	sctx, cancel := context.WithTimeout(ctx, upstreamSyncTime)
	defer cancel()
	for range cfBlockMaxRules/cfBlockPerRound + 1 {
		rows, err := s.cfg.Auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, account)
		if err != nil || len(rows) == 0 || s.syncCloudflareBlocks(sctx, account, nil, true, time.Now()) != nil {
			break
		}
	}
	rows, _ := s.cfg.Auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, account)
	for _, r := range rows {
		if r.RemoteID != foreignRule {
			left = append(left, "the block of "+r.Source+" in "+cfZoneName(st.Zones, r.ZoneID))
		}
		_ = s.cfg.Auth.DeleteUpstreamBlock(ctx, r.ID)
	}
	s.upstream.meta.Lock()
	defer s.upstream.meta.Unlock()
	_ = s.cfg.Auth.DeleteMeta(ctx, cfBlocksKey+account)
	delete(s.upstream.paused, account)
	return left
}

func cfZoneName(zones []cfBlockZone, id string) string {
	for _, z := range zones {
		if z.ID == id {
			return z.Name
		}
	}
	return "zone " + id
}

// tryCloudflareRules adds a rule to each zone and removes it again: whether
// a token may change a zone's rules shows only then.
func (s *Server) tryCloudflareRules(ctx context.Context, c *cfClient, account string, zones []cfBlockZone, now time.Time) error {
	have, err := s.cfg.Auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, account)
	if err != nil {
		return errors.New("the list of blocks cannot be read")
	}
	for _, r := range have {
		// Left by a try that did not end.
		if r.Source == cfTrySource {
			if err := s.dropCloudflareRule(ctx, c, r, now); err != nil {
				return err
			}
		}
	}
	for _, z := range zones {
		r := panelauth.UpstreamBlock{Kind: panelauth.UpstreamCloudflare, Account: account, ZoneID: z.ID,
			Source: cfTrySource, Mode: cfModeChallenge, Note: cloudflareRuleNote(), Until: now.Unix(), Created: now.Unix()}
		var err error
		if r.ID, err = s.cfg.Auth.AddUpstreamBlock(ctx, r); err != nil {
			return errors.New("a block could not be noted")
		}
		if err = s.placeCloudflareRule(ctx, c, &r, false); err != nil {
			if dnsAPIRefused(err) {
				_ = s.cfg.Auth.DeleteUpstreamBlock(ctx, r.ID)
			}
			return fmt.Errorf("%s: %w", z.Name, err)
		}
		_ = s.cfg.Auth.UpdateUpstreamBlock(ctx, r)
		if err = s.dropCloudflareRule(ctx, c, r, now); err != nil {
			return fmt.Errorf("%s: %w", z.Name, err)
		}
	}
	return nil
}

func (s *Server) cloudflareBlocksView(ctx context.Context, account string) (map[string]any, error) {
	st, _, err := s.cloudflareBlockState(ctx, account)
	if err != nil {
		return nil, err
	}
	_, token, err := s.cfg.Auth.GetDNSToken(ctx, "cloudflare", account)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.Auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, account)
	if err != nil {
		return nil, err
	}
	zones, blocks := []string{}, []map[string]any{}
	for _, z := range st.Zones {
		zones = append(zones, z.Name)
	}
	for _, r := range rows {
		if r.RemoteID == "" || r.RemoteID == foreignRule {
			continue
		}
		blocks = append(blocks, map[string]any{"source": r.Source, "zone": cfZoneName(st.Zones, r.ZoneID), "mode": r.Mode, "until": r.Until})
	}
	return map[string]any{"ok": true, "on": st.On, "token_set": token, "zones": zones, "blocks": blocks,
		"error": st.Error, "synced_at": st.SyncedAt}, nil
}

// GET /api/v1/security/cloudflare?account=NAME: whether the account's bans
// go to its zones at Cloudflare, and the rules there now.
func (s *Server) handleGetCloudflareBlocks(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	out, err := s.cloudflareBlocksView(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the blocks at Cloudflare")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/security/cloudflare {account, on}. Turning it on needs a
// saved Cloudflare token (POST /api/v1/ssl/cloudflare) that may change the
// zones' rules, which is tried. Turning it off removes the panel's rules.
func (s *Server) handleSetCloudflareBlocks(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		On      *bool  `json:"on"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil || body.On == nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	const action = "cloudflare-blocks"
	ctx, ip, now := r.Context(), peerIP(r).String(), time.Now()
	audit := func(status string) {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, action, acct.Account, ip, status)
	}
	left := []string{}
	if !*body.On {
		left = s.forgetCloudflareBlocks(ctx, acct.Account)
		audit("ok off")
	} else {
		if s.cfg.GuardSocket == "" {
			s.guardErr(w, errGuardOff)
			return
		}
		tok, set, err := s.cfg.Auth.GetDNSToken(ctx, "cloudflare", acct.Account)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the Cloudflare token")
			return
		}
		if !set {
			writeErr(w, http.StatusBadRequest, "save the account's Cloudflare API token first; "+cfBlockNeeds)
			return
		}
		n, err := s.cfg.Auth.CountRecentAttempts(ctx, sess.Username, action, now.Add(-time.Hour))
		if err != nil || n >= dnsTokenChecksPerHour {
			writeErr(w, http.StatusTooManyRequests, "too many changes; try again in an hour")
			return
		}
		s.upstream.sync.Lock()
		defer s.upstream.sync.Unlock()
		cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		c := s.cloudflareClient(tok.Token)
		zones, err := cfBlockZones(cctx, c, acct)
		if err == nil && len(zones) == 0 {
			audit("denied")
			writeErr(w, http.StatusBadRequest, "the token reaches none of this account's domains at Cloudflare")
			return
		}
		if err == nil {
			err = s.tryCloudflareRules(cctx, c, acct.Account, zones, now)
		}
		switch {
		case dnsAPIRefused(err):
			audit("denied")
			writeErr(w, http.StatusBadRequest, err.Error()+"; "+cfBlockNeeds)
			return
		case err != nil:
			audit("failed")
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		s.upstream.meta.Lock()
		err = s.saveCloudflareBlockState(ctx, acct.Account, cfBlockState{On: true, Zones: zones, Domains: accountDomainNames(acct), ZonesAt: now.Unix()})
		s.upstream.meta.Unlock()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save the setting")
			return
		}
		delete(s.upstream.paused, acct.Account)
		audit("ok on")
	}
	out, err := s.cloudflareBlocksView(ctx, acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the blocks at Cloudflare")
		return
	}
	slices.SortFunc(left, cmp.Compare[string])
	out["left_behind"] = left
	writeJSON(w, http.StatusOK, out)
}
