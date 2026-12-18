package panelapi

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/adios-panel/adiospanel/internal/acctbackup"
	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Sender lists. Account owners block or allow senders for their own domains
// in two clicks; the admin sets server-wide lists and which public
// blocklists (Spamhaus and others) the spam filter asks.

// ApplyFunc sends one request to the root agent.
type ApplyFunc func(context.Context, any) (agentclient.Response, error)

// applyMailPolicy stores pol and, when the agent is available, sends it at
// the account's next generation.
func applyMailPolicy(ctx context.Context, store *panelauth.Store, apply ApplyFunc, acct *panelauth.ManagedAccount, pol panelauth.MailPolicyRecord) error {
	if apply != nil {
		gen := acct.Gen + 1
		if _, err := apply(ctx, agentclient.ConfigureMailPolicyRequest{
			Action: "configure-mail-policy", Account: acct.Account, Owner: acct.Owner,
			Policy: agentclient.MailSecurityPolicy{
				Preset: pol.SpamPreset, GreylistEnabled: pol.Greylist,
				QuarantineTenths: pol.QuarantineTenths, RejectTenths: pol.RejectTenths,
				OutboundHourlyLimit: pol.OutboundHourlyLimit, OutboundSpamHold: pol.OutboundHold,
				DkimSelector: pol.DkimSelector, AllowlistSenders: pol.Allowlist, BlocklistSenders: pol.Blocklist,
			},
			Generation: gen,
		}); err != nil {
			return err
		}
		acct.Gen = gen
		_ = store.UpsertManagedAccount(ctx, *acct)
	}
	return store.UpsertMailPolicy(ctx, pol)
}

// SetSenderLists replaces an account's allow and block lists, keeping the
// rest of its mail policy. Entries must already be normalized.
func SetSenderLists(ctx context.Context, store *panelauth.Store, apply ApplyFunc, acct *panelauth.ManagedAccount, allow, block []string) (panelauth.MailPolicyRecord, error) {
	pol, err := store.GetMailPolicy(ctx, acct.Account, acct.Owner)
	if err != nil {
		return pol, err
	}
	pol.Allowlist, pol.Blocklist = allow, block
	return pol, applyMailPolicy(ctx, store, apply, acct, pol)
}

func (s *Server) agentApply() ApplyFunc {
	if s.agentReady() != nil {
		return nil
	}
	return func(ctx context.Context, req any) (agentclient.Response, error) {
		return s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, req)
	}
}

// GET /api/v1/email/senders?account=NAME
func (s *Server) handleGetSenders(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.resolveScopedAccount(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	pol, err := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the sender lists")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account": acct.Account, "allow": nonNil(pol.Allowlist), "block": nonNil(pol.Blocklist), "max": acctbackup.MaxSenderList})
}

// POST /api/v1/email/senders {account, list: "block"|"allow", add: [...], remove: [...]}
//
// Adding a sender to one list takes it off the other. A sender is an
// address, "@domain" or "domain"; "@domain" also covers its subdomains.
func (s *Server) handleSetSenders(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string   `json:"account"`
		List    string   `json:"list"`
		Add     []string `json:"add"`
		Remove  []string `json:"remove"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil || (body.List != "block" && body.List != "allow") || len(body.Add)+len(body.Remove) == 0 {
		writeErr(w, http.StatusBadRequest, "need an account, a list (block or allow) and senders to add or remove")
		return
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	pol, err := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the sender lists")
		return
	}
	mine, other := &pol.Blocklist, &pol.Allowlist
	if body.List == "allow" {
		mine, other = other, mine
	}
	for _, raw := range body.Remove {
		if n := acctbackup.NormalizeSender(raw); n != "" {
			*mine = slices.DeleteFunc(*mine, func(e string) bool { return e == n })
		}
	}
	for _, raw := range body.Add {
		n := acctbackup.NormalizeSender(raw)
		if n == "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%q is not an email address or domain", raw))
			return
		}
		*other = slices.DeleteFunc(*other, func(e string) bool { return e == n })
		if !slices.Contains(*mine, n) {
			*mine = append(*mine, n)
		}
	}
	if len(*mine) > acctbackup.MaxSenderList {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("a list holds at most %d senders", acctbackup.MaxSenderList))
		return
	}
	slices.Sort(pol.Allowlist)
	slices.Sort(pol.Blocklist)
	ip := peerIP(r).String()
	if _, err := SetSenderLists(r.Context(), s.cfg.Auth, s.agentApply(), &acct, nonNil(pol.Allowlist), nonNil(pol.Blocklist)); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-senders-"+body.List, acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the sender list could not be saved")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-senders-"+body.List, acct.Account+":"+strings.Join(append(body.Add, body.Remove...), ","), ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account": acct.Account, "allow": nonNil(pol.Allowlist), "block": nonNil(pol.Blocklist)})
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// Extra public blocklists the admin can turn on (same names as the agent's).
var extraBlocklists = []map[string]string{
	{"name": "spamcop", "zone": "bl.spamcop.net", "note": "SpamCop: free, listings expire after 24 hours"},
	{"name": "psbl", "zone": "psbl.surriel.com", "note": "Passive Spam Block List: free, from spam traps"},
	{"name": "barracuda", "zone": "b.barracudacentral.org", "note": "Barracuda: free after registering the server's DNS resolver IP"},
}

// normalizeGlobal accepts a sender, or for block lists an IP address or
// network (at least /8 for IPv4, /16 for IPv6).
func normalizeGlobal(raw string, ips bool) (string, bool) {
	t := strings.TrimSpace(raw)
	if ips {
		if p, err := netip.ParsePrefix(t); err == nil {
			min := 8
			if p.Addr().Is6() {
				min = 16
			}
			if p.Bits() >= min {
				return p.Masked().String(), true
			}
			return "", false
		}
		if a, err := netip.ParseAddr(t); err == nil && a.Zone() == "" {
			return a.String(), true
		}
	}
	n := acctbackup.NormalizeSender(t)
	return n, n != ""
}

// GET /api/v1/email/spam-filter (admin)
func (s *Server) handleGetSpamFilter(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	f, err := s.cfg.Auth.GetSpamFilter(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the spam filter settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": f, "available_blocklists": extraBlocklists,
		"default_blocklists": "Spamhaus ZEN and DBL, Mailspike, SURBL, URIBL, DNSWL and others (Rspamd defaults)"})
}

// POST /api/v1/email/spam-filter (admin)
// {spamhaus_dqs_key?: "key" or "" to remove, extra_blocklists, global_allow, global_block}
func (s *Server) handleSetSpamFilter(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		DQSKey      *string  `json:"spamhaus_dqs_key"`
		ExtraLists  []string `json:"extra_blocklists"`
		GlobalAllow []string `json:"global_allow"`
		GlobalBlock []string `json:"global_block"`
	}
	if err := decodeJSON(r, 512<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid spam filter settings")
		return
	}
	f, err := s.cfg.Auth.GetSpamFilter(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the spam filter settings")
		return
	}
	if body.DQSKey != nil {
		key := strings.ToLower(strings.TrimSpace(*body.DQSKey))
		if key != "" && !validDQSKey(key) {
			writeErr(w, http.StatusBadRequest, "That is not a Spamhaus DQS key: it should be the 26 letters and digits Spamhaus gave.")
			return
		}
		if key != f.DQSKey {
			f.DQSKeyGen++
		}
		f.DQSKey = key
	}
	f.ExtraLists = []string{}
	for _, n := range body.ExtraLists {
		if !slices.ContainsFunc(extraBlocklists, func(m map[string]string) bool { return m["name"] == n }) {
			writeErr(w, http.StatusBadRequest, "unknown blocklist "+n)
			return
		}
		if !slices.Contains(f.ExtraLists, n) {
			f.ExtraLists = append(f.ExtraLists, n)
		}
	}
	norm := func(in []string, ips bool) ([]string, error) {
		out := []string{}
		for _, raw := range in {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			n, ok := normalizeGlobal(raw, ips)
			if !ok {
				return nil, fmt.Errorf("%q is not an email address, domain or IP network", raw)
			}
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
		if len(out) > 5000 {
			return nil, fmt.Errorf("a list holds at most 5000 entries")
		}
		slices.Sort(out)
		return out, nil
	}
	if f.GlobalAllow, err = norm(body.GlobalAllow, false); err == nil {
		f.GlobalBlock, err = norm(body.GlobalBlock, true)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := peerIP(r).String()
	if apply := s.agentApply(); apply != nil {
		f.Gen++
		if _, err := apply(r.Context(), agentclient.ConfigureSpamFilterRequest{
			Action: "configure-spam-filter", Owner: "root",
			Spec:       agentclient.SpamFilterSpec{SpamhausDqsKey: f.DQSKey, ExtraBlocklists: f.ExtraLists, GlobalAllow: f.GlobalAllow, GlobalBlock: f.GlobalBlock},
			Generation: f.Gen,
		}); err != nil {
			_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "spam-filter", "server", ip, "failed")
			writeErr(w, http.StatusBadRequest, "the agent refused the spam filter settings")
			return
		}
	}
	if err := s.cfg.Auth.SaveSpamFilter(r.Context(), f); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the spam filter settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "spam-filter", "server", ip, "ok")
	f.DQSKeySet = f.DQSKey != ""
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": f})
}
