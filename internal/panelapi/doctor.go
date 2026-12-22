package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Mail Doctor: "I can't send" or "I can't receive" for one address. Quick
// checks run here; the agent adds what really happened to recent mail.

// DNSResolver is the part of *net.Resolver the Mail Doctor uses.
type DNSResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	// LookupNS is used by DNS-01 checks at outside DNS hosts.
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// SpamResolverAddr is the spam filter's own Unbound resolver, which public
// blocklists answer (they refuse shared public resolvers).
const SpamResolverAddr = "127.0.0.1:5335"

func spamResolver() DNSResolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, SpamResolverAddr)
	}}
}

// ParseIPList reads "203.0.113.5,2001:db8::5" (empty is fine).
func ParseIPList(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		a, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address", p)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// LocalIPsWith adds configured addresses (for servers behind NAT) to the
// public addresses found on this server's interfaces.
func LocalIPsWith(extra []netip.Addr) func() []netip.Addr {
	return func() []netip.Addr {
		out := publicIPs()
		for _, a := range extra {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		return out
	}
}

// publicIPs lists this server's public addresses.
func publicIPs() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr().Unmap()
		if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			out = append(out, ip)
		}
	}
	return out
}

// DoctorCheck is one plain-words check result.
type DoctorCheck struct {
	ID          string `json:"id"`
	Level       string `json:"level"` // ok, info, warn, fail
	Title       string `json:"title"`
	Detail      string `json:"detail,omitempty"`
	Fix         string `json:"fix,omitempty"`
	Action      string `json:"action,omitempty"`
	ActionValue string `json:"action_value,omitempty"`
}

// doctorTrace is the agent's report (coco_agent_core::mailtrace::TraceReport).
type doctorTrace struct {
	Messages []struct {
		TS          int64    `json:"ts"`
		QueueID     string   `json:"queue_id"`
		Direction   string   `json:"direction"`
		From        string   `json:"from"`
		To          []string `json:"to"`
		Via         string   `json:"via"`
		Status      string   `json:"status"`
		Reply       string   `json:"reply"`
		Explanation struct {
			Level       string `json:"level"`
			Headline    string `json:"headline"`
			Detail      string `json:"detail"`
			Fix         string `json:"fix"`
			Action      string `json:"action"`
			ActionValue string `json:"action_value"`
		} `json:"explanation"`
		Spam *struct {
			Score  float32 `json:"score"`
			Action string  `json:"action"`
		} `json:"spam"`
	} `json:"messages"`
	Logins []struct {
		Service string `json:"service"`
		IP      string `json:"ip"`
		Count   int    `json:"count"`
		Last    int64  `json:"last"`
		Reason  string `json:"reason"`
	} `json:"logins"`
	Truncated bool `json:"truncated"`
}

func rank(level string) int {
	return map[string]int{"fail": 3, "warn": 2, "wait": 1}[level]
}

// POST /api/v1/email/doctor {address, problem: "send"|"receive", other?, hours?}
func (s *Server) handleMailDoctor(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Address string `json:"address"`
		Problem string `json:"problem"`
		Other   string `json:"other"`
		Hours   uint32 `json:"hours"`
	}
	if err := decodeJSON(r, 4096, &body); err != nil || (body.Problem != "send" && body.Problem != "receive") {
		writeErr(w, http.StatusBadRequest, "choose send or receive and give an email address")
		return
	}
	address := strings.ToLower(strings.TrimSpace(body.Address))
	local, domain, ok := strings.Cut(address, "@")
	if !ok || local == "" || acctbackup.NormalizeSender(address) != address {
		writeErr(w, http.StatusBadRequest, "that is not an email address")
		return
	}
	other := ""
	if strings.TrimSpace(body.Other) != "" {
		if other = acctbackup.NormalizeSender(body.Other); other == "" {
			writeErr(w, http.StatusBadRequest, "the other address is not an email address or domain")
			return
		}
	}
	if body.Hours == 0 {
		body.Hours = 24
	}
	if body.Hours > 72 {
		body.Hours = 72
	}
	ctx := r.Context()
	accts, _ := s.cfg.Auth.ListManagedAccounts(ctx, sess.Role, scopeFilterForSession(sess))
	var acct panelauth.ManagedAccount
	owned := false
	for _, a := range accts {
		if domainBelongsToAccount(a, domain) {
			acct, owned = a, true
			break
		}
	}
	if !owned || !canManageAccount(sess, acct) {
		writeErr(w, http.StatusForbidden, "that address is not on one of your domains")
		return
	}

	// The trace runs while the quick checks do.
	traceCh := make(chan *doctorTrace, 1)
	go func() {
		var t *doctorTrace
		if s.agentReady() == nil {
			resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.TraceMailRequest{
				Action: "trace-mail", Account: acct.Account, Owner: acct.Owner, Address: address,
				Peer: other, Hours: body.Hours, Generation: acct.Gen + 1,
			})
			if err == nil {
				t = &doctorTrace{}
				if json.Unmarshal(resp.Details, t) != nil {
					t = nil
				}
			}
		}
		traceCh <- t
	}()

	checks := []DoctorCheck{}
	add := func(c DoctorCheck) { checks = append(checks, c) }

	// The mailbox and the account.
	boxes, _ := s.cfg.Auth.ListMailboxes(ctx, sess.Role, scopeFilterForSession(sess), acct.Account)
	found := slices.ContainsFunc(boxes, func(m panelauth.MailboxRecord) bool { return strings.EqualFold(m.Email, address) })
	if !found {
		add(DoctorCheck{ID: "mailbox", Level: "fail", Title: "There is no mailbox called " + address,
			Fix: "Create the mailbox, or a forwarder if mail for it should go somewhere else.", Action: "mailbox-settings"})
	} else {
		add(DoctorCheck{ID: "mailbox", Level: "ok", Title: "The mailbox exists"})
	}
	if acct.Suspended {
		add(DoctorCheck{ID: "account", Level: "fail", Title: "The account " + acct.Account + " is suspended",
			Detail: "Mail for a suspended account is paused.", Fix: "Ask your provider to resume the account."})
	}
	pol, _ := s.cfg.Auth.GetMailPolicy(ctx, acct.Account, acct.Owner)

	dnsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	res := s.cfg.DoctorDNS
	myIPs := s.serverIPs(ctx)
	// The server's own name often points at its public address, which a
	// server behind NAT cannot see on its interfaces.
	if host, err := os.Hostname(); err == nil && strings.Contains(host, ".") {
		ips, _ := res.LookupHost(dnsCtx, host)
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !slices.Contains(myIPs, a.Unmap()) {
				myIPs = append(myIPs, a.Unmap())
			}
		}
	}

	if body.Problem == "receive" {
		if other != "" {
			hit, _ := listCovers(pol.Blocklist, other)
			switch {
			case hit != "":
				add(DoctorCheck{ID: "blocked", Level: "fail", Title: "You blocked " + hit,
					Detail: "Mail from " + other + " is refused.", Fix: "Remove it from your block list.", Action: "unblock-sender", ActionValue: hit})
			case slices.Contains(pol.Allowlist, other):
				add(DoctorCheck{ID: "blocked", Level: "ok", Title: other + " is on your allow list"})
			default:
				add(DoctorCheck{ID: "blocked", Level: "ok", Title: other + " is not on your block list"})
			}
		}
		mxs, err := res.LookupMX(dnsCtx, domain)
		switch {
		case err != nil || len(mxs) == 0:
			add(DoctorCheck{ID: "mx", Level: "fail", Title: "No mail server (MX record) is published for " + domain,
				Detail: "Other servers do not know where to deliver mail for this domain.",
				Fix:    "Add the MX record (the DNS check below can do it in one click).", Action: "fix-dns", ActionValue: domain})
		default:
			hosts := []string{}
			here := false
			for _, mx := range mxs {
				h := strings.TrimSuffix(mx.Host, ".")
				hosts = append(hosts, h)
				ips, _ := res.LookupHost(dnsCtx, h)
				for _, ip := range ips {
					if a, err := netip.ParseAddr(ip); err == nil && slices.Contains(myIPs, a.Unmap()) {
						here = true
					}
				}
			}
			switch {
			case here:
				add(DoctorCheck{ID: "mx", Level: "ok", Title: "Mail for " + domain + " is routed to this server", Detail: "MX: " + strings.Join(hosts, ", ")})
			case len(myIPs) == 0:
				add(DoctorCheck{ID: "mx", Level: "info", Title: "Mail for " + domain + " goes to " + strings.Join(hosts, ", "),
					Detail: "This server cannot see its own public address (it is probably behind NAT), so it cannot tell whether that is here.",
					Fix:    "The server admin can set the public address: COCO_PUBLIC_IPS in /etc/coco/panel.env, or install.sh --public-ip."})
			default:
				add(DoctorCheck{ID: "mx", Level: "fail", Title: "Mail for " + domain + " goes to another server",
					Detail: "MX: " + strings.Join(hosts, ", ") + ". None of them is this server.",
					Fix:    "If you moved here, point the MX record to this server. If you use another mail service on purpose (for example Google Workspace), the mail is there.",
					Action: "fix-dns", ActionValue: domain})
			}
		}
	} else {
		if pol.OutboundHold {
			add(DoctorCheck{ID: "hold", Level: "fail", Title: "Sending is paused for this account",
				Detail: "The outgoing spam guard stopped mail from this account, often because a mailbox password or a website was abused.",
				Fix:    "An admin or reseller can lift the hold after checking the mail log."})
		}
		txt := func(name string) []string { v, _ := res.LookupTXT(dnsCtx, name); return v }
		has := func(recs []string, prefix string) bool {
			return slices.ContainsFunc(recs, func(t string) bool { return strings.HasPrefix(strings.ToLower(t), prefix) })
		}
		var missing []string
		if !has(txt(domain), "v=spf1") {
			missing = append(missing, "SPF")
		}
		sel := pol.DkimSelector
		if sel == "" {
			sel = "default"
		}
		if !has(txt(sel+"._domainkey."+domain), "v=dkim1") {
			missing = append(missing, "DKIM")
		}
		if !has(txt("_dmarc."+domain), "v=dmarc1") {
			missing = append(missing, "DMARC")
		}
		if len(missing) > 0 {
			add(DoctorCheck{ID: "auth", Level: "warn", Title: "Missing " + strings.Join(missing, ", ") + " for " + domain,
				Detail: "Gmail, Outlook and Yahoo reject or spam-folder mail without these records.",
				Fix:    "Publish them with one click.", Action: "fix-dns", ActionValue: domain})
		} else {
			add(DoctorCheck{ID: "auth", Level: "ok", Title: "SPF, DKIM and DMARC are published for " + domain})
		}
		// Spamhaus ZEN is asked as the hourly blocklist checks ask it:
		// through DQS when the spam filter has a key. Why a check failed
		// concerns the server's settings, so only admins are told.
		var v4 []netip.Addr
		for _, ip := range myIPs {
			if ip.Is4() && s.sendsFrom(ctx, acct.Account, domain, ip) {
				v4 = append(v4, ip)
			}
		}
		var zen dnsbl
		var skip string
		if len(v4) > 0 {
			filter, err := s.cfg.Auth.GetSpamFilter(ctx)
			zen, skip = s.zenList(dnsCtx, filter.DQSKey, err)
		}
		for _, ip := range v4 {
			r := blocklistResult{Address: ip.String(), List: zen.ID, State: "unknown", Reason: skip}
			if skip == "" {
				s.askBlocklist(dnsCtx, zen, &r)
			}
			switch r.State {
			case "not_listed":
				add(DoctorCheck{ID: "blocklist", Level: "ok", Title: "This server (" + ip.String() + ") is not on the Spamhaus blocklist"})
			case "listed":
				add(DoctorCheck{ID: "blocklist", Level: "fail", Title: "This server (" + ip.String() + ") is on the Spamhaus blocklist",
					Detail: "Many providers refuse mail from listed addresses. " + r.Reason,
					Fix:    "Look for a hacked mailbox or website sending spam, stop it, then request removal at check.spamhaus.org."})
			default:
				c := DoctorCheck{ID: "blocklist", Level: "info", Title: "Could not check whether " + ip.String() + " is on the Spamhaus blocklist"}
				if sess.Role == panelauth.RoleAdmin {
					c.Detail = r.Reason
				}
				add(c)
			}
		}
	}

	trace := <-traceCh
	resp := map[string]any{"ok": true, "address": address, "account": acct.Account, "problem": body.Problem, "hours": body.Hours, "traced": trace != nil}
	if trace != nil {
		// Mail apps that keep failing to log in, and blocks those failures caused.
		for _, l := range trace.Logins {
			c := DoctorCheck{ID: "login", Level: "warn",
				Title:  fmt.Sprintf("%d failed %s from %s (%s)", l.Count, map[bool]string{true: "login", false: "logins"}[l.Count == 1], l.IP, l.Reason),
				Detail: "A mail app or phone is using a wrong password for this address.",
				Fix:    "Enter the right password in that mail app, or set a new one for the mailbox."}
			if out, err := s.guard(ctx, map[string]any{"op": "lookup", "ip": l.IP}); err == nil && string(out["decision"]) != "null" && len(out["decision"]) > 0 {
				c.Level, c.Title = "fail", fmt.Sprintf("%s is blocked after %d failed logins", l.IP, l.Count)
				c.Fix, c.Action, c.ActionValue = "Fix the password in the mail app, then lift the block.", "lift-ban", l.IP
			}
			add(c)
		}
		// Past mail whose cause was fixed since then: say so instead of
		// showing the old problem as current.
		for i := range trace.Messages {
			ex := &trace.Messages[i].Explanation
			switch {
			case ex.Action == "unblock-sender" && !coveredBy(pol.Blocklist, ex.ActionValue):
				ex.Level, ex.Headline = "info", "Refused earlier: "+ex.ActionValue+" was on the block list (now removed)"
				ex.Fix, ex.Action = "New mail from this sender will arrive. Ask them to send it again.", ""
			case ex.Action == "allow-sender" && coveredBy(pol.Allowlist, ex.ActionValue):
				ex.Level, ex.Headline = "info", ex.Headline+" (sender allowed since then)"
				ex.Fix, ex.Action = "New mail from this sender skips the spam filter when it passes SPF or DKIM.", ""
			}
		}
		resp["messages"] = trace.Messages
		resp["truncated"] = trace.Truncated
	}
	if out, err := s.guard(ctx, map[string]any{"op": "lookup", "ip": peerIP(r).String()}); err == nil && string(out["decision"]) != "null" && len(out["decision"]) > 0 {
		add(DoctorCheck{ID: "my-ip", Level: "fail", Title: "Your own address (" + peerIP(r).String() + ") is blocked for mail",
			Detail: "Too many failed logins came from your network.", Fix: "Fix the password in your mail app, then lift the block.", Action: "lift-ban", ActionValue: peerIP(r).String()})
	}
	resp["checks"] = checks
	resp["verdict"] = doctorVerdict(body.Problem, other, body.Hours, checks, trace)
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "mail-doctor-"+body.Problem, address, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, resp)
}

// listCovers finds the list entry matching a sender ("user@domain" or
// "@domain"): the same entry, or "@domain" for that domain or a parent of it,
// as the spam filter matches.
func listCovers(list []string, sender string) (string, bool) {
	dom := sender[strings.LastIndex(sender, "@")+1:]
	for _, e := range list {
		d, isDom := strings.CutPrefix(e, "@")
		if e == sender || (isDom && (dom == d || strings.HasSuffix(dom, "."+d))) {
			return e, true
		}
	}
	return "", false
}

func coveredBy(list []string, sender string) bool {
	_, ok := listCovers(list, sender)
	return ok
}

func asDNSError(err error, target **net.DNSError) bool {
	return errors.As(err, target)
}

// doctorVerdict picks the headline: the most serious finding. At the same
// seriousness, problems that stop all mail come first, then what really
// happened to the user's recent mail, then the other checks.
func doctorVerdict(problem, other string, hours uint32, checks []DoctorCheck, t *doctorTrace) map[string]string {
	best, level, headline, fix := 0, "ok", "", ""
	consider := func(lvl string, weight int, h, f string) {
		if r := rank(lvl); r > 0 && r*10+weight > best {
			best, level, headline, fix = r*10+weight, lvl, h, f
		}
	}
	for _, c := range checks {
		weight := 1
		switch c.ID {
		case "mailbox", "account", "hold", "blocked":
			weight = 3
		}
		consider(c.Level, weight, c.Title, c.Fix)
	}
	dir := map[string]string{"send": "out", "receive": "in"}[problem]
	seen := 0
	if t != nil {
		for _, m := range t.Messages {
			if m.Direction != dir {
				continue
			}
			seen++
			consider(m.Explanation.Level, 2, m.Explanation.Headline, m.Explanation.Fix)
		}
	}
	if best > 0 {
		return map[string]string{"level": level, "headline": "Found it: " + headline, "fix": fix}
	}
	what := "sent"
	if problem == "receive" {
		what = "received"
	}
	switch {
	case t == nil:
		return map[string]string{"level": "info", "headline": "The quick checks found no problem", "fix": "Recent mail could not be traced right now."}
	case seen == 0 && other != "":
		if problem == "receive" {
			return map[string]string{"level": "warn", "headline": fmt.Sprintf("No mail from %s reached this server in the last %d hours", other, hours),
				"fix": "The problem is before this server: ask the sender for the bounce message they got, and check the MX record."}
		}
		return map[string]string{"level": "warn", "headline": fmt.Sprintf("No mail to %s was sent in the last %d hours", other, hours),
			"fix": "The mail app may not be sending at all: check its outgoing (SMTP) settings: port 587 or 465, with authentication."}
	case seen == 0:
		return map[string]string{"level": "info", "headline": fmt.Sprintf("No mail was %s in the last %d hours", what, hours)}
	}
	return map[string]string{"level": "ok", "headline": fmt.Sprintf("No problem found: recent mail was %s normally", what)}
}
