package panelapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// IP addresses of an account's own (cPanel's "dedicated IP"). The admin adds
// addresses to the server's network settings; the panel lists what it finds
// there and gives one to an account. The account's sites then answer on it,
// its DNS zones on this server lead to it, and its mail leaves from it.
//
// Mail moves last, and domain by domain: other servers refuse mail from an
// address without reverse DNS or one the domain's SPF record does not list.
// Until both are in public DNS, a domain keeps sending from the server's own
// address, which its SPF record therefore goes on listing.

// addressPatience is how long a request waits for DNS zones and lookups
// before it answers that this goes on.
const addressPatience = 45 * time.Second

// hostAddrs lists the addresses on this server's interfaces, and those the
// server itself sends from.
func hostAddrs() (all, own []netip.Addr) {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap().IsGlobalUnicast() {
			all = append(all, p.Addr().Unmap())
		}
	}
	// Connecting a UDP socket sends nothing; it only picks the address.
	for _, to := range []string{"192.0.2.1:9", "[2000::1]:9"} {
		if c, err := net.Dial("udp", to); err == nil {
			if a, err := netip.ParseAddrPort(c.LocalAddr().String()); err == nil {
				own = append(own, a.Addr().Unmap().WithZone(""))
			}
			_ = c.Close()
		}
	}
	return all, own
}

// assignedAddresses are the accounts' own addresses. An unreadable list
// counts as none: what asks here works without it.
func (s *Server) assignedAddresses(ctx context.Context) []panelauth.AccountAddress {
	l, _ := s.cfg.Auth.ListAccountAddresses(ctx)
	return l
}

// serverIPs lists every public address of this server, the accounts' own
// included (one behind NAT is known only from its assignment).
func (s *Server) serverIPs(ctx context.Context) []netip.Addr {
	out := slices.Clone(s.cfg.LocalIPs())
	for _, a := range s.assignedAddresses(ctx) {
		for _, ip := range publicAddrs(a) {
			if !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	return out
}

// sharedIPs lists the public addresses that no account has to itself, those
// the server sends from first: the others may be meant for accounts.
func (s *Server) sharedIPs(ctx context.Context) []netip.Addr {
	var taken []netip.Addr
	for _, a := range s.assignedAddresses(ctx) {
		taken = append(taken, publicAddrs(a)...)
	}
	_, own := s.cfg.HostAddrs()
	var first, rest []netip.Addr
	for _, ip := range s.cfg.LocalIPs() {
		switch {
		case slices.Contains(taken, ip):
		case slices.Contains(own, ip):
			first = append(first, ip)
		default:
			rest = append(rest, ip)
		}
	}
	return append(first, rest...)
}

// publicAddrs are an account's own addresses as the internet knows them.
func publicAddrs(a panelauth.AccountAddress) []netip.Addr {
	var out []netip.Addr
	for _, v := range []string{a.PublicIPv4, a.IPv6} {
		if ip, err := netip.ParseAddr(v); err == nil {
			out = append(out, ip)
		}
	}
	return out
}

// firstOf returns the first address of a family, or "".
func firstOf(ips []netip.Addr, four bool) string {
	for _, ip := range ips {
		if ip.Is4() == four {
			return ip.String()
		}
	}
	return ""
}

// accountIP is the address shown for an account.
func (s *Server) accountIP(ctx context.Context, account string) string {
	if a, ok, err := s.cfg.Auth.GetAccountAddress(ctx, account); err == nil && ok && a.PublicIPv4 != "" {
		return a.PublicIPv4
	}
	return s.primaryIP(ctx)
}

// sendsFrom tells whether mail of an account's domain leaves from one of
// this server's addresses, for checks that concern only the sender.
func (s *Server) sendsFrom(ctx context.Context, account, domain string, ip netip.Addr) bool {
	own := ""
	for _, a := range s.assignedAddresses(ctx) {
		if a.Account == account && slices.Contains(a.State.MailDomains, domain) {
			own = a.PublicIPv4
		} else if a.PublicIPv4 == ip.String() || a.IPv6 == ip.String() {
			return false
		}
	}
	return own == "" || own == ip.String()
}

// addressMove says how a zone follows an account to other addresses.
type addressMove struct {
	// Records with a value in from get the one of the same family; "" leaves
	// that family alone.
	from     []string
	to4, to6 string
	// keep are names that belong to the server, not to the site.
	keep []string
	// spfAdd and spfDrop are terms such as ip4:203.0.113.5.
	spfAdd, spfDrop []string
}

// apply changes a zone's records and tells how many it changed.
func (m addressMove) apply(domain string, records []dnsRecord) ([]dnsRecord, int) {
	out, changed := slices.Clone(records), 0
	full := func(r dnsRecord) string {
		if r.Name == "@" {
			return domain
		}
		return r.Name + "." + domain
	}
	keep := slices.Clone(m.keep)
	spf := -1
	for i, r := range out {
		switch {
		case r.Type == "NS": // name servers have their address at the registry too
			keep = append(keep, strings.ToLower(r.Value))
		case r.Type == "TXT" && r.Name == "@" && strings.HasPrefix(strings.ToLower(r.Value)+" ", "v=spf1 "):
			if spf != -1 {
				spf = -2 // two are an error only the owner can solve
			} else {
				spf = i
			}
		}
	}
	for i := range out {
		r := &out[i]
		to := map[string]string{"A": m.to4, "AAAA": m.to6}[r.Type]
		if to == "" || r.Value == to || !slices.Contains(m.from, r.Value) || slices.Contains(keep, full(*r)) {
			continue
		}
		r.Value, r.raw = to, ""
		r.setID()
		changed++
	}
	if spf >= 0 {
		if v, ok := m.spf(out[spf].Value); ok {
			out[spf].Value, out[spf].raw = v, ""
			out[spf].setID()
			changed++
		}
	}
	return out, changed
}

// spf fits an SPF record to the move. One that does not name this server
// stays: its domain sends through someone else.
func (m addressMove) spf(record string) (string, bool) {
	terms := strings.Fields(record)
	here := slices.ContainsFunc(terms, func(t string) bool {
		t = strings.TrimPrefix(strings.ToLower(t), "+")
		if t == "a" || t == "mx" || slices.Contains(m.spfDrop, t) {
			return true
		}
		_, ip, ok := strings.Cut(t, ":")
		return ok && slices.Contains(m.from, ip)
	})
	if !here {
		return record, false
	}
	next := slices.DeleteFunc(slices.Clone(terms), func(t string) bool {
		return slices.Contains(m.spfDrop, strings.TrimPrefix(strings.ToLower(t), "+"))
	})
	for i := len(m.spfAdd) - 1; i >= 0; i-- {
		if !slices.ContainsFunc(next, func(t string) bool { return strings.EqualFold(strings.TrimPrefix(t, "+"), m.spfAdd[i]) }) {
			next = slices.Insert(next, 1, m.spfAdd[i])
		}
	}
	return strings.Join(next, " "), !slices.Equal(terms, next)
}

// moveFor is the way from what an account had (prev) to what it has now.
func (s *Server) moveFor(ctx context.Context, prev, next panelauth.AccountAddress) addressMove {
	old := publicAddrs(prev)
	shared := slices.DeleteFunc(s.sharedIPs(ctx), func(ip netip.Addr) bool { return slices.Contains(old, ip) })
	four, six := firstOf(shared, true), firstOf(shared, false)
	m := addressMove{to4: next.PublicIPv4, to6: next.IPv6, keep: s.serverNames(ctx)}
	for _, ip := range slices.Concat(shared, old) {
		m.from = append(m.from, ip.String())
	}
	if m.to4 == "" && prev.PublicIPv4 != "" {
		m.to4 = four
	}
	if m.to6 == "" && prev.IPv6 != "" {
		m.to6 = six
	}
	if prev.PublicIPv4 != "" && prev.PublicIPv4 != next.PublicIPv4 {
		m.spfDrop = append(m.spfDrop, "ip4:"+prev.PublicIPv4)
	}
	if next.PublicIPv4 != "" {
		m.spfAdd = append(m.spfAdd, "ip4:"+next.PublicIPv4)
	}
	// "a" and "mx" no longer lead to the server's own addresses, which the
	// domain's mail leaves from at first.
	if four != "" && (m.to4 != "" || len(m.spfDrop) > 0) {
		m.spfAdd = append(m.spfAdd, "ip4:"+four)
	}
	if six != "" && m.to6 != "" {
		m.spfAdd = append(m.spfAdd, "ip6:"+six)
	}
	return m
}

// serverNames are the names that must stay on the server's own addresses
// wherever their zone is: the server's and its name servers'.
func (s *Server) serverNames(ctx context.Context) []string {
	st, _ := s.readDNSSettings(ctx, "")
	out := slices.Clone(st.Nameservers)
	if users, err := s.cfg.Auth.ListUsers(ctx, ""); err == nil {
		for _, u := range users {
			if u.Role == panelauth.RoleReseller {
				own, _ := s.readDNSSettings(ctx, u.Owner)
				out = append(out, own.Nameservers...)
			}
		}
	}
	if name, err := s.serverFQDN(ctx); err == nil {
		out = append(out, name)
	}
	return out
}

// moveZone changes one zone on this server and tells how many of its
// records it changed.
func (s *Server) moveZone(ctx context.Context, account, domain string, m addressMove) (int, error) {
	defer s.lists.lock("dns:" + domain)() // each change sends the whole zone
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil {
		return 0, err
	}
	records, err := s.zoneRecords(ctx, acct, domain)
	if err != nil {
		return 0, err
	}
	records, changed := m.apply(domain, records)
	if changed == 0 {
		return 0, nil
	}
	return changed, s.applyAccountChange(ctx, account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureDNSZoneRequest{Action: "configure-dns-zone", Account: a.Account, Owner: a.Owner,
			Domain: domain, ZoneText: zoneText(domain, records), Generation: gen}
	})
}

// moveZones lets every zone of an account follow it to its addresses.
func (s *Server) moveZones(ctx context.Context, account string, sites []siteDetails, m addressMove) []panelauth.AddressDNS {
	out := []panelauth.AddressDNS{}
	for _, d := range sites {
		r := panelauth.AddressDNS{Domain: d.Domain, State: "unchanged"}
		if !d.DNSHere {
			r.State = "elsewhere"
			var set []string
			if m.to4 != "" {
				set = append(set, "A record to "+m.to4)
			}
			if m.to6 != "" {
				set = append(set, "AAAA record to "+m.to6)
			}
			if len(set) > 0 {
				r.Note = "its DNS is not on this server; set its " + strings.Join(set, " and ") + " there"
				if len(m.spfAdd) > 0 {
					r.Note += ", and let its SPF record list " + m.spfAdd[0]
				}
			}
		} else if n, err := s.moveZone(ctx, account, d.Domain, m); err != nil {
			r.State, r.Note = "failed", agentReason(err, "the server refused the zone")
		} else if n > 0 {
			r.State = "updated"
		}
		out = append(out, r)
	}
	return out
}

// reverseName finds the name an address has in reverse DNS, if that name
// leads back to the address as mail servers ask for. known is false when
// DNS did not answer. domain is for the advice.
func (s *Server) reverseName(ctx context.Context, ip, domain string) (name, note string, known bool) {
	names, err := s.cfg.DoctorDNS.LookupAddr(ctx, ip)
	if err != nil && !noSuchName(err) {
		return "", "", false
	}
	if len(names) == 0 {
		return "", ip + " has no reverse DNS. Ask the provider of the address to set one, such as mail." + domain + ".", true
	}
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if !validHostName(n) {
			continue
		}
		addrs, err := s.cfg.DoctorDNS.LookupHost(ctx, n)
		if err != nil && !noSuchName(err) {
			return "", "", false
		}
		if slices.Contains(addrs, ip) {
			return n, "", true
		}
	}
	return "", "The reverse DNS of " + ip + " is " + strings.TrimSuffix(names[0], ".") + ", but that name does not lead to " + ip + ". Other mail servers ask for both.", true
}

// decideMail finds out which domains may send from the account's address
// now. What DNS does not answer about stays as it is.
func (s *Server) decideMail(ctx context.Context, a panelauth.AccountAddress, sites []siteDetails, now time.Time) panelauth.AccountAddress {
	before := a.State.MailDomains
	a.State.MailDomains, a.State.MailWaiting, a.State.MailNote, a.State.CheckedAt = nil, nil, "", now.Unix()
	if !a.Mail || a.IPv4 == "" {
		a.State.Helo = ""
		return a
	}
	ip, err := netip.ParseAddr(a.IPv4)
	if all, _ := s.cfg.HostAddrs(); err != nil || !slices.Contains(all, ip) {
		a.State.MailNote = a.IPv4 + " is not on this server any more."
		return a
	}
	public, _ := netip.ParseAddr(a.PublicIPv4)
	main := "example.com"
	if len(sites) > 0 {
		main = sites[0].Domain
	}
	helo, note, known := s.reverseName(ctx, a.PublicIPv4, main)
	switch {
	case !known:
		a.State.MailDomains = before
		a.State.MailNote = "DNS did not answer about " + a.PublicIPv4 + "; nothing was changed."
		return a
	case helo == "":
		a.State.Helo, a.State.MailNote = "", note
		return a
	}
	a.State.Helo = helo
	for _, d := range sites {
		if d.Kind == "redirect" {
			continue
		}
		r, why := checkSPF(ctx, s.cfg.DoctorDNS, d.Domain, public)
		if r == spfPass || r == spfUnknown && slices.Contains(before, d.Domain) {
			a.State.MailDomains = append(a.State.MailDomains, d.Domain)
		} else {
			a.State.MailWaiting = append(a.State.MailWaiting, panelauth.MailWaiting{Domain: d.Domain, Reason: why})
		}
	}
	return a
}

// sendAddresses tells the agent what an account has.
func (s *Server) sendAddresses(ctx context.Context, a panelauth.AccountAddress) error {
	return s.applyAccountChange(ctx, a.Account, func(acct panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureAddressesRequest{Action: "configure-addresses", Account: acct.Account, Owner: acct.Owner,
			Addresses: agentclient.AccountAddresses{Ipv4: a.IPv4, Ipv6: a.IPv6, MailDomains: a.State.MailDomains, Helo: a.State.Helo}, Generation: gen}
	})
}

// checkAddressMail moves the mail of the domains that are ready, and takes
// back that of domains whose DNS no longer allows it.
func (s *Server) checkAddressMail(ctx context.Context, a panelauth.AccountAddress, sites []siteDetails, now time.Time) (panelauth.AccountAddress, error) {
	next := s.decideMail(ctx, a, sites, now)
	if !slices.Equal(next.State.MailDomains, a.State.MailDomains) || next.State.Helo != a.State.Helo && len(next.State.MailDomains) > 0 {
		if err := s.sendAddresses(ctx, next); err != nil {
			return a, err
		}
	}
	return next, s.cfg.Auth.SaveAccountAddress(ctx, next)
}

// refreshAddressMail checks every account's address again, from time to
// time: reverse DNS and SPF records change outside the panel.
func (s *Server) refreshAddressMail(ctx context.Context, now time.Time) {
	if s.agentReady() != nil {
		return
	}
	for _, listed := range s.assignedAddresses(ctx) {
		if ctx.Err() != nil {
			return
		}
		func() {
			defer s.lists.lock("addresses")()
			a, ok, err := s.cfg.Auth.GetAccountAddress(ctx, listed.Account)
			if err != nil || !ok || !a.Mail {
				return
			}
			acct, err := s.cfg.Auth.GetManagedAccount(ctx, a.Account)
			if err != nil {
				return
			}
			if d, err := s.accountDetails(ctx, acct); err == nil {
				_, _ = s.checkAddressMail(ctx, a, d.Domains, now)
			}
		}()
	}
}

// addressRow is one address of the server in the admin's list.
type addressRow struct {
	Address string `json:"address"`
	Public  string `json:"public,omitempty"`
	// Use: server (its own), account, free, or gone (assigned, but no
	// longer in the server's network settings).
	Use     string `json:"use"`
	Account string `json:"account,omitempty"`
}

// addressRows lists the server's addresses and what each is for.
func (s *Server) addressRows(ctx context.Context) ([]addressRow, error) {
	assigned, err := s.cfg.Auth.ListAccountAddresses(ctx)
	if err != nil {
		return nil, err
	}
	rows := []addressRow{}
	all, _ := s.cfg.HostAddrs()
	for _, ip := range all {
		row := addressRow{Address: ip.String(), Use: "free"}
		if !ip.IsPrivate() {
			row.Public = row.Address
		}
		if s.serverOwn(ctx, ip, ip) {
			row.Use = "server"
		}
		rows = append(rows, row)
	}
	for _, a := range assigned {
		for _, own := range [][2]string{{a.IPv4, a.PublicIPv4}, {a.IPv6, a.IPv6}} {
			if own[0] == "" {
				continue
			}
			row := addressRow{Address: own[0], Public: own[1], Use: "account", Account: a.Account}
			if i := slices.IndexFunc(rows, func(r addressRow) bool { return r.Address == own[0] }); i >= 0 {
				rows[i] = row
			} else {
				row.Use = "gone"
				rows = append(rows, row)
			}
		}
	}
	return rows, nil
}

// serverOwn tells whether the server itself needs an address: it sends from
// it, or its own name leads there.
func (s *Server) serverOwn(ctx context.Context, ip, public netip.Addr) bool {
	all, own := s.cfg.HostAddrs()
	if slices.Contains(own, ip) {
		return true
	}
	// Without a route out, the first address of the family counts.
	if !slices.ContainsFunc(own, func(o netip.Addr) bool { return o.Is4() == ip.Is4() }) && firstOf(all, ip.Is4()) == ip.String() {
		return true
	}
	if host, err := os.Hostname(); err == nil && strings.Contains(host, ".") {
		addrs, _ := s.cfg.DoctorDNS.LookupHost(ctx, host)
		return slices.Contains(addrs, public.String())
	}
	return false
}

// GET /api/v1/addresses?account=: the admin's list of the server's
// addresses, or what one account has, for whoever manages it.
func (s *Server) handleGetAddresses(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	ctx := r.Context()
	if name := r.URL.Query().Get("account"); name != "" || sess.Role != panelauth.RoleAdmin {
		acct, ok := s.managedAccountFor(w, r, sess, name)
		if !ok {
			return
		}
		a, own, err := s.cfg.Auth.GetAccountAddress(ctx, acct.Account)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the account's addresses")
			return
		}
		shared := []string{}
		for _, ip := range s.sharedIPs(ctx) {
			shared = append(shared, ip.String())
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "address": a, "own": own, "shared": shared})
		return
	}
	rows, err := s.addressRows(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the addresses")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "addresses": rows, "accounts": s.assignedAddresses(ctx)})
}

type addressInput struct {
	Account    string `json:"account"`
	IPv4       string `json:"ipv4"`
	PublicIPv4 string `json:"public_ipv4"`
	IPv6       string `json:"ipv6"`
	Mail       bool   `json:"mail"`
}

// checkAddresses makes a request usable, or says what is wrong with it.
func (s *Server) checkAddresses(ctx context.Context, in addressInput) (panelauth.AccountAddress, error) {
	a := panelauth.AccountAddress{Account: in.Account, Mail: in.Mail}
	bad := func(format string, args ...any) error {
		return errCode(http.StatusBadRequest, fmt.Sprintf(format, args...))
	}
	parse := func(v string, four bool) (netip.Addr, error) {
		ip, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil || ip.Zone() != "" || ip.Is4() != four || ip.Is4In6() || !ip.IsGlobalUnicast() {
			return ip, bad("%q is not an %s address", truncate(v, 60), map[bool]string{true: "IPv4", false: "IPv6"}[four])
		}
		return ip, nil
	}
	all, _ := s.cfg.HostAddrs()
	usable := func(ip, public netip.Addr) error {
		if !slices.Contains(all, ip) {
			return bad("%s is not on this server. Add it to the server's network settings first; the panel does not change those.", ip)
		}
		if s.serverOwn(ctx, ip, public) {
			return errCode(http.StatusConflict, ip.String()+" is the server's own address, which all accounts share")
		}
		return nil
	}
	if in.IPv4 != "" {
		ip, err := parse(in.IPv4, true)
		if err != nil {
			return a, err
		}
		public := ip
		if in.PublicIPv4 != "" {
			if public, err = parse(in.PublicIPv4, true); err != nil {
				return a, err
			}
		}
		if public.IsPrivate() {
			return a, bad("%s is a private address. Name the public address that leads to it as public_ipv4.", public)
		}
		if !ip.IsPrivate() && public != ip {
			return a, bad("%s is public itself; public_ipv4 is for servers behind NAT", ip)
		}
		if err := usable(ip, public); err != nil {
			return a, err
		}
		if ip != public && firstOf(s.sharedIPs(ctx), true) == public.String() {
			return a, errCode(http.StatusConflict, public.String()+" is the server's own address, which all accounts share")
		}
		a.IPv4, a.PublicIPv4 = ip.String(), public.String()
	} else if in.PublicIPv4 != "" || in.Mail {
		return a, bad("mail and a public address need an IPv4 address of the account's own")
	}
	if in.IPv6 != "" {
		ip, err := parse(in.IPv6, false)
		if err != nil {
			return a, err
		}
		if ip.IsPrivate() {
			return a, bad("%s is a private address", ip)
		}
		if err := usable(ip, ip); err != nil {
			return a, err
		}
		a.IPv6 = ip.String()
	}
	return a, nil
}

// POST /api/v1/addresses {account, ipv4, public_ipv4, ipv6, mail}: gives an
// account these addresses in place of those it had; none takes them away.
// Sending the same again repeats what failed and checks its mail now.
func (s *Server) handleSetAddresses(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return
	}
	var in addressInput
	if err := decodeJSON(r, 4<<10, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, in.Account)
	if !ok {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	// The zones follow even if nobody waits for the answer any more.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
	type result struct {
		a   panelauth.AccountAddress
		err error
	}
	first, done := make(chan error, 1), make(chan result, 1)
	go func() {
		defer cancel()
		a, err := s.setAddresses(ctx, acct, in, first)
		done <- result{a, err}
	}()
	// Whether the addresses themselves could be given is always waited for.
	err := <-first
	s.auditResult(r, sess, "account-addresses", strings.TrimSpace(acct.Account+" "+in.IPv4+" "+in.IPv6), err)
	if err != nil {
		if errors.Is(err, panelauth.ErrAddressTaken) {
			err = errCode(http.StatusConflict, err.Error())
		}
		writeAgentErr(w, err)
		return
	}
	select {
	case res := <-done:
		out := map[string]any{"ok": true, "address": res.a, "working": false}
		if res.err != nil {
			out["warning"] = agentReason(res.err, "the mail of the account could not be checked; it is checked again within hours")
		}
		writeJSON(w, http.StatusOK, out)
	case <-time.After(addressPatience):
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "working": true})
	}
}

// setAddresses does what handleSetAddresses describes. first gets its
// outcome once the account has its addresses; DNS and mail follow.
func (s *Server) setAddresses(ctx context.Context, acct panelauth.ManagedAccount, in addressInput, first chan<- error) (panelauth.AccountAddress, error) {
	defer s.lists.lock("addresses")()
	prev, _, err := s.cfg.Auth.GetAccountAddress(ctx, acct.Account)
	if err != nil {
		first <- err
		return prev, err
	}
	in.Account = acct.Account
	next, err := s.checkAddresses(ctx, in)
	var details accountDetails
	if err == nil {
		details, err = s.accountDetails(ctx, acct)
	}
	if err == nil && next.Mail && !details.Services["mail"] {
		err = errCode(http.StatusConflict, "this server does not handle mail")
	}
	if err != nil {
		first <- err
		return prev, err
	}
	// Mail goes on from an address the account keeps.
	if next.Mail && next.IPv4 == prev.IPv4 && next.PublicIPv4 == prev.PublicIPv4 {
		next.State.Helo = prev.State.Helo
		for _, d := range prev.State.MailDomains {
			if slices.ContainsFunc(details.Domains, func(x siteDetails) bool { return x.Domain == d }) {
				next.State.MailDomains = append(next.State.MailDomains, d)
			}
		}
	}
	// The panel's own list first: it refuses an address in use.
	none := next.IPv4 == "" && next.IPv6 == ""
	if !none {
		if err = s.cfg.Auth.SaveAccountAddress(ctx, next); err != nil {
			first <- err
			return prev, err
		}
	}
	if err = s.sendAddresses(ctx, next); err != nil {
		if !none { // back to what the agent still has
			if prev.IPv4 == "" && prev.IPv6 == "" {
				_ = s.cfg.Auth.DeleteAccountAddress(ctx, acct.Account)
			} else {
				_ = s.cfg.Auth.SaveAccountAddress(ctx, prev)
			}
		}
		first <- err
		return prev, err
	}
	if none {
		if err = s.cfg.Auth.DeleteAccountAddress(ctx, acct.Account); err != nil {
			first <- err
			return prev, err
		}
	}
	first <- nil
	next.State.DNS = s.moveZones(ctx, acct.Account, details.Domains, s.moveFor(ctx, prev, next))
	if none {
		return next, nil
	}
	if err := s.cfg.Auth.SaveAccountAddress(ctx, next); err != nil {
		return next, err
	}
	return s.checkAddressMail(ctx, next, details.Domains, time.Now())
}
