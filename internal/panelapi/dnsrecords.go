package panelapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The DNS records of a domain (cPanel's Zone Editor): listed as the name
// server has them now, and added, changed or deleted one at a time. The
// agent checks the whole zone again before it uses it, and takes care of
// the serial, of secondaries and of signatures.

type dnsRecord struct {
	// ID names the record when it is changed or deleted.
	ID string `json:"id"`
	// Name is below the domain; @ is the domain itself.
	Name     string `json:"name"`
	Type     string `json:"type"`
	TTL      int    `json:"ttl"`
	Value    string `json:"value"`
	Priority *int   `json:"priority,omitempty"` // MX only
	// Fixed records are kept by the server.
	Fixed bool `json:"fixed,omitempty"`
	// raw is the value as the name server has it, for records that stay.
	raw string
}

type dnsType struct {
	Type    string `json:"type"`
	Title   string `json:"title"`
	Example string `json:"example"`
}

var dnsTypes = []dnsType{
	{"A", "IPv4 address", "203.0.113.10"},
	{"AAAA", "IPv6 address", "2001:db8::10"},
	{"CNAME", "Another name for a host", "shop.example.net"},
	{"MX", "Mail server, with a priority", "mail.example.com"},
	{"TXT", "Text, such as SPF or a proof of ownership", "v=spf1 a mx -all"},
	{"SRV", "Service: priority, weight, port, host", "10 5 5060 sip.example.com"},
	{"CAA", "Who may issue certificates", `0 issue "letsencrypt.org"`},
	{"NS", "Name server of a subdomain", "ns1.example.net"},
	{"TLSA", "Certificate check for mail (DANE)", "3 1 1 <SHA-256 in hex>"},
}

func (r *dnsRecord) setID() {
	prio := -1
	if r.Priority != nil {
		prio = *r.Priority
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%s\x00%d", r.Name, r.Type, r.Value, prio))
	r.ID = hex.EncodeToString(sum[:8])
}

// quotedTXT matches a TXT value written as DNS has it: quoted pieces.
var quotedTXT = regexp.MustCompile(`^"(?:[^"\\]|\\.)*"(?:\s+"(?:[^"\\]|\\.)*")*$`)

// plainTXT joins the quoted pieces of a TXT record.
func plainTXT(v string) string {
	if !quotedTXT.MatchString(v) {
		return v
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(v); i++ {
		switch {
		case v[i] == '"':
			in = !in
		case in && v[i] == '\\':
			i++
			b.WriteByte(v[i])
		case in:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

// zoneRecords reads a domain's records from the agent.
func (s *Server) zoneRecords(ctx context.Context, acct panelauth.ManagedAccount, domain string) ([]dnsRecord, error) {
	if err := s.agentReady(); err != nil {
		return nil, errCode(http.StatusServiceUnavailable, err.Error())
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.DNSZoneRecordsRequest{Action: "dns-zone-records", Account: acct.Account, Owner: acct.Owner, Domain: domain, Generation: acct.Gen})
	if err != nil {
		return nil, err
	}
	var zone struct {
		Records []dnsRecord `json:"records"`
	}
	if json.Unmarshal(resp.Details, &zone) != nil {
		return nil, errors.New("the server's answer cannot be read")
	}
	out := zone.Records
	for i := range out {
		r := &out[i]
		r.raw = r.Value
		r.Name = shortName(r.Name, domain)
		switch r.Type {
		case "TXT":
			r.Value = plainTXT(r.Value)
		case "CNAME", "MX", "NS":
			r.Value = strings.TrimSuffix(r.Value, ".")
		case "SOA":
			r.Fixed = true
		}
		r.setID()
	}
	order := func(r dnsRecord) string { // the domain itself first
		if r.Name == "@" {
			return "0" + r.Type + r.Value
		}
		return "1" + r.Name + "\x00" + r.Type + r.Value
	}
	slices.SortStableFunc(out, func(a, b dnsRecord) int { return strings.Compare(order(a), order(b)) })
	return out, nil
}

// shortName is a name as people write it below a domain.
func shortName(name, domain string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == domain {
		return "@"
	}
	return strings.TrimSuffix(name, "."+domain)
}

// zoneText writes records as the agent reads them.
func zoneText(domain string, records []dnsRecord) string {
	var b strings.Builder
	for _, r := range records {
		name := domain + "."
		if r.Name != "@" {
			name = r.Name + "." + name
		}
		value := r.Value
		switch {
		case r.raw != "":
			value = r.raw
			if r.Type == "MX" {
				value = strconv.Itoa(*r.Priority) + " " + value
			}
		case r.Type == "TXT":
			var parts []string // at most 255 bytes each
			for len(value) > 255 {
				parts, value = append(parts, `"`+value[:255]+`"`), value[255:]
			}
			value = strings.Join(append(parts, `"`+value+`"`), " ")
		case r.Type == "CNAME" || r.Type == "NS":
			value += "."
		case r.Type == "MX":
			value = strconv.Itoa(*r.Priority) + " " + value + "."
		}
		fmt.Fprintf(&b, "%s %d IN %s %s\n", name, r.TTL, r.Type, value)
	}
	return b.String()
}

var (
	dnsLabels   = regexp.MustCompile(`^(?:\*|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$`)
	caaValue    = regexp.MustCompile(`^(\d{1,3}) (issue|issuewild|iodef) "?([A-Za-z0-9.:/@;=_ -]*)"?$`)
	tlsaValue   = regexp.MustCompile(`^[0-3] [01] [0-2] [0-9A-Fa-f]{16,512}$`)
	spacesInDNS = regexp.MustCompile(`\s+`)
)

// check makes a record usable, or says what is wrong with it.
func (r *dnsRecord) check(domain string) error {
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	if !slices.ContainsFunc(dnsTypes, func(t dnsType) bool { return t.Type == r.Type }) {
		return errors.New("choose a type: A, AAAA, CNAME, MX, TXT, SRV, CAA, NS or TLSA")
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Name)), ".")
	if name == "" || name == domain {
		name = "@"
	}
	name = strings.TrimSuffix(name, "."+domain)
	if name != "@" && (!dnsLabels.MatchString(name) || len(name)+len(domain) > 250) {
		return fmt.Errorf("%q is not a name below %s, such as www; @ is the domain itself", name, domain)
	}
	r.Name = name
	if r.TTL == 0 {
		r.TTL = 3600
	}
	if r.TTL < 60 || r.TTL > 604800 {
		return errors.New("ttl is how long others keep the answer: 60 to 604800 seconds")
	}
	v := strings.TrimSpace(r.Value)
	if strings.ContainsFunc(v, func(c rune) bool { return c < 0x20 || c > 0x7e }) {
		return errors.New("a DNS value is plain text on one line, without special letters")
	}
	if r.Type != "MX" {
		r.Priority = nil
	}
	host := func(what string) (string, error) {
		h := strings.TrimSuffix(strings.ToLower(v), ".")
		if h == "@" {
			h = domain
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return "", fmt.Errorf("%s needs a host name, not an address; make an A record for the address and name that", what)
		}
		if !dnsLabels.MatchString(h) || strings.HasPrefix(h, "*") || !strings.Contains(h, ".") {
			return "", fmt.Errorf("%s needs a full host name, such as host.%s", what, domain)
		}
		return h, nil
	}
	var err error
	switch r.Type {
	case "A", "AAAA":
		ip, perr := netip.ParseAddr(v)
		if perr != nil || ip.Zone() != "" || ip.Is4() != (r.Type == "A") {
			return fmt.Errorf("an %s record needs an address such as %s", r.Type, map[string]string{"A": "203.0.113.10", "AAAA": "2001:db8::10"}[r.Type])
		}
		v = ip.String()
	case "CNAME":
		if name == "@" {
			return errors.New("the domain itself cannot be a CNAME, because it has other records; use A and AAAA records")
		}
		v, err = host("a CNAME record")
	case "NS":
		v, err = host("an NS record")
	case "MX":
		if r.Priority == nil {
			r.Priority = new(int)
			*r.Priority = 10
		}
		if *r.Priority < 0 || *r.Priority > 65535 {
			return errors.New("the priority of a mail server is 0 to 65535; the lowest is asked first")
		}
		v, err = host("an MX record")
	case "TXT":
		v = plainTXT(v)
		if v == "" || len(v) > 4096 || strings.ContainsAny(v, "\"\\") {
			return errors.New("a TXT value is 1 to 4096 letters, without quotation marks and backslashes inside")
		}
	case "SRV":
		f := strings.Fields(v)
		if len(f) != 4 {
			return errors.New("an SRV record needs priority, weight, port and host, such as: 10 5 5060 sip." + domain)
		}
		for _, n := range f[:3] {
			if x, nerr := strconv.Atoi(n); nerr != nil || x < 0 || x > 65535 {
				return errors.New("priority, weight and port of an SRV record are 0 to 65535")
			}
		}
		v = f[3]
		if v, err = host("an SRV record"); err == nil {
			v = strings.Join(f[:3], " ") + " " + v + "."
		}
	case "CAA":
		m := caaValue.FindStringSubmatch(spacesInDNS.ReplaceAllString(v, " "))
		if m == nil {
			return errors.New(`a CAA record looks like this: 0 issue "letsencrypt.org"`)
		}
		v = fmt.Sprintf("%s %s %q", m[1], m[2], m[3])
	case "TLSA":
		if v = spacesInDNS.ReplaceAllString(v, " "); !tlsaValue.MatchString(v) {
			return errors.New("a TLSA record is usage, selector, matching and the checksum in hex, such as: 3 1 1 ab12...")
		}
	}
	if err != nil {
		return err
	}
	r.Value, r.raw = v, ""
	r.setID()
	return nil
}

// dnsConflict is why a record cannot stand with the others.
func dnsConflict(r dnsRecord, others []dnsRecord) error {
	for _, o := range others {
		if o.Name != r.Name {
			continue
		}
		switch {
		case o.ID == r.ID:
			return errors.New("this record is there already")
		case r.Type == "CNAME" || o.Type == "CNAME":
			return fmt.Errorf("%s has a %s record, and a name with a CNAME can have nothing else", r.Name, o.Type)
		}
	}
	return nil
}

// dnsDomain checks the domain of a request.
func (s *Server) dnsDomain(w http.ResponseWriter, acct panelauth.ManagedAccount, domain string) (string, bool) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		domain = strings.ToLower(acct.Domain)
	}
	if !slices.Contains(accountDomainList(acct), domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return "", false
	}
	return domain, true
}

// GET /api/v1/dns/records?account=&domain=
func (s *Server) handleListDNSRecords(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, ok := s.managedAccountFor(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	domain, ok := s.dnsDomain(w, acct, q.Get("domain"))
	if !ok {
		return
	}
	records, err := s.zoneRecords(r.Context(), acct, domain)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": domain, "records": records, "types": dnsTypes})
}

// POST /api/v1/dns/records {account, domain, op, id, name, type, ttl,
// value, priority}. op is add, change (what is left out stays) or delete.
func (s *Server) handleDNSRecordAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string  `json:"account"`
		Domain   string  `json:"domain"`
		Op       string  `json:"op"`
		ID       string  `json:"id"`
		Name     *string `json:"name"`
		Type     *string `json:"type"`
		TTL      *int    `json:"ttl"`
		Value    *string `json:"value"`
		Priority *int    `json:"priority"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if !slices.Contains([]string{"add", "change", "delete"}, body.Op) {
		writeErr(w, http.StatusBadRequest, "op must be add, change or delete")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	domain, ok := s.dnsDomain(w, acct, body.Domain)
	if !ok {
		return
	}
	defer s.lists.lock("dns:" + domain)() // each change sends the whole zone
	records, err := s.zoneRecords(r.Context(), acct, domain)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	var rec dnsRecord
	if body.Op != "add" {
		i := slices.IndexFunc(records, func(x dnsRecord) bool { return x.ID == body.ID })
		if i < 0 {
			writeErr(w, http.StatusNotFound, "there is no such record; it may have been changed in the meantime")
			return
		}
		if rec = records[i]; rec.Fixed {
			writeErr(w, http.StatusBadRequest, "the server keeps this record itself")
			return
		}
		records = slices.Delete(records, i, i+1)
		lastNS := rec.Name == "@" && rec.Type == "NS" && !slices.ContainsFunc(records, func(x dnsRecord) bool { return x.Name == "@" && x.Type == "NS" })
		if lastNS && body.Op == "delete" {
			writeErr(w, http.StatusBadRequest, "a zone needs at least one name server")
			return
		}
	}
	if body.Op != "delete" {
		for _, f := range []struct{ from, to *string }{{body.Name, &rec.Name}, {body.Type, &rec.Type}, {body.Value, &rec.Value}} {
			if f.from != nil {
				*f.to = *f.from
			}
		}
		if body.TTL != nil {
			rec.TTL = *body.TTL
		}
		if body.Priority != nil {
			rec.Priority = body.Priority
		}
		if err := rec.check(domain); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := dnsConflict(rec, records); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		records = append(records, rec)
	}
	err = s.applyAccountChange(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureDNSZoneRequest{Action: "configure-dns-zone", Account: a.Account, Owner: a.Owner, Domain: domain, ZoneText: zoneText(domain, records), Generation: gen}
	})
	s.auditResult(r, sess, "dns-record-"+body.Op, domain+": "+rec.Name+" "+rec.Type, err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	out := map[string]any{"ok": true, "domain": domain, "records": records, "types": dnsTypes}
	if fresh, err := s.zoneRecords(r.Context(), acct, domain); err == nil {
		out["records"] = fresh
	}
	if body.Op != "delete" {
		out["record"] = rec
	}
	writeJSON(w, http.StatusOK, out)
}
