package panelapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

type deliverabilityCheck struct {
	ID                string `json:"id"`
	Title             string `json:"title"`
	Status            string `json:"status"` // pass, warn, fail, info
	Explanation       string `json:"explanation"`
	FixSummary        string `json:"fix_summary,omitempty"`
	RecommendedRecord string `json:"recommended_record,omitempty"`
}

type deliverabilityReport struct {
	Domain        string                `json:"domain"`
	Score         int                   `json:"score"`
	Grade         string                `json:"grade"`
	Summary       string                `json:"summary"`
	SPFLookups    int                   `json:"spf_lookups"`
	CanAutoFixDNS bool                  `json:"can_auto_fix_dns"`
	AppliedFixes  []string              `json:"applied_fixes"`
	FixedZoneText string                `json:"fixed_zone_text,omitempty"`
	Checks        []deliverabilityCheck `json:"checks"`
}

type spamRuleHit struct {
	Rule        string `json:"rule"`
	ScoreTenths int    `json:"score_tenths"`
	Reason      string `json:"reason"`
}

type outgoingSpamReport struct {
	ScoreTenths     int           `json:"score_tenths"`
	Verdict         string        `json:"verdict"`
	AlignmentOK     bool          `json:"alignment_ok"`
	HoldRecommended bool          `json:"hold_recommended"`
	RulesFired      []spamRuleHit `json:"rules_fired"`
	Fixes           []string      `json:"fixes"`
}

func scopeFilterForSession(sess panelauth.Session) string {
	if sess.Role == panelauth.RoleUser {
		return sess.Username
	}
	return sess.Owner
}

func (s *Server) resolveScopedAccount(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) (panelauth.ManagedAccount, bool) {
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), account)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown account")
		return panelauth.ManagedAccount{}, false
	}
	if !canManageAccount(sess, acct) {
		writeErr(w, http.StatusForbidden, "account outside caller scope")
		return panelauth.ManagedAccount{}, false
	}
	return acct, true
}

func domainBelongsToAccount(acct panelauth.ManagedAccount, dom string) bool {
	want := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
	if want == "" {
		return false
	}
	if strings.EqualFold(acct.Domain, want) {
		return true
	}
	var extras []string
	if err := json.Unmarshal([]byte(acct.Domains), &extras); err == nil {
		for _, d := range extras {
			if strings.EqualFold(strings.TrimSpace(d), want) {
				return true
			}
		}
	}
	return false
}

func presetThresholds(preset string) (uint16, uint16) {
	switch preset {
	case "relaxed":
		return 120, 150
	case "strict":
		return 55, 90
	default:
		return 75, 120
	}
}

func countSPFLookups(spfLine string) int {
	n := 0
	for _, tok := range strings.Fields(strings.ToLower(strings.Trim(spfLine, `"`))) {
		tok = strings.TrimLeft(tok, "+-~?")
		if strings.HasPrefix(tok, "include:") ||
			strings.HasPrefix(tok, "a:") || tok == "a" ||
			strings.HasPrefix(tok, "mx:") || tok == "mx" ||
			strings.HasPrefix(tok, "ptr") ||
			strings.HasPrefix(tok, "exists:") ||
			strings.HasPrefix(tok, "redirect=") {
			n++
		}
	}
	return n
}

func diagnoseAndBuildFix(
	domain, serverHost, serverIPv4, zoneText, ptrHost, dkimSelector, dkimPubTXT, scenario string,
	outboundHeld bool,
	deferredOrBounced int,
) deliverabilityReport {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if serverHost == "" {
		serverHost = "mail." + dom
	}
	if dkimSelector == "" {
		dkimSelector = "default"
	}
	lines := strings.Split(strings.ReplaceAll(zoneText, "\r\n", "\n"), "\n")

	var spfLines []string
	var hasMX, hasMailA, hasDKIM, hasDMARC, hasSTS, hasTLSRPT bool
	dmarcStrict := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "$") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, " in mx ") {
			hasMX = true
		}
		if (strings.HasPrefix(lower, "mail ") || strings.HasPrefix(lower, "mail."+dom)) &&
			(strings.Contains(lower, " in a ") || strings.Contains(lower, " in aaaa ") || strings.Contains(lower, " in cname ")) {
			hasMailA = true
		}
		if strings.Contains(lower, "v=spf1") {
			spfLines = append(spfLines, line)
		}
		if strings.Contains(lower, dkimSelector+"._domainkey") && strings.Contains(line, "v=DKIM1") {
			hasDKIM = true
		}
		if strings.Contains(lower, "_dmarc") && strings.Contains(line, "v=DMARC1") {
			hasDMARC = true
			if strings.Contains(lower, "p=quarantine") || strings.Contains(lower, "p=reject") {
				dmarcStrict = true
			}
		}
		if strings.Contains(lower, "_mta-sts") {
			hasSTS = true
		}
		if strings.Contains(lower, "_smtp._tls") {
			hasTLSRPT = true
		}
	}

	score := 100
	var checks []deliverabilityCheck
	var fixes []string
	var zoneOut strings.Builder
	if strings.TrimSpace(zoneText) == "" {
		fmt.Fprintf(&zoneOut, "$ORIGIN %s.\n$TTL 3600\n", dom)
	} else {
		zoneOut.WriteString(strings.TrimRight(zoneText, "\r\n"))
		zoneOut.WriteString("\n")
	}

	// 1. MX check
	if !hasMX {
		score -= 20
		mxLine := fmt.Sprintf("%s. 3600 IN MX 0 mail.%s.", dom, dom)
		checks = append(checks, deliverabilityCheck{
			ID: "mx", Title: "MX Mail Routing Record", Status: "fail",
			Explanation:       fmt.Sprintf("No MX record exists for %s. Remote servers cannot locate your mail exchanger.", dom),
			FixSummary:        "Publish MX pointing to mail." + dom,
			RecommendedRecord: mxLine,
		})
		zoneOut.WriteString(mxLine + "\n")
		fixes = append(fixes, "Added missing MX record")
	} else if !hasMailA && serverIPv4 != "" {
		score -= 10
		mailRec := fmt.Sprintf("mail.%s. 3600 IN A %s", dom, serverIPv4)
		checks = append(checks, deliverabilityCheck{
			ID: "mx", Title: "MX Mail Routing Record", Status: "warn",
			Explanation:       fmt.Sprintf("MX record is present, but mail.%s needs an A record.", dom),
			FixSummary:        "Add A record for mail subdomain.",
			RecommendedRecord: mailRec,
		})
		zoneOut.WriteString(mailRec + "\n")
		fixes = append(fixes, "Added A record for mail subdomain")
	} else {
		checks = append(checks, deliverabilityCheck{
			ID: "mx", Title: "MX Mail Routing Record", Status: "pass",
			Explanation: "MX routing record is present and points to your mail host.",
		})
	}

	// 2. SPF check
	spfLookups := 0
	if len(spfLines) == 0 {
		score -= 20
		ipTok := ""
		if serverIPv4 != "" {
			ipTok = " ip4:" + serverIPv4
		}
		spfRec := fmt.Sprintf(`%s. 3600 IN TXT "v=spf1%s ~all"`, dom, ipTok)
		checks = append(checks, deliverabilityCheck{
			ID: "spf", Title: "SPF Sender Authorization", Status: "fail",
			Explanation:       "Missing SPF record. Providers like Gmail and Outlook flag unauthorized senders as spam.",
			FixSummary:        "Publish one clean v=spf1 record listing this server's IP.",
			RecommendedRecord: spfRec,
		})
		zoneOut.WriteString(spfRec + "\n")
		fixes = append(fixes, "Added SPF TXT record")
	} else {
		spfLookups = countSPFLookups(spfLines[0])
		hasIP := serverIPv4 == "" || strings.Contains(spfLines[0], "ip4:"+serverIPv4)
		if len(spfLines) > 1 || spfLookups > 10 || strings.Contains(spfLines[0], "+all") {
			score -= 15
			checks = append(checks, deliverabilityCheck{
				ID: "spf", Title: "SPF Sender Authorization", Status: "fail",
				Explanation: fmt.Sprintf("SPF error: count=%d, DNS lookups=%d/10. Multiple SPF records or >10 lookups fail RFC 7208.", len(spfLines), spfLookups),
				FixSummary:  "Consolidate into one SPF record staying under 10 DNS lookups.",
			})
		} else if !hasIP {
			score -= 10
			checks = append(checks, deliverabilityCheck{
				ID: "spf", Title: "SPF Sender Authorization", Status: "warn",
				Explanation: fmt.Sprintf("SPF record exists (%d/10 lookups) but does not include ip4:%s.", spfLookups, serverIPv4),
				FixSummary:  "Merge ip4:" + serverIPv4 + " into the existing SPF TXT record.",
			})
			fixes = append(fixes, "Merged server IPv4 into SPF recommendation")
		} else {
			checks = append(checks, deliverabilityCheck{
				ID: "spf", Title: "SPF Sender Authorization", Status: "pass",
				Explanation: fmt.Sprintf("Single valid SPF record using %d/10 DNS lookups.", spfLookups),
			})
		}
	}

	// 3. DKIM check
	if hasDKIM {
		checks = append(checks, deliverabilityCheck{
			ID: "dkim", Title: "DKIM Cryptographic Signature", Status: "pass",
			Explanation: fmt.Sprintf("DKIM record %s._domainkey.%s is published.", dkimSelector, dom),
		})
	} else {
		score -= 20
		dkimLine := ""
		if strings.TrimSpace(dkimPubTXT) != "" {
			dkimLine = fmt.Sprintf(`%s._domainkey.%s. 3600 IN TXT "%s"`, dkimSelector, dom, strings.Trim(strings.TrimSpace(dkimPubTXT), `"`))
			zoneOut.WriteString(dkimLine + "\n")
			fixes = append(fixes, "Published DKIM TXT record")
		}
		checks = append(checks, deliverabilityCheck{
			ID: "dkim", Title: "DKIM Cryptographic Signature", Status: "fail",
			Explanation:       fmt.Sprintf("No valid %s._domainkey.%s DKIM TXT record found.", dkimSelector, dom),
			FixSummary:        "Publish your 2048-bit RSA DKIM public key TXT record.",
			RecommendedRecord: dkimLine,
		})
	}

	// 4. DMARC check
	if !hasDMARC {
		score -= 15
		dmarcRec := fmt.Sprintf(`_dmarc.%s. 3600 IN TXT "v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@%s"`, dom, dom)
		checks = append(checks, deliverabilityCheck{
			ID: "dmarc", Title: "DMARC Alignment Policy", Status: "fail",
			Explanation:       "Missing _dmarc record. Bulk sender policies from Gmail & Yahoo require DMARC.",
			FixSummary:        "Publish starter _dmarc policy with built-in report collector address.",
			RecommendedRecord: dmarcRec,
		})
		zoneOut.WriteString(dmarcRec + "\n")
		fixes = append(fixes, "Added DMARC policy (_dmarc)")
	} else if !dmarcStrict {
		score -= 5
		checks = append(checks, deliverabilityCheck{
			ID: "dmarc", Title: "DMARC Alignment Policy", Status: "warn",
			Explanation: "DMARC monitoring policy (p=none) active. Promote to p=quarantine or p=reject once reports pass.",
			FixSummary:  "Upgrade p=none to p=quarantine after verifying DMARC reports.",
		})
	} else {
		checks = append(checks, deliverabilityCheck{
			ID: "dmarc", Title: "DMARC Alignment Policy", Status: "pass",
			Explanation: "Enforcing DMARC policy (quarantine/reject) active.",
		})
	}

	// 5. MTA-STS & TLS-RPT
	if !hasSTS || !hasTLSRPT {
		score -= 5
		if !hasSTS {
			zoneOut.WriteString(fmt.Sprintf(`_mta-sts.%s. 3600 IN TXT "v=STSv1; id=20261207"`+"\n", dom))
			fixes = append(fixes, "Added MTA-STS discovery record (_mta-sts)")
		}
		if !hasTLSRPT {
			zoneOut.WriteString(fmt.Sprintf(`_smtp._tls.%s. 3600 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@%s"`+"\n", dom, dom))
			fixes = append(fixes, "Added TLS-RPT reporting record (_smtp._tls)")
		}
		checks = append(checks, deliverabilityCheck{
			ID: "mta_sts", Title: "MTA-STS & TLS-RPT Transport Security", Status: "warn",
			Explanation: "MTA-STS and/or TLS-RPT records are missing from the zone.",
			FixSummary:  "Use One-Click Auto-Fix DNS to publish _mta-sts and _smtp._tls.",
		})
	} else {
		checks = append(checks, deliverabilityCheck{
			ID: "mta_sts", Title: "MTA-STS & TLS-RPT Transport Security", Status: "pass",
			Explanation: "Both _mta-sts and _smtp._tls TXT records are present.",
		})
	}

	// 6. Reverse DNS (PTR)
	ptrClean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ptrHost)), ".")
	srvClean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(serverHost)), ".")
	if ptrClean == "" {
		score -= 5
		checks = append(checks, deliverabilityCheck{
			ID: "ptr", Title: "Reverse DNS (PTR)", Status: "warn",
			Explanation:       fmt.Sprintf("PTR record not supplied/verified yet. Ensure provider PTR matches %s.", srvClean),
			FixSummary:        "Set IP PTR record at your VPS/network provider control panel.",
			RecommendedRecord: srvClean,
		})
	} else if ptrClean != srvClean {
		score -= 10
		checks = append(checks, deliverabilityCheck{
			ID: "ptr", Title: "Reverse DNS (PTR)", Status: "fail",
			Explanation:       fmt.Sprintf("PTR (%s) does not match mail server hostname (%s).", ptrClean, srvClean),
			FixSummary:        "Ask hosting provider to change PTR record to " + srvClean,
			RecommendedRecord: srvClean,
		})
	} else {
		checks = append(checks, deliverabilityCheck{
			ID: "ptr", Title: "Reverse DNS (PTR)", Status: "pass",
			Explanation: fmt.Sprintf("Reverse DNS PTR (%s) matches mail hostname.", ptrClean),
		})
	}

	// 7. Outgoing spam hold & bounce health
	if outboundHeld || deferredOrBounced > 0 {
		score -= 15
		msg := fmt.Sprintf("Recent deferrals/bounces=%d", deferredOrBounced)
		if outboundHeld {
			msg = "Account outbound mail is currently HELD by central spam check; " + msg
		}
		checks = append(checks, deliverabilityCheck{
			ID: "reputation", Title: "Outgoing Reputation & Queue Health", Status: "fail",
			Explanation: msg,
			FixSummary:  "Review Outgoing Spam Check & MailScanner logs before clearing account hold.",
		})
	} else {
		checks = append(checks, deliverabilityCheck{
			ID: "reputation", Title: "Outgoing Reputation & Queue Health", Status: "pass",
			Explanation: "No active outbound spam holds or delivery deferrals detected.",
		})
	}

	if scenario != "" {
		priority := map[string]int{}
		switch scenario {
		case "cant-send":
			priority = map[string]int{"reputation": 0, "ptr": 1, "spf": 2}
		case "spam":
			priority = map[string]int{"spf": 0, "dkim": 1, "dmarc": 2, "ptr": 3, "reputation": 4}
		case "cant-receive":
			priority = map[string]int{"mx": 0, "reputation": 1}
		}
		if len(priority) > 0 {
			for i := 0; i < len(checks); i++ {
				for j := i + 1; j < len(checks); j++ {
					pi, okI := priority[checks[i].ID]
					if !okI {
						pi = 99
					}
					pj, okJ := priority[checks[j].ID]
					if !okJ {
						pj = 99
					}
					if pj < pi {
						checks[i], checks[j] = checks[j], checks[i]
					}
				}
			}
		}
	}

	if score < 0 {
		score = 0
	}
	grade := "D"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 75:
		grade = "B"
	case score >= 55:
		grade = "C"
	}
	canFix := len(fixes) > 0
	fixedZone := ""
	if canFix {
		fixedZone = zoneOut.String()
	}
	if fixes == nil {
		fixes = []string{}
	}
	summary := fmt.Sprintf("%s scored %d/100 (Grade %s) — %d automated DNS improvements available.", dom, score, grade, len(fixes))
	if !canFix && score >= 90 {
		summary = fmt.Sprintf("%s scored %d/100 (Grade %s) — mail DNS & authentication look healthy.", dom, score, grade)
	}
	return deliverabilityReport{
		Domain:        dom,
		Score:         score,
		Grade:         grade,
		Summary:       summary,
		SPFLookups:    spfLookups,
		CanAutoFixDNS: canFix,
		AppliedFixes:  fixes,
		FixedZoneText: fixedZone,
		Checks:        checks,
	}
}

func evaluateOutgoingSpam(
	sender, recipient, subject, body, authMode, sourceScript string,
	recentHour, hourlyLimit uint32,
	outboundHeld bool,
) outgoingSpamReport {
	var hits []spamRuleHit
	var fixes []string
	score := 0
	if outboundHeld {
		score += 60
		hits = append(hits, spamRuleHit{Rule: "ACCOUNT_OUTBOUND_HELD", ScoreTenths: 60, Reason: "Account is currently held by central spam policy"})
		fixes = append(fixes, "Verify account security before unholding outbound queue.")
	}
	if hourlyLimit > 0 && recentHour >= hourlyLimit {
		score += 45
		hits = append(hits, spamRuleHit{Rule: "HOURLY_LIMIT_REACHED", ScoreTenths: 45, Reason: fmt.Sprintf("Sent %d/%d messages this hour", recentHour, hourlyLimit)})
		fixes = append(fixes, "Reduce send rate or check for compromised scripts.")
	}
	if strings.EqualFold(authMode, "php-mail") {
		lowScript := strings.ToLower(sourceScript)
		if strings.Contains(lowScript, "/tmp/") || strings.Contains(lowScript, "wp-content/uploads") || strings.Contains(lowScript, "eval") {
			score += 40
			hits = append(hits, spamRuleHit{Rule: "SUSPICIOUS_PHP_SCRIPT", ScoreTenths: 40, Reason: "PHP mail originated from untrusted upload/temp path: " + sourceScript})
			fixes = append(fixes, "Quarantine suspicious PHP mailer script immediately.")
		}
	}
	trimSubj := strings.TrimSpace(subject)
	if trimSubj == "" {
		score += 10
		hits = append(hits, spamRuleHit{Rule: "EMPTY_SUBJECT", ScoreTenths: 10, Reason: "Message has an empty Subject header"})
		fixes = append(fixes, "Provide a clear subject line.")
	} else {
		letters := 0
		upper := 0
		for _, r := range trimSubj {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				letters++
				if r >= 'A' && r <= 'Z' {
					upper++
				}
			}
		}
		if letters >= 6 && upper == letters {
			score += 15
			hits = append(hits, spamRuleHit{Rule: "SUBJ_ALL_CAPS", ScoreTenths: 15, Reason: "Subject line is all uppercase"})
			fixes = append(fixes, "Use standard mixed casing in Subject.")
		}
	}
	bodyLower := strings.ToLower(body)
	links := strings.Count(bodyLower, "http://") + strings.Count(bodyLower, "https://")
	if links > 5 {
		score += 20
		hits = append(hits, spamRuleHit{Rule: "MANY_EXTERNAL_LINKS", ScoreTenths: 20, Reason: fmt.Sprintf("Body contains %d URLs", links)})
		fixes = append(fixes, "Reduce external URL count in transactional mail.")
	}
	for _, s := range []string{"bit.ly/", "tinyurl.com/", "t.co/", "is.gd/"} {
		if strings.Contains(bodyLower, s) {
			score += 25
			hits = append(hits, spamRuleHit{Rule: "URI_URL_SHORTENER", ScoreTenths: 25, Reason: "URL shortener detected (" + s + ")"})
			fixes = append(fixes, "Replace shortened URLs with full canonical domain links.")
			break
		}
	}
	for _, lure := range []string{"verify your account immediately", "urgent wire transfer", "100% free", "act now", "click here to reset password"} {
		if strings.Contains(bodyLower, lure) {
			score += 25
			hits = append(hits, spamRuleHit{Rule: "PHISHING_OR_SPAM_PHRASE", ScoreTenths: 25, Reason: "High-risk phrase matched: " + lure})
			fixes = append(fixes, "Remove promotional/phishing trigger wording.")
			break
		}
	}
	_ = sender
	_ = recipient
	verdict := "clean"
	if score >= 75 || outboundHeld {
		verdict = "spam-risk"
	} else if score >= 35 {
		verdict = "caution"
	}
	if hits == nil {
		hits = []spamRuleHit{}
	}
	if fixes == nil {
		fixes = []string{}
	}
	return outgoingSpamReport{
		ScoreTenths:     score,
		Verdict:         verdict,
		AlignmentOK:     !outboundHeld,
		HoldRecommended: score >= 75 || outboundHeld,
		RulesFired:      hits,
		Fixes:           fixes,
	}
}

func (s *Server) handleEmailOverview(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	filter := scopeFilterForSession(sess)
	acctFilter := q.Get("account")
	domFilter := q.Get("domain")
	dirFilter := q.Get("direction")
	statusFilter := q.Get("status")
	search := q.Get("q")

	mailboxes, err := s.cfg.Auth.ListMailboxes(r.Context(), sess.Role, filter, acctFilter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load mailboxes")
		return
	}
	forwarders, err := s.cfg.Auth.ListMailForwarders(r.Context(), sess.Role, filter, acctFilter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load forwarders")
		return
	}
	policies, err := s.cfg.Auth.ListMailPolicies(r.Context(), sess.Role, filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load mail policies")
		return
	}
	events, err := s.cfg.Auth.ListMailEvents(r.Context(), sess.Role, filter, acctFilter, domFilter, dirFilter, statusFilter, search, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load mail events")
		return
	}
	reports, err := s.cfg.Auth.ListDomainReports(r.Context(), sess.Role, filter, domFilter, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load DMARC/TLS-RPT reports")
		return
	}
	var delivered, quarantined, held, deferred, bounced, outbound int
	for _, ev := range events {
		if ev.Direction == "outbound" {
			outbound++
		}
		switch ev.Status {
		case "delivered":
			delivered++
		case "quarantined":
			quarantined++
		case "held":
			held++
		case "deferred":
			deferred++
		case "bounced", "rejected":
			bounced++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"stats": map[string]int{
			"delivered":   delivered,
			"quarantined": quarantined,
			"held":        held,
			"deferred":    deferred,
			"bounced":     bounced,
			"outbound":    outbound,
		},
		"mailboxes":  mailboxes,
		"forwarders": forwarders,
		"policies":   policies,
		"events":     events,
		"reports":    reports,
	})
}

func (s *Server) handleEmailDiagnose(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account        string `json:"account"`
		Domain         string `json:"domain"`
		ServerHostname string `json:"server_hostname"`
		ServerIPv4     string `json:"server_ipv4"`
		ServerIPv6     string `json:"server_ipv6"`
		ZoneText       string `json:"zone_text"`
		PTRHostname    string `json:"ptr_hostname"`
		DKIMSelector   string `json:"dkim_selector"`
		DKIMPublicTXT  string `json:"dkim_public_txt"`
		Scenario       string `json:"scenario"`
		AutoFix        bool   `json:"auto_fix"`
	}
	if err := decodeJSON(r, 256<<10, &body); err != nil || body.Domain == "" {
		writeErr(w, http.StatusBadRequest, "valid account and domain required for deliverability diagnosis")
		return
	}
	if body.ServerIPv4 != "" {
		if _, err := netip.ParseAddr(body.ServerIPv4); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid server_ipv4 address")
			return
		}
	}
	if body.ServerIPv6 != "" {
		if _, err := netip.ParseAddr(body.ServerIPv6); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid server_ipv6 address")
			return
		}
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	if !domainBelongsToAccount(acct, body.Domain) {
		writeErr(w, http.StatusForbidden, "domain does not belong to account")
		return
	}
	pol, err := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load mail policy")
		return
	}
	evList, _ := s.cfg.Auth.ListMailEvents(r.Context(), sess.Role, scopeFilterForSession(sess), acct.Account, body.Domain, "", "", "", 50)
	badEvents := 0
	for _, ev := range evList {
		if ev.Status == "deferred" || ev.Status == "bounced" || ev.Status == "rejected" || ev.Status == "held" {
			badEvents++
		}
	}
	sel := body.DKIMSelector
	if sel == "" {
		sel = pol.DkimSelector
	}
	srvHost := body.ServerHostname
	if srvHost == "" {
		srvHost = "mail." + body.Domain
	}

	report := diagnoseAndBuildFix(
		body.Domain, srvHost, body.ServerIPv4, body.ZoneText,
		body.PTRHostname, sel, body.DKIMPublicTXT, body.Scenario,
		pol.OutboundHold, badEvents,
	)

	ip := peerIP(r).String()
	if s.agentReady() == nil {
		nextGen := acct.Gen + 1
		req := agentclient.DiagnoseMailRequest{
			Action:         "diagnose-mail",
			Account:        acct.Account,
			Owner:          acct.Owner,
			Domain:         body.Domain,
			ServerHostname: srvHost,
			ServerIPv4:     body.ServerIPv4,
			ServerIPv6:     body.ServerIPv6,
			ZoneText:       body.ZoneText,
			PTRHostname:    body.PTRHostname,
			Scenario:       body.Scenario,
			AutoFixDNS:     body.AutoFix,
			Generation:     nextGen,
		}
		resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
		if err != nil {
			_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-diagnose", body.Domain, ip, "failed")
			writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected mail diagnosis"))
			return
		}
		if len(resp.Details) > 0 {
			var agentReport deliverabilityReport
			if json.Unmarshal(resp.Details, &agentReport) == nil && agentReport.Domain != "" {
				report = agentReport
			}
		}
		acct.Gen = nextGen
		_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
	}
	actionName := "mail-diagnose"
	if body.AutoFix {
		actionName = "mail-diagnose-autofix"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, actionName, body.Domain, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": report, "auto_fixed": body.AutoFix && report.CanAutoFixDNS})
}

func (s *Server) handleEmailSpamCheck(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account      string `json:"account"`
		Sender       string `json:"sender"`
		Recipient    string `json:"recipient"`
		Subject      string `json:"subject"`
		Body         string `json:"body"`
		AuthMode     string `json:"auth_mode"`
		SourceScript string `json:"source_script"`
		RecordEvent  bool   `json:"record_event"`
	}
	if err := decodeJSON(r, 128<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid outgoing spam check payload")
		return
	}
	parts := strings.Split(strings.TrimSpace(body.Sender), "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(body.Recipient, "@") {
		writeErr(w, http.StatusBadRequest, "valid sender and recipient emails required")
		return
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	senderDom := strings.ToLower(parts[1])
	if !domainBelongsToAccount(acct, senderDom) {
		writeErr(w, http.StatusForbidden, "sender domain does not belong to account")
		return
	}
	pol, err := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load mail policy")
		return
	}
	mbs, _ := s.cfg.Auth.ListMailboxes(r.Context(), sess.Role, scopeFilterForSession(sess), acct.Account)
	var sentHour uint32
	for _, mb := range mbs {
		sentHour += mb.SentHour
	}

	res := evaluateOutgoingSpam(
		body.Sender, body.Recipient, body.Subject, body.Body, body.AuthMode, body.SourceScript,
		sentHour, pol.OutboundHourlyLimit, pol.OutboundHold,
	)
	ip := peerIP(r).String()

	if body.RecordEvent || res.HoldRecommended {
		status := "delivered"
		qState := "none"
		hint := "Pre-flight check passed cleanly."
		if res.HoldRecommended {
			status = "held"
			qState = "quarantined"
			hint = "Outgoing spam check flagged message for hold: " + strings.Join(res.Fixes, " ")
		} else if res.Verdict == "caution" {
			hint = "Caution warnings detected: " + strings.Join(res.Fixes, " ")
		}
		ruleNames := make([]string, 0, len(res.RulesFired))
		for _, rf := range res.RulesFired {
			ruleNames = append(ruleNames, rf.Rule)
		}
		_, _ = s.cfg.Auth.RecordMailEvent(r.Context(), panelauth.MailEventRecord{
			Account: acct.Account, Owner: acct.Owner, Domain: senderDom, Direction: "outbound",
			Sender: body.Sender, Recipient: body.Recipient, Subject: body.Subject,
			Status: status, SpamScore: float64(res.ScoreTenths) / 10.0, Rules: ruleNames,
			DiagnosisHint: hint, SourceScript: body.SourceScript, QuarantineState: qState,
		})
	}
	autoHeldNow := false
	if res.HoldRecommended && !pol.OutboundHold {
		pol.OutboundHold = true
		_ = s.cfg.Auth.UpsertMailPolicy(r.Context(), pol)
		autoHeldNow = true
		if s.agentReady() == nil {
			nextGen := acct.Gen + 1
			req := agentclient.MailQueueActionRequest{
				Action: "mail-queue-action", Account: acct.Account, Owner: acct.Owner,
				MailAction: "hold-account-outbound", Domain: senderDom, Generation: nextGen,
			}
			if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err == nil {
				acct.Gen = nextGen
				_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
			}
		}
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-spam-check", body.Sender, ip, res.Verdict)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": res, "auto_held_account": autoHeldNow})
}

func (s *Server) handleEmailPolicy(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account             string `json:"account"`
		SpamPreset          string `json:"spam_preset"`
		Greylist            bool   `json:"greylist"`
		QuarantineTenths    uint16 `json:"quarantine_tenths"`
		RejectTenths        uint16 `json:"reject_tenths"`
		OutboundHourlyLimit uint32 `json:"outbound_hourly_limit"`
		OutboundHold        bool   `json:"outbound_hold"`
		DkimSelector        string `json:"dkim_selector"`
		// Omitted lists are kept; the sender list endpoint edits them.
		Allowlist *[]string `json:"allowlist"`
		Blocklist *[]string `json:"blocklist"`
	}
	if err := decodeJSON(r, 32<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid mail policy payload")
		return
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	prev, _ := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
	if prev.OutboundHold && !body.OutboundHold && sess.Role == panelauth.RoleUser {
		writeErr(w, http.StatusForbidden, "admin or reseller role required to clear an outbound spam hold")
		return
	}
	qT, rT := body.QuarantineTenths, body.RejectTenths
	if qT == 0 || rT == 0 {
		qT, rT = presetThresholds(body.SpamPreset)
	}
	if qT < 10 || qT >= rT || rT > 500 {
		writeErr(w, http.StatusBadRequest, "invalid spam threshold scores")
		return
	}
	limit := body.OutboundHourlyLimit
	if limit == 0 {
		limit = 200
	}
	sel := body.DkimSelector
	if sel == "" {
		sel = "default"
	}
	pol := panelauth.MailPolicyRecord{
		Account: acct.Account, Owner: acct.Owner, SpamPreset: body.SpamPreset,
		Greylist: body.Greylist, QuarantineTenths: qT, RejectTenths: rT,
		OutboundHourlyLimit: limit, OutboundHold: body.OutboundHold,
		DkimSelector: sel, Allowlist: nonNil(prev.Allowlist), Blocklist: nonNil(prev.Blocklist),
	}
	for _, l := range []struct {
		in  *[]string
		out *[]string
	}{{body.Allowlist, &pol.Allowlist}, {body.Blocklist, &pol.Blocklist}} {
		if l.in == nil {
			continue
		}
		clean := []string{}
		for _, raw := range *l.in {
			n := acctbackup.NormalizeSender(raw)
			if n == "" {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("%q is not an email address or domain", raw))
				return
			}
			clean = append(clean, n)
		}
		*l.out = clean
	}
	ip := peerIP(r).String()
	if err := applyMailPolicy(r.Context(), s.cfg.Auth, s.agentApply(), &acct, pol); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-policy", acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected mail policy"))
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-policy", acct.Account, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": pol})
}

// syncForwardersToAgent sends the account's forwarders, all of them: the
// caller has checked it may manage the account (or is one of its mailboxes).
func (s *Server) syncForwardersToAgent(r *http.Request, acct *panelauth.ManagedAccount) error {
	if s.agentReady() != nil {
		return nil
	}
	fwds, err := s.cfg.Auth.ListMailForwarders(r.Context(), panelauth.RoleAdmin, "", acct.Account)
	if err != nil {
		return err
	}
	fwdSpecs := make([]agentclient.MailForwarderSpec, 0, len(fwds))
	for _, f := range fwds {
		fwdSpecs = append(fwdSpecs, agentclient.MailForwarderSpec{Source: f.Source, Destinations: f.Destinations})
	}
	nextGen := acct.Gen + 1
	req := agentclient.ManageMailEntryRequest{
		Action: "manage-mail-entry", Account: acct.Account, Owner: acct.Owner,
		EntryAction: "sync-forwarders", Forwarders: fwdSpecs, Generation: nextGen,
	}
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		return err
	}
	acct.Gen = nextGen
	return s.cfg.Auth.UpsertManagedAccount(r.Context(), *acct)
}

func (s *Server) handleEmailMailbox(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Action       string   `json:"action"` // create, delete, forwarder-save, forwarder-delete
		Account      string   `json:"account"`
		Email        string   `json:"email"`
		Password     string   `json:"password"`
		QuotaMiB     uint32   `json:"quota_mib"`
		Source       string   `json:"source"`
		Destinations []string `json:"destinations"`
	}
	if err := decodeJSON(r, 32<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid mailbox payload")
		return
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	ip := peerIP(r).String()

	switch body.Action {
	case "create", "":
		parts := strings.Split(strings.TrimSpace(body.Email), "@")
		if len(parts) != 2 || parts[0] == "" || !domainBelongsToAccount(acct, parts[1]) {
			writeErr(w, http.StatusForbidden, "mailbox domain must belong to account")
			return
		}
		pwHash, err := agentclient.HashPasswordSHA512(body.Password)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "valid mailbox password required")
			return
		}
		if s.agentReady() == nil {
			nextGen := acct.Gen + 1
			req := agentclient.ManageMailEntryRequest{
				Action: "manage-mail-entry", Account: acct.Account, Owner: acct.Owner,
				EntryAction: "upsert-mailbox", Email: body.Email, PasswordHash: pwHash,
				QuotaMiB: body.QuotaMiB, Generation: nextGen,
			}
			if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
				writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected mailbox update"))
				return
			}
			acct.Gen = nextGen
			_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
		}
		if err := s.cfg.Auth.UpsertMailbox(r.Context(), panelauth.MailboxRecord{
			Email: strings.ToLower(body.Email), Account: acct.Account, Owner: acct.Owner,
			Domain: strings.ToLower(parts[1]), QuotaMiB: body.QuotaMiB, Status: "active",
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to record mailbox")
			return
		}
		// The mailbox's own panel login takes the new password; its
		// sessions end.
		_ = s.cfg.Auth.SetSubLoginPassword(r.Context(), panelauth.RoleMailbox, body.Email, acct.Account, body.Password, "")
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-create-mailbox", body.Email, ip, "ok")
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true})

	case "delete":
		// The mailbox's filter script goes with it.
		if f, _ := s.cfg.Auth.GetMailFilters(r.Context(), body.Email); f != "" && s.agentReady() == nil {
			if _, err := s.applyNextGen(r, &acct, func(gen int64) any {
				return agentclient.ConfigureMailFiltersRequest{Action: "configure-mail-filters", Account: acct.Account, Owner: acct.Owner,
					Email: strings.ToLower(body.Email), Filters: agentclient.MailFilters{Rules: []agentclient.FilterRule{}}, Generation: gen}
			}); err == nil {
				_ = s.cfg.Auth.SaveMailFilters(r.Context(), acct.Account, body.Email, "")
			}
		}
		if s.agentReady() == nil {
			nextGen := acct.Gen + 1
			req := agentclient.ManageMailEntryRequest{
				Action: "manage-mail-entry", Account: acct.Account, Owner: acct.Owner,
				EntryAction: "delete-mailbox", Email: body.Email, Generation: nextGen,
			}
			if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
				writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected mailbox removal"))
				return
			}
			acct.Gen = nextGen
			_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
		}
		if err := s.cfg.Auth.DeleteMailbox(r.Context(), acct.Account, body.Email); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		_ = s.cfg.Auth.DeleteSubLogin(r.Context(), panelauth.RoleMailbox, body.Email)
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-delete-mailbox", body.Email, ip, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "forwarder-save":
		parts := strings.Split(strings.TrimSpace(body.Source), "@")
		if len(parts) != 2 || !domainBelongsToAccount(acct, parts[1]) || len(body.Destinations) == 0 {
			writeErr(w, http.StatusBadRequest, "valid owned source email and destinations required")
			return
		}
		if err := s.cfg.Auth.UpsertMailForwarder(r.Context(), panelauth.MailForwarderRecord{
			Account: acct.Account, Owner: acct.Owner, Source: strings.ToLower(body.Source), Destinations: body.Destinations,
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to save forwarder")
			return
		}
		if err := s.syncForwardersToAgent(r, &acct); err != nil {
			writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected forwarder sync"))
			return
		}
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-save-forwarder", body.Source, ip, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "forwarder-delete":
		if err := s.cfg.Auth.DeleteMailForwarder(r.Context(), acct.Account, body.Source); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		if err := s.syncForwardersToAgent(r, &acct); err != nil {
			writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected forwarder removal"))
			return
		}
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-delete-forwarder", body.Source, ip, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeErr(w, http.StatusBadRequest, "unsupported mailbox action")
	}
}

func (s *Server) handleEmailAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		EventID int64  `json:"event_id"`
		Account string `json:"account"`
		Domain  string `json:"domain"`
		Action  string `json:"action"` // release, delete, train-ham, train-spam, hold-sender, unhold-sender, flush-queue, ensure-dkim
	}
	if err := decodeJSON(r, 8192, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid mail action payload")
		return
	}
	targetAcct := body.Account
	var ev panelauth.MailEventRecord
	hasEvent := false
	if body.EventID > 0 {
		loaded, err := s.cfg.Auth.GetMailEvent(r.Context(), body.EventID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "mail event not found")
			return
		}
		ev = loaded
		hasEvent = true
		targetAcct = ev.Account
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, targetAcct)
	if !ok {
		return
	}

	targetDom := ev.Domain
	var agentAct string
	switch body.Action {
	case "release":
		if !hasEvent || ev.QueueID == "" || ev.Owner != acct.Owner || !domainBelongsToAccount(acct, ev.Domain) {
			writeErr(w, http.StatusBadRequest, "a queued event from an account domain is required")
			return
		}
		if ev.QuarantineState == "released" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": body.Action})
			return
		}
		if ev.Status != "held" && ev.Status != "quarantined" {
			writeErr(w, http.StatusBadRequest, "a held mail event is required")
			return
		}
		if s.agentReady() != nil {
			writeErr(w, http.StatusServiceUnavailable, "mail agent unavailable")
			return
		}
		agentAct = "release-queue"
	case "delete":
		if hasEvent {
			_ = s.cfg.Auth.UpdateMailEventState(r.Context(), ev.ID, "rejected", "deleted")
		}
		if ev.QueueID != "" {
			agentAct = "delete-queue"
		}
	case "train-ham", "train-spam":
		if sess.Role != panelauth.RoleAdmin {
			writeErr(w, http.StatusForbidden, "administrator required for server-wide classifier training")
			return
		}
		if !hasEvent || ev.QueueID == "" || ev.Owner != acct.Owner || !domainBelongsToAccount(acct, ev.Domain) {
			writeErr(w, http.StatusBadRequest, "a queued event from an account domain is required")
			return
		}
		if s.agentReady() != nil {
			writeErr(w, http.StatusServiceUnavailable, "mail agent unavailable")
			return
		}
		agentAct = body.Action
	case "hold-sender":
		pol, _ := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
		pol.OutboundHold = true
		_ = s.cfg.Auth.UpsertMailPolicy(r.Context(), pol)
		agentAct = "hold-account-outbound"
	case "unhold-sender":
		if sess.Role == panelauth.RoleUser {
			writeErr(w, http.StatusForbidden, "admin or reseller role required to clear outbound hold")
			return
		}
		pol, _ := s.cfg.Auth.GetMailPolicy(r.Context(), acct.Account, acct.Owner)
		pol.OutboundHold = false
		_ = s.cfg.Auth.UpsertMailPolicy(r.Context(), pol)
		agentAct = "unhold-account-outbound"
	case "flush-queue":
		if sess.Role == panelauth.RoleUser {
			writeErr(w, http.StatusForbidden, "admin or reseller role required to flush queue")
			return
		}
		agentAct = "flush-queue"
	case "ensure-dkim":
		if !domainBelongsToAccount(acct, body.Domain) {
			writeErr(w, http.StatusForbidden, "DKIM domain must belong to account")
			return
		}
		targetDom = strings.ToLower(strings.TrimSpace(body.Domain))
		agentAct = "ensure-dkim-key"
	default:
		writeErr(w, http.StatusBadRequest, "unsupported central mail action")
		return
	}

	var details any
	if agentAct != "" && s.agentReady() == nil {
		nextGen := acct.Gen + 1
		req := agentclient.MailQueueActionRequest{
			Action: "mail-queue-action", Account: acct.Account, Owner: acct.Owner,
			MailAction: agentAct, QueueID: ev.QueueID, Domain: targetDom, Generation: nextGen,
		}
		resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected mail control action"))
			return
		}
		if len(resp.Details) > 0 {
			_ = json.Unmarshal(resp.Details, &details)
		}
		if agentAct == "release-queue" {
			var ack struct {
				Released bool `json:"released"`
			}
			if !resp.OK || json.Unmarshal(resp.Details, &ack) != nil || !ack.Released {
				writeErr(w, http.StatusBadGateway, "mail agent did not confirm queue release")
				return
			}
			if err := s.cfg.Auth.ConfirmMailQueueAction(r.Context(), ev, nextGen, "released"); err != nil {
				writeErr(w, http.StatusInternalServerError, "release confirmed but event update failed")
				return
			}
		} else if agentAct == "train-ham" || agentAct == "train-spam" {
			var ack struct {
				Trained bool `json:"trained"`
			}
			if json.Unmarshal(resp.Details, &ack) != nil || !ack.Trained {
				writeErr(w, http.StatusBadGateway, "mail agent did not confirm classifier training")
				return
			}
			label := "trained-" + strings.TrimPrefix(agentAct, "train-")
			if err := s.cfg.Auth.ConfirmMailQueueAction(r.Context(), ev, nextGen, label); err != nil {
				writeErr(w, http.StatusInternalServerError, "training confirmed but event update failed")
				return
			}
		} else {
			acct.Gen = nextGen
			_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
		}
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-action-"+body.Action, acct.Account, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": body.Action, "details": details})
}

func extractXMLTag(haystack, tag string) string {
	openTag := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	start := strings.Index(haystack, openTag)
	if start < 0 {
		return ""
	}
	rest := haystack[start+len(openTag):]
	end := strings.Index(rest, closeTag)
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

func parseDMARCReportSummary(xml string) (panelauth.DomainReportRecord, bool) {
	meta := extractXMLTag(xml, "report_metadata")
	pub := extractXMLTag(xml, "policy_published")
	org := extractXMLTag(meta, "org_name")
	repID := extractXMLTag(meta, "report_id")
	dom := strings.ToLower(extractXMLTag(pub, "domain"))
	if org == "" || repID == "" || dom == "" {
		return panelauth.DomainReportRecord{}, false
	}
	var total, passCnt, failCnt int64
	cursor := xml
	for i := 0; i < 500; i++ {
		idx := strings.Index(cursor, "<record>")
		if idx < 0 {
			break
		}
		after := cursor[idx+len("<record>"):]
		end := strings.Index(after, "</record>")
		if end < 0 {
			break
		}
		blk := after[:end]
		cursor = after[end+len("</record>"):]
		row := extractXMLTag(blk, "row")
		cntStr := extractXMLTag(row, "count")
		cnt, err := strconv.ParseInt(cntStr, 10, 64)
		if err != nil || cnt <= 0 {
			cnt = 1
		}
		total += cnt
		eval := extractXMLTag(blk, "policy_evaluated")
		if strings.EqualFold(extractXMLTag(eval, "dkim"), "pass") || strings.EqualFold(extractXMLTag(eval, "spf"), "pass") {
			passCnt += cnt
		} else {
			failCnt += cnt
		}
	}
	rawSum, _ := json.Marshal(map[string]any{"total": total, "pass": passCnt, "fail": failCnt})
	return panelauth.DomainReportRecord{
		Domain: dom, ReportKind: "dmarc", OrgName: org, ReportID: repID,
		TotalCount: total, PassCount: passCnt, FailCount: failCnt, Summary: string(rawSum),
	}, true
}

func parseTLSRPTReportSummary(data []byte) (panelauth.DomainReportRecord, bool) {
	var parsed struct {
		Org      string `json:"organization-name"`
		ReportID string `json:"report-id"`
		Policies []struct {
			Policy struct {
				Type   string `json:"policy-type"`
				Domain string `json:"policy-domain"`
			} `json:"policy"`
			Summary struct {
				Success int64 `json:"total-successful-session-count"`
				Failure int64 `json:"total-failure-session-count"`
			} `json:"summary"`
		} `json:"policies"`
	}
	if json.Unmarshal(data, &parsed) != nil || parsed.Org == "" || parsed.ReportID == "" || len(parsed.Policies) == 0 {
		return panelauth.DomainReportRecord{}, false
	}
	dom := strings.ToLower(strings.TrimSpace(parsed.Policies[0].Policy.Domain))
	if dom == "" {
		return panelauth.DomainReportRecord{}, false
	}
	var passCnt, failCnt int64
	for _, p := range parsed.Policies {
		if !strings.EqualFold(strings.TrimSpace(p.Policy.Domain), dom) {
			return panelauth.DomainReportRecord{}, false
		}
		passCnt += p.Summary.Success
		failCnt += p.Summary.Failure
	}
	rawSum, _ := json.Marshal(map[string]any{"policy_type": parsed.Policies[0].Policy.Type, "pass": passCnt, "fail": failCnt})
	return panelauth.DomainReportRecord{
		Domain: dom, ReportKind: "tls-rpt", OrgName: parsed.Org, ReportID: parsed.ReportID,
		TotalCount: passCnt + failCnt, PassCount: passCnt, FailCount: failCnt, Summary: string(rawSum),
	}, true
}

func (s *Server) handleEmailIngestReport(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account    string `json:"account"`
		ReportKind string `json:"report_kind"` // dmarc, tls-rpt
		Payload    string `json:"payload"`
	}
	if err := decodeJSON(r, 256<<10, &body); err != nil || strings.TrimSpace(body.Payload) == "" {
		writeErr(w, http.StatusBadRequest, "valid account, report_kind, and payload required")
		return
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	var rec panelauth.DomainReportRecord
	var parsed bool
	switch body.ReportKind {
	case "dmarc":
		rec, parsed = parseDMARCReportSummary(body.Payload)
	case "tls-rpt":
		rec, parsed = parseTLSRPTReportSummary([]byte(body.Payload))
	default:
		writeErr(w, http.StatusBadRequest, "report_kind must be dmarc or tls-rpt")
		return
	}
	if !parsed {
		writeErr(w, http.StatusBadRequest, "malformed DMARC/TLS-RPT report payload")
		return
	}
	if !domainBelongsToAccount(acct, rec.Domain) {
		writeErr(w, http.StatusForbidden, "report domain does not belong to account")
		return
	}
	rec.Account = acct.Account
	rec.Owner = acct.Owner
	if err := s.cfg.Auth.SaveDomainReport(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save domain report")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-ingest-report", rec.Domain, peerIP(r).String(), rec.ReportKind)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "report": rec})
}
