package acctbackup

import (
	"crypto"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/coco-panel/cocopanel/internal/migration"
)

func publicOf(k any) any {
	if s, ok := k.(crypto.Signer); ok {
		return s.Public()
	}
	return nil
}

// ---------- CocoPanel native ----------

func buildNative(meta map[string]string) (*Bundle, error) {
	raw, ok := meta["account.json"]
	if !ok {
		return nil, errInvalid("CocoPanel backup has no account.json")
	}
	var b Bundle
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return nil, fmt.Errorf("account.json: %w", err)
	}
	if b.FormatVersion < 1 || b.FormatVersion > FormatVersion {
		return nil, fmt.Errorf("backup format version %d is not supported by this release", b.FormatVersion)
	}
	// Dumps are re-attached from what the archive really contains.
	for i := range b.Databases {
		b.Databases[i].Dump = ""
	}
	b.DNSZones, b.DNSSEC, b.TLS, b.Cron = nil, nil, nil, nil
	for _, k := range sortedKeys(meta) {
		if rest, ok := strings.CutPrefix(k, "dns/"); ok {
			if dom, ok := normDomain(strings.TrimSuffix(rest, ".zone")); ok && strings.HasSuffix(rest, ".zone") {
				b.DNSZones = append(b.DNSZones, DNSZone{Domain: dom, Zone: meta[k]})
			}
			if name, ok := strings.CutSuffix(rest, ".dnssec.json"); ok {
				if dom, ok := normDomain(name); ok {
					if keys, err := migration.ParseDNSSECKeyFile(meta[k]); err != nil {
						b.warn("the DNSSEC keys of %s cannot be used (%v), so its zone is restored unsigned", dom, err)
					} else {
						b.DNSSEC = append(b.DNSSEC, DNSSECZone{Domain: dom, Keys: keys})
					}
				}
			}
		}
		if rest, ok := strings.CutPrefix(k, "ssl/"); ok && strings.HasSuffix(rest, ".crt") && !strings.HasSuffix(rest, ".chain.crt") {
			dom := strings.TrimSuffix(rest, ".crt")
			if key, ok := meta["ssl/"+dom+".key"]; ok {
				b.TLS = append(b.TLS, TLSCert{Domain: dom, CertPEM: meta[k], KeyPEM: key, ChainPEM: meta["ssl/"+dom+".chain.crt"]})
			}
		}
	}
	b.Cron = cronLines(meta["cron.txt"])
	b.cleanSettings()
	return &b, nil
}

// ---------- DirectAdmin ----------

func firstMeta(meta map[string]string, keys ...string) (string, bool) {
	for _, k := range keys {
		if v, ok := meta[k]; ok {
			return v, true
		}
	}
	return "", false
}

func buildDirectAdmin(meta map[string]string) (*Bundle, error) {
	b := &Bundle{SourceProduct: string(ProductDirectAdmin)}
	uc := parseKV(meta["backup/user.conf"])
	acct, ok := normAccount(uc["username"])
	if !ok {
		return nil, errInvalid("DirectAdmin backup has no valid username in backup/user.conf")
	}
	b.Account = acct
	primary, ok := normDomain(uc["domain"])
	if !ok {
		return nil, errInvalid("DirectAdmin backup has no valid domain in backup/user.conf")
	}
	b.PrimaryDomain = primary
	b.Owner = strings.ToLower(uc["creator"])
	b.Plan = uc["package"]
	b.ContactEmail = uc["email"]
	b.Suspended = strings.EqualFold(uc["suspended"], "yes")
	if q, err := strconv.ParseInt(uc["quota"], 10, 64); err == nil {
		b.QuotaMiB = q
	}
	if strings.EqualFold(uc["ssh"], "ON") {
		b.Shell = "jailed"
	} else {
		b.Shell = "none"
	}
	if pw, ok := firstMeta(meta, "backup/user.passwd", "backup/shadow"); ok {
		b.PasswordHash = firstCryptField(pw, acct)
	}
	b.PHPVersion = cpanelPHP(uc["php1_release"])

	domains := []string{primary}
	for _, line := range strings.Split(meta["backup/domains.list"], "\n") {
		if d, ok := normDomain(line); ok && d != primary {
			domains = append(domains, d)
		}
	}
	for i, dom := range domains {
		dc := parseKV(meta["backup/"+dom+"/domain.conf"])
		php := cpanelPHP(dc["php1_release"])
		if php == "" {
			php = b.PHPVersion
		}
		force := strings.EqualFold(dc["force_ssl"], "yes")
		kind := KindAddon
		if i == 0 {
			kind = KindMain
		}
		b.addDomain(Domain{Name: dom, Kind: kind, DocrootRel: "domains/" + dom + "/public_html", PHPVersion: php, ForceHTTPS: force})
		subs, _ := firstMeta(meta, "backup/"+dom+"/subdomain.list", "backup/"+dom+"/subdomains.list")
		for _, line := range strings.Split(subs, "\n") {
			label := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
			if label == "" || strings.Contains(label, "/") {
				continue
			}
			b.addDomain(Domain{Name: label + "." + dom, Kind: KindSubdomain, DocrootRel: "domains/" + dom + "/public_html/" + label, PHPVersion: php})
		}
		ptrs, _ := firstMeta(meta, "backup/"+dom+"/domain.pointers", "backup/"+dom+"/pointers.list")
		for _, line := range strings.Split(ptrs, "\n") {
			name, typ, _ := strings.Cut(strings.TrimSpace(line), "=")
			if name == "" {
				continue
			}
			k := KindRedirect
			if strings.Contains(strings.ToLower(typ), "alias") {
				k = KindAlias
			}
			d := Domain{Name: name, Kind: k, DocrootRel: "domains/" + dom + "/public_html"}
			if k == KindRedirect {
				d.RedirectTarget = "https://" + dom + "/"
			}
			b.addDomain(d)
		}
		if zone, ok := firstMeta(meta, "backup/"+dom+"/"+dom+".db", "backup/"+dom+"/domain.db"); ok {
			b.DNSZones = append(b.DNSZones, DNSZone{Domain: dom, Zone: zone})
		}
		if cert, ok := meta["backup/"+dom+"/domain.cert"]; ok {
			if key, ok := meta["backup/"+dom+"/domain.key"]; ok {
				b.TLS = append(b.TLS, TLSCert{Domain: dom, CertPEM: cert, KeyPEM: key, ChainPEM: meta["backup/"+dom+"/domain.cacert"]})
			}
		}
		quotas := map[string]uint32{}
		qt, _ := firstMeta(meta, "backup/"+dom+"/email/quota", "backup/"+dom+"/email.quota")
		for _, line := range strings.Split(qt, "\n") {
			l, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				l, v, ok = strings.Cut(strings.TrimSpace(line), ":")
			}
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); ok && err == nil {
				if n > 1<<24 { // bytes rather than MiB
					n >>= 20
				}
				quotas[strings.ToLower(strings.TrimSpace(l))] = uint32(n)
			}
		}
		pw, _ := firstMeta(meta, "backup/"+dom+"/email/passwd", "backup/"+dom+"/email.passwd")
		for _, line := range strings.Split(pw, "\n") {
			local, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			hash, _, _ := strings.Cut(rest, ":")
			if addr, ok := normAddress(local + "@" + dom); ok {
				b.Mailboxes = append(b.Mailboxes, Mailbox{Address: addr, PasswordHash: cleanCrypt(hash), QuotaMiB: quotas[strings.ToLower(local)]})
			}
		}
		al, _ := firstMeta(meta, "backup/"+dom+"/email/aliases", "backup/"+dom+"/aliases")
		b.Forwarders = append(b.Forwarders, parseForwarders(dom, al, b)...)
		if ftp, ok := meta["backup/"+dom+"/ftp.passwd"]; ok {
			b.FTP = append(b.FTP, parseDAFTP(ftp, acct, b)...)
		}
	}

	// Databases: backup/<db>.conf holds users with hashes.
	var confs []string
	for k := range meta {
		if rest, ok := strings.CutPrefix(k, "backup/"); ok && !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".conf") {
			name := strings.TrimSuffix(rest, ".conf")
			if dbNameRe.MatchString(name) && name != "user" && name != "package" && name != "crontab" {
				confs = append(confs, name)
			}
		}
	}
	sort.Strings(confs)
	for _, name := range confs {
		db := Database{Engine: "mysql", Name: name}
		hosts := []string{"localhost"}
		for _, line := range strings.Split(meta["backup/"+name+".conf"], "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			if k == "accesshosts" {
				continue
			}
			if strings.Contains(v, "passwd=") {
				opts := parseAmp(v)
				db.Users = append(db.Users, DBUser{Name: k, Host: hosts[0], PasswordHash: opts["passwd"]})
			}
		}
		b.Databases = append(b.Databases, db)
	}
	for _, line := range strings.Split(meta["backup/crontab.conf"], "\n") {
		if _, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			b.Cron = append(b.Cron, cronLines(v)...)
		}
	}
	b.SSHKeys = sshKeyLines(meta["backup/ssh_keys"])
	return b, nil
}

// parseAmp reads "a=1&b=2" option strings.
func parseAmp(s string) map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Split(s, "&") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

// parseDAFTP reads "user=passwd=HASH&path=/home/u/x" or "user:hash:...:home" lines.
func parseDAFTP(text, account string, b *Bundle) []FTPAccount {
	var out []FTPAccount
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if user, rest, ok := strings.Cut(line, "="); ok && strings.HasPrefix(rest, "passwd=") {
			opts := parseAmp(rest)
			dir := homeRel(opts["path"], account, ".")
			out = append(out, FTPAccount{Login: user, PasswordHash: cleanCrypt(opts["passwd"]), DirRel: dir})
			continue
		}
		out = append(out, parseFTP(line, account, b)...)
	}
	return out
}

// ---------- HestiaCP / VestaCP ----------

// parseQuoted reads Hestia/Vesta records: KEY='value' KEY2='value 2'.
func parseQuoted(line string) map[string]string {
	m := map[string]string{}
	s := strings.TrimSpace(line)
	for s != "" {
		eq := strings.Index(s, "='")
		if eq <= 0 {
			break
		}
		key := strings.TrimSpace(s[:eq])
		rest := s[eq+2:]
		end := strings.Index(rest, "'")
		if end < 0 {
			break
		}
		m[key] = rest[:end]
		s = strings.TrimSpace(rest[end+1:])
	}
	return m
}

func quotedLines(text string) []map[string]string {
	var out []map[string]string
	for _, line := range strings.Split(text, "\n") {
		if r := parseQuoted(line); len(r) > 0 {
			out = append(out, r)
		}
	}
	return out
}

var (
	hestiaDateRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	hestiaTimeRe = regexp.MustCompile(`^[0-9]{2}:[0-9]{2}:[0-9]{2}$`)
)

// hestiaMeta finds a configuration file under hestia/ or vesta/.
func hestiaMeta(meta map[string]string, rel string) (string, bool) {
	return firstMeta(meta, "hestia/"+rel, "vesta/"+rel)
}

func hestiaPHP(backend string) string {
	// Templates are named like "PHP-8_2" or "php8.1".
	b := strings.ToLower(backend)
	b = strings.NewReplacer("_", ".", "-", "").Replace(b)
	return cpanelPHP(b)
}

func buildHestia(meta map[string]string, wrapper string) (*Bundle, error) {
	b := &Bundle{SourceProduct: string(ProductHestia)}
	if _, ok := meta["vesta/user.conf"]; ok {
		b.SourceVersion = "vesta"
	}
	// pam/passwd has the system user; the archive name starts with it too.
	for _, line := range strings.Split(meta["pam/passwd"], "\n") {
		if name, _, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			b.Account = name
			break
		}
	}
	if b.Account == "" && wrapper != "" {
		b.Account, _, _ = strings.Cut(wrapper, ".")
	}
	acct, ok := normAccount(b.Account)
	if !ok {
		return nil, errInvalid("Hestia backup has no valid user name")
	}
	b.Account = acct
	b.PasswordHash = firstCryptField(meta["pam/shadow"], acct)
	if uc, ok := hestiaMeta(meta, "user.conf"); ok {
		u := parseQuoted(strings.ReplaceAll(uc, "\n", " "))
		b.Plan = u["PACKAGE"]
		b.ContactEmail = u["CONTACT"]
		b.Suspended = u["SUSPENDED"] == "yes"
		b.Shell = shellMode(u["SHELL"])
	}

	// Web domains: web/<domain>/hestia/web.conf (one record per file).
	webConf := map[string]map[string]string{}
	var webDomains []string
	for k := range meta {
		parts := strings.Split(k, "/")
		if len(parts) == 4 && parts[0] == "web" && (parts[2] == "hestia" || parts[2] == "vesta") && parts[3] == "web.conf" {
			domRaw := parts[1]
			dom, ok := normDomain(domRaw)
			if _, seen := webConf[domRaw]; seen || !ok {
				continue
			}
			conf, _ := firstMeta(meta, "web/"+domRaw+"/hestia/web.conf", "web/"+domRaw+"/vesta/web.conf")
			rec := map[string]string{}
			for _, r := range quotedLines(conf) {
				if strings.EqualFold(r["DOMAIN"], dom) || len(rec) == 0 {
					rec = r
				}
			}
			webConf[domRaw] = rec
			webDomains = append(webDomains, domRaw)
		}
	}
	// Hestia has no main domain; the one added first is taken.
	added := func(rec map[string]string) string {
		if d, t := rec["DATE"], rec["TIME"]; hestiaDateRe.MatchString(d) && hestiaTimeRe.MatchString(t) {
			return d + " " + t
		}
		return "~" // after every date
	}
	sort.Slice(webDomains, func(i, j int) bool {
		ai, aj := added(webConf[webDomains[i]]), added(webConf[webDomains[j]])
		if ai != aj {
			return ai < aj
		}
		return webDomains[i] < webDomains[j]
	})
	for _, domRaw := range webDomains {
		dom, ok := normDomain(domRaw)
		if !ok {
			continue
		}
		rec := webConf[domRaw]
		php := hestiaPHP(rec["BACKEND"])
		kind := KindAddon
		if b.PrimaryDomain == "" {
			b.PrimaryDomain, kind = dom, KindMain
			b.PHPVersion = php
		}
		docroot := "web/" + dom + "/public_html"
		// A custom document root is a folder of the user's web/ tree.
		if c, ok := strings.CutPrefix(path.Clean("/"+rec["CUSTOM_DOCROOT"]), "/home/"+acct+"/"); ok && strings.HasPrefix(c, "web/") && safeRel(c) {
			docroot = c
		}
		b.addDomain(Domain{Name: dom, Kind: kind, DocrootRel: docroot, PHPVersion: php, ForceHTTPS: rec["SSL_FORCE"] == "yes"})
		for _, a := range strings.Split(rec["ALIAS"], ",") {
			if a = strings.TrimSpace(a); a != "" && a != "www."+dom {
				b.addDomain(Domain{Name: a, Kind: KindAlias, DocrootRel: docroot})
			}
		}
		if rec["FTP_USER"] != "" {
			users := strings.Split(rec["FTP_USER"], ":")
			hashes := strings.Split(rec["FTP_MD5"], ":")
			paths := strings.Split(rec["FTP_PATH"], ":")
			for i, u := range users {
				if u == "" || i >= len(hashes) {
					continue
				}
				// FTP_PATH is below the domain's folder, web/<domain>.
				dir := "web/" + dom
				if i < len(paths) && strings.Trim(paths[i], "/") != "" && safeRel(strings.Trim(paths[i], "/")) {
					dir += "/" + strings.Trim(paths[i], "/")
				}
				b.FTP = append(b.FTP, FTPAccount{Login: u, PasswordHash: cleanCrypt(hashes[i]), DirRel: dir})
			}
		}
		// Certificates kept beside the configuration. <domain>.pem is the
		// certificate followed by its chain, so it is paired first.
		var files []string
		for k := range meta {
			if strings.HasPrefix(k, "web/"+domRaw+"/") && (strings.HasSuffix(k, ".crt") || strings.HasSuffix(k, ".key") || strings.HasSuffix(k, ".ca") || strings.HasSuffix(k, ".pem")) {
				files = append(files, k)
			}
		}
		sort.Slice(files, func(i, j int) bool {
			if pi, pj := strings.HasSuffix(files[i], ".pem"), strings.HasSuffix(files[j], ".pem"); pi != pj {
				return pi
			}
			return files[i] < files[j]
		})
		pems := make([]string, len(files))
		for i, k := range files {
			pems[i] = meta[k]
		}
		collectTLS(b, pems)
	}
	if b.PrimaryDomain == "" {
		return nil, errInvalid("Hestia backup has no web domain")
	}

	// Mail: v-backup-user of Hestia, Vesta and myVesta copies the domain's
	// line of mail.conf and its accounts, mail/<domain>.conf, to
	// mail/<domain>/hestia/ (vesta/).
	mailSeen := map[string]bool{}
	var mailDomains []string
	for k := range meta {
		parts := strings.Split(k, "/")
		if len(parts) == 4 && parts[0] == "mail" && (parts[2] == "hestia" || parts[2] == "vesta") &&
			(parts[3] == parts[1]+".conf" || parts[3] == "mail.conf") && !mailSeen[parts[1]] {
			mailSeen[parts[1]] = true
			mailDomains = append(mailDomains, parts[1])
		}
	}
	sort.Strings(mailDomains)
	for _, domRaw := range mailDomains {
		dom, ok := normDomain(domRaw)
		if !ok {
			continue
		}
		conf, _ := firstMeta(meta, "mail/"+domRaw+"/hestia/"+domRaw+".conf", "mail/"+domRaw+"/vesta/"+domRaw+".conf")
		for _, r := range quotedLines(conf) {
			addr, ok := normAddress(r["ACCOUNT"] + "@" + dom)
			if !ok {
				continue
			}
			var fwd []Forwarder
			if r["FWD"] != "" {
				fwd = parseForwarders(dom, addr+": "+r["FWD"], b)
			}
			hash := cleanCrypt(r["MD5"])
			// An account that only forwards and has no password is a
			// forwarder.
			if r["FWD_ONLY"] != "yes" || len(fwd) == 0 || cryptHashLike(hash) {
				q, _ := strconv.ParseUint(r["QUOTA"], 10, 32)
				b.Mailboxes = append(b.Mailboxes, Mailbox{Address: addr, PasswordHash: hash, QuotaMiB: uint32(q)})
			}
			for _, f := range fwd {
				// Hestia keeps a copy unless the account only forwards; a
				// Postfix forwarder delivers only to the addresses it names.
				if r["FWD_ONLY"] != "yes" && !slices.Contains(f.Destinations, addr) {
					f.Destinations = append([]string{addr}, f.Destinations...)
				}
				b.Forwarders = append(b.Forwarders, f)
			}
			// Aliases are more addresses of the account.
			for _, a := range strings.Split(r["ALIAS"], ",") {
				if a = strings.TrimSpace(a); a == "" {
					continue
				}
				if src, ok := normAddress(a + "@" + dom); ok {
					b.Forwarders = append(b.Forwarders, Forwarder{Source: src, Destinations: []string{addr}})
				} else {
					b.warn("the alias %q of %s was not carried over: it is not a valid address", clip(a), addr)
				}
			}
		}
		mc, _ := firstMeta(meta, "mail/"+domRaw+"/hestia/mail.conf", "mail/"+domRaw+"/vesta/mail.conf")
		if catch := parseQuoted(strings.ReplaceAll(mc, "\n", " "))["CATCHALL"]; catch != "" {
			b.Forwarders = append(b.Forwarders, parseForwarders(dom, "*: "+catch, b)...)
		}
	}

	// DNS: dns/<domain>/hestia/<domain>.conf holds one record per line.
	for k, v := range meta {
		parts := strings.Split(k, "/")
		if len(parts) == 4 && parts[0] == "dns" && (parts[2] == "hestia" || parts[2] == "vesta") && parts[3] == parts[1]+".conf" {
			if dom, ok := normDomain(parts[1]); ok {
				b.DNSZones = append(b.DNSZones, DNSZone{Domain: dom, Zone: zoneFromRecords(dom, quotedLines(v))})
			}
		}
	}
	sort.Slice(b.DNSZones, func(i, j int) bool { return b.DNSZones[i].Domain < b.DNSZones[j].Domain })

	// Databases: db/<db>/hestia/db.conf.
	var dbConfs []string
	for k := range meta {
		parts := strings.Split(k, "/")
		if len(parts) == 4 && parts[0] == "db" && (parts[2] == "hestia" || parts[2] == "vesta") && parts[3] == "db.conf" {
			dbConfs = append(dbConfs, k)
		}
	}
	sort.Strings(dbConfs)
	for _, k := range dbConfs {
		for _, r := range quotedLines(meta[k]) {
			if !dbNameRe.MatchString(r["DB"]) {
				continue
			}
			eng := "mysql"
			if strings.EqualFold(r["TYPE"], "pgsql") {
				eng = "postgresql"
			}
			host := r["HOST"]
			if host == "" {
				host = "localhost"
			}
			db := Database{Engine: eng, Name: r["DB"]}
			if r["DBUSER"] != "" {
				db.Users = []DBUser{{Name: r["DBUSER"], Host: host, PasswordHash: r["MD5"]}}
			}
			if !b.hasDatabase(db.Name) {
				b.Databases = append(b.Databases, db)
			}
		}
	}

	// Cron: cron/cron.conf or hestia/cron.conf.
	cron, ok := firstMeta(meta, "cron/cron.conf", "hestia/cron.conf", "vesta/cron.conf")
	if ok {
		for _, r := range quotedLines(cron) {
			if r["SUSPENDED"] == "yes" || r["CMD"] == "" {
				continue
			}
			// Hestia turns %quote% back into ' and %dots% into : as it
			// writes the crontab.
			cmd := strings.NewReplacer("%quote%", "'", "%dquote%", "\"", "%dots%", ":").Replace(r["CMD"])
			b.Cron = append(b.Cron, strings.Join([]string{r["MIN"], r["HOUR"], r["DAY"], r["MONTH"], r["WDAY"], cmd}, " "))
		}
	}
	return b, nil
}

// zoneFromRecords renders Hestia/CyberPanel DNS records as a BIND zone.
func zoneFromRecords(dom string, recs []map[string]string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "$ORIGIN %s.\n$TTL 14400\n", dom)
	for _, r := range recs {
		name, typ, val := r["RECORD"], strings.ToUpper(r["TYPE"]), r["VALUE"]
		if name == "" || typ == "" || val == "" || r["SUSPENDED"] == "yes" || strings.ContainsAny(name+typ, " \t\n;") || strings.Contains(val, "\n") {
			continue
		}
		ttl := r["TTL"]
		if _, err := strconv.Atoi(ttl); err != nil {
			ttl = ""
		}
		if typ == "TXT" && !strings.HasPrefix(val, "\"") {
			val = strconv.Quote(val)
		}
		if (typ == "MX" || typ == "SRV") && r["PRIORITY"] != "" {
			val = r["PRIORITY"] + " " + val
		}
		fmt.Fprintf(&sb, "%s\t%s\tIN\t%s\t%s\n", name, ttl, typ, val)
	}
	return sb.String()
}

// ---------- CyberPanel ----------

type cpMeta struct {
	MasterDomain string `xml:"masterDomain"`
	PHPSelection string `xml:"phpSelection"`
	ExternalApp  string `xml:"externalApp"`
	ChildDomains []struct {
		Domain string `xml:"domain"`
		PHP    string `xml:"phpSelection"`
		Path   string `xml:"path"`
	} `xml:"ChildDomains>domain"`
	Aliases   []string `xml:"Aliases>alias"`
	Databases []struct {
		Name     string `xml:"dbName"`
		User     string `xml:"dbUser"`
		Password string `xml:"password"`
		// CyberPanel 2.1 and later list every user of the database.
		Users []struct {
			User     string `xml:"dbUser"`
			Host     string `xml:"dbHost"`
			Password string `xml:"password"`
		} `xml:"databaseUsers"`
	} `xml:"Databases>database"`
	DNS []struct {
		Type     string `xml:"type"`
		Name     string `xml:"name"`
		Content  string `xml:"content"`
		Priority string `xml:"priority"`
		TTL      string `xml:"ttl"`
	} `xml:"dnsrecords>dnsrecord"`
	Emails []struct {
		Email    string `xml:"email"`
		Password string `xml:"password"`
	} `xml:"emails>emailAccount"`
}

func buildCyberPanel(meta map[string]string, wrapper string) (*Bundle, error) {
	raw, ok := meta["meta.xml"]
	if !ok {
		return nil, errInvalid("CyberPanel backup has no meta.xml")
	}
	var m cpMeta
	dec := xml.NewDecoder(strings.NewReader(raw))
	dec.Strict = false
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("meta.xml: %w", err)
	}
	b := &Bundle{SourceProduct: string(ProductCyberPanel)}
	primary, ok := normDomain(m.MasterDomain)
	if !ok {
		return nil, errInvalid("CyberPanel meta.xml has no valid masterDomain")
	}
	b.PrimaryDomain = primary
	// The website's system user becomes the account name.
	acct, ok := normAccount(m.ExternalApp)
	if !ok {
		acct, _ = normAccount(strings.NewReplacer(".", "", "-", "").Replace(primary))
		if len(acct) > 16 {
			acct = acct[:16]
		}
	}
	b.Account = acct
	b.PHPVersion = cpanelPHP(strings.ReplaceAll(m.PHPSelection, " ", ""))
	b.Shell = "none"
	b.addDomain(Domain{Name: primary, Kind: KindMain, DocrootRel: "public_html", PHPVersion: b.PHPVersion})
	for _, c := range m.ChildDomains {
		doc := strings.TrimPrefix(strings.TrimRight(c.Path, "/"), "/home/"+primary+"/")
		if !safeRel(doc) || doc == "" {
			doc = "public_html/" + c.Domain
		}
		b.addDomain(Domain{Name: c.Domain, Kind: KindAddon, DocrootRel: doc, PHPVersion: cpanelPHP(strings.ReplaceAll(c.PHP, " ", ""))})
	}
	for _, a := range m.Aliases {
		b.addDomain(Domain{Name: a, Kind: KindAlias, DocrootRel: "public_html"})
	}
	for _, d := range m.Databases {
		if !dbNameRe.MatchString(d.Name) {
			continue
		}
		db := Database{Engine: "mysql", Name: d.Name}
		if d.User != "" {
			db.Users = []DBUser{{Name: d.User, Host: "localhost", PasswordHash: d.Password}}
		}
		for _, u := range d.Users {
			host := u.Host
			if host == "" {
				host = "localhost"
			}
			if u.User != "" {
				db.Users = append(db.Users, DBUser{Name: u.User, Host: host, PasswordHash: u.Password})
			}
		}
		b.Databases = append(b.Databases, db)
	}
	for _, e := range m.Emails {
		if addr, ok := normAddress(e.Email); ok {
			b.Mailboxes = append(b.Mailboxes, Mailbox{Address: addr, PasswordHash: cleanCrypt(e.Password)})
		}
	}
	if len(m.DNS) > 0 {
		recs := make([]map[string]string, 0, len(m.DNS))
		for _, r := range m.DNS {
			name := strings.TrimSuffix(strings.ToLower(r.Name), ".")
			switch {
			case name == primary:
				name = "@"
			case strings.HasSuffix(name, "."+primary):
				name = strings.TrimSuffix(name, "."+primary)
			default:
				continue // records for other zones
			}
			recs = append(recs, map[string]string{"RECORD": name, "TYPE": r.Type, "VALUE": absoluteTarget(r.Type, r.Content), "PRIORITY": r.Priority, "TTL": r.TTL})
		}
		b.DNSZones = []DNSZone{{Domain: primary, Zone: zoneFromRecords(primary, recs)}}
	}
	// Certificates: a full chain names the chain after the certificate, so
	// those files are paired first.
	var pems, leaves []string
	for _, k := range sortedKeys(meta) {
		switch {
		case strings.Contains(k, "/") || !strings.HasSuffix(k, ".pem"):
		case strings.HasSuffix(k, ".cert.pem"):
			leaves = append(leaves, meta[k])
		default:
			pems = append(pems, meta[k])
		}
	}
	collectTLS(b, append(pems, leaves...))
	if wrapper != "" {
		b.SourceVersion = path.Base(wrapper)
	}
	return b, nil
}

// CyberPanel's public_html/ and vmail/ wait in these folders of the home
// until meta.xml, which can come anywhere in the archive, says where they
// go. The home may be the account's own, already in use: only what the
// backup brings is moved.
const (
	cyberHomeStaging = ".coco-restore-cyberpanel"
	// cyberMailStandIn stands for the main domain, whose mail vmail/ holds.
	// .invalid is never a real domain (RFC 2606).
	cyberMailStandIn = "main.cyberpanel.invalid"
	cyberMailStaging = "mail/" + cyberMailStandIn
)

// cyberMailbox reports vmail/<user>/Maildir[/...]: CyberPanel's vmail/ is
// /home/vmail/<domain>/ of the main domain.
func cyberMailbox(parts []string) bool {
	return len(parts) >= 3 && parts[0] == "vmail" && parts[2] == "Maildir"
}

// cyberMailRoute places vmail/<user>/Maildir/... below the stand-in domain.
func (rd *reader) cyberMailRoute(parts []string, isFile bool) route {
	if len(parts) < 4 || parts[2] != "Maildir" {
		// Dovecot's record of delivered messages is of no use elsewhere.
		if isFile && len(parts) >= 3 && !strings.HasPrefix(parts[len(parts)-1], ".dovecot.lda-dupes") {
			rd.leftOut(fmt.Sprintf("%q in the CyberPanel backup is outside its mailbox's Maildir folder; it was left out", clip(strings.Join(parts[:3], "/"))))
		}
		return route{}
	}
	if refuse := rd.cyberStage(cyberMailStaging); refuse != "" {
		return route{refuse: refuse}
	}
	return route{kind: rHome, rel: path.Join(append([]string{cyberMailStaging, parts[1]}, parts[3:]...)...)}
}

// cyberStage clears a staging folder before its first use, so nothing left
// by an earlier restore that stopped is moved with this one. It returns why
// the read must stop, or "".
func (rd *reader) cyberStage(rel string) string {
	if rd.cyberStaged[rel] {
		return ""
	}
	if rd.cyberStaged == nil {
		rd.cyberStaged = map[string]bool{}
	}
	rd.cyberStaged[rel] = true
	if s := rd.opt.Sink; s != nil && s.home != nil {
		if err := s.home.RemoveAll(rel); err != nil {
			return fmt.Sprintf("clearing %s in the home: %v", rel, err)
		}
	}
	return ""
}

// dropCyberStaging removes the staging folders of a read that stopped.
func (rd *reader) dropCyberStaging() {
	if s := rd.opt.Sink; s != nil && s.home != nil {
		for rel := range rd.cyberStaged {
			_ = s.home.RemoveAll(rel)
		}
	}
}

// cyberWholeDir reads meta.xml as CyberPanel's restore does: public_html/ is
// the whole home when BackupWholeDir holds a number other than 0. 2.3 and
// later write 1 and back up all of /home/<domain>/; older backups have no
// such element and hold the main site only.
func cyberWholeDir(meta string) bool {
	var m struct {
		WholeDir string `xml:"BackupWholeDir"`
	}
	dec := xml.NewDecoder(strings.NewReader(meta))
	dec.Strict = false
	if dec.Decode(&m) != nil {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(m.WholeDir))
	return err == nil && n != 0
}

// placeCyberPanel moves what waited for meta.xml to its place: public_html/
// into the home or its public_html/, and the mail to the main domain.
func (rd *reader) placeCyberPanel(b *Bundle) error {
	home := "public_html"
	if cyberWholeDir(rd.meta["meta.xml"]) {
		home = "."
	}
	mail := "mail/" + b.PrimaryDomain
	// A folder of the staging folder's name in the backed-up home would be
	// moved onto the staging folder itself; it is left out.
	odd := cyberHomeStaging + "/" + cyberHomeStaging
	paths := rd.res.HomePaths[:0]
	for _, p := range rd.res.HomePaths {
		if rest, ok := strings.CutPrefix(p, cyberHomeStaging+"/"); ok {
			if strings.HasPrefix(p, odd+"/") {
				continue
			}
			p = path.Join(home, rest)
		} else if rest, ok := strings.CutPrefix(p, cyberMailStaging+"/"); ok {
			p = mail + "/" + rest
		}
		paths = append(paths, p)
	}
	rd.res.HomePaths = paths
	rd.mail.renameDomains(map[string]string{cyberMailStandIn: b.PrimaryDomain}, cyberMailStandIn)
	s := rd.opt.Sink
	if s == nil || s.home == nil {
		return nil
	}
	if rd.cyberStaged[cyberHomeStaging] {
		if err := s.home.RemoveAll(odd); err != nil {
			return err
		}
	}
	kept := 0
	for _, mv := range []struct{ from, to string }{{cyberHomeStaging, home}, {cyberMailStaging, mail}} {
		if !rd.cyberStaged[mv.from] {
			continue
		}
		n, err := moveTree(s.home, mv.from, mv.to)
		kept += n
		if err != nil {
			return fmt.Errorf("moving the restored files into place: %w", err)
		}
		if err := s.home.RemoveAll(mv.from); err != nil {
			return err
		}
	}
	if kept > 0 {
		rd.res.Skipped += kept
		b.warn("%d file(s) of the backup were left out: the home has a folder of the same name in their place", kept)
	}
	return nil
}

// absoluteTarget adds the final dot to the host name that ends the data of
// a CNAME, NS, PTR, MX or SRV record as PowerDNS, and so CyberPanel, keeps
// it: a zone file reads a name without the dot as one below the zone.
func absoluteTarget(typ, content string) string {
	switch strings.ToUpper(typ) {
	case "CNAME", "NS", "PTR", "MX", "SRV":
	default:
		return content
	}
	f := strings.Fields(content)
	if len(f) == 0 || strings.HasSuffix(f[len(f)-1], ".") {
		return content
	}
	f[len(f)-1] += "."
	return strings.Join(f, " ")
}
