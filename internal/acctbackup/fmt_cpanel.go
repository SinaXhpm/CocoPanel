package acctbackup

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

func parseKV(text string) map[string]string {
	m := map[string]string{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

// yamlDoc is the small YAML subset cPanel's userdata files use: top-level
// scalars, maps of scalars and lists of scalars.
type yamlDoc struct {
	scalars map[string]string
	maps    map[string]map[string]string
	lists   map[string][]string
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' && s[len(s)-1] == '\'' || s[0] == '"' && s[len(s)-1] == '"') {
		return s[1 : len(s)-1]
	}
	if s == "~" {
		return ""
	}
	return s
}

func parseYAML(text string) yamlDoc {
	d := yamlDoc{scalars: map[string]string{}, maps: map[string]map[string]string{}, lists: map[string][]string{}}
	var cur string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, " \r\t")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "---" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		if !indented {
			k, v, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			cur = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if v != "" && v != "{}" && v != "[]" {
				d.scalars[cur] = unquoteYAML(v)
			}
			continue
		}
		if cur == "" {
			continue
		}
		if item, ok := strings.CutPrefix(trimmed, "- "); ok {
			d.lists[cur] = append(d.lists[cur], unquoteYAML(item))
		} else if k, v, ok := strings.Cut(trimmed, ":"); ok {
			if d.maps[cur] == nil {
				d.maps[cur] = map[string]string{}
			}
			d.maps[cur][unquoteYAML(k)] = unquoteYAML(v)
		}
	}
	return d
}

var phpVersionRe = regexp.MustCompile(`(?:ea-php|alt-php|php|^)\s*(\d)\.?(\d{1,2})`)

// cpanelPHP turns "ea-php81", "alt-php74", "php8.2", "PHP 8.1" or "8.1.27" into "8.1".
func cpanelPHP(v string) string {
	if m := phpVersionRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v))); m != nil {
		return m[1] + "." + m[2]
	}
	return ""
}

// homeRel turns "/home/alice/public_html/x" into "public_html/x".
func homeRel(abs, account, fallback string) string {
	p := strings.TrimRight(strings.TrimSpace(abs), "/")
	for _, root := range []string{"/home/", "/home2/", "/home3/", "/usr/home/"} {
		if rest, ok := strings.CutPrefix(p, root+account); ok {
			rest = strings.TrimPrefix(rest, "/")
			if rest != "" && safeRel(rest) {
				return rest
			}
			return fallback
		}
	}
	if !strings.HasPrefix(p, "/") && safeRel(p) && p != "" {
		return p
	}
	return fallback
}

var (
	grantUserRe   = regexp.MustCompile(`(?i)^\s*GRANT\s+USAGE\s+ON\s+\*\.\*\s+TO\s+'([^']+)'@'([^']+)'\s+IDENTIFIED\s+BY\s+PASSWORD\s+'([^']+)'`)
	createUserRe  = regexp.MustCompile(`(?i)^\s*CREATE\s+USER\s+(?:IF\s+NOT\s+EXISTS\s+)?'([^']+)'@'([^']+)'\s+IDENTIFIED\s+(?:WITH\s+'?[a-z_0-9]+'?\s+AS|BY\s+PASSWORD)\s+'([^']+)'`)
	grantDBRe     = regexp.MustCompile("(?i)^\\s*GRANT\\s+.+?\\s+ON\\s+`([^`]+)`\\.\\*\\s+TO\\s+'([^']+)'@'([^']+)'")
	mysqlCreateRe = regexp.MustCompile("(?i)CREATE\\s+DATABASE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?`([^`]+)`")
)

// parseMySQLGrants reads cPanel's mysql.sql: user hashes and which users
// hold privileges on which database.
func parseMySQLGrants(text string) (map[string]DBUser, map[string][]string) {
	users := map[string]DBUser{}
	dbUsers := map[string][]string{}
	for _, line := range strings.Split(text, "\n") {
		if m := grantUserRe.FindStringSubmatch(line); m != nil {
			users[m[1]+"@"+m[2]] = DBUser{Name: m[1], Host: m[2], PasswordHash: m[3]}
		} else if m := createUserRe.FindStringSubmatch(line); m != nil {
			users[m[1]+"@"+m[2]] = DBUser{Name: m[1], Host: m[2], PasswordHash: m[3]}
		} else if m := grantDBRe.FindStringSubmatch(line); m != nil {
			db := strings.NewReplacer(`\_`, "_", `\%`, "%").Replace(m[1])
			dbUsers[db] = append(dbUsers[db], m[2]+"@"+m[3])
		}
	}
	return users, dbUsers
}

// cPanel's psql_users.sql and psql_grants.sql are SQL that psql runs as
// they are: CREATE USER with the hash PostgreSQL keeps for the user (or
// NULL), and GRANT of a database to a user. A cPanel database also has a
// group role of its name whose members are its users, so the grant reads
// GRANT <db> TO <user>; the ON DATABASE form is read too. Names are quoted
// or plain identifiers, and the hash is a string constant, plain ('...')
// or with escapes (E'...').
const pgIdent = `("(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`

var (
	pgCreateUserRe = regexp.MustCompile(`(?i)^\s*CREATE\s+USER\s+` + pgIdent + `\s+(?:WITH\s+)?(?:ENCRYPTED\s+)?PASSWORD\s+(NULL|E?'[^'\\]*')\s*;?\s*$`)
	pgGrantRe      = regexp.MustCompile(`(?i)^\s*GRANT\s+(?:ALL\s+(?:PRIVILEGES\s+)?ON\s+DATABASE\s+)?` + pgIdent + `\s+TO\s+` + pgIdent + `\s*;?\s*$`)
)

// pgName reads an identifier as PostgreSQL does: a quoted one as written,
// a plain one in lower case.
func pgName(s string) string {
	if q, ok := strings.CutPrefix(s, `"`); ok {
		return strings.ReplaceAll(strings.TrimSuffix(q, `"`), `""`, `"`)
	}
	return strings.ToLower(s)
}

// parsePGGrants reads cPanel's psql_users.sql and psql_grants.sql: each
// user's password hash ("" for NULL) and, in their order, the users of each
// database. Other lines are skipped.
func parsePGGrants(usersSQL, grantsSQL string) (map[string]string, map[string][]string) {
	hashes := map[string]string{}
	for _, line := range strings.Split(usersSQL, "\n") {
		if m := pgCreateUserRe.FindStringSubmatch(line); m != nil {
			hash := ""
			if _, q, ok := strings.Cut(m[2], "'"); ok {
				hash = strings.TrimSuffix(q, "'")
			}
			hashes[pgName(m[1])] = hash
		}
	}
	dbUsers := map[string][]string{}
	for _, line := range strings.Split(grantsSQL, "\n") {
		if m := pgGrantRe.FindStringSubmatch(line); m != nil {
			db, user := pgName(m[1]), pgName(m[2])
			if !slices.Contains(dbUsers[db], user) {
				dbUsers[db] = append(dbUsers[db], user)
			}
		}
	}
	return hashes, dbUsers
}

// pemBlocks splits PEM text into certificates and private keys.
func pemBlocks(text string) (certs [][]byte, keys [][]byte) {
	rest := []byte(text)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return
		}
		enc := pem.EncodeToMemory(blk)
		switch {
		case blk.Type == "CERTIFICATE":
			certs = append(certs, enc)
		case strings.HasSuffix(blk.Type, "PRIVATE KEY"):
			keys = append(keys, enc)
		}
	}
}

func keyMatchesCert(certPEM, keyPEM []byte) bool {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return false
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return false
	}
	var pub any
	if k, err := x509.ParsePKCS8PrivateKey(kb.Bytes); err == nil {
		pub = publicOf(k)
	} else if k, err := x509.ParsePKCS1PrivateKey(kb.Bytes); err == nil {
		pub = &k.PublicKey
	} else if k, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
		pub = &k.PublicKey
	}
	if pub == nil {
		return false
	}
	a, err1 := x509.MarshalPKIXPublicKey(cert.PublicKey)
	b, err2 := x509.MarshalPKIXPublicKey(pub)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// certDomain picks which of the account's domains a certificate covers.
func certDomain(certPEM []byte, domains []Domain) string {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return ""
	}
	for _, d := range domains {
		if cert.VerifyHostname(d.Name) == nil {
			return d.Name
		}
	}
	return ""
}

// collectTLS pairs certificates and keys from loose PEM files.
func collectTLS(b *Bundle, pemFiles []string) {
	var certs, keys [][]byte
	for _, f := range pemFiles {
		c, k := pemBlocks(f)
		certs = append(certs, c...)
		keys = append(keys, k...)
	}
	seen := map[string]bool{}
	for i, c := range certs {
		dom := certDomain(c, b.Domains)
		if dom == "" || seen[dom] {
			continue
		}
		for _, k := range keys {
			if keyMatchesCert(c, k) {
				// Later certificates in the same set form the chain. A
				// panel may keep the chain in two files, so each certificate
				// is taken once.
				var chain []byte
				for j := i + 1; j < len(certs) && certDomain(certs[j], b.Domains) == ""; j++ {
					if !bytes.Contains(chain, certs[j]) {
						chain = append(chain, certs[j]...)
					}
				}
				b.TLS = append(b.TLS, TLSCert{Domain: dom, CertPEM: string(c), KeyPEM: string(k), ChainPEM: string(chain)})
				seen[dom] = true
				break
			}
		}
	}
}

func shellMode(sh string) string {
	s := strings.ToLower(sh)
	switch {
	case strings.Contains(s, "noshell") || strings.Contains(s, "nologin") || strings.Contains(s, "/bin/false") || s == "":
		return "none"
	case strings.Contains(s, "sftp"):
		return "sftp"
	}
	return "jailed"
}

func firstCryptField(text, account string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if user, rest, ok := strings.Cut(line, ":"); ok {
			if user == account || len(lines) == 1 && !strings.HasPrefix(line, "$") {
				h, _, _ := strings.Cut(rest, ":")
				return h
			}
			if strings.HasPrefix(line, "$") {
				return line
			}
			continue
		}
		return line
	}
	return ""
}

func buildCPanel(meta map[string]string, wrapper string) (*Bundle, error) {
	b := &Bundle{SourceProduct: string(ProductCPanel)}
	b.SourceVersion = strings.TrimSpace(meta["version"])
	// The account name is the cp/<name> file, else the wrapper "cpmove-<name>".
	for k := range meta {
		if rest, ok := strings.CutPrefix(k, "cp/"); ok && !strings.Contains(rest, "/") {
			b.Account = rest
		}
	}
	if b.Account == "" {
		if rest, ok := strings.CutPrefix(wrapper, "cpmove-"); ok {
			b.Account = rest
		} else if i := strings.LastIndex(wrapper, "_"); strings.HasPrefix(wrapper, "backup-") && i > 0 {
			b.Account = wrapper[i+1:]
		}
	}
	acct, ok := normAccount(b.Account)
	if !ok {
		return nil, errInvalid("cPanel backup has no valid account name")
	}
	b.Account = acct
	cp := parseKV(meta["cp/"+acct])
	main := cp["DNS"]
	yaml := parseYAML(meta["userdata/main"])
	if v := yaml.scalars["main_domain"]; v != "" {
		main = v
	}
	primary, ok := normDomain(main)
	if !ok {
		return nil, errInvalid("cPanel backup has no valid main domain")
	}
	b.PrimaryDomain = primary
	b.Owner = strings.ToLower(cp["OWNER"])
	b.Plan = cp["PLAN"]
	b.ContactEmail = cp["CONTACTEMAIL"]
	b.Suspended = cp["SUSPENDED"] == "1"
	if q, err := strconv.ParseInt(strings.TrimSpace(meta["quota"]), 10, 64); err == nil {
		b.QuotaMiB = q
	}
	b.PasswordHash = firstCryptField(meta["shadow"], acct)
	b.Shell = shellMode(strings.TrimSpace(meta["shell"]))

	userdata := func(dom string) map[string]string {
		y := parseYAML(meta["userdata/"+dom])
		return y.scalars
	}
	mainUD := userdata(primary)
	b.PHPVersion = cpanelPHP(mainUD["phpversion"])
	b.addDomain(Domain{Name: primary, Kind: KindMain, DocrootRel: homeRel(mainUD["documentroot"], acct, "public_html"), PHPVersion: b.PHPVersion})

	// Addon domains map to an internal subdomain that holds their settings.
	backing := map[string]bool{}
	addons := yaml.maps["addon_domains"]
	addonNames := make([]string, 0, len(addons))
	for a := range addons {
		addonNames = append(addonNames, a)
	}
	sort.Strings(addonNames)
	for _, a := range addonNames {
		sub := addons[a]
		backing[strings.ToLower(sub)] = true
		ud := userdata(sub)
		if len(ud) == 0 {
			ud = userdata(a)
		}
		b.addDomain(Domain{Name: a, Kind: KindAddon, DocrootRel: homeRel(ud["documentroot"], acct, "public_html/"+a), PHPVersion: cpanelPHP(ud["phpversion"])})
	}
	// Older archives list addons as "domain=docroot" lines.
	for _, line := range strings.Split(meta["addons"], "\n") {
		if d, doc, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			if n, ok := normDomain(d); ok && !b.hasDomain(n) {
				b.addDomain(Domain{Name: n, Kind: KindAddon, DocrootRel: homeRel(doc, acct, "public_html/"+n)})
			}
		}
	}
	for _, s := range yaml.lists["sub_domains"] {
		if backing[strings.ToLower(s)] {
			continue
		}
		ud := userdata(s)
		b.addDomain(Domain{Name: s, Kind: KindSubdomain, DocrootRel: homeRel(ud["documentroot"], acct, "public_html/"+s), PHPVersion: cpanelPHP(ud["phpversion"])})
	}
	parked := yaml.lists["parked_domains"]
	for _, line := range strings.Split(meta["pds"], "\n") {
		if d, _, _ := strings.Cut(strings.TrimSpace(line), "="); d != "" {
			parked = append(parked, d)
		}
	}
	for _, p := range parked {
		b.addDomain(Domain{Name: p, Kind: KindAlias, DocrootRel: "public_html"})
	}
	if len(b.Domains) > 0 && b.PHPVersion != "" {
		for i := range b.Domains {
			if b.Domains[i].PHPVersion == "" {
				b.Domains[i].PHPVersion = b.PHPVersion
			}
		}
	}

	// Mailboxes: homedir/etc/<domain>/shadow and quota.
	var mailDomains []string
	for k := range meta {
		if rest, ok := strings.CutPrefix(k, "homedir/etc/"); ok {
			if dom, file, ok := strings.Cut(rest, "/"); ok && file == "shadow" {
				mailDomains = append(mailDomains, dom)
			}
		}
	}
	sort.Strings(mailDomains)
	for _, domRaw := range mailDomains {
		dom, ok := normDomain(domRaw)
		if !ok {
			continue
		}
		quotas := map[string]uint32{}
		for _, line := range strings.Split(meta["homedir/etc/"+domRaw+"/quota"], "\n") {
			if l, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
				if bytesQ, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
					quotas[strings.ToLower(l)] = uint32(bytesQ / (1 << 20))
				}
			}
		}
		for _, line := range strings.Split(meta["homedir/etc/"+domRaw+"/shadow"], "\n") {
			local, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			hash, _, _ := strings.Cut(rest, ":")
			addr, ok := normAddress(local + "@" + dom)
			if !ok {
				b.warn("skipped mailbox with an invalid name on %s", dom)
				continue
			}
			b.Mailboxes = append(b.Mailboxes, Mailbox{Address: addr, PasswordHash: cleanCrypt(hash), QuotaMiB: quotas[strings.ToLower(local)]})
		}
	}

	// Forwarders: va/<domain>.
	for k, v := range meta {
		if domRaw, ok := strings.CutPrefix(k, "va/"); ok {
			if dom, ok := normDomain(domRaw); ok {
				b.Forwarders = append(b.Forwarders, parseForwarders(dom, v, b)...)
			}
		}
	}
	sort.Slice(b.Forwarders, func(i, j int) bool { return b.Forwarders[i].Source < b.Forwarders[j].Source })

	// DNS zones.
	for k, v := range meta {
		if rest, ok := strings.CutPrefix(k, "dnszones/"); ok {
			if dom, ok := normDomain(strings.TrimSuffix(rest, ".db")); ok {
				b.DNSZones = append(b.DNSZones, DNSZone{Domain: dom, Zone: v})
			}
		}
	}
	sort.Slice(b.DNSZones, func(i, j int) bool { return b.DNSZones[i].Domain < b.DNSZones[j].Domain })

	// Databases: mysql/<db>.create, mysql.sql grants.
	users, dbUsers := parseMySQLGrants(meta["mysql.sql"])
	var dbNames []string
	for k, v := range meta {
		if rest, ok := strings.CutPrefix(k, "mysql/"); ok && strings.HasSuffix(rest, ".create") {
			name := strings.TrimSuffix(rest, ".create")
			if m := mysqlCreateRe.FindStringSubmatch(v); m != nil {
				name = m[1]
			}
			dbNames = append(dbNames, name)
		}
	}
	for db := range dbUsers {
		dbNames = append(dbNames, db)
	}
	sort.Strings(dbNames)
	for _, name := range dbNames {
		if !dbNameRe.MatchString(name) || b.hasDatabase(name) {
			continue
		}
		db := Database{Engine: "mysql", Name: name}
		for _, u := range dbUsers[name] {
			if du, ok := users[u]; ok {
				db.Users = append(db.Users, du)
			}
		}
		b.Databases = append(b.Databases, db)
	}

	// PostgreSQL: psql_users.sql and psql_grants.sql; the dumps are
	// psql/<db>.tar. A MySQL database may have the same name. The user named
	// after the account is cPanel's own, which CocoPanel does not have: its
	// database users are named <account>_<name>.
	pgHashes, pgUsers := parsePGGrants(meta["psql_users.sql"], meta["psql_grants.sql"])
	var pgNames []string
	for name := range pgUsers {
		pgNames = append(pgNames, name)
	}
	sort.Strings(pgNames)
	ownUser := false
	for _, name := range pgNames {
		if !dbNameRe.MatchString(name) {
			continue
		}
		db := Database{Engine: "postgresql", Name: name}
		for _, u := range pgUsers[name] {
			if u == acct {
				ownUser = true
				continue
			}
			db.Users = append(db.Users, DBUser{Name: u, Host: "localhost", PasswordHash: pgHashes[u]})
		}
		b.Databases = append(b.Databases, db)
	}
	if ownUser {
		b.warn("the cPanel account's own PostgreSQL user %s is not carried over: sites that sign in to PostgreSQL as %s need one of the databases' users", acct, acct)
	}

	// TLS: sslkeys/, sslcerts/, ssl/ and apache_tls/.
	var pemFiles []string
	var pemKeys []string
	for k := range meta {
		for _, p := range []string{"sslkeys/", "sslcerts/", "ssl/", "apache_tls/"} {
			if strings.HasPrefix(k, p) {
				pemKeys = append(pemKeys, k)
			}
		}
	}
	sort.Strings(pemKeys)
	for _, k := range pemKeys {
		pemFiles = append(pemFiles, meta[k])
	}
	collectTLS(b, pemFiles)

	b.Cron = cronLines(meta["cron/"+acct])
	b.FTP = parseFTP(meta["proftpdpasswd"], acct, b)
	b.SSHKeys = sshKeyLines(meta["homedir/.ssh/authorized_keys"])
	return b, nil
}

func (b *Bundle) hasDatabase(name string) bool {
	for _, d := range b.Databases {
		if d.Name == name {
			return true
		}
	}
	return false
}

type errInvalid string

func (e errInvalid) Error() string { return string(e) }

// parseForwarders reads "source: dest, dest" lines (cPanel va/ and
// DirectAdmin aliases). Special targets such as :fail: and pipes are not
// forwarders and are reported instead.
func parseForwarders(dom, text string, b *Bundle) []Forwarder {
	var out []Forwarder
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		src, dst, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		src = strings.ToLower(strings.TrimSpace(src))
		switch {
		case src == "*":
			src = "@" + dom
		case !strings.Contains(src, "@"):
			src += "@" + dom
		}
		var dests []string
		for _, d := range strings.Split(dst, ",") {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			if strings.HasPrefix(d, ":") || strings.HasPrefix(d, "|") || strings.HasPrefix(d, "/") || strings.HasPrefix(d, "\"") {
				b.warn("%s: special delivery target %q is not carried over", src, d)
				continue
			}
			if !strings.Contains(d, "@") {
				d += "@" + dom
			}
			if a, ok := normAddress(d); ok {
				dests = append(dests, a)
			}
		}
		if len(dests) > 0 {
			out = append(out, Forwarder{Source: src, Destinations: dests})
		}
	}
	return out
}

func cronLines(text string) []string {
	var out []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Variable assignments such as MAILTO=x and SHELL=/bin/sh.
		if first := strings.Fields(line)[0]; strings.Contains(first, "=") && !strings.HasPrefix(first, "@") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func sshKeyLines(text string) []string {
	var out []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		for _, p := range []string{"ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-ssh-ed25519@", "sk-ecdsa-sha2-"} {
			if strings.HasPrefix(line, p) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// parseFTP reads "login:hash:uid:gid:owner:home:shell" lines.
func parseFTP(text, account string, b *Bundle) []FTPAccount {
	var out []FTPAccount
	for _, raw := range strings.Split(text, "\n") {
		cols := strings.Split(strings.TrimSpace(raw), ":")
		if len(cols) < 2 || cols[0] == "" {
			continue
		}
		login := cols[0]
		if login == account || strings.HasSuffix(login, "_logs") {
			continue // the account's own login and cPanel's log user
		}
		dir := "."
		if len(cols) >= 6 {
			dir = homeRel(cols[5], account, ".")
		}
		if dir != "." && !safeRel(dir) {
			b.warn("FTP account %s has an unsafe directory; skipped", login)
			continue
		}
		out = append(out, FTPAccount{Login: login, PasswordHash: cleanCrypt(cols[1]), DirRel: dir})
	}
	return out
}
