package acctbackup

import (
	"archive/tar"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ---------- CWP ----------
//
// Read from an account backup of Control Web Panel (CWP, formerly CentOS Web
// Panel): <user>.tar.gz from its Backup Manager, or the cwpmove-<user>/
// archive of a move between CWP servers. CWP does not document the layout;
// what is read here is what its wiki, forum and changelog and a public
// import script show (sources in cmd/adios-backup/README.md):
//
//	conf.json             {"domain": main domain, "email", "package_name", ...}
//	domains.json          addon domains: [{"domain", "domain_path"}]
//	subdomains.json       [{"subdomain": label, "domain", "path"}]
//	contentBackup.json    {"mysql": [database names]}
//	passwd                the account's password hash
//	home/                 the home folder; .conf/webservers/<domain>.conf
//	                      holds a site's PHP version
//	mysql/<db>.sql[.gz]   database dumps; user_grants.sql holds SHOW GRANTS
//	postfix/mailbox.sql   mail accounts, as SQL INSERT statements
//	vmail/<domain>/<user>/  each mailbox's Maildir
//	named/<domain>.db     DNS zones
//	ssl/<kind>/{cert,bundle,key}/<name>.*  certificates
//
// The backup does not hold the CWP user's name: it is the file's name.

var cwpMeta = map[string]bool{
	"conf.json": true, "domains.json": true, "subdomains.json": true, "contentBackup.json": true,
	"passwd": true, "mysql/user_grants.sql": true,
}

// cwpQuiet are files with nothing to carry over: plan limits, a log and the
// list of automatic certificates.
var cwpQuiet = map[string]bool{"package.json": true, "mysql/dump.log": true, "ssl/autossl/ssl.json": true}

// cwpSiteConf reports a site's settings in a CWP home,
// .conf/webservers/<domain>.conf.
func cwpSiteConf(rel string) bool {
	name, ok := strings.CutPrefix(rel, ".conf/webservers/")
	return ok && len(name) > len(".conf") && strings.HasSuffix(name, ".conf") && !strings.Contains(name, "/")
}

func cwpPEM(p string) bool {
	_, ok := hasSuffixAny(p, ".cert", ".crt", ".key", ".bundle", ".pem", ".ca")
	return ok
}

func (rd *reader) cwpRoute(parts []string, hdr *tar.Header) route {
	if rt, ok := sharedMember(parts, hdr); ok {
		return rt
	}
	p := strings.Join(parts, "/")
	isFile := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
	switch {
	case hdr.Typeflag == tar.TypeDir || cwpQuiet[p]:
		return route{}
	case !isFile:
	case cwpMeta[p],
		len(parts) == 2 && parts[0] == "postfix" && strings.HasSuffix(p, ".sql"),
		len(parts) == 2 && parts[0] == "named" && strings.HasSuffix(p, ".db") && hdr.Size <= 1<<20,
		parts[0] == "ssl" && cwpPEM(p) && hdr.Size <= 64<<10:
		return route{kind: rMeta, rel: p}
	}
	if len(parts) > 2 {
		p = parts[0] + "/" + parts[1] + "/"
	}
	rd.leftOut(fmt.Sprintf("%q in the CWP backup was not read", clip(p)))
	return route{}
}

var planRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func (rd *reader) buildCWP() (*Bundle, error) {
	raw, ok := rd.meta["conf.json"]
	if !ok {
		return nil, errInvalid("the CWP backup has no conf.json")
	}
	conf, err := jsonObject(raw)
	if err != nil {
		return nil, errInvalid("conf.json in the CWP backup is not a JSON object")
	}
	primary, ok := normDomain(conf["domain"])
	if !ok {
		return nil, fmt.Errorf("conf.json in the CWP backup names %q as the main domain, which is not a valid domain name", clip(conf["domain"]))
	}
	b := &Bundle{SourceProduct: string(ProductCWP), PrimaryDomain: primary, Shell: "none"}
	if e, ok := normAddress(conf["email"]); ok {
		b.ContactEmail = e
	}
	if plan := strings.TrimSpace(conf["package_name"]); planRe.MatchString(plan) {
		b.Plan = plan
	}
	addons := cwpList(b, rd.meta, "domains.json", "domain")
	subs := cwpList(b, rd.meta, "subdomains.json", "subdomain")
	listed, err := cwpDatabases(rd.meta["contentBackup.json"])
	if err != nil {
		b.hold("contentBackup.json in the CWP backup could not be read, so the dumps were not checked against the databases it lists")
	}
	var dbNames []string
	seenDB := map[string]bool{}
	for _, n := range listed {
		if !seenDB[n] && !strings.Contains(n, "%") {
			seenDB[n] = true
			dbNames = append(dbNames, n)
		}
	}
	for _, d := range rd.res.Dumps {
		if d.Engine == "mysql" && !seenDB[d.Name] {
			seenDB[d.Name] = true
			dbNames = append(dbNames, d.Name)
		}
	}
	sort.Strings(dbNames)

	user := cwpUser(rd.wrapper, addons, subs)
	switch prefix := cwpPrefix(dbNames); {
	case user != "" && agentAccount(user):
		b.Account = user
	case user != "":
		b.Account = deriveAccount(user)
		rd.acctNote = fmt.Sprintf("the CWP user %q cannot be an AdiosPanel account name; the account is called %s", clip(user), b.Account)
	case prefix != "":
		b.Account = deriveAccount(prefix)
		rd.acctNote = fmt.Sprintf("CWP backups do not hold the user's name (the file is named after it); the account is called %s after the prefix of the database names", b.Account)
	default:
		b.Account = accountFromDomain(primary)
		rd.acctNote = fmt.Sprintf("CWP backups do not hold the user's name (the file is named after it); the account is called %s after %s", b.Account, primary)
	}
	if h := firstCryptField(rd.meta["passwd"], user); strings.TrimSpace(h) != "" {
		if c := cleanCrypt(h); cryptHashLike(c) {
			b.PasswordHash = c
		} else {
			b.warn("the account's password in the backup is not a hash AdiosPanel can use (the account may be locked); it needs a new password after the move")
		}
	}

	// Domains, with the PHP version each site's settings name.
	php := map[string]string{}
	for k, v := range rd.meta {
		name, ok := strings.CutPrefix(k, "home/.conf/webservers/")
		if !ok {
			continue
		}
		if dom, ok := normDomain(strings.TrimSuffix(name, ".conf")); ok {
			if c, err := jsonObject(v); err == nil && cpanelPHP(c["php-fpm_ver"]) != "" {
				php[dom] = cpanelPHP(c["php-fpm_ver"])
			}
		}
	}
	b.PHPVersion = php[primary]
	b.addDomain(Domain{Name: primary, Kind: KindMain, DocrootRel: "public_html", PHPVersion: php[primary]})
	for _, r := range addons {
		cwpDomain(b, r["domain"], r["domain_path"], user, KindAddon, php)
	}
	for _, r := range subs {
		cwpDomain(b, strings.TrimSpace(r["subdomain"])+"."+strings.TrimSpace(r["domain"]), r["path"], user, KindSubdomain, php)
	}
	owned := map[string]bool{}
	for _, d := range b.Domains {
		owned[d.Name] = true
	}

	// Databases, with the users SHOW GRANTS gave them.
	users, grants := parseMySQLGrants(cwpGrants(rd.meta["mysql/user_grants.sql"]))
	var patterns, noHash []string
	for db := range grants {
		if strings.Contains(db, "%") {
			patterns = append(patterns, db)
		}
	}
	for _, name := range dbNames {
		if !dbNameRe.MatchString(name) {
			b.hold("contentBackup.json lists the database %q, which AdiosPanel cannot name (letters, digits and underscores only); it was not carried over", clip(name))
			continue
		}
		db := Database{Engine: "mysql", Name: name}
		seen := map[string]bool{}
		for _, key := range grants[name] {
			if seen[key] {
				continue
			}
			seen[key] = true
			u, ok := users[key]
			if !ok {
				n, h, _ := strings.Cut(key, "@")
				u = DBUser{Name: n, Host: h}
				noHash = append(noHash, n)
			}
			db.Users = append(db.Users, u)
		}
		b.Databases = append(b.Databases, db)
	}
	if len(patterns) > 0 {
		sort.Strings(patterns)
		b.warn("grants on database name patterns (%s) were not carried over; grant them again after the move", listSome(patterns))
	}
	if len(noHash) > 0 {
		b.warn("database users %s have no password hash in the backup", listSome(noHash))
	}

	// Mail accounts and forwarders.
	mail := &cwpMail{owned: owned, seen: map[string]bool{}, fwd: map[string]bool{}, held: map[string]bool{}, positional: map[string]bool{}}
	for _, k := range sortedKeys(rd.meta) {
		if !strings.HasPrefix(k, "postfix/") {
			continue
		}
		tables, err := sqlInserts(rd.meta[k])
		if err != nil {
			b.hold("%s in the CWP backup could not be read (%v); the mail accounts in it were not carried over", k, err)
			continue
		}
		for _, t := range tables {
			switch t.name {
			case "mailbox":
				mail.mailboxes(b, k, t)
			case "alias":
				mail.aliases(b, k, t)
			case "vacation":
				mail.vacation = true
			case "domain", "quota2":
				// mail domains and quota use, which follow from the rest
			default:
				rd.leftOut(fmt.Sprintf("the %q table in %s was not read", clip(t.name), k))
			}
		}
	}
	mail.report(b)
	if boxes := slices.DeleteFunc(rd.unclaimedMail(b), func(a string) bool { return mail.held[a] }); len(boxes) > 0 {
		b.warn("the mail of %s has no mail account in the backup; it is in the home folder, but no mailbox is created", listSome(boxes))
	}

	// DNS zones and certificates, which a move archive holds.
	for _, k := range sortedKeys(rd.meta) {
		name, ok := strings.CutPrefix(k, "named/")
		if !ok {
			continue
		}
		if dom, ok := normDomain(strings.TrimSuffix(name, ".db")); ok && owned[dom] {
			b.DNSZones = append(b.DNSZones, DNSZone{Domain: dom, Zone: rd.meta[k]})
		} else {
			b.warn("the DNS zone %s is for none of the account's domains; it was not carried over", k)
		}
	}
	if len(b.DNSZones) == 0 {
		b.warn("the backup holds no DNS zones, so none were carried over")
	}
	pems, certs := cwpCerts(rd.meta)
	collectTLS(b, pems)
	if n := certs - len(b.TLS); n > 0 {
		b.warn("%d certificate(s) were not carried over: their key is not in the backup, or they cover none of the account's domains", n)
	}

	b.warn("cron jobs and FTP accounts are not read from CWP backups; set them up again after the move")
	if rd.siteFiles == 0 {
		b.hold("the backup holds no website files (home/); a CWP-to-CWP move archive keeps them apart, so use a backup from CWP's Backup Manager")
	}
	return b, nil
}

// cwpList reads a CWP list of records, holding the account if it cannot.
func cwpList(b *Bundle, meta map[string]string, file, key string) []map[string]string {
	recs, err := cwpRecords(meta[file], key)
	if err != nil {
		b.hold("%s in the CWP backup could not be read; the domains it lists were not carried over", file)
	}
	return recs
}

// cwpDomain adds an addon domain or subdomain.
func cwpDomain(b *Bundle, raw, docroot, user, kind string, php map[string]string) {
	name, ok := normDomain(raw)
	if !ok {
		b.warn("skipped the domain %q: not a valid domain name", clip(raw))
		return
	}
	if b.hasDomain(name) {
		return
	}
	rel, ok := cwpDocroot(docroot, user)
	if !ok {
		rel = "public_html/" + name
		b.warn("the backup names no usable document root for %s; %s is used", name, rel)
	}
	b.addDomain(Domain{Name: name, Kind: kind, DocrootRel: rel, PHPVersion: php[name]})
}

// cwpDocroot turns a document root CWP records, /home/<user>/<path>, into a
// home path.
func cwpDocroot(p, user string) (string, bool) {
	if user == "" {
		return "", false
	}
	rel, ok := strings.CutPrefix(strings.TrimRight(strings.TrimSpace(p), "/"), "/home/"+user+"/")
	return rel, ok && safeRel(rel)
}

// cwpUser returns the CWP user a backup names: in the cwpmove-<user> folder
// of a move archive, or in the /home/<user>/ of the document roots.
func cwpUser(wrapper string, lists ...[]map[string]string) string {
	if u, ok := strings.CutPrefix(wrapper, "cwpmove-"); ok && u != "" {
		return u
	}
	for _, list := range lists {
		for _, r := range list {
			for _, k := range []string{"domain_path", "path"} {
				if rest, ok := strings.CutPrefix(strings.TrimSpace(r[k]), "/home/"); ok {
					if u, _, _ := strings.Cut(rest, "/"); u != "" && u != "." && u != ".." {
						return u
					}
				}
			}
		}
	}
	return ""
}

// cwpPrefix returns the prefix all database names share: CWP names them
// <user>_<name>, the user cut short when it is long.
func cwpPrefix(names []string) string {
	prefix := ""
	for _, n := range names {
		p, _, ok := strings.Cut(n, "_")
		if !ok || p == "" || prefix != "" && p != prefix {
			return ""
		}
		prefix = p
	}
	return prefix
}

var grantNameRe = regexp.MustCompile("`([^`']*)`@`([^`']*)`")

// cwpGrants puts SHOW GRANTS output in the form parseMySQLGrants reads:
// MariaDB quotes the user and host with backticks.
func cwpGrants(text string) string {
	return grantNameRe.ReplaceAllString(text, "'$1'@'$2'")
}

// cwpCerts gathers the PEM files below ssl/, kept as
// ssl/<kind>/{cert,bundle,key}/<name>.<ext>: for each name its certificate,
// then the chain, then the key, as collectTLS pairs them. It also counts the
// certificate files.
func cwpCerts(meta map[string]string) ([]string, int) {
	type part struct {
		rank int
		key  string
	}
	groups := map[string][]part{}
	certs := 0
	for k := range meta {
		if !strings.HasPrefix(k, "ssl/") || !cwpPEM(k) {
			continue
		}
		base := path.Base(k)
		group := path.Dir(path.Dir(k)) + "/" + strings.TrimSuffix(base, path.Ext(base))
		rank := 3
		switch path.Ext(k) {
		case ".cert", ".crt":
			rank = 0
			certs++
		case ".bundle", ".ca":
			rank = 1
		case ".key":
			rank = 2
		}
		groups[group] = append(groups[group], part{rank, k})
	}
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Strings(names)
	var out []string
	for _, g := range names {
		parts := groups[g]
		sort.Slice(parts, func(i, j int) bool {
			if parts[i].rank != parts[j].rank {
				return parts[i].rank < parts[j].rank
			}
			return parts[i].key < parts[j].key
		})
		var sb strings.Builder
		for _, p := range parts {
			sb.WriteString(meta[p.key])
			sb.WriteString("\n")
		}
		out = append(out, sb.String())
	}
	return out, certs
}

// jsonObject reads a JSON object of plain values.
func jsonObject(raw string) (map[string]string, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = jsonText(v)
	}
	return out, nil
}

func jsonText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

// jsonKeys returns an object's keys, numbers first in their order.
func jsonKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, errA := strconv.Atoi(keys[i])
		b, errB := strconv.Atoi(keys[j])
		switch {
		case errA == nil && errB == nil:
			return a < b
		case (errA == nil) != (errB == nil):
			return errA == nil
		}
		return keys[i] < keys[j]
	})
	return keys
}

// cwpRecords reads a CWP list of records: a JSON array of objects, an object
// of objects, or one object (one that has key). Empty text holds none.
func cwpRecords(raw, key string) ([]map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var items []any
	switch t := v.(type) {
	case nil:
	case []any:
		items = t
	case map[string]any:
		if _, one := t[key]; one {
			items = []any{t}
			break
		}
		for _, k := range jsonKeys(t) {
			items = append(items, t[k])
		}
	default:
		return nil, errors.New("not a list of records")
	}
	out := make([]map[string]string, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, errors.New("not a list of records")
		}
		rec := make(map[string]string, len(m))
		for k, v := range m {
			rec[k] = jsonText(v)
		}
		out = append(out, rec)
	}
	return out, nil
}

// cwpDatabases reads the database names contentBackup.json lists. CWP may
// write them as SHOW GRANTS does, with \_ for _.
func cwpDatabases(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil, err
	}
	var items []any
	switch t := v["mysql"].(type) {
	case nil, bool:
	case string:
		items = []any{t}
	case []any:
		items = t
	case map[string]any:
		for _, k := range jsonKeys(t) {
			items = append(items, t[k])
		}
	default:
		return nil, errors.New("not a list of databases")
	}
	var names []string
	for _, it := range items {
		s, ok := it.(string)
		if !ok {
			return nil, errors.New("not a list of databases")
		}
		if s = strings.TrimSpace(strings.ReplaceAll(s, `\_`, "_")); s != "" {
			names = append(names, s)
		}
	}
	return names, nil
}

// ---------- CWP mail ----------

// postfixAdminColumns are the columns of PostfixAdmin's tables in their
// order, which CWP's mail database follows. They are used for INSERTs that
// name no columns, and each record is checked against them.
var postfixAdminColumns = map[string][]string{
	"mailbox": {"username", "password", "name", "maildir", "quota", "local_part", "domain", "created", "modified", "active"},
	"alias":   {"address", "goto", "domain", "created", "modified", "active"},
}

// cwpMail gathers the mail accounts and forwarders of a CWP backup.
type cwpMail struct {
	owned      map[string]bool
	seen, fwd  map[string]bool
	held       map[string]bool // mailboxes left out with a hold
	positional map[string]bool // files read in PostfixAdmin's column order
	unread     int             // records that could not be read
	noHash     []string
	autoreply  []string
	vacation   bool
	hash       hasher
}

// columns maps a table's column names to their place in its rows. The bool
// is false when the names are PostfixAdmin's, not the INSERT's own.
func (m *cwpMail) columns(file string, t sqlTable) (map[string]int, bool) {
	cols, named := t.cols, t.cols != nil
	if !named {
		cols = postfixAdminColumns[t.name]
		m.positional[file] = true
	}
	idx := make(map[string]int, len(cols))
	for i, c := range cols {
		if _, dup := idx[c]; !dup {
			idx[c] = i
		}
	}
	return idx, named
}

func rowGetter(row []sqlValue, idx map[string]int) func(string) string {
	return func(col string) string {
		if i, ok := idx[col]; ok && i < len(row) && !row[i].expr {
			return row[i].text
		}
		return ""
	}
}

// mailboxes adds the mailboxes of one INSERT into the mailbox table. Each
// record must agree with itself: its username is local_part@domain and its
// mail is in <domain>/<local_part>/ below vmail/.
func (m *cwpMail) mailboxes(b *Bundle, file string, t sqlTable) {
	idx, named := m.columns(file, t)
	for _, row := range t.rows {
		if named && len(row) != len(t.cols) || !named && len(row) < 7 {
			m.unread++
			continue
		}
		get := rowGetter(row, idx)
		addr, ok := normAddress(get("local_part") + "@" + get("domain"))
		if !ok || !strings.EqualFold(strings.TrimSpace(get("username")), addr) {
			m.unread++
			continue
		}
		local, dom, _ := strings.Cut(addr, "@")
		if dir := strings.TrimSuffix(strings.TrimSpace(get("maildir")), "/"); dir != dom+"/"+local {
			if !named {
				m.unread++
				continue
			}
			b.hold("the mailbox %s keeps its mail in %q, not in %s/%s/; it was not carried over", addr, clip(get("maildir")), dom, local)
			m.held[addr] = true
			continue
		}
		switch {
		case !m.owned[dom]:
			b.hold("the mailbox %s is for %s, which is not one of the account's domains; it was not carried over", addr, dom)
			m.held[addr] = true
			continue
		case named && strings.TrimSpace(get("active")) == "0":
			b.hold("the mailbox %s is turned off on the old server, so it was not carried over; its mail is in the home folder", addr)
			m.held[addr] = true
			continue
		case m.seen[addr]:
			b.warn("the backup lists the mailbox %s twice; the first record is used", addr)
			continue
		}
		m.seen[addr] = true
		var quota uint32
		if n, err := strconv.ParseInt(strings.TrimSpace(get("quota")), 10, 64); err == nil && n > 0 {
			quota = uint32(min(max(n>>20, 1), 1<<32-1))
		}
		hash := m.hash.mailHash(get("password"))
		if hash == "" {
			m.noHash = append(m.noHash, addr)
		}
		b.Mailboxes = append(b.Mailboxes, Mailbox{Address: addr, PasswordHash: hash, QuotaMiB: quota})
	}
}

// aliases adds the forwarders of one INSERT into the alias table. A
// mailbox's alias to itself is left out; an address that also forwards
// keeps itself among the destinations, as Postfix delivers it.
func (m *cwpMail) aliases(b *Bundle, file string, t sqlTable) {
	idx, named := m.columns(file, t)
	for _, row := range t.rows {
		if named && len(row) != len(t.cols) || !named && len(row) < 3 {
			m.unread++
			continue
		}
		get := rowGetter(row, idx)
		src := strings.ToLower(strings.TrimSpace(get("address")))
		source, dom := "", ""
		if d, ok := strings.CutPrefix(src, "@"); ok {
			if d, ok = normDomain(d); ok {
				source, dom = "@"+d, d
			}
		} else if a, ok := normAddress(src); ok {
			source = a
			_, dom, _ = strings.Cut(a, "@")
		}
		if source == "" || !named && !strings.EqualFold(strings.TrimSpace(get("domain")), dom) {
			m.unread++
			continue
		}
		if !m.owned[dom] {
			b.warn("the forwarder %s is for %s, which is not one of the account's domains; it was not carried over", source, dom)
			continue
		}
		if named && strings.TrimSpace(get("active")) == "0" {
			b.warn("the forwarder %s is turned off on the old server; it was not carried over", source)
			continue
		}
		var dests []string
		for _, d := range strings.Split(get("goto"), ",") {
			if d = strings.TrimSpace(d); d == "" {
				continue
			}
			a, ok := normAddress(d)
			if !ok {
				b.warn("%s: forwarding to %q is not carried over", source, clip(d))
				continue
			}
			if _, to, _ := strings.Cut(a, "@"); strings.HasPrefix(to, "autoreply.") {
				m.autoreply = append(m.autoreply, source)
				continue
			}
			if !slices.Contains(dests, a) {
				dests = append(dests, a)
			}
		}
		switch {
		case len(dests) == 0 || len(dests) == 1 && dests[0] == source:
		case len(dests) > 32:
			b.warn("the forwarder %s has more than 32 destinations, more than AdiosPanel allows; it was not carried over", source)
		case m.fwd[source]:
			b.warn("the backup lists the forwarder %s twice; the first record is used", source)
		default:
			m.fwd[source] = true
			b.Forwarders = append(b.Forwarders, Forwarder{Source: source, Destinations: dests})
		}
	}
}

func (m *cwpMail) report(b *Bundle) {
	if len(m.positional) > 0 {
		files := make([]string, 0, len(m.positional))
		for f := range m.positional {
			files = append(files, f)
		}
		sort.Strings(files)
		b.warn("%s names no table columns: its records were read in PostfixAdmin's column order, each checked against its own address, and whether a mailbox was turned off could not be read", strings.Join(files, ", "))
	}
	if m.unread > 0 {
		b.hold("%d mail account or forwarder record(s) in the backup could not be read; they were not carried over", m.unread)
	}
	if len(m.noHash) > 0 {
		b.warn("mailboxes %s have no password hash AdiosPanel can use; they need new passwords", listSome(m.noHash))
	}
	if len(m.autoreply) > 0 || m.vacation {
		b.warn("autoresponders were not carried over; set them up again after the move")
	}
}

// ---------- SQL INSERT statements ----------

// sqlTable holds the rows one INSERT statement adds to a table.
type sqlTable struct {
	name string   // lower case, without a database name
	cols []string // lower case; nil when neither the INSERT nor a CREATE TABLE names them
	rows [][]sqlValue
}

// sqlValue is one value of a row; NULL reads as "". expr marks a value this
// reader does not work out, such as NOW() or DEFAULT.
type sqlValue struct {
	text string
	expr bool
}

type sqlTok struct {
	kind byte // 0 the end, 'w' word, 's' string, 'i' quoted name, 'n' number, 'p' punctuation
	text string
	at   int
}

// Bounds on what one SQL file may hold: rows, and names plus values.
const (
	maxSQLRows  = 20_000
	maxSQLItems = 400_000
)

// sqlParser reads SQL text a token at a time.
type sqlParser struct {
	s     string
	pos   int
	ahead []sqlTok
	err   error
	rows  int
	items int
}

// sqlInserts reads the INSERT and REPLACE statements of SQL text, with
// MySQL's quoting and comments. A CREATE TABLE gives the column names of
// later INSERTs that have none; other statements are skipped. Errors give a
// byte offset, never the text.
func sqlInserts(text string) ([]sqlTable, error) {
	p := &sqlParser{s: text}
	created := map[string][]string{}
	var out []sqlTable
	for p.peek().kind != 0 {
		switch {
		case p.accept("INSERT"), p.accept("REPLACE"):
			t, err := p.insert()
			if err != nil {
				return nil, err
			}
			if t.cols == nil {
				t.cols = created[t.name]
			}
			out = append(out, t)
		case p.accept("CREATE"):
			if name, cols := p.createTable(); name != "" {
				created[name] = cols
			}
		default:
			p.skip()
		}
	}
	if p.err != nil {
		return nil, p.err
	}
	return out, nil
}

func (p *sqlParser) peek() sqlTok {
	if len(p.ahead) == 0 && p.err == nil {
		if t, ok := p.lex(); ok {
			p.ahead = append(p.ahead, t)
		}
	}
	if len(p.ahead) > 0 {
		return p.ahead[0]
	}
	return sqlTok{at: len(p.s)}
}

func (p *sqlParser) next() sqlTok {
	t := p.peek()
	if len(p.ahead) > 0 {
		p.ahead = p.ahead[1:]
	}
	return t
}

// accept reads the next token if it is the word w.
func (p *sqlParser) accept(w string) bool {
	if t := p.peek(); t.kind == 'w' && strings.EqualFold(t.text, w) {
		p.next()
		return true
	}
	return false
}

func (p *sqlParser) punct(c string) bool {
	t := p.peek()
	return t.kind == 'p' && t.text == c
}

func (p *sqlParser) fail() error {
	if p.err != nil {
		return p.err
	}
	return fmt.Errorf("unexpected text at byte %d", p.peek().at)
}

// skip reads to the end of the statement.
func (p *sqlParser) skip() {
	for {
		t := p.next()
		if t.kind == 0 || t.kind == 'p' && t.text == ";" {
			return
		}
	}
}

func (p *sqlParser) item() error {
	if p.items++; p.items > maxSQLItems {
		return errors.New("it holds more values than this reader reads")
	}
	return nil
}

// name reads a table or column name; a table may be given as db.table.
func (p *sqlParser) name() (string, bool) {
	t := p.next()
	if t.kind != 'w' && t.kind != 'i' {
		return "", false
	}
	name := t.text
	if p.punct(".") {
		p.next()
		if t = p.next(); t.kind != 'w' && t.kind != 'i' {
			return "", false
		}
		name = t.text
	}
	return strings.ToLower(name), true
}

// insert reads an INSERT statement after its first word.
func (p *sqlParser) insert() (sqlTable, error) {
	for p.accept("LOW_PRIORITY") || p.accept("DELAYED") || p.accept("HIGH_PRIORITY") || p.accept("IGNORE") || p.accept("INTO") {
	}
	var t sqlTable
	name, ok := p.name()
	if !ok {
		return t, p.fail()
	}
	t.name = name
	if p.punct("(") {
		p.next()
		for {
			col := p.next()
			if col.kind != 'w' && col.kind != 'i' {
				return t, p.fail()
			}
			if err := p.item(); err != nil {
				return t, err
			}
			t.cols = append(t.cols, strings.ToLower(col.text))
			if p.punct(")") {
				p.next()
				break
			}
			if !p.punct(",") {
				return t, p.fail()
			}
			p.next()
		}
	}
	if !p.accept("VALUES") && !p.accept("VALUE") {
		return t, p.fail()
	}
	for {
		row, err := p.row()
		if err != nil {
			return t, err
		}
		t.rows = append(t.rows, row)
		if !p.punct(",") {
			break
		}
		p.next()
	}
	// Only ON DUPLICATE KEY UPDATE or a row alias may follow.
	if end := p.peek(); end.kind != 0 && !(end.kind == 'p' && end.text == ";") && !p.accept("ON") && !p.accept("AS") {
		return sqlTable{}, p.fail()
	}
	p.skip()
	return t, nil
}

func (p *sqlParser) row() ([]sqlValue, error) {
	if !p.punct("(") {
		return nil, p.fail()
	}
	p.next()
	if p.rows++; p.rows > maxSQLRows {
		return nil, errors.New("it holds more rows than this reader reads")
	}
	var row []sqlValue
	for {
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		if err := p.item(); err != nil {
			return nil, err
		}
		row = append(row, v)
		if p.punct(")") {
			p.next()
			return row, nil
		}
		if !p.punct(",") {
			return nil, p.fail()
		}
		p.next()
	}
}

func (p *sqlParser) value() (sqlValue, error) {
	t := p.peek()
	switch t.kind {
	case 's':
		p.next()
		text := t.text
		for p.peek().kind == 's' { // 'a' 'b' is 'ab'
			text += p.next().text
		}
		return sqlValue{text: text}, nil
	case 'n':
		p.next()
		return sqlValue{text: t.text}, nil
	case 'p':
		switch t.text {
		case "-", "+":
			p.next()
			n := p.peek()
			if n.kind != 'n' {
				return sqlValue{}, p.fail()
			}
			p.next()
			if t.text == "-" {
				return sqlValue{text: "-" + n.text}, nil
			}
			return sqlValue{text: n.text}, nil
		case "(":
			p.next()
			return sqlValue{expr: true}, p.close()
		}
	case 'w':
		p.next()
		up := strings.ToUpper(t.text)
		switch up {
		case "NULL":
			return sqlValue{}, nil
		case "TRUE":
			return sqlValue{text: "1"}, nil
		case "FALSE":
			return sqlValue{text: "0"}, nil
		}
		// _utf8mb4'text' and N'text' carry a character set; X'hex' and
		// B'bits' are binary.
		if n := p.peek(); n.kind == 's' && (strings.HasPrefix(t.text, "_") || n.at == t.at+len(t.text) && (up == "N" || up == "X" || up == "B")) {
			p.next()
			switch up {
			case "X":
				raw, err := hex.DecodeString(n.text)
				if err != nil {
					return sqlValue{expr: true}, nil
				}
				return sqlValue{text: string(raw)}, nil
			case "B":
				return sqlValue{expr: true}, nil
			}
			return sqlValue{text: n.text}, nil
		}
		if p.punct("(") {
			p.next()
			return sqlValue{expr: true}, p.close()
		}
		return sqlValue{expr: true}, nil // DEFAULT, CURRENT_TIMESTAMP and the like
	}
	return sqlValue{}, p.fail()
}

// close reads to the parenthesis that closes one just read.
func (p *sqlParser) close() error {
	for depth := 1; depth > 0; {
		t := p.next()
		switch {
		case t.kind == 0, t.kind == 'p' && t.text == ";":
			return p.fail()
		case t.kind == 'p' && t.text == "(":
			depth++
		case t.kind == 'p' && t.text == ")":
			depth--
		}
	}
	return nil
}

// sqlTableKeys start the parts of a CREATE TABLE that are not columns.
var sqlTableKeys = map[string]bool{
	"PRIMARY": true, "KEY": true, "INDEX": true, "UNIQUE": true, "CONSTRAINT": true,
	"FOREIGN": true, "FULLTEXT": true, "SPATIAL": true, "CHECK": true, "PERIOD": true,
}

// createTable reads the column names of a CREATE TABLE statement after its
// first word; it returns "" for other CREATE statements.
func (p *sqlParser) createTable() (string, []string) {
	defer p.skip()
	if p.accept("OR") {
		p.accept("REPLACE")
	}
	p.accept("TEMPORARY")
	if !p.accept("TABLE") {
		return "", nil
	}
	if p.accept("IF") {
		p.accept("NOT")
		p.accept("EXISTS")
	}
	name, ok := p.name()
	if !ok || !p.punct("(") {
		return "", nil
	}
	p.next()
	var cols []string
	start := true
	for depth := 1; depth > 0; {
		t := p.peek()
		if t.kind == 0 || t.kind == 'p' && t.text == ";" {
			return "", nil
		}
		p.next()
		if start && depth == 1 {
			start = false
			if t.kind == 'i' || t.kind == 'w' && !sqlTableKeys[strings.ToUpper(t.text)] {
				if p.item() != nil {
					return "", nil
				}
				cols = append(cols, strings.ToLower(t.text))
			}
		}
		if t.kind == 'p' {
			switch t.text {
			case "(":
				depth++
			case ")":
				depth--
			case ",":
				start = depth == 1
			}
		}
	}
	return name, cols
}

func sqlWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
}

// lex reads the next token, past white space and comments.
func (p *sqlParser) lex() (sqlTok, bool) {
	s := p.s
	for p.pos < len(s) {
		i, c := p.pos, s[p.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			p.pos++
		case c == '#' || c == '-' && strings.HasPrefix(s[i:], "--") && (i+2 == len(s) || s[i+2] <= ' '):
			if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
				p.pos = i + j + 1
			} else {
				p.pos = len(s)
			}
		case c == '/' && strings.HasPrefix(s[i:], "/*"):
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				p.err = fmt.Errorf("a comment at byte %d does not end", i)
				return sqlTok{}, false
			}
			p.pos = i + 2 + j + 2
		case c == '\'' || c == '"' || c == '`':
			text, n, ok := sqlQuoted(s[i:])
			if !ok {
				p.err = fmt.Errorf("quoted text at byte %d does not end", i)
				return sqlTok{}, false
			}
			p.pos = i + n
			if c == '`' {
				return sqlTok{kind: 'i', text: text, at: i}, true
			}
			return sqlTok{kind: 's', text: text, at: i}, true
		case c >= '0' && c <= '9' || c == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			j := i + 1
			for j < len(s) && (sqlWordByte(s[j]) || s[j] == '.' || (s[j] == '+' || s[j] == '-') && (s[j-1] == 'e' || s[j-1] == 'E')) {
				j++
			}
			p.pos = j
			return sqlTok{kind: 'n', text: s[i:j], at: i}, true
		case sqlWordByte(c):
			j := i + 1
			for j < len(s) && sqlWordByte(s[j]) {
				j++
			}
			p.pos = j
			return sqlTok{kind: 'w', text: s[i:j], at: i}, true
		default:
			p.pos++
			return sqlTok{kind: 'p', text: s[i : i+1], at: i}, true
		}
	}
	return sqlTok{}, false
}

// sqlQuoted reads text quoted with s[0] (', " or `). A doubled quote stands
// for itself; in strings a backslash escapes the next byte, as in MySQL.
func sqlQuoted(s string) (string, int, bool) {
	q := s[0]
	var sb strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == q && i+1 < len(s) && s[i+1] == q:
			sb.WriteByte(q)
			i++
		case c == q:
			return sb.String(), i + 1, true
		case c == '\\' && q != '`' && i+1 < len(s):
			i++
			switch e := s[i]; e {
			case '0':
				sb.WriteByte(0)
			case 'b':
				sb.WriteByte('\b')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'Z':
				sb.WriteByte(0x1a)
			case '%', '_':
				sb.WriteByte('\\')
				sb.WriteByte(e)
			default:
				sb.WriteByte(e)
			}
		default:
			sb.WriteByte(c)
		}
	}
	return "", 0, false
}
