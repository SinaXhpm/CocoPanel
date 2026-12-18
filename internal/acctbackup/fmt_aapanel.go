package acctbackup

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// ---------- aaPanel ----------
//
// aaPanel has no whole-account backup: a site backup holds the site folder
// and a database backup one gzipped mysqldump. AdiosPanel reads a tar packed
// from them: one site backup and the backups of that site's databases,
// anywhere in the tar. Names, from aaPanel's documentation and forum
// (https://www.aapanel.com/forum/d/6641, d/21933, d/1985, d/25019 and
// https://www.aapanel.com/docs/openapi/databases-mysql.json):
//
//	site:     web_<site>_<YYYYMMDD>_<HHMMSS>[_<6 letters or digits>].tar.gz,
//	          a tar of /www/wwwroot/<site> with that folder on top
//	database: db_<db>_<YYYYMMDD>_<HHMMSS>[_mysql_data].sql.gz or
//	          <db>_<YYYY-MM-DD>_<HH-MM-SS>_mysql_data.sql.gz
//
// A site is named after its main domain. Backups hold no site settings, no
// database users and no mail.

type aaKind int

const (
	aaNone aaKind = iota
	aaSite
	aaDB
)

var (
	aaSiteRe = regexp.MustCompile(`^web_(.+)_(\d{8})_(\d{6})(?:_[A-Za-z0-9]{6})?\.tar\.gz$`)
	aaDBRes  = []*regexp.Regexp{
		regexp.MustCompile(`^db_(.+)_(\d{8})_(\d{6})(?:_mysql_data)?\.sql\.gz$`),
		regexp.MustCompile(`^(.+)_(\d{4}-\d{2}-\d{2})_(\d{2}-\d{2}-\d{2})_mysql_data\.sql\.gz$`),
	}
)

// aaPanelMember tells an aaPanel site or database backup by its file name,
// and returns the site or database it holds.
func aaPanelMember(name string) (aaKind, string) {
	if m := aaSiteRe.FindStringSubmatch(name); m != nil {
		return aaSite, m[1]
	}
	for _, re := range aaDBRes {
		if m := re.FindStringSubmatch(name); m != nil {
			return aaDB, m[1]
		}
	}
	return aaNone, ""
}

func aaUserIni(p string, size int64) bool { return p == ".user.ini" && size <= 64<<10 }

func (rd *reader) aaPanelRoute(parts []string, isFile bool) route {
	if !isFile {
		return route{}
	}
	name := parts[len(parts)-1]
	switch kind, what := aaPanelMember(name); kind {
	case aaSite:
		return route{kind: rNested, base: "public_html", stripTop: true, metaP: "site/", metaF: aaUserIni, unit: name}
	case aaDB:
		return route{kind: rDumpCompressed, rel: "mysql/" + what + ".sql", eng: "mysql", db: what}
	}
	switch {
	case strings.HasPrefix(name, "."):
		// .DS_Store, ._* and other hidden files a packing tool adds
	case strings.HasSuffix(name, ".zip"):
		rd.holdf("%q is a ZIP backup, which this reader does not read: back the site or database up again as tar.gz or sql.gz, or take the file out of the tar", path.Join(parts...))
	default:
		rd.holdf("%q is neither an aaPanel site backup (web_<site>_<date>_<time>.tar.gz) nor a MySQL database backup (db_<name>_<date>_<time>.sql.gz); take it out of the tar", path.Join(parts...))
	}
	return route{}
}

func (rd *reader) buildAAPanel() (*Bundle, error) {
	kind, site := aaPanelMember(rd.unit)
	if kind != aaSite {
		return nil, errInvalid("the aaPanel backup has no site backup (web_<site>_<date>_<time>.tar.gz)")
	}
	dom, ok := normDomain(site)
	if !ok {
		return nil, fmt.Errorf("the aaPanel site %q is not named after a domain; rename its backup to web_<domain>_<date>_<time>.tar.gz", site)
	}
	b := &Bundle{SourceProduct: string(ProductAAPanel), PrimaryDomain: dom, Shell: "none"}
	b.Account = accountFromDomain(dom)
	rd.acctNote = fmt.Sprintf("aaPanel backups name no account; the account is called %s after the site %s", b.Account, dom)
	b.addDomain(Domain{Name: dom, Kind: KindMain, DocrootRel: "public_html"})
	b.warn("aaPanel backups do not hold a site's settings: its other domains, PHP version, running directory, rewrite rules, SSL certificate, cron jobs, FTP accounts and database users are not carried over")
	b.warn("aaPanel backups do not hold mail; mailboxes are not carried over")
	if ini, ok := rd.meta["site/.user.ini"]; ok && aaOpenBasedir(ini) {
		b.warn("public_html/.user.ini limits PHP to aaPanel's /www/wwwroot folder (open_basedir); the site cannot run until you remove that line or change it to /home/%s/public_html/:/tmp/", b.Account)
	}
	return b, nil
}

// aaOpenBasedir reports an open_basedir setting that names aaPanel's web
// root, as aaPanel writes into each site's .user.ini.
func aaOpenBasedir(ini string) bool {
	for _, line := range strings.Split(ini, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == "open_basedir" && strings.Contains(v, "/www/wwwroot") {
			return true
		}
	}
	return false
}
