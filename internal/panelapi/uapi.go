package panelapi

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The UAPI calls account owners' scripts use on cPanel, with the same names,
// parameters and answers: https://server:2083/execute/Module/function with
// "Authorization: cpanel <account>:<API token>", and "uapi --user=<account>"
// for root on the server. Each one is a few calls of the panel's own API, so
// the account's limits, features and audit log are the same either way.

const uapiPrefix = "/execute/"

// uapiCall is one call by or for an account.
type uapiCall struct {
	innerCaller
	acct     panelauth.ManagedAccount
	args     url.Values
	messages []string // shown to the caller with the result
}

type uapiFunction func(c *uapiCall) (any, error)

var uapiFunctions = map[string]uapiFunction{
	"DomainInfo::domains_data":            uapiDomainsData,
	"DomainInfo::list_domains":            uapiListDomains,
	"DomainInfo::single_domain_data":      uapiSingleDomain,
	"Email::add_forwarder":                uapiAddForwarder,
	"Email::add_pop":                      uapiAddPop,
	"Email::delete_forwarder":             uapiDeleteForwarder,
	"Email::delete_pop":                   uapiDeletePop,
	"Email::get_pop_quota":                uapiPopQuota,
	"Email::list_forwarders":              uapiListForwarders,
	"Email::list_mail_domains":            uapiMailDomains,
	"Email::list_pops":                    uapiListPops,
	"Email::passwd_pop":                   uapiPasswdPop,
	"Ftp::add_ftp":                        uapiAddFTP,
	"Ftp::delete_ftp":                     uapiDeleteFTP,
	"Ftp::list_ftp":                       uapiListFTP,
	"Ftp::passwd_ftp":                     uapiPasswdFTP,
	"LangPHP::php_get_installed_versions": uapiPHPInstalled,
	"LangPHP::php_get_vhost_versions":     uapiPHPVersions,
	"LangPHP::php_set_vhost_versions":     uapiSetPHPVersion,
	"Mysql::create_database":              uapiCreateDatabase,
	"Mysql::create_user":                  uapiDatabasePassword("name"),
	"Mysql::delete_database":              uapiDeleteDatabase,
	"Mysql::delete_user":                  uapiDeleteDatabaseUser,
	"Mysql::get_restrictions":             uapiDatabaseRules,
	"Mysql::list_databases":               uapiListDatabases,
	"Mysql::list_users":                   uapiListDatabaseUsers,
	"Mysql::set_password":                 uapiDatabasePassword("user"),
	"Mysql::set_privileges_on_database":   uapiDatabasePrivileges,
	"Quota::get_quota_info":               uapiQuota,
	"SSL::install_ssl":                    uapiInstallSSL,
	"SSL::installed_hosts":                uapiSSLHosts,
	"SSL::start_autossl_check":            uapiAutoSSL,
	"SubDomain::addsubdomain":             uapiAddSubdomain,
	"Variables::get_user_information":     uapiUserInformation,
}

// UAPIFunctions lists the supported calls, as Module::function.
func UAPIFunctions() []string { return slices.Sorted(maps.Keys(uapiFunctions)) }

// uapiResult is UAPI's answer. Empty lists are null, as on cPanel.
type uapiResult struct {
	Data     any            `json:"data"`
	Errors   []string       `json:"errors"`
	Messages []string       `json:"messages"`
	Metadata map[string]any `json:"metadata"`
	Status   int            `json:"status"`
	Warnings []string       `json:"warnings"`
}

// runUAPI runs one call for an account the caller may manage.
func (s *Server) runUAPI(c innerCaller, acct panelauth.ManagedAccount, module, function string, args url.Values) uapiResult {
	call := &uapiCall{innerCaller: c, acct: acct, args: args}
	out := uapiResult{Metadata: map[string]any{}}
	run, ok := uapiFunctions[module+"::"+function]
	err := fmt.Errorf("%s::%s does not exist here; the panel's own API at /api/v1 covers everything the panel can do", module, function)
	if ok {
		out.Data, err = run(call)
	}
	out.Messages = call.messages
	if err != nil {
		out.Data, out.Errors = nil, []string{err.Error()}
		return out
	}
	out.Status = 1
	return out
}

// uapiEnvelope is how the command line and the WHM API show a result.
func uapiEnvelope(module, function string, res uapiResult) map[string]any {
	return map[string]any{"apiversion": 3, "module": module, "func": function, "result": res}
}

// tokenPair splits "Authorization: <scheme> <login>:<API token>".
func tokenPair(r *http.Request, scheme string) (login, token string, ok bool) {
	got, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	login, token, ok = strings.Cut(strings.TrimSpace(value), ":")
	return login, token, ok && strings.EqualFold(got, scheme) && login != "" && token != ""
}

// tokenSession checks such a pair and writes a failure down for the guard.
func (s *Server) tokenSession(r *http.Request, scheme string) (panelauth.Session, string, error) {
	ip := peerIP(r)
	login, token, ok := tokenPair(r, scheme)
	if !ok {
		return panelauth.Session{}, "", errCode(http.StatusUnauthorized, "send the header: Authorization: "+scheme+" <login>:<API token>")
	}
	sess, err := s.cfg.Auth.ValidateAPIToken(r.Context(), token, ip, time.Now())
	if err != nil || sess.Username != login {
		s.logAuthEvent(false, ip, "api-token")
		if errors.Is(err, panelauth.ErrAccountSuspended) {
			return panelauth.Session{}, "", errCode(http.StatusForbidden, err.Error())
		}
		return panelauth.Session{}, "", errCode(http.StatusUnauthorized, "invalid or expired API token")
	}
	return sess, token, nil
}

// parseArgs reads a compatible call's parameters; each may come once.
func parseArgs(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil || len(r.Form) > 128 {
		return nil, errors.New("the parameters cannot be read")
	}
	for k, v := range r.Form {
		if len(v) != 1 {
			return nil, errors.New("the parameter " + k + " was given more than once")
		}
	}
	return r.Form, nil
}

// serveUAPI answers /execute/Module/function.
func (s *Server) serveUAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	caller := innerCaller{s: s, r: r}
	var sess panelauth.Session
	var err error
	if isLocalRoot(r.Context()) {
		caller.as = r.Header.Get(ActAsHeader)
		sess, err = s.localSession(r)
	} else {
		sess, caller.token, err = s.tokenSession(r, "cpanel")
	}
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if sess.Role != panelauth.RoleUser {
		writeErr(w, http.StatusForbidden, "UAPI works for one hosting account: use a token of the account's own login")
		return
	}
	if caller.token != "" && slices.Contains(s.disabledFeatures(r.Context(), sess.Username), "api-tokens") {
		writeErr(w, http.StatusForbidden, "your hosting plan does not include API tokens")
		return
	}
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), sess.Username)
	if err != nil {
		writeErr(w, http.StatusForbidden, "this login has no hosting account")
		return
	}
	module, function, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, uapiPrefix), "/")
	if !ok || module == "" || function == "" || strings.Contains(function, "/") {
		writeErr(w, http.StatusNotFound, "call /execute/Module/function")
		return
	}
	args, err := parseArgs(w, r)
	if err != nil {
		writeJSON(w, http.StatusOK, uapiResult{Errors: []string{err.Error()}, Metadata: map[string]any{}})
		return
	}
	writeJSON(w, http.StatusOK, s.runUAPI(caller, acct, module, function, args))
}

// arg is a parameter without spaces around it.
func (c *uapiCall) arg(name string) string { return strings.TrimSpace(c.args.Get(name)) }

// need is a parameter that must be there.
func (c *uapiCall) need(name string) (string, error) {
	v := c.arg(name)
	if v == "" {
		return "", errors.New("the parameter " + name + " is missing")
	}
	return v, nil
}

// password is a parameter that must be there and stays as it is.
func (c *uapiCall) password(name string) (string, error) {
	v := c.args.Get(name)
	if v == "" {
		return "", errors.New("the parameter " + name + " is missing")
	}
	return v, nil
}

// address reads an email or FTP login: complete, or with its domain in the
// parameter domain, which is the account's main one unless given.
func (c *uapiCall) address(name string) (string, error) {
	v, err := c.need(name)
	if err != nil {
		return "", err
	}
	if !strings.Contains(v, "@") {
		v += "@" + cmp.Or(c.arg("domain"), c.acct.Domain)
	}
	return strings.ToLower(v), nil
}

// megabytes reads a quota; unlimited and 0 are no limit of its own.
func (c *uapiCall) megabytes(name string) (int, error) {
	v := strings.ToLower(c.arg(name))
	if v == "" || v == "unlimited" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 1<<30 {
		return 0, errors.New(name + " is a number of megabytes, or unlimited")
	}
	return n, nil
}

// yes is how UAPI writes true and false.
func yes(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Domains

func (c *uapiCall) details() (accountDetails, error) {
	d, err := c.s.accountDetails(c.r.Context(), c.acct)
	if err != nil {
		return d, errors.New(agentReason(err, "the server does not answer; try again in a moment"))
	}
	return d, nil
}

// site finds one of the account's domains.
func (c *uapiCall) site(d *accountDetails, name string) (*siteDetails, error) {
	for i := range d.Domains {
		if strings.EqualFold(d.Domains[i].Domain, name) {
			return &d.Domains[i], nil
		}
	}
	return nil, errors.New("the domain does not belong to this account")
}

// uapiKinds are cPanel's names for the kinds of domains.
var uapiKinds = map[string]string{"main": "main_domain", "addon": "addon_domain", "subdomain": "sub_domain", "alias": "parked_domain"}

func (c *uapiCall) domainData(d *accountDetails, dom *siteDetails) map[string]any {
	home := d.home(c.acct.Account)
	out := map[string]any{
		"domain": dom.Domain, "servername": dom.Domain, "user": c.acct.Account, "owner": c.acct.Owner,
		"homedir": home, "documentroot": path.Join(home, dom.Docroot), "type": uapiKinds[dom.Kind],
		"ip": c.s.accountIP(c.r.Context(), c.acct.Account), "has_ssl": yes(dom.HasTLS), "ssl_redirect": yes(dom.ForceHTTPS),
	}
	if dom.PHPVersion != nil {
		out["phpversion"] = cpanelPHP(*dom.PHPVersion)
	}
	if dom.Www != nil {
		out["serveralias"] = *dom.Www
	}
	return out
}

func uapiListDomains(c *uapiCall) (any, error) {
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	main, lists := c.acct.Domain, map[string][]string{"addon": {}, "subdomain": {}, "alias": {}}
	for _, dom := range d.Domains {
		if dom.Kind == "main" {
			main = dom.Domain
		} else if _, known := lists[dom.Kind]; known {
			lists[dom.Kind] = append(lists[dom.Kind], dom.Domain)
		}
	}
	return map[string]any{"main_domain": main, "addon_domains": lists["addon"], "sub_domains": lists["subdomain"], "parked_domains": lists["alias"]}, nil
}

func uapiDomainsData(c *uapiCall) (any, error) {
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	main, addon, sub, parked := map[string]any{}, []any{}, []any{}, []string{}
	for i := range d.Domains {
		switch dom := &d.Domains[i]; dom.Kind {
		case "main":
			main = c.domainData(&d, dom)
		case "addon":
			addon = append(addon, c.domainData(&d, dom))
		case "subdomain":
			sub = append(sub, c.domainData(&d, dom))
		case "alias":
			parked = append(parked, dom.Domain)
		}
	}
	return map[string]any{"main_domain": main, "addon_domains": addon, "sub_domains": sub, "parked_domains": parked}, nil
}

func uapiSingleDomain(c *uapiCall) (any, error) {
	name, err := c.need("domain")
	if err != nil {
		return nil, err
	}
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	dom, err := c.site(&d, name)
	if err != nil {
		return nil, err
	}
	return c.domainData(&d, dom), nil
}

func uapiAddSubdomain(c *uapiCall) (any, error) {
	name, err := c.need("domain")
	if err != nil {
		return nil, err
	}
	root := strings.ToLower(cmp.Or(c.arg("rootdomain"), c.acct.Domain))
	name = strings.TrimSuffix(strings.ToLower(name), "."+root) + "." + root
	dir := strings.Trim(strings.TrimPrefix(c.arg("dir"), "/home/"+c.acct.Account+"/"), "/")
	return nil, c.do("POST", "/api/v1/domains", map[string]any{"action": "add", "account": c.acct.Account,
		"domain": name, "kind": "subdomain", "docroot_rel": cmp.Or(dir, name)}, nil)
}

// PHP

// cpanelPHP names a PHP version as cPanel's packages do: 8.4 is ea-php84.
func cpanelPHP(v string) string { return "ea-php" + strings.ReplaceAll(v, ".", "") }

var cpanelPHPRe = regexp.MustCompile(`^(?:ea-php|alt-php|php)?([5-9])\.?([0-9]{1,2})$`)

func uapiPHPInstalled(c *uapiCall) (any, error) {
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, v := range d.PHPVersions {
		out = append(out, cpanelPHP(v))
	}
	return map[string]any{"versions": out}, nil
}

func uapiPHPVersions(c *uapiCall) (any, error) {
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	vhost, out := c.arg("vhost"), []any{}
	for _, dom := range d.Domains {
		if dom.PHPVersion == nil || vhost != "" && !strings.EqualFold(vhost, dom.Domain) {
			continue
		}
		out = append(out, map[string]any{"vhost": dom.Domain, "account": c.acct.Account, "version": cpanelPHP(*dom.PHPVersion),
			"documentroot": path.Join(d.home(c.acct.Account), dom.Docroot), "main_domain": yes(dom.Kind == "main"), "php_fpm": 1})
	}
	return out, nil
}

func uapiSetPHPVersion(c *uapiCall) (any, error) {
	vhost, err := c.need("vhost")
	if err != nil {
		return nil, err
	}
	v := cpanelPHPRe.FindStringSubmatch(c.arg("version"))
	if v == nil {
		return nil, errors.New("version is a PHP version such as ea-php84 or 8.4")
	}
	return nil, c.do("POST", "/api/v1/settings", map[string]any{"account": c.acct.Account, "domain": strings.ToLower(vhost),
		"set": map[string]any{"php_version": v[1] + "." + v[2]}}, nil)
}

// Email

type uapiMail struct {
	Mailboxes  []panelauth.MailboxRecord       `json:"mailboxes"`
	Forwarders []panelauth.MailForwarderRecord `json:"forwarders"`
}

func (c *uapiCall) mail() (uapiMail, error) {
	var m uapiMail
	err := c.do("GET", "/api/v1/email/overview?account="+url.QueryEscape(c.acct.Account), nil, &m)
	return m, err
}

// mailbox finds one of the account's mailboxes.
func (c *uapiCall) mailbox(email string) (*panelauth.MailboxRecord, error) {
	m, err := c.mail()
	if err != nil {
		return nil, err
	}
	for i := range m.Mailboxes {
		if strings.EqualFold(m.Mailboxes[i].Email, email) {
			return &m.Mailboxes[i], nil
		}
	}
	return nil, nil
}

func (c *uapiCall) changeMail(body map[string]any) error {
	body["account"] = c.acct.Account
	return c.do("POST", "/api/v1/email/mailbox", body, nil)
}

func uapiListPops(c *uapiCall) (any, error) {
	m, err := c.mail()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, b := range m.Mailboxes {
		out = append(out, map[string]any{"email": b.Email, "login": b.Email, "suspended_login": yes(b.Status != "active"), "suspended_incoming": 0})
	}
	return out, nil
}

func uapiPopQuota(c *uapiCall) (any, error) {
	email, err := c.address("email")
	if err != nil {
		return nil, err
	}
	box, err := c.mailbox(email)
	switch {
	case err != nil:
		return nil, err
	case box == nil:
		return nil, errors.New("there is no mailbox " + email)
	case box.QuotaMiB == 0:
		return "unlimited", nil
	}
	return box.QuotaMiB, nil
}

func uapiAddPop(c *uapiCall) (any, error) {
	email, err := c.address("email")
	if err != nil {
		return nil, err
	}
	password, err := c.password("password")
	if err != nil {
		return nil, err
	}
	quota, err := c.megabytes("quota")
	if err != nil {
		return nil, err
	}
	box, err := c.mailbox(email)
	if err != nil {
		return nil, err
	}
	if box != nil {
		return nil, errors.New("the mailbox " + email + " already exists")
	}
	if err := c.changeMail(map[string]any{"action": "create", "email": email, "password": password, "quota_mib": quota}); err != nil {
		return nil, err
	}
	return strings.Replace(email, "@", "+", 1), nil
}

func uapiPasswdPop(c *uapiCall) (any, error) {
	email, err := c.address("email")
	if err != nil {
		return nil, err
	}
	password, err := c.password("password")
	if err != nil {
		return nil, err
	}
	box, err := c.mailbox(email)
	if err != nil {
		return nil, err
	}
	if box == nil {
		return nil, errors.New("there is no mailbox " + email)
	}
	// Saving a mailbox sets both, so its quota goes along.
	return nil, c.changeMail(map[string]any{"action": "create", "email": email, "password": password, "quota_mib": box.QuotaMiB})
}

func uapiDeletePop(c *uapiCall) (any, error) {
	email, err := c.address("email")
	if err != nil {
		return nil, err
	}
	return nil, c.changeMail(map[string]any{"action": "delete", "email": email})
}

func uapiMailDomains(c *uapiCall) (any, error) {
	out := []any{}
	for _, d := range accountDomainList(c.acct) {
		out = append(out, map[string]any{"domain": d})
	}
	return out, nil
}

func uapiListForwarders(c *uapiCall) (any, error) {
	m, err := c.mail()
	if err != nil {
		return nil, err
	}
	domain, out := strings.ToLower(c.arg("domain")), []any{}
	for _, f := range m.Forwarders {
		if domain != "" && !strings.HasSuffix(f.Source, "@"+domain) {
			continue
		}
		for _, to := range f.Destinations {
			out = append(out, map[string]any{"dest": f.Source, "forward": to, "uri_dest": url.QueryEscape(f.Source), "uri_forward": url.QueryEscape(to)})
		}
	}
	return out, nil
}

// forwardsOf is where an address' mail goes now.
func (c *uapiCall) forwardsOf(source string) ([]string, error) {
	m, err := c.mail()
	if err != nil {
		return nil, err
	}
	for _, f := range m.Forwarders {
		if strings.EqualFold(f.Source, source) {
			return f.Destinations, nil
		}
	}
	return nil, nil
}

func uapiAddForwarder(c *uapiCall) (any, error) {
	source, err := c.address("email")
	if err != nil {
		return nil, err
	}
	if opt := c.arg("fwdopt"); opt != "fwd" && opt != "" {
		return nil, errors.New("only fwdopt=fwd is supported; mail filters can discard mail")
	}
	to, err := c.need("fwdemail")
	if err != nil {
		return nil, err
	}
	// A forwarder here holds all its destinations, so the new ones join them.
	dest, err := c.forwardsOf(source)
	if err != nil {
		return nil, err
	}
	added := []any{}
	for _, t := range strings.Split(to, ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); t == "" {
			continue
		}
		if !slices.ContainsFunc(dest, func(d string) bool { return strings.EqualFold(d, t) }) {
			dest = append(dest, t)
		}
		added = append(added, map[string]any{"domain": source[strings.LastIndex(source, "@")+1:], "email": source, "forward": t})
	}
	return added, c.changeMail(map[string]any{"action": "forwarder-save", "source": source, "destinations": dest})
}

func uapiDeleteForwarder(c *uapiCall) (any, error) {
	source, err := c.address("address")
	if err != nil {
		return nil, err
	}
	to, err := c.need("forwarder")
	if err != nil {
		return nil, err
	}
	dest, err := c.forwardsOf(source)
	if err != nil {
		return nil, err
	}
	left := slices.DeleteFunc(slices.Clone(dest), func(d string) bool { return strings.EqualFold(d, to) })
	switch {
	case len(left) == len(dest):
		return nil, errors.New(source + " does not forward to " + to)
	case len(left) == 0:
		return nil, c.changeMail(map[string]any{"action": "forwarder-delete", "source": source})
	}
	return nil, c.changeMail(map[string]any{"action": "forwarder-save", "source": source, "destinations": left})
}

// Databases. cPanel makes databases and their users apart. Here a database
// comes with one user of its name, so the usual three calls (create the
// database, create the user, give it privileges) work when both have the
// same name.

type uapiDatabases struct {
	Databases []databaseView `json:"databases"`
	Prefix    string         `json:"prefix"`
}

// databases lists the account's MariaDB databases.
func (c *uapiCall) databases() (uapiDatabases, error) {
	var d uapiDatabases
	err := c.do("GET", "/api/v1/databases?account="+url.QueryEscape(c.acct.Account), nil, &d)
	d.Databases = slices.DeleteFunc(d.Databases, func(v databaseView) bool { return v.Engine != "mariadb" })
	return d, err
}

// find looks a database up, by its name or its user's, with or without the
// account's prefix.
func (d *uapiDatabases) find(name string, byUser bool) *databaseView {
	name = d.Prefix + strings.TrimPrefix(strings.ToLower(name), d.Prefix)
	for i := range d.Databases {
		if v := &d.Databases[i]; byUser && v.User == name || !byUser && v.Name == name {
			return v
		}
	}
	return nil
}

func (c *uapiCall) changeDatabase(op, name, password string) error {
	return c.do("POST", "/api/v1/databases", map[string]any{"account": c.acct.Account, "op": op, "name": name, "engine": "mariadb", "password": password}, nil)
}

func uapiListDatabases(c *uapiCall) (any, error) {
	d, err := c.databases()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, v := range d.Databases {
		out = append(out, map[string]any{"database": v.Name, "users": []string{v.User}})
	}
	return out, nil
}

func uapiListDatabaseUsers(c *uapiCall) (any, error) {
	d, err := c.databases()
	if err != nil {
		return nil, err
	}
	opens := map[string][]string{}
	for _, v := range d.Databases {
		opens[v.User] = append(opens[v.User], v.Name)
	}
	out := []any{}
	for _, u := range slices.Sorted(maps.Keys(opens)) {
		out = append(out, map[string]any{"user": u, "shortuser": strings.TrimPrefix(u, d.Prefix), "databases": opens[u]})
	}
	return out, nil
}

func uapiDatabaseRules(c *uapiCall) (any, error) {
	d, err := c.databases()
	if err != nil {
		return nil, err
	}
	// The part after the prefix has up to 40 letters (databaseNameRe).
	longest := 40 + len(d.Prefix)
	return map[string]any{"prefix": d.Prefix, "max_database_name_length": longest, "max_username_length": longest}, nil
}

func uapiCreateDatabase(c *uapiCall) (any, error) {
	name, err := c.need("name")
	if err != nil {
		return nil, err
	}
	if err := c.changeDatabase("add", name, ""); err != nil {
		return nil, err
	}
	c.messages = append(c.messages, "The database has a user of the same name. Give it a password with Mysql::create_user or Mysql::set_password.")
	return nil, nil
}

func uapiDeleteDatabase(c *uapiCall) (any, error) {
	name, err := c.need("name")
	if err != nil {
		return nil, err
	}
	return nil, c.changeDatabase("delete", name, "")
}

// uapiDatabasePassword sets the password of a database's user, which the
// parameter param names.
func uapiDatabasePassword(param string) uapiFunction {
	return func(c *uapiCall) (any, error) {
		user, err := c.need(param)
		if err != nil {
			return nil, err
		}
		password, err := c.password("password")
		if err != nil {
			return nil, err
		}
		d, err := c.databases()
		if err != nil {
			return nil, err
		}
		db := d.find(user, true)
		if db == nil {
			return nil, errors.New("here a database comes with one user of the same name: create the database first and give the user its name")
		}
		return nil, c.changeDatabase("password", db.Name, password)
	}
}

func uapiDeleteDatabaseUser(c *uapiCall) (any, error) {
	user, err := c.need("name")
	if err != nil {
		return nil, err
	}
	d, err := c.databases()
	if err != nil {
		return nil, err
	}
	if db := d.find(user, true); db != nil {
		return nil, errors.New("the user belongs to the database " + db.Name + " and goes when you delete that")
	}
	// Scripts delete the database and then its user, which is gone by then.
	c.messages = append(c.messages, "There is no such user; a database's user goes with its database.")
	return nil, nil
}

func uapiDatabasePrivileges(c *uapiCall) (any, error) {
	user, err := c.need("user")
	if err != nil {
		return nil, err
	}
	name, err := c.need("database")
	if err != nil {
		return nil, err
	}
	d, err := c.databases()
	if err != nil {
		return nil, err
	}
	db := d.find(name, false)
	if db == nil {
		return nil, errors.New("there is no database " + name)
	}
	if d.Prefix+strings.TrimPrefix(strings.ToLower(user), d.Prefix) != db.User {
		return nil, fmt.Errorf("the database %s has one user, %s, which already has all privileges; use that one", db.Name, db.User)
	}
	if p := strings.ToUpper(c.arg("privileges")); p != "ALL" && p != "ALL PRIVILEGES" && p != "" {
		return nil, errors.New("a database's user always has all privileges on it; use privileges=ALL")
	}
	return nil, nil
}

// FTP

func uapiListFTP(c *uapiCall) (any, error) {
	var l struct {
		Logins []ftpLogin `json:"logins"`
	}
	if err := c.do("GET", "/api/v1/ftp?account="+url.QueryEscape(c.acct.Account), nil, &l); err != nil {
		return nil, err
	}
	out := []any{}
	for _, f := range l.Logins {
		kind := "sub"
		if f.Own {
			kind = "main"
		}
		out = append(out, map[string]any{"user": f.Login, "type": kind, "homedir": path.Join("/home", c.acct.Account, f.Folder)})
	}
	return out, nil
}

func (c *uapiCall) changeFTP(op string, more map[string]any) error {
	login, err := c.address("user")
	if err != nil {
		return err
	}
	body := map[string]any{"account": c.acct.Account, "op": op, "login": login}
	maps.Copy(body, more)
	return c.do("POST", "/api/v1/ftp", body, nil)
}

func uapiAddFTP(c *uapiCall) (any, error) {
	password, err := c.password("pass")
	if err != nil {
		return nil, err
	}
	quota, err := c.megabytes("quota")
	if err != nil {
		return nil, err
	}
	more := map[string]any{"password": password, "quota_mib": quota}
	if dir := c.arg("homedir"); dir != "" {
		more["folder"] = strings.TrimPrefix(dir, "/home/"+c.acct.Account+"/")
	}
	return nil, c.changeFTP("add", more)
}

func uapiDeleteFTP(c *uapiCall) (any, error) {
	if v := c.arg("destroy"); v != "" && v != "0" {
		return nil, errors.New("destroy=1 is not supported: delete the login, then its folder in the file manager")
	}
	return nil, c.changeFTP("delete", nil)
}

func uapiPasswdFTP(c *uapiCall) (any, error) {
	password, err := c.password("pass")
	if err != nil {
		return nil, err
	}
	return nil, c.changeFTP("password", map[string]any{"password": password})
}

// SSL

func uapiSSLHosts(c *uapiCall) (any, error) {
	var l struct {
		Certificates []panelauth.TLSCert `json:"certificates"`
	}
	if err := c.do("GET", "/api/v1/ssl?account="+url.QueryEscape(c.acct.Account), nil, &l); err != nil {
		return nil, err
	}
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, cert := range l.Certificates {
		dom, err := c.site(&d, cert.Domain)
		if err != nil || !dom.HasTLS {
			continue
		}
		out = append(out, map[string]any{"servername": cert.Domain, "docroot": path.Join(d.home(c.acct.Account), dom.Docroot),
			"certificate": map[string]any{"domains": cert.Names, "not_before": cert.NotBefore, "not_after": cert.NotAfter, "is_autossl": yes(cert.Source == "acme")}})
	}
	return out, nil
}

func uapiInstallSSL(c *uapiCall) (any, error) {
	domain, err := c.need("domain")
	if err != nil {
		return nil, err
	}
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	dom, err := c.site(&d, domain)
	if err != nil {
		return nil, err
	}
	chain := c.arg("cert") + "\n"
	if bundle := c.arg("cabundle"); bundle != "" {
		chain += bundle + "\n"
	}
	// Whether visitors are sent to HTTPS stays as it is.
	return nil, c.do("POST", "/api/v1/domains", map[string]any{"action": "tls", "account": c.acct.Account, "domain": dom.Domain,
		"cert_pem": chain, "key_pem": c.arg("key") + "\n", "force_https": dom.ForceHTTPS}, nil)
}

// uapiAutoSSL asks for a certificate for every domain that can have one.
func uapiAutoSSL(c *uapiCall) (any, error) {
	var first error
	started := false
	for _, domain := range accountDomainList(c.acct) {
		err := c.do("POST", "/api/v1/ssl/issue", map[string]any{"account": c.acct.Account, "domain": domain}, nil)
		if err == nil {
			started = true
			continue
		}
		c.messages = append(c.messages, domain+": "+err.Error())
		if first == nil {
			first = err
		}
	}
	if !started {
		return nil, first
	}
	return nil, nil
}

// The account

func uapiQuota(c *uapiCall) (any, error) {
	u, ok := c.s.usageByAccount(c.r.Context())[c.acct.Account]
	if !ok {
		return nil, errors.New("the account's disk use has not been measured yet")
	}
	used, limit := float64(u.DiskUsedBytes)/(1<<20), float64(u.DiskLimitMiB)
	mb := func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }
	under := yes(limit == 0 || used < limit)
	out := map[string]any{"megabytes_used": mb(used), "megabyte_limit": mb(limit), "under_megabyte_limit": under, "under_quota_overall": under}
	if limit > 0 {
		out["megabytes_remain"] = mb(max(limit-used, 0))
	}
	return out, nil
}

func uapiUserInformation(c *uapiCall) (any, error) {
	d, err := c.details()
	if err != nil {
		return nil, err
	}
	all := map[string]any{"user": c.acct.Account, "domain": c.acct.Domain, "domains": accountDomainList(c.acct), "home": d.home(c.acct.Account),
		"plan": c.acct.Plan, "owner": c.acct.Owner, "ip": c.s.accountIP(c.r.Context(), c.acct.Account), "shell": d.Shell}
	out := map[string]any{}
	for k, v := range c.args {
		if k != "name" && !strings.HasPrefix(k, "name-") {
			continue
		}
		value, ok := all[v[0]]
		if !ok {
			return nil, errors.New("there is no variable " + v[0])
		}
		out[v[0]] = value
	}
	if len(out) == 0 {
		return all, nil
	}
	return out, nil
}
