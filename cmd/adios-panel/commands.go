package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelapi"
)

// The commands administrators know from cPanel, WHM and DirectAdmin:
// whmapi1, uapi, whmlogin, da and the ones in /scripts. They are links to
// this program, which looks at the name it was started with. Each one asks
// the running panel over its Unix socket, as root; the kernel tells the
// panel who asks.

const panelSocket = "/run/adios-panel.sock"

// compatCommand finds the command in a program's name and arguments: its
// own name through a link, or "adios-panel whmapi1 ...".
func compatCommand(args []string) (name string, rest []string, ok bool) {
	if len(args) == 0 {
		return "", nil, false
	}
	base := filepath.Base(args[0])
	if knownCommand(base) {
		return base, args[1:], true
	}
	if len(args) > 1 && args[1] == "scripts" {
		if len(args) == 2 {
			return "scripts", nil, true
		}
		return args[2], args[3:], true
	}
	if len(args) > 1 && topCommands[args[1]] != nil {
		return args[1], args[2:], true
	}
	return "", nil, false
}

type commandFunc func(c *commands, args []string) error

// topCommands are programs of their own; scriptCommands live in /scripts.
var topCommands, scriptCommands map[string]commandFunc

func init() {
	topCommands = map[string]commandFunc{"whmapi1": runWHMAPI, "uapi": runUAPI, "whmlogin": runWHMLogin, "da": runDA}
	scriptCommands = map[string]commandFunc{
		"createacct": runCreateAccount, "wwwacct": runCreateAccount,
		"suspendacct": runSuspend, "unsuspendacct": runUnsuspend,
		"killacct": runRemoveAccount, "removeacct": runRemoveAccount,
		"pkgacct": runPackageAccount, "whoowns": runWhoOwns,
		"restorepkg":        notHere("Restore backup files of cPanel, DirectAdmin and other panels with:\n  sudo -u adios-panel adios-panel migrate -from local -dir /path/to/backups\nIt only checks them until you add -execute. The panel's Backups page takes uploads too."),
		"upcp":              notHere("Update AdiosPanel from its source folder:\n  git pull && sudo bash deploy/update.sh\nDebian's packages update by themselves every night."),
		"rebuildhttpdconf":  notHere("Configuration files are always written from the panel's own data. To write them all again:\n  adios-agent -reconcile"),
		"updateuserdomains": notHere("/etc/userdomains and its relatives follow every change by themselves. To write them again:\n  adios-agent -reconcile"),
		"fixquotas":         notNeeded("The kernel counts every account's disk space itself; there is nothing to repair."),
		"runweblogs":        notNeeded("Visitor statistics are always up to date; there is nothing to run."),
	}
	for _, s := range []string{"cpdavd", "cpsrvd", "crond", "dovecot", "exim", "ftpd", "ftpserver", "httpd", "imap", "mysql", "named", "nginx", "postfix", "postgresql", "powerdns", "spamd", "sshd"} {
		scriptCommands["restartsrv_"+s] = restartCommand(s)
	}
	scriptCommands["restartsrv"] = restartCommand("")
}

func knownCommand(name string) bool { return topCommands[name] != nil || scriptCommands[name] != nil }

// commands is what a command works with.
type commands struct {
	http     *http.Client
	out, err io.Writer
	in       *bufio.Reader
	pause    time.Duration // between two looks at a running job
}

func newCommands(socket string, in io.Reader, out, errw io.Writer) *commands {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}
	return &commands{http: &http.Client{Transport: &http.Transport{DialContext: dial}, Timeout: 2 * time.Minute},
		out: out, err: errw, in: bufio.NewReader(in), pause: 2 * time.Second}
}

// errQuiet ends a command that already said what went wrong.
var errQuiet = errors.New("")

// runCommand runs a command and returns the program's exit status.
func runCommand(name string, args []string) int {
	c := newCommands(panelSocket, os.Stdin, os.Stdout, os.Stderr)
	if name != "scripts" && os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "Run this as root: sudo %s ...\nAccount owners and other machines use the same functions over HTTPS with an API token.\n", name)
		return 1
	}
	return c.run(name, args)
}

func (c *commands) run(name string, args []string) int {
	f := topCommands[name]
	if f == nil {
		f = scriptCommands[name]
	}
	if f == nil {
		if name != "scripts" {
			fmt.Fprintf(c.err, "There is no script %s here. These exist:\n", name)
		}
		fmt.Fprintln(c.out, strings.Join(slices.Sorted(maps.Keys(scriptCommands)), "\n"))
		return yesNo(name == "scripts")
	}
	if err := f(c, args); err != nil {
		if err != errQuiet {
			fmt.Fprintln(c.err, "Error: "+err.Error())
		}
		return 1
	}
	return 0
}

func yesNo(ok bool) int {
	if ok {
		return 0
	}
	return 1
}

// send asks the panel and decodes its JSON answer.
func (c *commands) send(method, path, account, contentType string, body io.Reader) (map[string]any, error) {
	req, err := http.NewRequest(method, "http://panel"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	// The panel goes by the socket's other end, not by this; the WHM API
	// only wants the header to be there.
	req.Header.Set("Authorization", "whm root:local")
	if account != "" {
		req.Header.Set(panelapi.ActAsHeader, account)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("the panel does not answer; look at: systemctl status adios-panel.socket adios-panel.service")
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64<<20))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("the panel's answer cannot be read (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		why, _ := out["error"].(string)
		return nil, errors.New(firstOf(why, "the panel refused this"))
	}
	return out, nil
}

// api calls the panel's own API.
func (c *commands) api(method, path string, body any) (map[string]any, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return c.send(method, path, "", "application/json", bytes.NewReader(b))
}

// whm calls a WHM API function and returns its whole answer.
func (c *commands) whm(function string, args url.Values) (map[string]any, error) {
	if args == nil {
		args = url.Values{}
	}
	args.Set("api.version", "1")
	return c.send("POST", "/json-api/"+url.PathEscape(function), "", "application/x-www-form-urlencoded", strings.NewReader(args.Encode()))
}

// whmData calls a WHM API function and returns its data.
func (c *commands) whmData(function string, args url.Values) (map[string]any, error) {
	res, err := c.whm(function, args)
	if err != nil {
		return nil, err
	}
	if why, ok := whmResult(res); !ok {
		return nil, errors.New(why)
	}
	data, _ := res["data"].(map[string]any)
	return data, nil
}

func whmResult(res map[string]any) (reason string, ok bool) {
	meta, _ := res["metadata"].(map[string]any)
	reason, _ = meta["reason"].(string)
	return reason, fmt.Sprint(meta["result"]) == "1"
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// text reads a string from an answer.
func text(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

// flags takes --name=value, --name value for the names in valued, and --name
// out of the arguments.
func flags(args []string, valued ...string) (map[string]string, []string, error) {
	opts, rest := map[string]string{}, []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") || a == "--" {
			rest = append(rest, a)
			continue
		}
		name, value, given := strings.Cut(a[2:], "=")
		if !given && slices.Contains(valued, name) {
			if i++; i == len(args) {
				return nil, nil, fmt.Errorf("--%s needs a value", name)
			}
			value = args[i]
		}
		opts[name] = value
	}
	return opts, rest, nil
}

// onlyFlags refuses options a command does not have, so that none is
// silently without effect.
func onlyFlags(opts map[string]string, known ...string) error {
	for name := range opts {
		if !slices.Contains(known, name) {
			return fmt.Errorf("there is no option --%s", name)
		}
	}
	return nil
}

// apiArgs reads key=value arguments. As with the original commands, values
// may be URI-encoded; one that is not valid encoding is taken as it is.
func apiArgs(args []string) (url.Values, error) {
	out := url.Values{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%q is not key=value", a)
		}
		if plain, err := url.PathUnescape(v); err == nil {
			v = plain
		}
		if out.Has(k) {
			return nil, fmt.Errorf("%s was given more than once", k)
		}
		out.Set(k, v)
	}
	return out, nil
}

// print writes an answer as the original commands do: YAML unless --output
// says otherwise.
func (c *commands) print(format string, v any) error {
	switch format {
	case "", "yaml":
		_, err := io.WriteString(c.out, toYAML(v))
		return err
	case "json", "jsonpretty":
		enc := json.NewEncoder(c.out)
		enc.SetEscapeHTML(false)
		if format == "jsonpretty" {
			enc.SetIndent("", "   ")
		}
		return enc.Encode(v)
	}
	return errors.New("--output is yaml, json or jsonpretty")
}

// whmapi1 [--output=yaml|json|jsonpretty] function key=value ...
func runWHMAPI(c *commands, args []string) error {
	opts, rest, err := flags(args, "output")
	if err != nil {
		return err
	}
	_, help := opts["help"]
	if help || len(rest) == 0 {
		fmt.Fprintf(c.out, "whmapi1 [--output=yaml|json|jsonpretty] FUNCTION [key=value ...]\n\nValues may be URI-encoded (%%40 is @, %%25 is %%).\n\nFunctions:\n  %s\n", strings.Join(panelapi.WHMFunctions(), "\n  "))
		return nil
	}
	if err := onlyFlags(opts, "output"); err != nil {
		return err
	}
	form, err := apiArgs(rest[1:])
	if err != nil {
		return err
	}
	res, err := c.whm(rest[0], form)
	if err != nil {
		return err
	}
	if err := c.print(opts["output"], res); err != nil {
		return err
	}
	if _, plain := res["metadata"]; plain {
		if _, ok := whmResult(res); !ok {
			return errQuiet
		}
	}
	return nil
}

// uapi --user=NAME [--output=...] Module function key=value ...
func runUAPI(c *commands, args []string) error {
	opts, rest, err := flags(args, "output", "user")
	if err != nil {
		return err
	}
	_, help := opts["help"]
	if help || len(args) == 0 {
		fmt.Fprintf(c.out, "uapi --user=ACCOUNT [--output=yaml|json|jsonpretty] MODULE FUNCTION [key=value ...]\n\nValues may be URI-encoded (%%40 is @, %%25 is %%).\n\nFunctions:\n  %s\n", strings.ReplaceAll(strings.Join(panelapi.UAPIFunctions(), "\n  "), "::", " "))
		return nil
	}
	if err := onlyFlags(opts, "output", "user"); err != nil {
		return err
	}
	if opts["user"] == "" {
		return errors.New("say which account: uapi --user=ACCOUNT MODULE FUNCTION")
	}
	if len(rest) < 2 {
		return errors.New("name the module and the function, such as: Email list_pops")
	}
	form, err := apiArgs(rest[2:])
	if err != nil {
		return err
	}
	res, err := c.send("POST", "/execute/"+url.PathEscape(rest[0])+"/"+url.PathEscape(rest[1]), opts["user"], "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	if err := c.print(opts["output"], map[string]any{"apiversion": 3, "module": rest[0], "func": rest[1], "result": res}); err != nil {
		return err
	}
	if fmt.Sprint(res["status"]) != "1" {
		return errQuiet
	}
	return nil
}

// loginURL makes a link that signs a browser in once. Without a login it is
// the first admin's.
func (c *commands) loginURL(login string) (string, error) {
	port := "2083"
	if login == "" {
		list, err := c.api("GET", "/api/v1/users", nil)
		if err != nil {
			return "", err
		}
		users, _ := list["users"].([]any)
		for _, u := range users {
			if m, _ := u.(map[string]any); text(m, "role") == "admin" {
				login = text(m, "username")
				break
			}
		}
		if login == "" {
			return "", errors.New("there is no admin login")
		}
		port = "2087"
	}
	link, err := c.api("POST", "/api/v1/users/login-link", map[string]any{"username": login})
	if err != nil {
		return "", err
	}
	host, err := c.whmData("gethostname", nil)
	if err != nil {
		return "", err
	}
	return "https://" + text(host, "hostname") + ":" + port + text(link, "path"), nil
}

// whmlogin [LOGIN]
func runWHMLogin(c *commands, args []string) error {
	if len(args) > 1 || len(args) == 1 && strings.HasPrefix(args[0], "-") {
		return errors.New("use: whmlogin [LOGIN]")
	}
	link, err := c.loginURL(firstOf(append(args, "")...))
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%s\n", link)
	fmt.Fprintln(c.err, "The link works once, within a minute.")
	return nil
}

// da login-url|suspend-user|unsuspend-user|version
func runDA(c *commands, args []string) error {
	const usage = "da login-url [--user=LOGIN]\nda suspend-user --user=ACCOUNT [--reason=TEXT]\nda unsuspend-user --user=ACCOUNT\nda version\n"
	opts, rest, err := flags(args, "user", "reason")
	if err != nil {
		return err
	}
	if _, help := opts["help"]; help || len(rest) == 0 {
		fmt.Fprint(c.out, usage)
		return nil
	}
	if err := onlyFlags(opts, "user", "reason"); err != nil {
		return err
	}
	if len(rest) > 2 || len(rest) == 2 && opts["user"] != "" {
		return errors.New("too many arguments\n" + usage)
	}
	user := opts["user"]
	if len(rest) == 2 {
		user = rest[1]
	}
	switch rest[0] {
	case "login-url":
		link, err := c.loginURL(user)
		if err != nil {
			return err
		}
		fmt.Fprintln(c.out, link)
		return nil
	case "suspend-user":
		return c.accountAction(user, map[string]any{"action": "suspend", "reason": opts["reason"]}, "is suspended")
	case "unsuspend-user":
		return c.accountAction(user, map[string]any{"action": "resume"}, "is active again")
	case "version":
		fmt.Fprintln(c.out, "AdiosPanel")
		return nil
	}
	return fmt.Errorf("there is no command %q\n%s", rest[0], usage)
}

func (c *commands) accountAction(account string, body map[string]any, done string) error {
	if account == "" {
		return errors.New("name the account")
	}
	body["account"] = account
	if _, err := c.api("POST", "/api/v1/accounts/action", body); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "The account %s %s.\n", account, done)
	return nil
}

// suspendacct ACCOUNT [REASON]
func runSuspend(c *commands, args []string) error {
	if len(args) < 1 || len(args) > 2 || strings.HasPrefix(args[0], "-") {
		return errors.New("use: suspendacct ACCOUNT [REASON]")
	}
	reason := firstOf(append(args[1:], "")...)
	return c.accountAction(args[0], map[string]any{"action": "suspend", "reason": reason}, "is suspended")
}

// unsuspendacct ACCOUNT
func runUnsuspend(c *commands, args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("use: unsuspendacct ACCOUNT")
	}
	return c.accountAction(args[0], map[string]any{"action": "resume"}, "is active again")
}

// removeacct [--force] [--keepdns] ACCOUNT
func runRemoveAccount(c *commands, args []string) error {
	opts, rest, err := flags(args)
	if err == nil {
		err = onlyFlags(opts, "force", "keepdns")
	}
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("use: removeacct [--force] [--keepdns] ACCOUNT")
	}
	if opts["force"]+opts["keepdns"] != "" {
		return errors.New("--force and --keepdns take no value")
	}
	info, err := c.whmData("accountsummary", url.Values{"user": {rest[0]}})
	if err != nil {
		return errors.New("there is no account " + rest[0])
	}
	if _, force := opts["force"]; !force {
		domain := ""
		if list, _ := info["acct"].([]any); len(list) == 1 {
			m, _ := list[0].(map[string]any)
			domain = text(m, "domain")
		}
		fmt.Fprintf(c.err, "This deletes the account %s (%s) with its files, mail and databases. It cannot be undone.\nType the account's name to go on: ", rest[0], domain)
		line, _ := c.in.ReadString('\n')
		if strings.TrimSpace(line) != rest[0] {
			return errors.New("nothing was deleted")
		}
	}
	_, keep := opts["keepdns"]
	return c.accountAction(rest[0], map[string]any{"action": "terminate", "keep_dns": keep}, "is deleted")
}

// wwwacct DOMAIN ACCOUNT [PASSWORD] [--plan=NAME] [--owner=RESELLER] [--email=ADDRESS]
func runCreateAccount(c *commands, args []string) error {
	opts, rest, err := flags(args, "plan", "owner", "email")
	if err == nil {
		err = onlyFlags(opts, "plan", "owner", "email")
	}
	if err != nil {
		return err
	}
	if len(rest) < 2 || len(rest) > 3 {
		return errors.New("use: wwwacct DOMAIN ACCOUNT [PASSWORD] [--plan=NAME] [--owner=RESELLER] [--email=ADDRESS]\nDisk space, traffic and the other limits come from the plan. Without a password a random one is made.")
	}
	if opts["plan"] == "" {
		data, err := c.whmData("listpkgs", nil)
		if err != nil {
			return err
		}
		var names []string
		list, _ := data["pkg"].([]any)
		for _, p := range list {
			m, _ := p.(map[string]any)
			names = append(names, text(m, "name"))
		}
		if len(names) != 1 {
			return errors.New("choose a plan with --plan=NAME: " + strings.Join(names, ", "))
		}
		opts["plan"] = names[0]
	}
	password, made := "", false
	if len(rest) == 3 {
		password = rest[2]
	}
	if password == "" {
		password, made = rand.Text(), true
	}
	body := map[string]any{"domain": rest[0], "account": rest[1], "password": password, "plan": opts["plan"], "owner": opts["owner"], "email": opts["email"]}
	if _, err := c.api("POST", "/api/v1/accounts", body); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(c.out, 2, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Domain:\t%s\nAccount:\t%s\nPlan:\t%s\n", rest[0], rest[1], opts["plan"])
	if made {
		fmt.Fprintf(tw, "Password:\t%s (shown only now)\n", password)
	}
	if host, err := c.whmData("gethostname", nil); err == nil {
		fmt.Fprintf(tw, "Panel:\thttps://%s:2083\n", text(host, "hostname"))
	}
	return tw.Flush()
}

// whoowns DOMAIN
func runWhoOwns(c *commands, args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("use: whoowns DOMAIN")
	}
	data, err := c.whmData("getdomainowner", url.Values{"domain": {args[0]}})
	if err != nil {
		return err
	}
	if text(data, "user") == "" {
		return errors.New("no account has the domain " + args[0])
	}
	fmt.Fprintln(c.out, text(data, "user"))
	return nil
}

// restartCommand restarts one service; restartsrv takes its name.
func restartCommand(service string) commandFunc {
	return func(c *commands, args []string) error {
		opts, rest, err := flags(args)
		if err == nil {
			err = onlyFlags(opts, "status")
		}
		if err != nil {
			return err
		}
		service := service
		if service == "" && len(rest) == 1 {
			service, rest = rest[0], nil
		}
		if service == "" || len(rest) > 0 {
			return errors.New("use: restartsrv SERVICE [--status], with one of: " + strings.Join(panelapi.WHMServiceNames(), ", "))
		}
		if _, status := opts["status"]; !status {
			if _, err := c.whmData("restartservice", url.Values{"service": {service}}); err != nil {
				return err
			}
		}
		data, err := c.whmData("servicestatus", url.Values{"service": {service}})
		if err != nil {
			return err
		}
		list, _ := data["service"].([]any)
		down := false
		for _, s := range list {
			m, _ := s.(map[string]any)
			state := "is running"
			if fmt.Sprint(m["running"]) != "1" {
				state, down = "is not running", true
			}
			name := text(m, "name")
			if name != service {
				name = service + " (" + name + ")"
			}
			fmt.Fprintf(c.out, "%s %s.\n", name, state)
		}
		if down {
			return errQuiet
		}
		return nil
	}
}

// backupDir is where the agent keeps finished backups.
const backupDir = "/var/backups/adios"

// pkgacct [--format=cpanel|adios|directadmin] ACCOUNT [FOLDER]
func runPackageAccount(c *commands, args []string) error {
	opts, rest, err := flags(args, "format")
	if err == nil {
		err = onlyFlags(opts, "format")
	}
	if err != nil {
		return err
	}
	if len(rest) < 1 || len(rest) > 2 {
		return errors.New("use: pkgacct [--format=cpanel|adios|directadmin] ACCOUNT [FOLDER]")
	}
	account := rest[0]
	if len(rest) == 2 {
		if st, err := os.Stat(rest[1]); err != nil || !st.IsDir() {
			return errors.New(rest[1] + " is not a folder")
		}
	}
	started, err := c.api("POST", "/api/v1/backups", map[string]any{"account": account, "format": firstOf(opts["format"], "cpanel")})
	if err != nil {
		return err
	}
	job, _ := started["job"].(map[string]any)
	id := text(job, "job")
	if id == "" {
		return errors.New("the backup did not start")
	}
	fmt.Fprintf(c.err, "Backing up %s ...\n", account)
	for {
		time.Sleep(c.pause)
		list, err := c.api("GET", "/api/v1/backups?account="+url.QueryEscape(account), nil)
		if err != nil {
			return err
		}
		all, _ := list["backups"].([]any)
		i := slices.IndexFunc(all, func(b any) bool { m, _ := b.(map[string]any); return text(m, "id") == id })
		if i < 0 {
			return errors.New("the backup " + id + " is gone")
		}
		b := all[i].(map[string]any)
		st, _ := b["status"].(map[string]any)
		switch text(st, "state") {
		case "failed":
			return errors.New(firstOf(text(st, "error"), "the backup failed"))
		case "done":
			file := filepath.Join(backupDir, account, id, text(b, "file"))
			if len(rest) == 2 {
				if file, err = copyTo(file, rest[1]); err != nil {
					return err
				}
			}
			fmt.Fprintln(c.out, file)
			return nil
		}
	}
}

// copyTo copies a file into a folder, for root only, and never over another.
func copyTo(file, dir string) (string, error) {
	src, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer src.Close()
	to := filepath.Join(dir, filepath.Base(file))
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err = io.Copy(dst, src); err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(to) // only the part just written
		return "", err
	}
	return to, nil
}

// notHere is a script whose work is done another way.
func notHere(how string) commandFunc {
	return func(c *commands, _ []string) error {
		fmt.Fprintln(c.err, how)
		return errQuiet
	}
}

// notNeeded is a script with nothing left to do.
func notNeeded(why string) commandFunc {
	return func(c *commands, _ []string) error {
		fmt.Fprintln(c.out, why)
		return nil
	}
}

// toYAML writes a decoded JSON value as YAML.
func toYAML(v any) string {
	var b strings.Builder
	b.WriteString("---\n")
	writeYAML(&b, v, 0)
	return b.String()
}

func writeYAML(b *strings.Builder, v any, depth int) {
	pad := strings.Repeat("  ", depth)
	nested := func(head string, x any) {
		switch y := x.(type) {
		case map[string]any:
			if len(y) == 0 {
				b.WriteString(pad + head + " {}\n")
				return
			}
			b.WriteString(pad + head + "\n")
			writeYAML(b, y, depth+1)
		case []any:
			if len(y) == 0 {
				b.WriteString(pad + head + " []\n")
				return
			}
			b.WriteString(pad + head + "\n")
			writeYAML(b, y, depth+1)
		default:
			b.WriteString(pad + head + " " + yamlScalar(x) + "\n")
		}
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			nested(yamlScalar(k)+":", x[k])
		}
	case []any:
		for _, item := range x {
			nested("-", item)
		}
	default:
		b.WriteString(pad + yamlScalar(x) + "\n")
	}
}

// yamlScalar writes one value. A text that YAML could read as something
// else is quoted; JSON's quoting is valid YAML.
func yamlScalar(v any) string {
	s, ok := v.(string)
	if !ok {
		if v == nil {
			return "~"
		}
		return fmt.Sprint(v)
	}
	plain := s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || r == 0xfeff
	}) &&
		!strings.ContainsAny(s[:1], "-?:,[]{}#&*!|>'\"%@` ~=") && !strings.HasSuffix(s, " ") && !strings.HasSuffix(s, ":") &&
		!strings.Contains(s, ": ") && !strings.Contains(s, " #")
	if plain {
		if _, err := strconv.ParseFloat(s, 64); err == nil || s[0] >= '0' && s[0] <= '9' && !strings.Contains(s, ".") || s[0] == '.' || s[0] == '+' {
			plain = false
		}
		switch strings.ToLower(s) {
		case "true", "false", "yes", "no", "on", "off", "null", "y", "n":
			plain = false
		}
	}
	if plain {
		return s
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimRight(b.String(), "\n")
}
