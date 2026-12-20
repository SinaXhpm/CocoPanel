package panelapi

import (
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adios-panel/adiospanel/internal/filemgr"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Web Disk (cPanel's): an account's files as a network drive in Windows,
// macOS, Linux and phones, over WebDAV. Every device or person gets a login
// of its own, for the whole home or one folder, for reading only if wanted,
// and can lose it without the others noticing. The management web server
// marks what arrives on port 2078; the account's file service answers.

const (
	// webDiskHeader is set by the management web server on every request,
	// and empty except on the Web Disk's port.
	webDiskHeader  = "X-Adios-Service"
	webDiskService = "webdisk"
	webDiskPort    = "2078"
	// maxDavBody limits the XML of a WebDAV request; files have no limit.
	maxDavBody = 1 << 20
	// davPatience is how long one copy, move or deletion may take.
	davPatience = time.Hour
)

// webDiskState remembers what was noted a short while ago, so that the
// many small requests of a network drive are not all written down.
type webDiskState struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

const maxWebDiskSeen = 20_000

// first says whether key was not seen for a while, and remembers it.
func (d *webDiskState) first(key string, every time.Duration, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.seen[key]; ok && now.Sub(t) < every {
		return false
	}
	if len(d.seen) >= maxWebDiskSeen {
		maps.DeleteFunc(d.seen, func(_ string, t time.Time) bool { return now.Sub(t) > time.Hour })
		if len(d.seen) >= maxWebDiskSeen {
			clear(d.seen)
		}
	}
	if d.seen == nil {
		d.seen = map[string]time.Time{}
	}
	d.seen[key] = now
	return true
}

var (
	davReading = []string{"OPTIONS", "GET", "HEAD", "PROPFIND"}
	davWriting = []string{"PUT", "DELETE", "MKCOL", "COPY", "MOVE", "PROPPATCH", "LOCK", "UNLOCK"}
	// Only these headers pass, in either direction.
	davAsked = []string{"Depth", "Destination", "Overwrite", "If", "Lock-Token", "Timeout", "Range", "If-Range", "If-Match", "If-None-Match",
		"If-Modified-Since", "If-Unmodified-Since", "Content-Type", "X-Expected-Entity-Length"}
	davAnswered = []string{"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges", "Etag", "Last-Modified", "Lock-Token"}
)

// webDiskLogin checks the name and password of a request.
func (s *Server) webDiskLogin(r *http.Request) (d panelauth.WebDisk, ok bool) {
	user, password, given := r.BasicAuth()
	if !given || user == "" {
		return d, false
	}
	// Windows puts the server's name in front, phones start with a capital.
	typed := user[strings.LastIndexByte(user, '\\')+1:]
	for _, name := range slices.Compact([]string{typed, strings.ToLower(typed)}) {
		if d, ok = s.cfg.Auth.CheckWebDisk(r.Context(), name, password); ok {
			return d, true
		}
	}
	// The same wrong password again is a device that was not told the new
	// one. Counting it every time would get its whole office banned.
	ip := peerIP(r)
	if s.disks.first("wrong|"+ip.String()+"|"+typed+"|"+string(panelauth.DigestToken(password)), time.Hour, time.Now()) {
		s.logAuthEvent(false, ip, typed)
	}
	return d, false
}

// serveWebDisk answers everything on the Web Disk's port.
func (s *Server) serveWebDisk(w http.ResponseWriter, r *http.Request) {
	ctx, now, h := r.Context(), time.Now(), w.Header()
	// Whatever a customer's file is, it runs nothing here.
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	h.Set("Cache-Control", "private, no-cache")
	d, ok := s.webDiskLogin(r)
	if !ok {
		h.Set("WWW-Authenticate", `Basic realm="Web Disk", charset="UTF-8"`)
		http.Error(w, "Sign in with a Web Disk login. The panel makes them under Web Disk.", http.StatusUnauthorized)
		return
	}
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, d.Account)
	switch {
	case err != nil:
		http.Error(w, "this hosting account does not exist any more", http.StatusForbidden)
		return
	case acct.Suspended:
		http.Error(w, errSuspended.Error(), http.StatusForbidden)
		return
	case slices.Contains(s.disabledFeatures(ctx, acct.Account), "web-disk"):
		http.Error(w, "the hosting plan does not include Web Disk", http.StatusForbidden)
		return
	}
	ip := peerIP(r)
	if s.disks.first("used|"+d.Username, 5*time.Minute, now) {
		_ = s.cfg.Auth.TouchWebDisk(ctx, d.Username, now)
	}
	if s.disks.first("from|"+d.Username+"|"+ip.String(), 24*time.Hour, now) {
		s.logAuthEvent(true, ip, d.Username)
		_ = s.cfg.Auth.AppendAudit(ctx, d.Username, panelauth.RoleUser, "webdisk-connect", acct.Account, ip.String(), "ok")
	}

	reading, writing := slices.Contains(davReading, r.Method), slices.Contains(davWriting, r.Method)
	allowed := strings.Join(davReading, ", ")
	if !d.ReadOnly {
		allowed += ", " + strings.Join(davWriting, ", ")
	}
	switch {
	case r.Method == http.MethodOptions:
		// Class 2 means locks; systems take a drive without them as read-only.
		h.Set("DAV", "1, 2")
		if d.ReadOnly {
			h.Set("DAV", "1")
		}
		h.Set("MS-Author-Via", "DAV")
		h.Set("Allow", allowed)
		return
	case writing && d.ReadOnly:
		http.Error(w, "this Web Disk login may only read", http.StatusForbidden)
		return
	case !reading && !writing:
		h.Set("Allow", allowed)
		http.Error(w, "a Web Disk does not know this request", http.StatusMethodNotAllowed)
		return
	}
	s.passWebDisk(w, r, acct, d)
}

// passWebDisk has the account's file service answer a checked request.
func (s *Server) passWebDisk(w http.ResponseWriter, r *http.Request, acct panelauth.ManagedAccount, d panelauth.WebDisk) {
	rc := http.NewResponseController(w)
	slow := &patient{rc: rc, r: r.Body, w: w}
	var body io.Reader
	switch r.Method {
	case "GET", "PUT", "COPY", "MOVE", "DELETE":
		leave, ok := s.fileSt.enter("webdisk:" + d.Username)
		if !ok {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "too many files are being sent at once; try again in a moment", http.StatusServiceUnavailable)
			return
		}
		defer leave()
	}
	switch r.Method {
	case "PUT":
		body = slow
	case "GET", "HEAD":
	default:
		body = http.MaxBytesReader(w, r.Body, maxDavBody)
		if r.ContentLength == 0 {
			body = nil
		}
		_ = rc.SetWriteDeadline(time.Now().Add(davPatience))
	}

	header := http.Header{}
	for _, k := range davAsked {
		if v := r.Header.Get(k); v != "" {
			header.Set(k, v)
		}
	}
	header.Set(filemgr.DavHeader, "1")
	header.Set(filemgr.DavFolderHeader, d.Folder)
	// Addresses in requests and answers are compared with this one.
	header.Set("Host", r.Host)
	res, err := s.fileSend(r.Context(), acct, r.Method, r.URL.EscapedPath(), header, body, r.ContentLength)
	if err != nil {
		var ae *apiError
		status := http.StatusServiceUnavailable
		if errors.As(err, &ae) {
			status = ae.code
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer res.Body.Close()
	if r.Method == http.MethodGet && res.StatusCode == http.StatusMethodNotAllowed {
		http.Error(w, "This folder is a Web Disk. Add its address as a network drive, and the files open like your own; the panel shows how, under Web Disk.", http.StatusOK)
		return
	}
	out := w.Header()
	for _, k := range davAnswered {
		if v := res.Header.Get(k); v != "" && len(v) < 500 {
			out.Set(k, v)
		}
	}
	if r.Method == http.MethodGet {
		out.Set("Content-Disposition", "attachment")
	}
	w.WriteHeader(res.StatusCode)
	if r.Method == http.MethodHead || res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusNotModified {
		return
	}
	if _, err := io.Copy(slow, res.Body); err != nil {
		panic(http.ErrAbortHandler) // half a file or list must not pass for a whole one
	}
}

// sameHost is the name the browser reached the panel under.
func sameHost(reqHost string) string {
	host := reqHost
	if h, _, err := net.SplitHostPort(reqHost); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// publicHost is the name to connect to for anything but websites. Programs
// refuse a server whose certificate they do not trust, so a name of the
// server's certificate is better than, say, the address in the browser.
func (s *Server) publicHost(r *http.Request) string {
	host := sameHost(r.Host)
	if cert, err := s.cfg.Auth.GetHostCert(r.Context()); err == nil && len(cert.Names) > 0 && !slices.Contains(cert.Names, host) {
		host = cert.Names[0]
	}
	if host == "" {
		host = "localhost"
	}
	return host
}

func (s *Server) webDiskURL(r *http.Request) string {
	host := s.publicHost(r)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = "[" + host + "]"
	}
	return "https://" + host + ":" + webDiskPort + "/"
}

type connectSteps struct {
	System string   `json:"system"`
	Steps  []string `json:"steps"`
}

// webDiskSteps tell how to connect, system by system.
func webDiskSteps(url string) []connectSteps {
	dav := "davs" + strings.TrimPrefix(url, "https")
	host := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), ":"+webDiskPort+"/")
	return []connectSteps{
		{"Windows", []string{
			"In Explorer, right-click This PC and choose Map network drive.",
			"Enter " + url + " as the folder and tick Connect using different credentials.",
			"Sign in with the login and password from the panel.",
			"If Windows cannot find the address, start its WebClient service first (Services, WebClient, Start).",
			"Windows opens files of up to 50 MB this way. For larger ones use WinSCP or Cyberduck: protocol WebDAV with TLS, server " + host + ", port " + webDiskPort + ".",
		}},
		{"macOS", []string{
			"In Finder, choose Go, Connect to Server.",
			"Enter " + url + " and click Connect.",
			"Choose Registered User and sign in with the login and password from the panel.",
		}},
		{"Linux", []string{
			"In Files (GNOME), open Other Locations and enter " + dav + " as the server address. In Dolphin (KDE), open web" + dav + ".",
			"Sign in with the login and password from the panel.",
		}},
		{"Phones and tablets", []string{
			"Use a file app that knows WebDAV, such as Documents (iPhone, iPad), Solid Explorer or Cx File Explorer (Android).",
			"Add a WebDAV (https) connection: server " + host + ", port " + webDiskPort + ", and the login and password from the panel.",
		}},
	}
}

// GET /api/v1/webdisk?account=: the logins, the address and how to connect.
func (s *Server) handleListWebDisks(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	list, err := s.cfg.Auth.ListWebDisks(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the logins")
		return
	}
	url := s.webDiskURL(r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logins": list, "max": panelauth.MaxWebDisks, "url": url, "connect": webDiskSteps(url)})
}

var webDiskNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// POST /api/v1/webdisk {account, op, login, folder, read_only}. op is add,
// change, password (a new one) or delete. The panel makes the passwords and
// shows each one once.
func (s *Server) handleWebDiskAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string  `json:"account"`
		Op       string  `json:"op"`
		Login    string  `json:"login"` // such as laptop, or alice_laptop
		Folder   *string `json:"folder"`
		ReadOnly *bool   `json:"read_only"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ctx := r.Context()
	name := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(body.Login), " ", "-"))
	name = strings.TrimPrefix(name, strings.ToLower(acct.Account)+"_")
	if !webDiskNameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "name the device or person in login: up to 32 letters, digits, - and _, such as laptop")
		return
	}
	login := acct.Account + "_" + name
	list, err := s.cfg.Auth.ListWebDisks(ctx, acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the logins")
		return
	}
	d := panelauth.WebDisk{Username: login, Account: acct.Account, Name: name, CreatedAt: time.Now().Unix()}
	if i := slices.IndexFunc(list, func(d panelauth.WebDisk) bool { return d.Username == login }); i >= 0 {
		d = list[i]
	} else if body.Op != "add" {
		writeErr(w, http.StatusNotFound, "there is no such Web Disk login")
		return
	}
	if body.ReadOnly != nil {
		d.ReadOnly = *body.ReadOnly
	}
	if body.Folder != nil && (body.Op == "add" || body.Op == "change") {
		if d.Folder, err = s.loginFolder(ctx, acct, *body.Folder); err != nil {
			writeFileErr(w, err)
			return
		}
	}
	out := map[string]any{"ok": true, "login": d}
	var password string
	switch body.Op {
	case "add":
		password, err = s.cfg.Auth.AddWebDisk(ctx, d)
	case "change":
		err = s.cfg.Auth.SetWebDisk(ctx, acct.Account, login, d.Folder, d.ReadOnly)
	case "password":
		password, err = s.cfg.Auth.NewWebDiskPassword(ctx, acct.Account, login)
	case "delete":
		err = s.cfg.Auth.DeleteWebDisk(ctx, acct.Account, login)
		delete(out, "login")
	default:
		writeErr(w, http.StatusBadRequest, "op must be add, change, password or delete")
		return
	}
	result := "ok"
	if err != nil {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "webdisk-"+body.Op, login, peerIP(r).String(), result)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if password != "" {
		url := s.webDiskURL(r)
		out["password"], out["url"], out["connect"] = password, url, webDiskSteps(url)
		out["note"] = "the password is shown only now"
	}
	writeJSON(w, http.StatusOK, out)
}
