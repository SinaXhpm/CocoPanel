package panelapi

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coco-panel/cocopanel/internal/filemgr"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Files shared by link. The account's login, its reseller or an admin makes
// an address that lets anyone who has it download one file of the home,
// until it expires (1 to 30 days) or has been downloaded as often as
// allowed. The address holds a random key of 256 bits that is shown once;
// the panel keeps only its SHA-256 digest. A link names a path: what is
// there when someone downloads is what they get. Folders are not shared;
// compress one first. Wrong keys count as failed logins for coco-guard, and
// what a visitor is told says nothing about the home.

const (
	sharePrefix       = "file_share:"
	maxShares         = 100 // links of one account at a time
	defaultShareDays  = 7
	maxShareDays      = 30
	maxShareDownloads = 10_000
)

var (
	shareIDRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	shareKeyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// fileShare is one link, as the panel keeps it.
type fileShare struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	Path    string `json:"path"`
	// Hash is the hex SHA-256 of the key in the address.
	Hash      string `json:"hash"`
	CreatedBy string `json:"created_by"`
	Created   int64  `json:"created"`
	Expires   int64  `json:"expires"`
	// MaxDownloads is how often it may be downloaded; 0 is no limit.
	MaxDownloads int   `json:"max_downloads"`
	Downloads    int   `json:"downloads"`
	LastDownload int64 `json:"last_download,omitempty"`
}

// view is a link as its account's logins see it: without its digest.
func (f fileShare) view() map[string]any {
	return map[string]any{"id": f.ID, "path": f.Path, "created_by": f.CreatedBy, "created": f.Created, "expires": f.Expires,
		"max_downloads": f.MaxDownloads, "downloads": f.Downloads, "last_download": f.LastDownload}
}

// usedUp: expired, or downloaded as often as allowed.
func (f fileShare) usedUp(now time.Time) bool {
	return now.Unix() >= f.Expires || (f.MaxDownloads > 0 && f.Downloads >= f.MaxDownloads)
}

// stale: it ended more than a day ago. The day lets its account still see
// what became of it.
func (f fileShare) stale(now time.Time) bool {
	dayAgo := now.Add(-24 * time.Hour).Unix()
	return dayAgo >= f.Expires || (f.MaxDownloads > 0 && f.Downloads >= f.MaxDownloads && dayAgo >= f.LastDownload)
}

func (s *Server) loadShare(ctx context.Context, id string) (fileShare, bool) {
	var f fileShare
	raw, err := s.cfg.Auth.GetMeta(ctx, sharePrefix+id)
	if err != nil || raw == "" || json.Unmarshal([]byte(raw), &f) != nil || f.ID != id {
		return f, false
	}
	return f, true
}

func (s *Server) saveShare(ctx context.Context, f fileShare) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return s.cfg.Auth.SetMeta(ctx, sharePrefix+f.ID, string(b))
}

// allShares are the links of every account; account "" is all of them.
func (s *Server) allShares(ctx context.Context, account string) ([]fileShare, error) {
	raw, err := s.cfg.Auth.MetaWithPrefix(ctx, sharePrefix)
	if err != nil {
		return nil, err
	}
	var out []fileShare
	for id, v := range raw {
		var f fileShare
		if json.Unmarshal([]byte(v), &f) != nil || f.ID != id || (account != "" && f.Account != account) {
			continue
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b fileShare) int { return cmp.Compare(b.Created, a.Created) })
	return out, nil
}

// pruneShares forgets the links that are stale.
func (s *Server) pruneShares(ctx context.Context, now time.Time) {
	s.fileSt.shares.Lock()
	defer s.fileSt.shares.Unlock()
	all, _ := s.allShares(ctx, "")
	for _, f := range all {
		if f.stale(now) {
			_ = s.cfg.Auth.DeleteMeta(ctx, sharePrefix+f.ID)
		}
	}
}

// dropShares forgets the links of a deleted account.
func (s *Server) dropShares(ctx context.Context, account string) {
	s.fileSt.shares.Lock()
	defer s.fileSt.shares.Unlock()
	all, _ := s.allShares(ctx, account)
	for _, f := range all {
		_ = s.cfg.Auth.DeleteMeta(ctx, sharePrefix+f.ID)
	}
}

// GET /api/v1/files/shares?account=: the account's links, without their
// keys, the newest first.
func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	all, err := s.allShares(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the links")
		return
	}
	now := time.Now()
	out := []map[string]any{}
	for _, f := range all {
		v := f.view()
		v["active"] = !f.usedUp(now)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "shares": out})
}

// POST /api/v1/files/shares {account, path, days, max_downloads}: a link to
// one file, valid for days (1 to 30, 7 when left out), for max_downloads
// downloads (0 or left out: no limit). The address is in the answer only.
func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account      string `json:"account"`
		Path         string `json:"path"`
		Days         *int   `json:"days"`
		MaxDownloads int    `json:"max_downloads"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	days := defaultShareDays
	if body.Days != nil {
		days = *body.Days
	}
	if days < 1 || days > maxShareDays {
		writeErr(w, http.StatusBadRequest, "days is how long the link works: 1 to 30")
		return
	}
	if body.MaxDownloads < 0 || body.MaxDownloads > maxShareDownloads {
		writeErr(w, http.StatusBadRequest, "max_downloads is 0 (no limit) to 10000")
		return
	}
	p, err := filemgr.Clean(body.Path)
	if err != nil || p == "." || !utf8.ValidString(p) {
		writeErr(w, http.StatusBadRequest, "name a file of the home")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ctx := r.Context()
	rep, err := s.fileDo(ctx, acct, filemgr.Request{Op: "info", Path: p})
	if err != nil {
		writeFileErr(w, err)
		return
	}
	var info filemgr.Info
	_ = json.Unmarshal(rep.Result, &info)
	if info.Type != "file" && (info.Type != "link" || info.TargetType != "file") {
		writeErr(w, http.StatusBadRequest, "only a file can be shared; compress a folder first")
		return
	}
	key := randomHex(32)
	sum := sha256.Sum256([]byte(key))
	now := time.Now()
	f := fileShare{ID: randomHex(16), Account: acct.Account, Path: p, Hash: hex.EncodeToString(sum[:]), CreatedBy: sess.Username,
		Created: now.Unix(), Expires: now.Add(time.Duration(days) * 24 * time.Hour).Unix(), MaxDownloads: body.MaxDownloads}
	s.fileSt.shares.Lock()
	all, err := s.allShares(ctx, acct.Account)
	active := slices.DeleteFunc(all, func(x fileShare) bool { return x.usedUp(now) })
	switch {
	case err != nil:
	case len(active) >= maxShares:
		err = errCode(http.StatusConflict, "this account has 100 links already; delete one first")
	default:
		err = s.saveShare(ctx, f)
	}
	s.fileSt.shares.Unlock()
	result := "ok"
	if err != nil {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "file-share", acct.Account+":"+p, peerIP(r).String(), result)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	host := s.alerts.serverName()
	if fqdn, err := s.serverFQDN(ctx); err == nil {
		host = fqdn
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "share": f.view(),
		"url":  "https://" + host + ":2083/share/" + f.ID + "/" + key,
		"help": "Anyone with this address can download the file until the link ends. It is shown only now; delete the link if it leaks."})
}

// DELETE /api/v1/files/shares/{id}?account=: ends a link at once.
func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	s.fileSt.shares.Lock()
	f, found := s.loadShare(ctx, id)
	found = found && f.Account == acct.Account
	var err error
	if found {
		err = s.cfg.Auth.DeleteMeta(ctx, sharePrefix+id)
	}
	s.fileSt.shares.Unlock()
	if !found {
		writeErr(w, http.StatusNotFound, "no such link")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not delete the link")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "file-unshare", acct.Account+":"+f.Path, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /share/{id}/{key}: the shared file, for anyone with the address. A
// link with a download limit counts every download and sends the whole
// file each time; one without can continue an interrupted download.
func (s *Server) handleSharedFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := peerIP(r)
	id, key := r.PathValue("id"), r.PathValue("key")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	deny := func() {
		s.logAuthEvent(false, ip, "file-share")
		writeErr(w, http.StatusNotFound, "this link does not exist")
	}
	if !shareIDRe.MatchString(id) || !shareKeyRe.MatchString(key) {
		deny()
		return
	}
	f, ok := s.loadShare(ctx, id)
	sum := sha256.Sum256([]byte(key))
	want, err := hex.DecodeString(f.Hash)
	if !ok || err != nil || subtle.ConstantTimeCompare(want, sum[:]) != 1 {
		deny()
		return
	}
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, f.Account)
	if err != nil || acct.Suspended || slices.Contains(s.disabledFeatures(ctx, acct.Account), "files") {
		writeErr(w, http.StatusNotFound, "this file is not available")
		return
	}
	leave, ok := s.fileSt.enter("share:" + acct.Account)
	if !ok {
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, "too many downloads at once; try again in a moment")
		return
	}
	defer leave()
	now := time.Now()
	if r.Method == http.MethodGet {
		s.fileSt.shares.Lock()
		cur, ok := s.loadShare(ctx, id)
		used := !ok || cur.usedUp(now)
		if !used && (cur.MaxDownloads > 0 || !strings.HasPrefix(r.Header.Get("Range"), "bytes=") || strings.HasPrefix(r.Header.Get("Range"), "bytes=0-")) {
			// A download from the start; a limited link has nothing else.
			cur.Downloads++
			cur.LastDownload = now.Unix()
			_ = s.saveShare(ctx, cur)
		}
		s.fileSt.shares.Unlock()
		if used {
			writeErr(w, http.StatusGone, "this link has ended")
			return
		}
		f = cur
	} else if f.usedUp(now) {
		writeErr(w, http.StatusGone, "this link has ended")
		return
	}
	if f.MaxDownloads > 0 {
		r = r.Clone(ctx)
		for _, k := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
			r.Header.Del(k)
		}
	}
	s.sendFile(w, r, fileScope{acct: acct, public: true}, f.Path, "", "application/octet-stream", attachment(path.Base(f.Path)))
}
