package panelapi

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Branding: the panel under a hosting company's own name, colours and
// pictures. The server has one, and each reseller may have one of their own,
// which their customers see in the panel, in its mail, in their
// authenticator app and when they add a passkey. Branding is used whole: a
// customer of a reseller who gave only a name does not see the server's logo
// or support address next to it.
//
// Before anybody has signed in, only the address the panel was opened under
// tells whose customer it is. A reseller sets that address. Customers'
// domains do not count, or anyone could ask the panel who hosts a domain.

// productName is what the panel is called without branding.
const productName = "CocoPanel"

const (
	maxBrandImage = 512 << 10
	// A picture is unpacked once to see that it is whole; this keeps a
	// small file from filling the memory.
	maxBrandSide   = 2000
	maxBrandPixels = 1 << 20
)

var (
	brandColorRe  = regexp.MustCompile(`^#[0-9a-f]{6}$`)
	brandDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	brandKinds    = []string{panelauth.BrandLogo, panelauth.BrandIcon}
)

// brandFor returns the branding for a reseller's customers: the reseller's,
// else the server's, else the panel's own name.
func (s *Server) brandFor(ctx context.Context, owner string) panelauth.Brand {
	for _, o := range slices.Compact([]string{owner, ""}) {
		if b, ok, err := s.cfg.Auth.GetBrand(ctx, o); err == nil && ok {
			return b
		}
	}
	return panelauth.Brand{Name: productName}
}

// brandOwner returns whose branding a login sees: an account's logins that
// of the account's reseller, a reseller their own, admins the server's ("").
func (s *Server) brandOwner(ctx context.Context, role, username, owner string) string {
	account := username
	switch {
	case role == panelauth.RoleReseller:
		return owner
	case panelauth.IsSubRole(role):
		account = owner
	case role != panelauth.RoleUser:
		return ""
	}
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil {
		return ""
	}
	return acct.Owner
}

func (s *Server) sessionBrand(ctx context.Context, sess panelauth.Session) panelauth.Brand {
	return s.brandFor(ctx, s.brandOwner(ctx, sess.Role, sess.Username, sess.Owner))
}

// brandPanelHost returns the brand's own panel address when a link to it
// works: the server's certificate has the name, and the name leads here.
// Otherwise "", and links use the server's name.
func (s *Server) brandPanelHost(ctx context.Context, b panelauth.Brand) string {
	if b.PanelHost == "" || s.brandHostProblem(ctx, b.PanelHost) != "" {
		return ""
	}
	return b.PanelHost
}

func (s *Server) brandHostProblem(ctx context.Context, host string) string {
	cert, err := s.cfg.Auth.GetHostCert(ctx)
	if err != nil || !slices.Contains(cert.Names, host) {
		return "the server's certificate does not have " + host + " yet; an administrator can add it to the certificate's extra names"
	}
	if err := s.pointsHere(ctx, host); err != nil {
		return err.Error()
	}
	return ""
}

// brandSignature ends a mail with the name and whom to ask; nothing without
// branding.
func brandSignature(b panelauth.Brand) string {
	if b.Name == productName && b.SupportURL == "" && b.SupportEmail == "" {
		return ""
	}
	out := "\n\n-- \n" + b.Name
	for _, line := range []string{b.SupportEmail, b.SupportURL} {
		if line != "" {
			out += "\n" + line
		}
	}
	return out
}

// brandView is what customers' browsers get. It does not say whose it is.
func brandView(b panelauth.Brand) map[string]any {
	image := func(kind string) string {
		if d := b.Images[kind]; d != "" {
			return "/api/v1/branding/images/" + d
		}
		return ""
	}
	return map[string]any{
		"name": b.Name, "color": b.Color, "color_dark": b.ColorDark,
		"support_url": b.SupportURL, "support_email": b.SupportEmail,
		"logo": image(panelauth.BrandLogo), "icon": image(panelauth.BrandIcon),
	}
}

// GET /api/v1/branding: for the sign-in page, by the address it was opened
// under. Signed in, GET /api/v1/auth/me has the login's.
func (s *Server) handleGetBranding(w http.ResponseWriter, r *http.Request) {
	b, ok, err := s.cfg.Auth.BrandByHost(r.Context(), sameHost(r.Host))
	if err != nil || !ok {
		b = s.brandFor(r.Context(), "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "branding": brandView(b)})
}

// GET /api/v1/branding/images/{digest}: a picture. Another picture has
// another address, so browsers may keep it.
func (s *Server) handleBrandImage(w http.ResponseWriter, r *http.Request) {
	digest := r.PathValue("digest")
	if !brandDigestRe.MatchString(digest) {
		writeErr(w, http.StatusNotFound, "no such picture")
		return
	}
	contentType, data, ok, err := s.cfg.Auth.BrandImage(r.Context(), digest)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the picture")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no such picture")
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("ETag", `"`+digest+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

// brandTarget returns whose branding a request is about: resellers their
// own; admins the server's (""), or the named reseller's.
func (s *Server) brandTarget(w http.ResponseWriter, r *http.Request, sess panelauth.Session, reseller string) (string, bool) {
	switch sess.Role {
	case panelauth.RoleAdmin:
		if reseller == "" {
			return "", true
		}
		u, err := s.cfg.Auth.GetUser(r.Context(), reseller)
		if err != nil || u.Role != panelauth.RoleReseller {
			writeErr(w, http.StatusNotFound, "unknown reseller")
			return "", false
		}
		return u.Owner, true
	case panelauth.RoleReseller:
		if reseller != "" && reseller != sess.Owner {
			writeErr(w, http.StatusForbidden, "another reseller's branding")
			return "", false
		}
		return sess.Owner, true
	}
	writeErr(w, http.StatusForbidden, "reseller or admin role required")
	return "", false
}

// writeBrandSettings answers with an owner's branding as they set it (null
// without any) and what their customers see.
func (s *Server) writeBrandSettings(w http.ResponseWriter, r *http.Request, owner string) {
	ctx := r.Context()
	b, ok, err := s.cfg.Auth.GetBrand(ctx, owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the branding")
		return
	}
	out := map[string]any{"ok": true, "reseller": owner, "branding": nil, "shown": brandView(s.brandFor(ctx, owner))}
	if ok {
		own := brandView(b)
		own["panel_host"] = b.PanelHost
		if b.PanelHost != "" {
			// Empty: links in mail use the address.
			own["panel_host_problem"] = s.brandHostProblem(ctx, b.PanelHost)
		}
		out["branding"] = own
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/branding/settings?reseller=
func (s *Server) handleGetBrandSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if owner, ok := s.brandTarget(w, r, sess, r.URL.Query().Get("reseller")); ok {
		s.writeBrandSettings(w, r, owner)
	}
}

// POST /api/v1/branding/settings {reseller, name, color, color_dark,
// support_url, support_email, panel_host}: replaces everything but the
// pictures.
func (s *Server) handleSetBrandSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Reseller  string `json:"reseller"`
		PanelHost string `json:"panel_host"`
		panelauth.Brand
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	owner, ok := s.brandTarget(w, r, sess, body.Reseller)
	if !ok {
		return
	}
	ctx := r.Context()
	b := body.Brand
	b.Owner = owner
	b.Name = strings.TrimSpace(b.Name)
	b.Color = strings.ToLower(strings.TrimSpace(b.Color))
	b.ColorDark = strings.ToLower(strings.TrimSpace(b.ColorDark))
	b.SupportURL = strings.TrimSpace(b.SupportURL)
	b.SupportEmail = strings.TrimSpace(b.SupportEmail)
	b.PanelHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.PanelHost)), ".")
	if msg := brandProblem(b); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if b.PanelHost != "" {
		if code, msg := s.brandHostRefused(ctx, sess, b); msg != "" {
			writeErr(w, code, msg)
			return
		}
	}
	err := s.cfg.Auth.SaveBrand(ctx, b)
	if errors.Is(err, panelauth.ErrBrandHostTaken) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the branding")
		return
	}
	s.auditBrand(r, sess, owner, "ok set")
	s.writeBrandSettings(w, r, owner)
}

// brandProblem says what is wrong with the settings, if anything.
func brandProblem(b panelauth.Brand) string {
	switch {
	case b.Name == "":
		return "branding needs a name"
	case !utf8.ValidString(b.Name) || utf8.RuneCountInString(b.Name) > 60 ||
		strings.ContainsFunc(b.Name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return "the name is one line of at most 60 characters"
	case b.Color != "" && !brandColorRe.MatchString(b.Color), b.ColorDark != "" && !brandColorRe.MatchString(b.ColorDark):
		return "a colour is written as #1a2b3c"
	case b.SupportEmail != "" && !alertEmailRe.MatchString(b.SupportEmail):
		return "the support address is not an email address"
	case b.PanelHost != "" && !validHostName(b.PanelHost):
		return "the panel address is a host name such as panel.example.com, without https:// and a port"
	}
	if b.SupportURL != "" {
		u, err := url.Parse(b.SupportURL)
		if err != nil || len(b.SupportURL) > 300 || u.Scheme != "https" || u.User != nil || !validHostName(strings.ToLower(u.Hostname())) ||
			strings.ContainsFunc(b.SupportURL, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return "the support page is an address such as https://example.com/support"
		}
	}
	return ""
}

// brandHostRefused says why a panel address cannot be used. Resellers only
// get names in domains of their own accounts, so none takes another's.
func (s *Server) brandHostRefused(ctx context.Context, sess panelauth.Session, b panelauth.Brand) (int, string) {
	if b.Owner == "" {
		return http.StatusBadRequest, "the server's own branding needs no panel address: it shows wherever no reseller's does"
	}
	fqdn, _ := s.serverFQDN(ctx)
	if b.PanelHost == cmp.Or(fqdn, strings.ToLower(s.alerts.serverName())) {
		return http.StatusConflict, "this is the server's own name, which every customer uses"
	}
	if sess.Role == panelauth.RoleAdmin {
		return 0, ""
	}
	accts, err := s.cfg.Auth.ListManagedAccounts(ctx, panelauth.RoleReseller, b.Owner)
	if err != nil {
		return http.StatusInternalServerError, "could not read the accounts"
	}
	for _, a := range accts {
		var extras []string
		_ = json.Unmarshal([]byte(a.Domains), &extras)
		for _, d := range append(extras, a.Domain) {
			d = strings.ToLower(d)
			if d != "" && (b.PanelHost == d || strings.HasSuffix(b.PanelHost, "."+d)) {
				return 0, ""
			}
		}
	}
	return http.StatusForbidden, "the panel address must be in a domain of one of your accounts; an administrator can set another"
}

// DELETE /api/v1/branding/settings?reseller=: back to the server's branding,
// or to the panel's own name.
func (s *Server) handleDeleteBrand(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	owner, ok := s.brandTarget(w, r, sess, r.URL.Query().Get("reseller"))
	if !ok {
		return
	}
	if err := s.cfg.Auth.DeleteBrand(r.Context(), owner); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not remove the branding")
		return
	}
	s.auditBrand(r, sess, owner, "ok removed")
	s.writeBrandSettings(w, r, owner)
}

func brandKind(w http.ResponseWriter, r *http.Request) (string, bool) {
	kind := r.PathValue("kind")
	if !slices.Contains(brandKinds, kind) {
		writeErr(w, http.StatusNotFound, "a picture is a logo or an icon")
		return "", false
	}
	return kind, true
}

// PUT /api/v1/branding/images/{kind}?reseller=: the picture itself.
func (s *Server) handlePutBrandImage(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	owner, ok := s.brandTarget(w, r, sess, r.URL.Query().Get("reseller"))
	if !ok {
		return
	}
	kind, ok := brandKind(w, r)
	if !ok {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBrandImage))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			writeErr(w, http.StatusRequestEntityTooLarge, "the picture is larger than 512 KiB")
		} else {
			writeErr(w, http.StatusBadRequest, "the picture did not arrive whole")
		}
		return
	}
	contentType, msg := brandImageType(data)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if _, err := s.cfg.Auth.SetBrandImage(r.Context(), owner, kind, contentType, data); errors.Is(err, panelauth.ErrNoBrand) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the picture")
		return
	}
	s.auditBrand(r, sess, owner, "ok "+kind)
	s.writeBrandSettings(w, r, owner)
}

// brandImageType returns the type of a picture, or what is wrong with it.
// The type is that of the contents, never what the sender says. SVG is not
// among them: it can hold scripts.
func brandImageType(data []byte) (contentType, problem string) {
	conf, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", "the picture must be a PNG, JPEG or GIF"
	}
	if conf.Width < 1 || conf.Height < 1 || conf.Width > maxBrandSide || conf.Height > maxBrandSide || conf.Width*conf.Height > maxBrandPixels {
		return "", "the picture is too large: at most 2000 pixels a side, and about a million in all"
	}
	if _, _, err := image.Decode(bytes.NewReader(data)); err != nil {
		return "", "the picture is damaged"
	}
	return "image/" + format, ""
}

// DELETE /api/v1/branding/images/{kind}?reseller=
func (s *Server) handleDeleteBrandImage(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	owner, ok := s.brandTarget(w, r, sess, r.URL.Query().Get("reseller"))
	if !ok {
		return
	}
	kind, ok := brandKind(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Auth.DeleteBrandImage(r.Context(), owner, kind); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not remove the picture")
		return
	}
	s.auditBrand(r, sess, owner, "ok removed "+kind)
	s.writeBrandSettings(w, r, owner)
}

func (s *Server) auditBrand(r *http.Request, sess panelauth.Session, owner, status string) {
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "branding", cmp.Or(owner, "server"), peerIP(r).String(), status)
}
