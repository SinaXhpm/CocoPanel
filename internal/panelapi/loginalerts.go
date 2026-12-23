package panelapi

import (
	"cmp"
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Login alerts. A sign-in with the password or a passkey from a network
// (IPv4 /24, IPv6 /64) the login has not used in the last 90 days is mailed
// to the login's contact address; a login's first sign-in is only recorded.
// They go out even when alerts are off, like password resets. Login links
// ("log in as", billing single sign-on) are opened by someone who signed in
// themselves, and API tokens make no sign-in, so neither counts.

// How a login signed in, as the mail says it.
const (
	withPassword = "its password"
	withPasskey  = "a passkey"
)

type noticeJobs struct {
	wg sync.WaitGroup
}

// noteSignIn records the network of a sign-in and mails a notice when it is
// new for the login. Mail goes out in the background, so a slow mail server
// does not hold the sign-in up.
func (s *Server) noteSignIn(ctx context.Context, username, with string, ip netip.Addr, now time.Time) {
	if !ip.IsValid() {
		return
	}
	notice, err := s.cfg.Auth.NoteLoginNetwork(ctx, username, ip, now)
	if err != nil || !notice {
		return
	}
	u, err := s.cfg.Auth.GetUser(ctx, username)
	if err != nil || u.Email == "" {
		return
	}
	ctx = context.WithoutCancel(ctx)
	s.notices.wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		b := s.brandFor(ctx, s.brandOwner(ctx, u.Role, u.Username, u.Owner))
		server := cmp.Or(s.brandPanelHost(ctx, b), s.alerts.serverName())
		subject, text := loginAlertText(u.Username, server, with, ip, now)
		result := "sent"
		if err := s.sendMailTo(ctx, u, subject, text); err != nil {
			result = "failed"
		}
		_ = s.cfg.Auth.AppendAudit(ctx, u.Username, u.Role, "login-alert", u.Username, ip.String(), result)
	})
}

// loginAlertText says when and from where, and what to do. It has no link to
// the panel:
// a mail with a sign-in link is what phishing looks like.
func loginAlertText(username, server, with string, ip netip.Addr, at time.Time) (string, string) {
	subject := "New sign-in to your panel login " + username
	text := "Your panel login " + username + " on " + server + " was signed in to with " + with + "\n" +
		"on " + at.UTC().Format("2006-01-02 15:04") + " UTC from " + ip.Unmap().String() + ".\n" +
		"It had not signed in from that network (" + panelauth.LoginNetwork(ip) + ") in the last 90 days.\n\n" +
		"If this was you, there is nothing to do.\n\n" +
		"If it was not you:\n" +
		"  1. Sign in to the panel the way you usually do and change the password.\n" +
		"     A new password also ends every other session of this login.\n" +
		"     For a hosting account it is the SSH and FTP password too.\n" +
		"  2. If you cannot sign in, ask your hosting provider to change the\n" +
		"     password and end the login's sessions.\n" +
		"  3. Turn on two-factor authentication, and remove the passkeys and API\n" +
		"     tokens you do not know: a new password leaves them as they are.\n\n" +
		"This message has no link to the panel on purpose: open it the way you always do."
	return subject, text
}
