package panelapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

var (
	alertEmailRe    = regexp.MustCompile(`^[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	alertHostRe     = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`)
	telegramTokenRe = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,80}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,32})$`)
)

func (s *Server) alertClient() *http.Client {
	if s.cfg.AlertHTTPClient != nil {
		return s.cfg.AlertHTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// cause drops the URL Go puts in network errors: Telegram's URL holds the
// bot token, and a webhook URL may hold a secret too.
func cause(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// deliver sends a report everywhere it should go and records the result.
// telegram sends it there.
func (s *Server) deliver(ctx context.Context, st panelauth.AlertSettings, subject, text string, payload map[string]any, telegram func(text string) error) map[string]string {
	results := map[string]string{}
	if len(st.Emails) > 0 {
		results["email"] = errText(s.sendAlertEmail(ctx, st, productName, subject, text))
	}
	if telegramOn(st) {
		results["telegram"] = errText(telegram(subject + "\n\n" + text))
	}
	if st.WebhookURL != "" {
		payload["subject"], payload["text"] = subject, text
		results["webhook"] = errText(s.sendWebhook(ctx, st, payload))
	}
	if raw, err := json.Marshal(map[string]any{"time": time.Now().Unix(), "subject": subject, "results": results}); err == nil {
		_ = s.cfg.Auth.SetMeta(ctx, "alert_delivery", string(raw))
	}
	for channel, res := range results {
		if res != "ok" {
			_ = s.cfg.Auth.AppendAudit(ctx, "system", "system", "alert-delivery", channel, "", "failed")
		}
	}
	return results
}

// sendAlertEmail mails st.Emails under the name of name.
func (s *Server) sendAlertEmail(ctx context.Context, st panelauth.AlertSettings, name, subject, text string) error {
	if st.MailVia == "smtp" {
		return s.sendSMTP(ctx, st, name, subject, text)
	}
	apply := s.agentApply()
	if apply == nil {
		return errors.New("the agent is not available to send mail")
	}
	req := agentclient.SendAlertMailRequest{Action: "send-alert-mail", Owner: "root",
		To: st.Emails, Subject: subject, Body: text, Generation: 1}
	if name != productName {
		req.FromName = name
	}
	_, err := apply(ctx, req)
	return err
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// buildMail is a message to admins or customers. The subject is made by the
// panel; anything outside plain ASCII is replaced, so it stays one header.
func buildMail(from mail.Address, to []string, subject, text, server string) []byte {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, subject)
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d.%s@%s>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n"+
		"Auto-Submitted: auto-generated\r\n\r\n",
		from.String(), strings.Join(to, ", "), clean, time.Now().UTC().Format(time.RFC1123Z), time.Now().Unix(), randomHex(6), server)
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	_ = qp.Close()
	return b.Bytes()
}

// sendSMTP sends through the admin's mail server: TLS from the start, or
// STARTTLS (required when offered as the setting), and a login only over
// TLS.
func (s *Server) sendSMTP(ctx context.Context, st panelauth.AlertSettings, name, subject, text string) error {
	port := st.SMTPPort
	if port == 0 {
		port = 587
	}
	addr := net.JoinHostPort(st.SMTPHost, strconv.Itoa(port))
	tlsCfg := &tls.Config{ServerName: st.SMTPHost, MinVersion: tls.VersionTLS12}
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if st.SMTPSecurity == "tls" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tlsCfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, st.SMTPHost)
	if err != nil {
		return err
	}
	defer c.Close()
	server := s.alerts.serverName()
	hello := server
	if !alertHostRe.MatchString(hello) {
		hello = "localhost"
	}
	if err := c.Hello(hello); err != nil {
		return err
	}
	if st.SMTPSecurity == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the SMTP server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if st.SMTPUser != "" {
		if err := c.Auth(smtp.PlainAuth("", st.SMTPUser, st.SMTPPassword, st.SMTPHost)); err != nil {
			return fmt.Errorf("login: %w", err)
		}
	}
	from := st.SMTPFrom
	if from == "" {
		from = "coco-alerts@" + hello
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, to := range st.Emails {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("%s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMail(mail.Address{Name: name, Address: from}, st.Emails, subject, text, hello)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (s *Server) telegramAPI() string {
	if s.cfg.TelegramAPI != "" {
		return s.cfg.TelegramAPI
	}
	return "https://api.telegram.org"
}

// sendTelegram sends one message, which telegramParts keeps short enough.
func (s *Server) sendTelegram(ctx context.Context, st panelauth.AlertSettings, text string) error {
	body, _ := json.Marshal(map[string]any{"chat_id": st.TelegramChat, "text": text, "disable_web_page_preview": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.telegramAPI()+"/bot"+st.TelegramToken+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Telegram settings")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.alertClient().Do(req)
	if err != nil {
		return fmt.Errorf("Telegram did not answer: %w", cause(err))
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out)
	if !out.OK {
		if out.Description == "" {
			out.Description = resp.Status
		}
		return errors.New("Telegram: " + out.Description)
	}
	return nil
}

// sendWebhook posts the report as JSON. With a secret, the body is signed:
// X-Coco-Signature: sha256=<hex HMAC-SHA256 of the body>.
func (s *Server) sendWebhook(ctx context.Context, st panelauth.AlertSettings, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, st.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook address")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "cocopanel")
	if st.WebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(st.WebhookSecret))
		mac.Write(body)
		req.Header.Set("X-Coco-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.alertClient().Do(req)
	if err != nil {
		return fmt.Errorf("the webhook did not answer: %w", cause(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New("the webhook answered " + resp.Status)
	}
	return nil
}

// validWebhook allows https, and plain http only to this machine.
func validWebhook(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 500 || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// GET /api/v1/alerts/settings (admin)
func (s *Server) handleGetAlertSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.cfg.Auth.GetAlertSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the alert settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st})
}

// POST /api/v1/alerts/settings (admin). Empty smtp_password,
// telegram_token and webhook_secret keep the saved ones.
func (s *Server) handleSetAlertSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		panelauth.AlertSettings
		SMTPPassword  string `json:"smtp_password"`
		TelegramToken string `json:"telegram_token"`
		WebhookSecret string `json:"webhook_secret"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid alert settings")
		return
	}
	saved, err := s.cfg.Auth.GetAlertSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the alert settings")
		return
	}
	next := body.AlertSettings
	next.SMTPPassword, next.TelegramToken, next.WebhookSecret = saved.SMTPPassword, saved.TelegramToken, saved.WebhookSecret
	for _, f := range []struct {
		dst *string
		in  string
	}{{&next.SMTPPassword, body.SMTPPassword}, {&next.TelegramToken, body.TelegramToken}, {&next.WebhookSecret, body.WebhookSecret}} {
		if v := strings.TrimSpace(f.in); v != "" {
			*f.dst = v
		}
	}
	if msg := validateAlertSettings(&next); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if err := s.cfg.Auth.SaveAlertSettings(r.Context(), next); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the alert settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "alert-settings", "server", peerIP(r).String(), "ok")
	next, _ = s.cfg.Auth.GetAlertSettings(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": next})
}

// validateAlertSettings checks and tidies the settings; it returns what is
// wrong, in plain words, or "".
func validateAlertSettings(st *panelauth.AlertSettings) string {
	var emails []string
	for _, e := range st.Emails {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if len(e) > 254 || !alertEmailRe.MatchString(e) {
			return e + " is not a mail address"
		}
		emails = append(emails, e)
	}
	if len(emails) > 10 {
		return "alerts go to at most 10 addresses"
	}
	st.Emails = emails
	if st.Emails == nil {
		st.Emails = []string{}
	}
	if st.MailVia != "server" && st.MailVia != "smtp" {
		return "mail goes through this server or an SMTP server"
	}
	st.SMTPHost, st.SMTPUser, st.SMTPFrom = strings.TrimSpace(st.SMTPHost), strings.TrimSpace(st.SMTPUser), strings.TrimSpace(st.SMTPFrom)
	if st.MailVia == "smtp" {
		_, ipErr := netip.ParseAddr(st.SMTPHost)
		if st.SMTPHost == "" || len(st.SMTPHost) > 253 || (!alertHostRe.MatchString(st.SMTPHost) && ipErr != nil) {
			return "enter the SMTP server's name"
		}
		if st.SMTPPort < 1 || st.SMTPPort > 65535 {
			return "the SMTP port must be between 1 and 65535"
		}
		if st.SMTPSecurity != "starttls" && st.SMTPSecurity != "tls" && st.SMTPSecurity != "none" {
			return "SMTP security is starttls, tls or none"
		}
		if len(st.SMTPUser) > 256 {
			return "the SMTP user name is too long"
		}
		if st.SMTPFrom != "" && !alertEmailRe.MatchString(st.SMTPFrom) {
			return "the sender address is not a mail address"
		}
	}
	st.TelegramChat = strings.TrimSpace(st.TelegramChat)
	if st.TelegramChat != "" && !telegramChatRe.MatchString(st.TelegramChat) {
		return "the Telegram chat is a number (for example -1001234567890) or @channelname"
	}
	if st.TelegramToken != "" && !telegramTokenRe.MatchString(st.TelegramToken) {
		return "the Telegram bot token looks like 123456789:AA... from @BotFather"
	}
	st.WebhookURL = strings.TrimSpace(st.WebhookURL)
	if st.WebhookURL != "" && !validWebhook(st.WebhookURL) {
		return "the webhook address must start with https:// (plain http only to this machine)"
	}
	if len(st.WebhookSecret) > 256 || len(st.SMTPPassword) > 256 {
		return "a secret is too long"
	}
	if st.SummaryHour < 0 || st.SummaryHour > 23 {
		return "the summary hour is 0 to 23"
	}
	if st.DiskWarn < 50 || st.DiskWarn >= st.DiskHigh || st.DiskHigh >= st.DiskCritical || st.DiskCritical > 99 {
		return "disk levels must rise, from at least 50 to at most 99 percent"
	}
	if st.MailQueueMax < 10 || st.MailQueueMax > 1000000 {
		return "the mail queue level is 10 to 1000000 messages"
	}
	if st.ReminderHours < 0 || st.ReminderHours > 168 {
		return "reminders come every 0 (never) to 168 hours"
	}
	return ""
}

// POST /api/v1/alerts/test (admin): a test message on every channel.
func (s *Server) handleTestAlerts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.cfg.Auth.GetAlertSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the alert settings")
		return
	}
	server := s.alerts.serverName()
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	results := s.deliver(ctx, st, "CocoPanel "+server+": test alert",
		"This is a test from CocoPanel. Alerts about this server will arrive here.\n",
		map[string]any{"server": server, "kind": "test"},
		func(text string) error { return s.sendTelegram(ctx, st, text) })
	if len(results) == 0 {
		writeErr(w, http.StatusBadRequest, "no channel is set up: add an email address, Telegram or a webhook first")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "alert-test", "server", peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}
