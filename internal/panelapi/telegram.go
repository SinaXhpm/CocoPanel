package panelapi

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Reports to Telegram. An alert is marked as reported before it is sent, and
// comes up again only with the next reminder. So a report Telegram did not
// take waits in panel_meta "telegram_waiting" and is sent again with every
// round of checks, in order, for a day.

const (
	// Telegram takes 4096 characters; bytes are never fewer than those. The
	// rest is room for the note a late report starts with.
	telegramPartMax  = 3900
	telegramPartsMax = 5
	telegramWaitMax  = 20
	telegramWaitKeep = 24 * time.Hour
)

type telegramWaiting struct {
	At   int64  `json:"at"`
	Text string `json:"text"`
}

func telegramOn(st panelauth.AlertSettings) bool {
	return st.TelegramToken != "" && st.TelegramChat != ""
}

// telegramParts splits a report into messages Telegram takes, between lines
// where it can. A report too long even for that says where the rest is.
func telegramParts(text string) []string {
	var parts []string
	for {
		text = strings.TrimLeft(text, "\n")
		if strings.TrimSpace(text) == "" {
			return parts
		}
		if len(parts) == telegramPartsMax {
			parts[len(parts)-1] += "\n… The rest is in the panel under Monitoring."
			return parts
		}
		if len(text) <= telegramPartMax {
			return append(parts, text)
		}
		cut := strings.LastIndexByte(text[:telegramPartMax], '\n')
		if cut <= 0 {
			for cut = telegramPartMax; !utf8.RuneStart(text[cut]); {
				cut--
			}
		}
		parts, text = append(parts, text[:cut]), text[cut:]
	}
}

func (s *Server) telegramWaitingList(ctx context.Context) []telegramWaiting {
	var list []telegramWaiting
	if raw, err := s.cfg.Auth.GetMeta(ctx, "telegram_waiting"); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	return list
}

func (s *Server) saveTelegramWaiting(ctx context.Context, list []telegramWaiting) error {
	// Also when the request that asked for this check is gone.
	ctx = context.WithoutCancel(ctx)
	if len(list) == 0 {
		return s.cfg.Auth.DeleteMeta(ctx, "telegram_waiting")
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.cfg.Auth.SetMeta(ctx, "telegram_waiting", string(raw))
}

// reportTelegram sends a report after those still waiting. What Telegram
// does not take waits for the next round.
func (s *Server) reportTelegram(ctx context.Context, st panelauth.AlertSettings, text string, now time.Time) error {
	list := s.telegramWaitingList(ctx)
	for _, p := range telegramParts(text) {
		list = append(list, telegramWaiting{At: now.Unix(), Text: p})
	}
	// Saved first: a panel that stops here sends it later rather than never.
	if err := s.saveTelegramWaiting(ctx, list); err != nil {
		return err
	}
	return s.flushTelegram(ctx, st, list, now)
}

// retryTelegram sends what waits and corrects the last report's result.
func (s *Server) retryTelegram(ctx context.Context, st panelauth.AlertSettings, now time.Time) {
	list := s.telegramWaitingList(ctx)
	if len(list) == 0 {
		return
	}
	if !telegramOn(st) {
		_ = s.saveTelegramWaiting(ctx, nil)
		return
	}
	res := errText(s.flushTelegram(ctx, st, list, now))
	var last struct {
		Time    int64             `json:"time"`
		Subject string            `json:"subject"`
		Results map[string]string `json:"results"`
	}
	raw, err := s.cfg.Auth.GetMeta(ctx, "alert_delivery")
	if err != nil || json.Unmarshal([]byte(raw), &last) != nil || last.Results["telegram"] == "" {
		return
	}
	last.Results["telegram"] = res
	if out, err := json.Marshal(last); err == nil {
		_ = s.cfg.Auth.SetMeta(ctx, "alert_delivery", string(out))
	}
}

// flushTelegram sends the list in order until Telegram refuses one, and
// keeps the rest: at most a day, and the newest telegramWaitMax.
func (s *Server) flushTelegram(ctx context.Context, st panelauth.AlertSettings, list []telegramWaiting, now time.Time) error {
	for len(list) > 0 && (len(list) > telegramWaitMax || now.Unix()-list[0].At > int64(telegramWaitKeep/time.Second)) {
		list = list[1:]
	}
	var err error
	for len(list) > 0 {
		text := list[0].Text
		if at := time.Unix(list[0].At, 0); now.Sub(at) >= time.Minute {
			text = "Late, from " + at.Format("2006-01-02 15:04") + ":\n" + text
		}
		if err = s.sendTelegram(ctx, st, text); err != nil {
			break
		}
		list = list[1:]
	}
	if saveErr := s.saveTelegramWaiting(ctx, list); err == nil {
		err = saveErr
	}
	return err
}
