package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func (e *alertEnv) takeTelegrams() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.telegrams
	e.telegrams = nil
	return out
}

func (e *alertEnv) setTelegramOff(off bool) {
	e.mu.Lock()
	e.telegramOff = off
	e.mu.Unlock()
}

func (e *alertEnv) telegramResult(t *testing.T) string {
	t.Helper()
	var d struct {
		Results map[string]string `json:"results"`
	}
	raw, _ := e.auth.GetMeta(context.Background(), "alert_delivery")
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatal(err)
	}
	return d.Results["telegram"]
}

// A report Telegram does not take is sent again until it does, in order and
// once, and says that it is late.
func TestTelegramReportsWait(t *testing.T) {
	e := newAlertEnv(t)
	ctx := context.Background()
	now := time.Now()
	check := func(at time.Time) {
		t.Helper()
		if _, err := e.srv.checkAlerts(ctx, at); err != nil {
			t.Fatal(err)
		}
	}

	e.setTelegramOff(true)
	check(now)
	if got := e.takeTelegrams(); len(got) != 0 || !strings.Contains(e.telegramResult(t), "Too Many Requests") {
		t.Fatalf("sent %d, result %q", len(got), e.telegramResult(t))
	}
	// Still down, with news: a disk gets worse. Mail went out both times.
	e.mu.Lock()
	e.diskUsed = 96
	e.mu.Unlock()
	check(now.Add(5 * time.Minute))
	check(now.Add(10 * time.Minute))
	if m, _, _ := e.counts(); m != 2 {
		t.Fatalf("%d mails", m)
	}

	e.setTelegramOff(false)
	check(now.Add(15 * time.Minute))
	got := e.takeTelegrams()
	if len(got) != 2 {
		t.Fatalf("%d late reports: %q", len(got), got)
	}
	if !strings.HasPrefix(got[0], "Late, from "+now.Format("2006-01-02 15:04")+":\nCocoPanel web1.example.net: 4 new problems") ||
		!strings.Contains(got[1], "[CRITICAL] Disk / is 96% full") {
		t.Fatalf("late reports: %q", got)
	}
	if r := e.telegramResult(t); r != "ok" {
		t.Fatalf("result after the retry: %q", r)
	}
	check(now.Add(20 * time.Minute))
	if got := e.takeTelegrams(); len(got) != 0 {
		t.Fatalf("sent again: %q", got)
	}
}

func TestTelegramWaitingListEnds(t *testing.T) {
	e := newAlertEnv(t)
	ctx := context.Background()
	st, err := e.auth.GetAlertSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.setTelegramOff(true)
	for i := range telegramWaitMax + 5 {
		if err := e.srv.reportTelegram(ctx, st, fmt.Sprintf("report %d", i), now); err == nil {
			t.Fatal("a refused report counted as sent")
		}
	}
	list := e.srv.telegramWaitingList(ctx)
	if len(list) != telegramWaitMax || list[0].Text != "report 5" {
		t.Fatalf("%d wait, first %+v", len(list), list[0])
	}
	// A day later they are old news.
	e.setTelegramOff(false)
	e.srv.retryTelegram(ctx, st, now.Add(telegramWaitKeep+time.Minute))
	if got := e.takeTelegrams(); len(got) != 0 || len(e.srv.telegramWaitingList(ctx)) != 0 {
		t.Fatalf("sent after a day: %q", got)
	}
	// With Telegram turned off nothing waits for the day it is turned on.
	e.setTelegramOff(true)
	_ = e.srv.reportTelegram(ctx, st, "report", now)
	off := st
	off.TelegramChat = ""
	e.srv.retryTelegram(ctx, off, now)
	if n := len(e.srv.telegramWaitingList(ctx)); n != 0 {
		t.Fatalf("%d still wait", n)
	}
	// The test message never waits.
	if err := e.srv.sendTelegram(ctx, st, "x"); err == nil || len(e.srv.telegramWaitingList(ctx)) != 0 {
		t.Fatalf("the test message waits (%v)", err)
	}
}

func TestTelegramParts(t *testing.T) {
	if got := telegramParts("one\ntwo\n"); len(got) != 1 || got[0] != "one\ntwo\n" {
		t.Fatalf("short: %q", got)
	}
	if got := telegramParts(" \n"); got != nil {
		t.Fatalf("empty: %q", got)
	}
	var b strings.Builder
	for i := range 200 {
		fmt.Fprintf(&b, "problem %03d %s\n", i, strings.Repeat("x", 60))
	}
	got := telegramParts(b.String())
	if len(got) != 4 {
		t.Fatalf("%d parts", len(got))
	}
	if strings.Join(got, "\n") != b.String() {
		t.Fatal("lines were lost or cut")
	}
	// One endless line: cut between characters. Too much: says so.
	for _, long := range []string{strings.Repeat("é", 5000), strings.Repeat("ж\n", 20000), strings.Repeat("\n", 5000) + "end"} {
		parts := telegramParts(long)
		if len(parts) == 0 || len(parts) > telegramPartsMax {
			t.Fatalf("%d parts", len(parts))
		}
		for _, p := range parts {
			if !utf8.ValidString(p) || len(p) > 4000 || strings.TrimSpace(p) == "" {
				t.Fatalf("a part of %d bytes, valid %v", len(p), utf8.ValidString(p))
			}
		}
		cut := len(strings.Join(parts, "")) < len(strings.ReplaceAll(long, "\n", ""))
		if cut != strings.HasSuffix(parts[len(parts)-1], "under Monitoring.") {
			t.Fatalf("cut %v, ends %q", cut, parts[len(parts)-1][len(parts[len(parts)-1])-40:])
		}
	}
}

func TestAlertMessageMostSeriousFirst(t *testing.T) {
	rep := alertReport{Opened: []panelauth.Alert{{Severity: "warning", Title: "w1"}, {Severity: "critical", Title: "c1"},
		{Severity: "high", Title: "h1"}, {Severity: "critical", Title: "c2"}}}
	_, text := alertMessage("srv", rep, false)
	last := -1
	for _, title := range []string{"c1", "c2", "h1", "w1"} {
		i := strings.Index(text, title)
		if i < last {
			t.Fatalf("%s comes too early:\n%s", title, text)
		}
		last = i
	}
	if rep.Opened[0].Title != "w1" {
		t.Fatal("the report itself was reordered")
	}
}
