package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The null-route hook. Only the provider can stop a flood that is larger
// than the server's link, and each takes such requests its own way. So the
// administrator writes a script, /etc/coco/hooks/null-route, and the agent
// runs it for the guard's long bans: "add ADDRESS" when one starts and
// "remove ADDRESS" when it ends or is lifted. Bans for a single site behind
// Cloudflare, and Cloudflare's own addresses, are never passed on.

const (
	nullRouteKey = "null_route"
	// The agent takes this many addresses at once.
	nullRouteBatch   = 20
	nullRouteBatches = 3

	nullRouteMinSecs = 900
	nullRouteMaxSecs = 7 * 24 * 3600
	nullRouteMostMax = 1000
	// The script may fail this long before admins get an alert.
	nullRouteAlertAfter = 15 * time.Minute
)

type nullRouteSettings struct {
	On bool `json:"on"`
	// MinSecs is the shortest ban that is passed on, Max the most addresses
	// at once.
	MinSecs int64 `json:"min_secs"`
	Max     int   `json:"max"`
	// Left tells that addresses may still have to be taken back.
	Left     bool   `json:"left"`
	Error    string `json:"error"`
	ErrorAt  int64  `json:"error_at"`
	SyncedAt int64  `json:"synced_at"`
}

func (n nullRouteSettings) active() bool { return n.On || n.Left }

func (s *Server) loadNullRoute(ctx context.Context) (nullRouteSettings, error) {
	n := nullRouteSettings{MinSecs: 24 * 3600, Max: 100}
	raw, err := s.cfg.Auth.GetMeta(ctx, nullRouteKey)
	if err == nil && raw != "" {
		err = json.Unmarshal([]byte(raw), &n)
	}
	return n, err
}

// noteNullRoute changes the stored settings.
func (s *Server) noteNullRoute(ctx context.Context, change func(*nullRouteSettings)) (nullRouteSettings, error) {
	s.upstream.meta.Lock()
	defer s.upstream.meta.Unlock()
	n, err := s.loadNullRoute(ctx)
	if err != nil {
		return n, err
	}
	change(&n)
	raw, err := json.Marshal(n)
	if err != nil {
		return n, err
	}
	return n, s.cfg.Auth.SetMeta(ctx, nullRouteKey, string(raw))
}

// callNullRoute runs the script through the agent; without addresses it
// only checks it.
func (s *Server) callNullRoute(ctx context.Context, add, remove []string) (agentclient.NullRouteResult, error) {
	var out agentclient.NullRouteResult
	if err := s.agentReady(); err != nil {
		return out, err
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.NullRouteRequest{
		Action: "null-route", Owner: "root", Add: add, Remove: remove, Generation: 1})
	if err != nil {
		return out, errors.New(agentReason(err, "the server could not run the script"))
	}
	if json.Unmarshal(resp.Details, &out) != nil {
		return out, errors.New("the server sent an answer the panel does not understand")
	}
	if !out.Script {
		return out, errors.New("the script cannot run: " + cleanLine(out.Reason))
	}
	return out, nil
}

// nullRouteWants picks the bans to pass on: whole-server bans of at least
// MinSecs, those already passed on first, then the longest, at most Max.
func nullRouteWants(n nullRouteSettings, bans []upstreamBan, have []panelauth.UpstreamBlock, now time.Time) map[string]int64 {
	out := map[string]int64{}
	if !n.On {
		return out
	}
	passed := map[string]bool{}
	for _, r := range have {
		passed[r.Source] = true
	}
	for _, old := range []bool{true, false} {
		for _, b := range bans {
			source := sourceText(b.Source)
			if b.Site != "" || passed[source] != old || b.Secs < n.MinSecs || len(out) >= n.Max ||
				!old && b.Until < now.Add(upstreamShortest).Unix() {
				continue
			}
			out[source] = b.Until
		}
	}
	return out
}

// syncNullRoute gives the script what came and went since the last round.
// known is false when the guard's list could not be read: then only what
// has ended goes. The caller holds s.upstream.sync.
func (s *Server) syncNullRoute(ctx context.Context, bans []upstreamBan, known bool, now time.Time) error {
	n, err := s.loadNullRoute(ctx)
	if err != nil {
		return err
	}
	have, err := s.cfg.Auth.ListUpstreamBlocks(ctx, panelauth.UpstreamNullRoute, "")
	if err != nil {
		return err
	}
	// Routes the script set on the server itself are gone after a restart
	// of the server, so each block notes in which one it was added.
	boot := s.bootID()
	wants := nullRouteWants(n, bans, have, now)
	if !known {
		clear(wants)
		for _, r := range have {
			if n.On && r.Until > now.Unix() {
				wants[r.Source] = r.Until
			}
		}
	}
	rows := map[string]panelauth.UpstreamBlock{}
	var add, remove []string
	for _, r := range have {
		rows[r.Source] = r
		until, keep := wants[r.Source]
		if !keep {
			remove = append(remove, r.Source)
			continue
		}
		if until != r.Until {
			r.Until = until
			_ = s.cfg.Auth.UpdateUpstreamBlock(ctx, r)
			rows[r.Source] = r
		}
		if r.RemoteID == "" || r.RemoteID != boot {
			add = append(add, r.Source)
		}
		delete(wants, r.Source)
	}
	for _, b := range bans {
		source := sourceText(b.Source)
		until, wanted := wants[source]
		if !wanted {
			continue
		}
		delete(wants, source)
		r := panelauth.UpstreamBlock{Kind: panelauth.UpstreamNullRoute, Source: source, Until: until, Created: now.Unix()}
		if r.ID, err = s.cfg.Auth.AddUpstreamBlock(ctx, r); err != nil {
			return err
		}
		rows[source] = r
		add = append(add, source)
	}

	first := error(nil)
	left := len(remove)
	start := time.Now()
	for range nullRouteBatches {
		if len(add)+len(remove) == 0 || time.Since(start) > upstreamSyncTime {
			break
		}
		gone := remove[:min(len(remove), nullRouteBatch)]
		came := add[:min(len(add), nullRouteBatch-len(gone))]
		remove, add = remove[len(gone):], add[len(came):]
		res, err := s.callNullRoute(ctx, came, gone)
		if err != nil {
			first = err
			break
		}
		for _, source := range res.Done {
			r, ok := rows[source]
			switch {
			case !ok:
			case slices.Contains(gone, source):
				_ = s.cfg.Auth.DeleteUpstreamBlock(ctx, r.ID)
				left--
			default:
				if r.RemoteID = boot; boot == "" {
					r.RemoteID = "done"
				}
				_ = s.cfg.Auth.UpdateUpstreamBlock(ctx, r)
			}
		}
		for _, source := range slices.Concat(gone, came) {
			why, failed := res.Failed[source]
			if !failed {
				continue
			}
			if first == nil {
				first = errors.New(source + ": " + cleanLine(why))
			}
			if r := rows[source]; slices.Contains(gone, source) && now.Sub(time.Unix(r.Created, 0)) > upstreamGiveUp {
				_ = s.cfg.Auth.DeleteUpstreamBlock(ctx, r.ID)
				left--
			}
		}
	}
	_, err = s.noteNullRoute(ctx, func(cur *nullRouteSettings) {
		if cur.On == n.On {
			// Otherwise it was turned off (or on) during this round.
			cur.Left = left > 0
		}
		switch {
		case first == nil:
			cur.Error, cur.ErrorAt, cur.SyncedAt = "", 0, now.Unix()
		default:
			cur.Error = first.Error()
			if cur.ErrorAt == 0 {
				cur.ErrorAt = now.Unix()
			}
		}
	})
	if first != nil {
		return first
	}
	return err
}

// nullRouteAlert tells admins that the script has not worked for a while.
func (s *Server) nullRouteAlert(ctx context.Context, now time.Time, add func(key, sev, title, detail string)) {
	n, err := s.loadNullRoute(ctx)
	if err != nil || !n.active() || n.Error == "" || now.Sub(time.Unix(n.ErrorAt, 0)) < nullRouteAlertAfter {
		return
	}
	add("null-route", "warning", "The null-route script does not work",
		"Long bans are not passed on to your provider, or not taken back. The panel tries again every few minutes. Last error: "+n.Error)
}

func (s *Server) nullRouteView(ctx context.Context) (map[string]any, error) {
	n, err := s.loadNullRoute(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.Auth.ListUpstreamBlocks(ctx, panelauth.UpstreamNullRoute, "")
	if err != nil {
		return nil, err
	}
	blocks := []map[string]any{}
	for _, r := range rows {
		blocks = append(blocks, map[string]any{"source": r.Source, "until": r.Until, "done": r.RemoteID != ""})
	}
	return map[string]any{"ok": true, "on": n.On, "min_secs": n.MinSecs, "max": n.Max, "blocks": blocks,
		"error": n.Error, "synced_at": n.SyncedAt}, nil
}

// GET /api/v1/security/null-route (admins)
func (s *Server) handleGetNullRoute(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	out, err := s.nullRouteView(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the null-route settings")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/security/null-route {on, min_secs, max} (admins). It cannot
// be turned on without a script that can run. Turning it off takes the
// addresses back within a few minutes.
func (s *Server) handleSetNullRoute(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		On      *bool `json:"on"`
		MinSecs int64 `json:"min_secs"`
		Max     int   `json:"max"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil || body.On == nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx, ip := r.Context(), peerIP(r).String()
	if *body.On {
		if body.MinSecs < nullRouteMinSecs || body.MinSecs > nullRouteMaxSecs || body.Max < 1 || body.Max > nullRouteMostMax {
			writeErr(w, http.StatusBadRequest, "need a shortest ban of 15 minutes to 7 days and 1 to 1000 addresses")
			return
		}
		if s.cfg.GuardSocket == "" {
			s.guardErr(w, errGuardOff)
			return
		}
		if _, err := s.callNullRoute(ctx, nil, nil); err != nil {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "null-route", "host", ip, "failed")
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	_, err := s.noteNullRoute(ctx, func(n *nullRouteSettings) {
		// What was passed on is taken back by the next rounds.
		n.Left = n.Left || n.On
		if n.On = *body.On; n.On {
			n.MinSecs, n.Max = body.MinSecs, body.Max
		}
		n.Error, n.ErrorAt = "", 0
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the null-route settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "null-route", "host", ip, "ok "+onOff(*body.On))
	out, err := s.nullRouteView(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the null-route settings")
		return
	}
	writeJSON(w, http.StatusOK, out)
}
