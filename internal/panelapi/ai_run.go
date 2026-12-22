package panelapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/coco-panel/cocopanel/internal/panelai"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The AI assistant's turns. A turn runs in the background: the model
// answers, the tools it asks for run through the panel's own API as the
// person who chats, and their results go back, until the model is done or
// a change waits for that person's approval. Everything is stored after
// each step, so a turn that waits for approval survives a restart.

const (
	aiMaxSteps        = 25               // model answers per turn
	aiMaxRuns         = 6                // turns at once on the server
	aiRateWindow      = 10 * time.Minute // messages per login ...
	aiRateMax         = 20               // ... in this window
	aiCallTimeout     = 5 * time.Minute  // one answer of the provider, retries included
	aiTurnTimeout     = 20 * time.Minute // one whole turn
	aiToolTimeout     = 90 * time.Second // one tool call
	aiApprovalTTL     = time.Hour        // how long a change waits for approval
	aiResultLimit     = 32 << 10         // what one tool returns to the model
	aiAnswerLimit     = 4 << 20          // what the panel's API may answer a tool
	aiMaxMessages     = 400              // messages of a conversation
	aiTextLimit       = 16 << 10         // one message of the person
	aiKeepPerLogin    = 50               // conversations kept per login
	aiConversationTag = "conversation"
)

// aiState is what the panel keeps in memory for the assistant.
type aiState struct {
	mu      sync.Mutex
	running map[string]*aiRun      // by conversation
	byLogin map[string]string      // login -> its running conversation
	recent  map[string][]time.Time // login -> times of its last messages
	link    context.Context        // of the requests to the provider: see cutRequests
	cut     context.CancelFunc
	wg      sync.WaitGroup
	once    sync.Once
	ends    map[string]bool // methods and paths the tools may reach
}

type aiRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (st *aiState) init() {
	st.once.Do(func() {
		st.running, st.byLogin, st.recent = map[string]*aiRun{}, map[string]string{}, map[string][]time.Time{}
		st.ends = panelai.Endpoints()
		st.link, st.cut = context.WithCancel(context.Background())
	})
}

// providerLink ends when cutRequests is called. Whoever asks the provider
// takes it before reading the settings, so as not to miss a change of them.
func (st *aiState) providerLink() context.Context {
	st.init()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.link
}

// cutRequests ends the requests to the provider that are under way, after
// an admin changed the key, address or proxy, or turned the assistant off.
// Their turns read the settings again and go on with those: nothing more
// goes out the old way, such as past a new proxy.
func (st *aiState) cutRequests() {
	st.init()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.cut()
	st.link, st.cut = context.WithCancel(context.Background())
}

// aiPrincipal is whom the assistant acts for: the session of the request
// that started or approved the turn.
type aiPrincipal struct {
	sess   panelauth.Session
	remote string
	host   string
}

func principalOf(r *http.Request, sess panelauth.Session) aiPrincipal {
	return aiPrincipal{sess: panelauth.Session{Username: sess.Username, Role: sess.Role, Owner: sess.Owner,
		TOTPVerified: true, SourceIP: peerIP(r).String(), Via: sess.Via}, remote: r.RemoteAddr, host: r.Host}
}

type aiSessionKey struct{}

// withAISession marks an internal request as the assistant's, acting as
// sess. Nothing outside the panel can set a context value.
func withAISession(ctx context.Context, sess panelauth.Session) context.Context {
	return context.WithValue(ctx, aiSessionKey{}, sess)
}

func aiSessionFrom(ctx context.Context) (panelauth.Session, bool) {
	sess, ok := ctx.Value(aiSessionKey{}).(panelauth.Session)
	return sess, ok
}

// aiReaches is the last check on a request of the assistant: only the
// tools' own endpoints, never sign-in, tokens, passwords or the terminal,
// and never the assistant itself.
func (s *Server) aiReaches(r *http.Request) bool {
	s.ai.init()
	p := r.URL.Path
	return panelai.EndpointAllowed(s.ai.ends, r.Method, p) && !tokenBlocked(p) && !strings.HasPrefix(p, "/api/v1/ai")
}

// aiDo makes one call to the panel's API as the principal, through the
// same handlers, checks and audit log as a request from the browser.
func (s *Server) aiDo(ctx context.Context, p aiPrincipal, c panelai.Call) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, aiToolTimeout)
	defer cancel()
	var rd io.Reader
	if c.Body != nil {
		b, err := json.Marshal(c.Body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(withAISession(ctx, p.sess), c.Method, c.URL(), rd)
	if err != nil {
		return 0, nil, err
	}
	req.RemoteAddr, req.Host = p.remote, p.host
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := &cappedAnswer{answerBuffer: answerBuffer{header: http.Header{}, code: http.StatusOK}, max: aiAnswerLimit}
	s.mux.ServeHTTP(rec, req)
	if rec.over {
		return rec.code, nil, errors.New("the panel's answer was too large")
	}
	return rec.code, rec.body.Bytes(), nil
}

// cappedAnswer keeps at most max bytes of an answer.
type cappedAnswer struct {
	answerBuffer
	max  int
	over bool
}

func (c *cappedAnswer) Write(p []byte) (int, error) {
	if c.body.Len()+len(p) > c.max {
		c.over = true
		return 0, errors.New("answer too large")
	}
	return c.body.Write(p)
}

// aiPanel lets a change look at the account before it is proposed.
type aiPanel struct {
	s   *Server
	ctx context.Context
	p   aiPrincipal
}

func (a aiPanel) Do(c panelai.Call) (int, []byte, error) {
	if c.Method != http.MethodGet {
		return 0, nil, errors.New("a preview only reads")
	}
	return a.s.aiDo(a.ctx, a.p, c)
}

// aiAvailable says what the principal may use now: the access level and
// the plan's left-out features, or why the assistant is not available.
func (s *Server) aiAvailable(ctx context.Context, sess panelauth.Session, st panelauth.AISettings) (access string, disabled []string, why string) {
	if !st.Enabled || !st.APIKeySet {
		return "", nil, "the AI assistant is turned off on this server"
	}
	access = st.Access[sess.Role]
	if access != panelai.AccessRead && access != panelai.AccessChange {
		return "", nil, "the AI assistant is not available to this login"
	}
	if sess.Role == panelauth.RoleUser {
		disabled = s.disabledFeatures(ctx, sess.Username)
		if slices.Contains(disabled, "ai") {
			return "", nil, "your hosting plan does not include the AI assistant"
		}
	}
	if err := s.cfg.Auth.LoginActive(ctx, sess.Username, sess.Role); err != nil {
		return "", nil, "this login can no longer use the AI assistant"
	}
	return access, disabled, ""
}

func aiMonth(t time.Time) string { return t.UTC().Format("2006-01") }

// aiBudgetLeft says why a login may not start more work this month, if so.
func (s *Server) aiBudgetLeft(ctx context.Context, st panelauth.AISettings, sess panelauth.Session) string {
	month := aiMonth(time.Now())
	if limit := st.MonthlyUnits[sess.Role]; limit > 0 {
		if u, err := s.cfg.Auth.GetAIUsage(ctx, sess.Username, month); err != nil || u.Units >= limit {
			return "this login's monthly AI budget is used up; it starts again on the 1st (UTC)"
		}
	}
	if st.ServerMonthlyUnits > 0 {
		if _, total, err := s.cfg.Auth.AIUsageByLogin(ctx, month); err != nil || total.Units >= st.ServerMonthlyUnits {
			return "the server's monthly AI budget is used up; an administrator can raise it"
		}
	}
	return ""
}

// aiUserID is an opaque id of a login for the provider's abuse checks: it
// tells logins apart without naming them.
func (s *Server) aiUserID(ctx context.Context, username string) string {
	salt, err := s.cfg.Auth.GetMeta(ctx, "ai_user_salt")
	if err != nil {
		return ""
	}
	if salt == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		salt = hex.EncodeToString(b)
		if s.cfg.Auth.SetMeta(ctx, "ai_user_salt", salt) != nil {
			return ""
		}
	}
	m := hmac.New(sha256.New, []byte(salt))
	m.Write([]byte(username))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// aiStart registers a turn and runs it in the background. The caller holds
// s.ai.mu and has checked that the conversation is not running.
func (s *Server) aiStartLocked(p aiPrincipal, conv string, resume int64, extra []anthropic.BetaContentBlockParamUnion) {
	ctx, cancel := context.WithTimeout(context.Background(), aiTurnTimeout)
	run := &aiRun{cancel: cancel, done: make(chan struct{})}
	s.ai.running[conv] = run
	s.ai.byLogin[p.sess.Username] = conv
	s.ai.wg.Add(1)
	go func() {
		defer s.ai.wg.Done()
		defer close(run.done)
		defer cancel()
		status, note := s.aiTurn(ctx, p, conv, resume, extra)
		if errors.Is(ctx.Err(), context.Canceled) && status != "waiting" {
			note = "stopped"
		}
		_ = s.cfg.Auth.SetAIConversationState(context.Background(), conv, status, note, "")
		s.ai.mu.Lock()
		delete(s.ai.running, conv)
		if s.ai.byLogin[p.sess.Username] == conv {
			delete(s.ai.byLogin, p.sess.Username)
		}
		s.ai.mu.Unlock()
	}()
}

// aiTurn runs the model until it is done, needs approval, or must stop.
// With resume, it first settles the changes of that answer and adds extra
// (the person's next message) after their results. It returns the
// conversation's new status and why it stopped early.
func (s *Server) aiTurn(ctx context.Context, p aiPrincipal, conv string, resume int64, extra []anthropic.BetaContentBlockParamUnion) (string, string) {
	if resume > 0 {
		if err := s.aiFinishChanges(ctx, p, conv, resume, extra); err != nil {
			return "idle", err.Error()
		}
	}
	c, err := s.cfg.Auth.GetAIConversation(ctx, conv)
	if err != nil {
		return "idle", "the conversation is gone"
	}
	role := panelai.RoleBit(p.sess.Role)
	started := time.Unix(c.CreatedAt, 0).UTC().Format("2 January 2006")
	userID := s.aiUserID(ctx, p.sess.Username)
	var client anthropic.Client
	var conf panelai.ClientConfig
	for step := 0; step < aiMaxSteps; step++ {
		if ctx.Err() != nil {
			return "idle", "stopped"
		}
		// The settings are read again for every answer, so what an admin
		// changes counts for a turn at work too.
		link := s.ai.providerLink()
		st, err := s.cfg.Auth.GetAISettings(ctx)
		if err != nil {
			return "idle", "the AI settings cannot be read"
		}
		access, disabled, why := s.aiAvailable(ctx, p.sess, st)
		if why != "" {
			return "idle", why
		}
		if why := s.aiBudgetLeft(ctx, st, p.sess); why != "" {
			return "idle", why
		}
		if now := (panelai.ClientConfig{APIKey: st.APIKey, BaseURL: st.BaseURL, ProxyURL: st.ProxyURL}); now != conf {
			if client, err = panelai.NewClient(now); err != nil {
				return "idle", "the AI settings are not valid: " + err.Error()
			}
			conf = now
		}
		static, convText := panelai.SystemPrompt(role, access, started)
		history, err := s.aiHistory(ctx, conv)
		if err != nil {
			return "idle", "the conversation cannot be read"
		}
		req := panelai.Request{Model: st.Model, Effort: st.Effort, Role: role, System: static, Context: convText,
			Tools: panelai.ToolsFor(role, access, disabled), Messages: history, UserID: userID}
		callCtx, cancel := context.WithTimeout(ctx, aiCallTimeout)
		detach := context.AfterFunc(link, cancel)
		msg, err := client.Beta.Messages.New(callCtx, req.Params())
		detach()
		cancel()
		if err != nil && link.Err() != nil && ctx.Err() == nil {
			continue // cut off by a change of the settings: ask again with those
		}
		if err != nil {
			return "idle", panelai.ExplainError(err)
		}
		u := panelai.UsageOf(msg)
		_ = s.cfg.Auth.AddAIUsage(ctx, p.sess.Username, aiMonth(time.Now()), panelauth.AIUsage{Requests: 1, Input: u.Input,
			Output: u.Output, CacheWrite: u.CacheWrite, CacheRead: u.CacheRead, Units: u.Units()})

		if msg.StopReason == anthropic.BetaStopReasonRefusal {
			// A declined answer is discarded; a short note in its place keeps
			// the turns in order for the next message.
			declined := anthropic.BetaMessageParam{OfAssistant: &anthropic.BetaAssistantMessageParam{
				Content: []anthropic.BetaContentBlockParamUnion{anthropic.NewBetaTextBlock("I can't help with that request.")}}}
			if _, err := s.aiAppend(ctx, conv, declined); err != nil {
				return "idle", "the conversation cannot be saved"
			}
			return "idle", "the AI model declined this request"
		}
		seq, err := s.aiAppend(ctx, conv, msg.ToParam())
		if err != nil {
			return "idle", "the conversation cannot be saved"
		}
		var uses []anthropic.BetaContentBlockUnion
		for _, b := range msg.Content {
			if b.Type == "tool_use" {
				uses = append(uses, b)
			}
		}
		if len(uses) == 0 || msg.StopReason != anthropic.BetaStopReasonToolUse && msg.StopReason != anthropic.BetaStopReasonMaxTokens {
			switch msg.StopReason {
			case anthropic.BetaStopReasonMaxTokens:
				return "idle", "the answer was cut off because it got too long"
			case anthropic.BetaStopReasonModelContextWindowExceeded:
				return "idle", "this conversation is too long for the model; start a new one"
			case anthropic.BetaStopReasonPauseTurn:
				continue
			}
			return "idle", ""
		}
		if msg.StopReason == anthropic.BetaStopReasonMaxTokens {
			// A call cut off in the middle may be incomplete: none of them run,
			// and the model hears why.
			var blocks []anthropic.BetaContentBlockParamUnion
			for _, b := range uses {
				blocks = append(blocks, anthropic.NewBetaToolResultBlock(b.ID, "Your answer was cut off before this call was complete, so it did not run. Keep the next answer shorter.", true))
			}
			if _, err := s.aiAppend(ctx, conv, anthropic.NewBetaUserMessage(blocks...)); err != nil {
				return "idle", "the conversation cannot be saved"
			}
			continue
		}
		pending, err := s.aiRunTools(ctx, p, conv, seq, uses, role, access, disabled)
		if err != nil {
			return "idle", "the assistant's tool calls cannot be saved"
		}
		if pending > 0 {
			return "waiting", ""
		}
		if err := s.aiAppendResults(ctx, conv, seq, nil); err != nil {
			return "idle", "the conversation cannot be saved"
		}
	}
	return "idle", fmt.Sprintf("the assistant stopped after %d steps; ask it to go on if it is not done", aiMaxSteps)
}

// aiHistory loads the conversation as the provider takes it.
func (s *Server) aiHistory(ctx context.Context, conv string) ([]anthropic.BetaMessageParam, error) {
	msgs, err := s.cfg.Auth.AIMessages(ctx, conv, 0)
	if err != nil {
		return nil, err
	}
	out := make([]anthropic.BetaMessageParam, 0, len(msgs))
	for _, m := range msgs {
		var p anthropic.BetaMessageParam
		if err := json.Unmarshal([]byte(m.Content), &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// aiAppend stores a message after the others. A user message right after
// another user message (the last turn ended on tool results, or failed
// before the model answered) joins it: the provider wants turns to take
// turns, and no answer of the model came after it to keep unchanged.
func (s *Server) aiAppend(ctx context.Context, conv string, m anthropic.BetaMessageParam) (int64, error) {
	role := "assistant"
	if m.OfUser != nil {
		role = "user"
	} else if m.OfAssistant == nil {
		return 0, errors.New("only user and assistant messages are kept")
	}
	if role == "user" {
		msgs, err := s.cfg.Auth.AIMessages(ctx, conv, 0)
		if err != nil {
			return 0, err
		}
		if n := len(msgs); n > 0 && msgs[n-1].Role == "user" {
			var last anthropic.BetaMessageParam
			if err := json.Unmarshal([]byte(msgs[n-1].Content), &last); err != nil {
				return 0, err
			}
			if last.OfUser == nil {
				return 0, errors.New("a stored user message is damaged")
			}
			// Tool results must come first in a user message.
			merged := slices.Concat(last.OfUser.Content, m.OfUser.Content)
			slices.SortStableFunc(merged, func(a, b anthropic.BetaContentBlockParamUnion) int {
				return boolRank(a.OfToolResult == nil) - boolRank(b.OfToolResult == nil)
			})
			last.OfUser.Content = merged
			raw, err := json.Marshal(last)
			if err != nil {
				return 0, err
			}
			return msgs[n-1].Seq, s.cfg.Auth.ReplaceAIMessage(ctx, conv, msgs[n-1].Seq, string(raw))
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return 0, err
	}
	return s.cfg.Auth.AppendAIMessage(ctx, conv, role, string(raw))
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// aiRunTools runs the reads of one answer and records the changes it
// proposes. It returns how many changes wait for approval.
func (s *Server) aiRunTools(ctx context.Context, p aiPrincipal, conv string, seq int64, uses []anthropic.BetaContentBlockUnion,
	role panelai.Roles, access string, disabled []string) (int, error) {
	account := ""
	if p.sess.Role == panelauth.RoleUser {
		account = p.sess.Username
	}
	pending := 0
	for _, use := range uses {
		a := panelauth.AIAction{ID: panelauth.NewAIID(), Conversation: conv, MsgSeq: seq, ToolUseID: use.ID, Tool: use.Name,
			Kind: "read", CreatedAt: time.Now().Unix()}
		fail := func(msg string) {
			a.Status, a.Result, a.IsError = "failed", msg, true
		}
		t := panelai.Lookup(use.Name)
		switch {
		case t == nil:
			fail("There is no tool " + use.Name + ".")
		case !t.Available(role, access, disabled):
			if t.Kind == panelai.Change {
				a.Kind = "change"
			}
			fail("This login may not use " + use.Name + ".")
		default:
			if t.Kind == panelai.Change {
				a.Kind = "change"
			}
			in, err := t.Check(use.Input, role)
			if err != nil {
				fail(err.Error())
				break
			}
			call, err := t.BuildCall(in, account)
			if err != nil {
				fail(err.Error())
				break
			}
			if t.Kind == panelai.Read {
				code, body, err := s.aiDo(ctx, p, call)
				if err != nil {
					fail("The panel could not answer: " + err.Error())
					break
				}
				a.Result, a.IsError = aiRender(t, code, body)
				a.Status = "done"
				if a.IsError {
					a.Status = "failed"
				}
				a.Summary = aiReadSummary(t, in)
				break
			}
			if t.Prepare != nil {
				preview, err := t.Prepare(aiPanel{s: s, ctx: ctx, p: p}, in, &call)
				if err != nil {
					fail(err.Error())
					break
				}
				a.Preview = preview
			}
			raw, _ := json.Marshal(call)
			a.Call, a.Status = string(raw), "pending"
			a.Summary = t.Summary(in)
			if acct := in.Str(panelai.AccountParam); acct != "" && account == "" {
				a.Summary += " (account " + acct + ")"
			}
			pending++
		}
		if a.Summary == "" {
			a.Summary = use.Name
		}
		if err := s.cfg.Auth.AddAIAction(ctx, a); err != nil {
			return 0, err
		}
	}
	return pending, nil
}

func aiReadSummary(t *panelai.Tool, in panelai.Input) string {
	var parts []string
	for _, k := range []string{panelai.AccountParam, "domain", "path", "name", "address", "unit", "kind"} {
		if v := in.Str(k); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return t.Name
	}
	return t.Name + ": " + strings.Join(parts, ", ")
}

// aiRender turns the panel's answer into the model's tool result, with
// secrets masked and the size bounded.
func aiRender(t *panelai.Tool, code int, body []byte) (string, bool) {
	if code < 200 || code > 299 {
		msg := "the panel could not do this"
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return panelai.Redact(fmt.Sprintf("The panel refused (%d): %s", code, msg)), true
	}
	var text string
	if t.Render != nil && code == http.StatusOK {
		var err error
		if text, err = t.Render(body); err != nil {
			return err.Error(), true
		}
	} else {
		var v map[string]any
		if json.Unmarshal(body, &v) == nil {
			delete(v, "ok")
			b, _ := json.Marshal(v)
			text = string(b)
		} else {
			text = string(body)
		}
	}
	text = panelai.Redact(text)
	if len(text) > aiResultLimit {
		cut := aiResultLimit
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "\n[cut: the answer was longer than 32 KiB; ask for less, such as one domain, a smaller folder or fewer lines]"
	}
	if text == "" || text == "{}" {
		text = "Done."
	}
	return text, false
}

// aiAppendResults adds the results of one answer's tool calls, in the
// order of the calls, with extra (the person's next message) after them.
func (s *Server) aiAppendResults(ctx context.Context, conv string, seq int64, extra []anthropic.BetaContentBlockParamUnion) error {
	msgs, err := s.cfg.Auth.AIMessages(ctx, conv, seq-1)
	if err != nil || len(msgs) == 0 || msgs[0].Seq != seq {
		return errors.New("the answer with the tool calls is missing")
	}
	var answer struct {
		Content []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"content"`
	}
	if err := json.Unmarshal([]byte(msgs[0].Content), &answer); err != nil {
		return err
	}
	actions, err := s.cfg.Auth.AIActions(ctx, conv, seq)
	if err != nil {
		return err
	}
	var blocks []anthropic.BetaContentBlockParamUnion
	for _, b := range answer.Content {
		if b.Type != "tool_use" {
			continue
		}
		// A call without a stored result never ran: the panel stopped, or
		// it waited for an approval that did not come.
		text, isErr := "This call did not run; nothing was changed.", true
		for _, a := range actions {
			if a.ToolUseID == b.ID && a.Result != "" {
				text, isErr = a.Result, a.IsError
			}
		}
		blocks = append(blocks, anthropic.NewBetaToolResultBlock(b.ID, text, isErr))
	}
	blocks = append(blocks, extra...)
	_, err = s.aiAppend(ctx, conv, anthropic.NewBetaUserMessage(blocks...))
	return err
}

// aiFinishChanges runs the approved changes of one answer and settles the
// others, then adds every result of that answer to the conversation.
func (s *Server) aiFinishChanges(ctx context.Context, p aiPrincipal, conv string, seq int64, extra []anthropic.BetaContentBlockParamUnion) error {
	actions, err := s.cfg.Auth.AIActions(ctx, conv, seq)
	if err != nil {
		return errors.New("the assistant's tool calls cannot be read")
	}
	st, err := s.cfg.Auth.GetAISettings(ctx)
	if err != nil {
		return errors.New("the AI settings cannot be read")
	}
	access, disabled, why := s.aiAvailable(ctx, p.sess, st)
	role := panelai.RoleBit(p.sess.Role)
	ip := p.sess.SourceIP
	for _, a := range actions {
		if a.Kind != "change" {
			continue
		}
		switch a.Status {
		case "approved":
			t := panelai.Lookup(a.Tool)
			var call panelai.Call
			result, isErr := "", true
			switch {
			case why != "":
				result = "The change did not run: " + why + "."
			case t == nil || !t.Available(role, access, disabled):
				result = "The change did not run: this login may no longer use " + a.Tool + "."
			case json.Unmarshal([]byte(a.Call), &call) != nil || call.Method != t.Method:
				result = "The change did not run: its call is damaged."
			default:
				code, body, err := s.aiDo(ctx, p, call)
				if err != nil {
					result = "The change did not run: " + err.Error()
				} else {
					result, isErr = aiRender(t, code, body)
					if !isErr {
						result = "Done: " + a.Summary + ". The panel answered: " + result
					}
				}
			}
			status := "done"
			if isErr {
				status = "failed"
			}
			_ = s.cfg.Auth.FinishAIAction(ctx, a.ID, status, result, isErr)
			_ = s.cfg.Auth.AppendAudit(ctx, p.sess.Username, p.sess.Role, "ai-change", aiAuditTarget(a), ip, map[bool]string{true: "failed", false: "ok"}[isErr])
		case "declined":
			_ = s.cfg.Auth.FinishAIAction(ctx, a.ID, "declined", "The person declined this change; it was not made.", false)
		case "expired":
			_ = s.cfg.Auth.FinishAIAction(ctx, a.ID, "expired", "Nobody approved this change in time; it was not made.", false)
		}
	}
	return s.aiAppendResults(ctx, conv, seq, extra)
}

func aiAuditTarget(a panelauth.AIAction) string {
	t := a.Tool + ": " + panelai.Redact(a.Summary)
	if len(t) > 300 {
		t = t[:300]
		for len(t) > 0 && !utf8.ValidString(t) {
			t = t[:len(t)-1]
		}
	}
	return t
}
