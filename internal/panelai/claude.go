package panelai

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// DefaultModel is the model a new installation uses.
const DefaultModel = "claude-opus-5-5"

// DefaultBaseURL is Anthropic's API.
const DefaultBaseURL = "https://api.anthropic.com"

// MaxTokens bounds one answer of the model, thinking included.
const MaxTokens = 16000

var (
	modelRe = regexp.MustCompile(`^claude-[a-z0-9][a-z0-9.-]{0,62}$`)
	// earlierModel matches the models that do not check whether earlier
	// thinking still fits the conversation.
	earlierModel = regexp.MustCompile(`^claude-([0-9]|[a-z]+-[34]([.-]|$)|[a-z]+-5(-20[0-9]{6})?$|mythos-preview)`)
)

// ValidModel accepts Claude model ids.
func ValidModel(m string) bool { return modelRe.MatchString(m) }

// Efforts are the effort levels an admin may choose; "" leaves the model's
// own default.
var Efforts = []string{"", "low", "medium", "high", "xhigh", "max"}

// ClientConfig is what the panel's settings give the client.
type ClientConfig struct {
	APIKey   string
	BaseURL  string // "" is DefaultBaseURL
	ProxyURL string // "" uses the service's HTTPS_PROXY, if any
	// Timeout bounds one request to the provider; 0 is three minutes.
	Timeout time.Duration
	// HTTPClient replaces the client built from ProxyURL (tests).
	HTTPClient *http.Client
}

// CheckURL accepts the base URL and proxy URL settings.
func CheckURL(raw string, proxy bool) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("not a valid URL")
	}
	schemes := []string{"https"}
	if proxy {
		schemes = []string{"http", "https", "socks5", "socks5h"}
	} else if onThisMachine(u.Hostname()) {
		// A gateway on this machine may speak plain HTTP.
		schemes = append(schemes, "http")
	}
	for _, s := range schemes {
		if u.Scheme == s {
			if !proxy && u.User != nil {
				return errors.New("put no password in the URL")
			}
			return nil
		}
	}
	return fmt.Errorf("the URL must start with %s://", strings.Join(schemes, ":// or "))
}

// CheckRoute refuses a proxy elsewhere in front of a gateway that speaks
// plain HTTP: the key and the conversations would pass it unencrypted.
func CheckRoute(base, proxy string) error {
	b, err := url.Parse(base)
	if err != nil {
		return err
	}
	p, err := url.Parse(proxy)
	if err != nil {
		return err
	}
	if b.Scheme == "http" && proxy != "" && !onThisMachine(p.Hostname()) {
		return errors.New("a gateway on this machine over plain HTTP cannot be reached through a proxy elsewhere; remove the proxy or use HTTPS")
	}
	return nil
}

// SameServer says whether two base URLs name the same server; "" is
// Anthropic's.
func SameServer(a, b string) bool {
	server := func(raw string) string {
		if raw == "" {
			raw = DefaultBaseURL
		}
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		return u.Scheme + "://" + strings.ToLower(u.Host)
	}
	return server(a) == server(b)
}

func onThisMachine(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// NewClient makes a client that takes nothing from the environment except
// a proxy: no other API key, base URL or headers can sneak in. It follows
// no redirects, so the key never goes to another host.
func NewClient(cfg ClientConfig) (anthropic.Client, error) {
	base := cfg.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	if err := CheckURL(base, false); err != nil {
		return anthropic.Client{}, fmt.Errorf("base URL: %w", err)
	}
	hc := cfg.HTTPClient
	if hc == nil {
		proxy := http.ProxyFromEnvironment
		if cfg.ProxyURL != "" {
			if err := CheckURL(cfg.ProxyURL, true); err != nil {
				return anthropic.Client{}, fmt.Errorf("proxy URL: %w", err)
			}
			if err := CheckRoute(base, cfg.ProxyURL); err != nil {
				return anthropic.Client{}, err
			}
			u, _ := url.Parse(cfg.ProxyURL)
			proxy = http.ProxyURL(u)
		}
		hc = &http.Client{
			Transport: &http.Transport{
				Proxy:               proxy,
				DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: 15 * time.Second,
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        4,
				IdleConnTimeout:     90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 3 * time.Minute
	}
	return anthropic.NewClient(
		option.WithoutEnvironmentDefaults(),
		option.WithoutOpenTelemetry(),
		option.WithHTTPClient(hc),
		option.WithBaseURL(base),
		option.WithAPIKey(cfg.APIKey),
		option.WithMaxRetries(2),
		option.WithRequestTimeout(timeout),
	), nil
}

// modelFeatures says which newer request features a model takes: short
// progress notes between tool calls (display "updates"), and dropping old
// thinking instead of failing when the prompt or the tools changed since it
// was made (block binding). Claude has checked that since the 5.1 and 5.5
// models and always fails since 5.6, so models this does not know yet get
// block binding as well: without it, a plan, a role's access or an update of
// the panel that changes the tools would end every open conversation.
func modelFeatures(model string) (updates, binding bool) {
	for _, p := range []string{"claude-opus-5-5", "claude-opus-5-6", "claude-sonnet-5-5", "claude-sonnet-5-6",
		"claude-fable-5", "claude-mythos-5"} {
		if model == p || strings.HasPrefix(model, p+"-") {
			updates = true
		}
	}
	return updates, !earlierModel.MatchString(model)
}

// Request is one turn's call to the model.
type Request struct {
	Model    string
	Effort   string
	Role     Roles
	System   string // the static part, cached
	Context  string // the conversation's own part
	Tools    []*Tool
	Messages []anthropic.BetaMessageParam
	// UserID is an opaque id of the login, for the provider's abuse checks.
	UserID string
}

// Params builds the request. The tools and the static system prompt come
// first and carry a cache breakpoint, so every login with the same role and
// access shares that cache; automatic caching covers the conversation.
// Declined requests are retried on the provider's fallback model.
func (r Request) Params() anthropic.BetaMessageNewParams {
	tools := make([]anthropic.BetaToolUnionParam, 0, len(r.Tools))
	for _, t := range r.Tools {
		props, required := t.Schema(r.Role)
		tp := anthropic.BetaToolParam{
			Name:        t.Name,
			Description: anthropic.String(t.Description),
			InputSchema: anthropic.BetaToolInputSchemaParam{
				Properties:  props,
				Required:    required,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}
		tools = append(tools, anthropic.BetaToolUnionParam{OfTool: &tp})
	}
	p := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(r.Model),
		MaxTokens: MaxTokens,
		System: []anthropic.BetaTextBlockParam{
			{Text: r.System, CacheControl: anthropic.NewBetaCacheControlEphemeralParam()},
			{Text: r.Context},
		},
		Messages:     r.Messages,
		Tools:        tools,
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
		Fallbacks:    anthropic.BetaFallbacksParamOfDefault(),
		Betas:        []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	}
	// Claude Haiku 4.5 refuses an effort level.
	if r.Effort != "" && !strings.HasPrefix(r.Model, "claude-haiku-4") {
		p.OutputConfig = anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffort(r.Effort)}
	}
	if r.UserID != "" {
		p.Metadata = anthropic.BetaMetadataParam{UserID: anthropic.String(r.UserID)}
	}
	if updates, binding := modelFeatures(r.Model); updates || binding {
		var adaptive anthropic.BetaThinkingConfigAdaptiveParam
		if updates {
			adaptive.Display = anthropic.BetaThinkingConfigAdaptiveDisplayUpdates
			p.Betas = append(p.Betas, anthropic.AnthropicBetaThinkingDisplayUpdates2026_08_18)
		}
		if binding {
			adaptive.BlockBinding = anthropic.BetaThinkingBlockBindingParam{
				PrefixMismatchBehavior: anthropic.BetaThinkingPrefixMismatchBehaviorDropBlock,
			}
			p.Betas = append(p.Betas, anthropic.AnthropicBetaThinkingBindingControls2026_08_01)
		}
		p.Thinking = anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &adaptive}
	}
	return p
}

// Usage is what one answer cost, in tokens.
type Usage struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheWrite int64 `json:"cache_write"`
	CacheRead  int64 `json:"cache_read"`
}

// UsageOf sums every attempt of an answer: a fallback is billed too.
func UsageOf(m *anthropic.BetaMessage) Usage {
	if len(m.Usage.Iterations) > 0 {
		var u Usage
		for _, it := range m.Usage.Iterations {
			u.Input += it.InputTokens
			u.Output += it.OutputTokens
			u.CacheWrite += it.CacheCreationInputTokens
			u.CacheRead += it.CacheReadInputTokens
		}
		return u
	}
	return Usage{Input: m.Usage.InputTokens, Output: m.Usage.OutputTokens,
		CacheWrite: m.Usage.CacheCreationInputTokens, CacheRead: m.Usage.CacheReadInputTokens}
}

// Units weighs tokens by their price relative to an uncached input token,
// as Claude's prices are set: output 5, writing the cache 1.25, reading it
// at most 0.1. Monthly limits count these units.
func (u Usage) Units() int64 {
	return u.Input + u.Output*5 + (u.CacheWrite*5+3)/4 + (u.CacheRead+9)/10
}

// ExplainError says in plain words why a call to the provider failed,
// without the key or the request.
func ExplainError(err error) string {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		switch code := apiErr.StatusCode; {
		case code == http.StatusUnauthorized:
			return "the AI provider did not accept the API key; an administrator must check the AI settings"
		case code == http.StatusForbidden:
			return "the API key may not do this; an administrator must check the AI settings"
		case code == http.StatusNotFound:
			return "the AI provider does not offer the model in the AI settings"
		case code == http.StatusRequestEntityTooLarge:
			return "this conversation is too long for the model; start a new one"
		case code == http.StatusTooManyRequests:
			return "the AI provider's rate limit was reached; try again in a minute"
		case code >= 500:
			return "the AI provider is overloaded or down; try again later"
		case code == http.StatusBadRequest:
			msg := apiErr.Message
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return "the AI provider refused the request: " + msg
		default:
			return fmt.Sprintf("the AI provider answered with error %d", code)
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "the AI provider took too long to answer"
	}
	if errors.Is(err, context.Canceled) {
		return "stopped"
	}
	return "the AI provider could not be reached"
}

// CheckKey asks the provider about the model, which costs nothing: it
// shows whether the key works and the model exists.
func CheckKey(ctx context.Context, c anthropic.Client, model string) error {
	_, err := c.Models.Get(ctx, model, anthropic.ModelGetParams{})
	return err
}
