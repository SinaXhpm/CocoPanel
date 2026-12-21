// Package panelai holds the parts of the panel's AI assistant that do not
// need the panel itself: the tools the assistant may use and the panel API
// call behind each one, the checks on what the model sends, the system
// prompt, the masking of secrets in what tools return, and the Claude
// client.
//
// The assistant has no powers of its own. Every tool is one fixed call to
// the panel's API, made as the person who is chatting, so every check of the
// API applies (ownership, plan features, roles). Tools that change
// something run only after that person approves them.
package panelai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Roles is the set of login roles a tool is offered to.
type Roles uint8

const (
	ForUser Roles = 1 << iota
	ForReseller
	ForAdmin

	ForAll   = ForUser | ForReseller | ForAdmin
	ForStaff = ForReseller | ForAdmin
)

// RoleBit is the bit of a panelauth role name; 0 for an unknown one.
func RoleBit(role string) Roles {
	switch role {
	case "user":
		return ForUser
	case "reseller":
		return ForReseller
	case "admin":
		return ForAdmin
	}
	return 0
}

// Kind says whether a tool only reads or changes something.
type Kind uint8

const (
	Read Kind = iota
	Change
)

// Access levels of a role, from the admin's settings.
const (
	AccessOff    = "off"
	AccessRead   = "read"
	AccessChange = "change"
)

// AccountArg says how a tool names the account it works on.
type AccountArg uint8

const (
	// NoAccount: the call names no account (server-wide, or the caller's
	// own address).
	NoAccount AccountArg = iota
	// NeedAccount: an account's own login gets its account filled in and
	// cannot name another; resellers and admins must name one.
	NeedAccount
	// MaybeAccount: like NeedAccount, but admins may leave it out to ask
	// about the whole server.
	MaybeAccount
)

// Param is one input of a tool.
type Param struct {
	Name string
	// Type is string, text (a string that may hold line breaks), integer,
	// boolean, strings (a list of strings), value (a string, number,
	// boolean or list of strings) or pairs (a list of {name, value}).
	Type     string
	Desc     string
	Required bool
	Enum     []string
	// Max is the longest string in bytes, the largest integer, or the
	// most list items; 0 is the type's default.
	Max int
	// Query names the API's query parameter or body field when it differs
	// from Name.
	Query string
}

// Call is one request to the panel's own API.
type Call struct {
	Method string         `json:"method"`
	Path   string         `json:"path"`
	Query  url.Values     `json:"query,omitempty"`
	Body   map[string]any `json:"body,omitempty"`
}

// URL is the call's path and query.
func (c Call) URL() string {
	if len(c.Query) == 0 {
		return c.Path
	}
	return c.Path + "?" + c.Query.Encode()
}

// Input is a tool's input after Check: strings, json.Number, booleans,
// []string and []Pair.
type Input map[string]any

// Pair is one {name, value} of a pairs parameter.
type Pair struct {
	Name  string
	Value any
}

func (in Input) Str(name string) string {
	s, _ := in[name].(string)
	return s
}

func (in Input) Int(name string) (int64, bool) {
	n, ok := in[name].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

func (in Input) Bool(name string) bool {
	b, _ := in[name].(bool)
	return b
}

func (in Input) Strings(name string) []string {
	l, _ := in[name].([]string)
	return l
}

// Panel makes read calls to the panel for a tool that has to look before
// it can say what a change will do.
type Panel interface {
	Do(c Call) (status int, body []byte, err error)
}

// Tool is one thing the assistant can do.
type Tool struct {
	Name        string
	Description string
	Kind        Kind
	Roles       Roles
	// Feature is the plan feature an account's own login needs, as in
	// panelapi's planFeatures.
	Feature string
	Method  string
	// Path may hold {name} for a path parameter taken from the input.
	Path    string
	Account AccountArg
	Params  []Param
	// Fixed values go into every call's query or body.
	Fixed map[string]any
	// Wait asks the file service to wait this many seconds for a job
	// (search, copy, delete, ...) before answering.
	Wait int
	// Prepare may finish the call and say what it will change (a diff)
	// after looking at the account through p. It runs before approval.
	Prepare func(p Panel, in Input, c *Call) (preview string, err error)
	// Render turns the API's answer into what the model sees; nil shows
	// the answer's JSON.
	Render func(answer []byte) (string, error)
	// Summary is one line for the approval and the audit log, made from
	// the checked input, never from the model's own words.
	Summary func(in Input) string
}

// AccountParam is the input that names the account.
const AccountParam = "account"

// Params is the tool's inputs as the given role sees them: an account's own
// login never names an account.
func (t *Tool) params(role Roles) []Param {
	if role == ForUser {
		return slices.DeleteFunc(slices.Clone(t.Params), func(p Param) bool { return p.Name == AccountParam })
	}
	if t.Account == NoAccount {
		return t.Params
	}
	p := Param{Name: AccountParam, Type: "string", Max: 64,
		Desc: "The hosting account's name (list_accounts shows them).", Required: true}
	if t.Account == MaybeAccount && role == ForAdmin {
		p.Required, p.Desc = false, "A hosting account's name; leave it out for the whole server."
	}
	return append([]Param{p}, t.Params...)
}

// Schema is the JSON schema of the tool's input for a role.
func (t *Tool) Schema(role Roles) (props map[string]any, required []string) {
	props = map[string]any{}
	required = []string{}
	for _, p := range t.params(role) {
		props[p.Name] = paramSchema(p)
		if p.Required {
			required = append(required, p.Name)
		}
	}
	return props, required
}

var valueSchema = map[string]any{"anyOf": []any{
	map[string]any{"type": "string"}, map[string]any{"type": "number"}, map[string]any{"type": "boolean"},
	map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
}}

func paramSchema(p Param) map[string]any {
	var s map[string]any
	switch p.Type {
	case "string", "text":
		s = map[string]any{"type": "string"}
	case "integer":
		s = map[string]any{"type": "integer"}
	case "boolean":
		s = map[string]any{"type": "boolean"}
	case "strings":
		s = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	case "value":
		s = map[string]any{"anyOf": valueSchema["anyOf"]}
	case "pairs":
		s = map[string]any{"type": "array", "items": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"name", "value"},
			"properties": map[string]any{"name": map[string]any{"type": "string"}, "value": valueSchema},
		}}
	default:
		panic("panelai: unknown parameter type " + p.Type)
	}
	if len(p.Enum) > 0 {
		s["enum"] = p.Enum
	}
	if p.Desc != "" {
		s["description"] = p.Desc
	}
	return s
}

// Check reads what the model sent for this tool and checks it against the
// tool's inputs for the role: no unknown fields, the right types, allowed
// values and sizes, nothing required missing. The error is for the model.
func (t *Tool) Check(raw []byte, role Roles) (Input, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, errors.New("the input must be a JSON object")
	}
	if obj == nil {
		obj = map[string]any{}
	}
	params := t.params(role)
	in := Input{}
	for name, v := range obj {
		i := slices.IndexFunc(params, func(p Param) bool { return p.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("%s has no input %q", t.Name, name)
		}
		if v == nil {
			continue
		}
		cv, err := checkValue(params[i], v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		in[name] = cv
	}
	for _, p := range params {
		if _, ok := in[p.Name]; p.Required && !ok {
			return nil, fmt.Errorf("%s needs %q", t.Name, p.Name)
		}
	}
	return in, nil
}

const (
	defaultMaxString = 1024
	defaultMaxItems  = 100
)

func checkString(p Param, v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errors.New("must be a string")
	}
	limit := p.Max
	if limit == 0 {
		limit = defaultMaxString
	}
	if len(s) > limit {
		return "", fmt.Errorf("is longer than %d bytes", limit)
	}
	if !utf8.ValidString(s) {
		return "", errors.New("is not valid UTF-8")
	}
	for _, r := range s {
		if r < 0x20 && !(p.Type == "text" && (r == '\n' || r == '\t' || r == '\r')) || r == 0x7f {
			return "", errors.New("holds a control character")
		}
		// Characters that make text show differently from what it is would
		// let an approval say one thing and do another.
		if r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 ||
			p.Type != "text" && (r >= 0x200b && r <= 0x200f || r == 0x2060 || r == 0xfeff) {
			return "", errors.New("holds an invisible or direction-changing character")
		}
	}
	if len(p.Enum) > 0 && !slices.Contains(p.Enum, s) {
		return "", fmt.Errorf("must be one of %s", strings.Join(p.Enum, ", "))
	}
	return s, nil
}

func checkStrings(p Param, v any, limit int) ([]string, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, errors.New("must be a list of strings")
	}
	if limit == 0 {
		limit = defaultMaxItems
	}
	if len(l) > limit {
		return nil, fmt.Errorf("has more than %d items", limit)
	}
	out := make([]string, 0, len(l))
	for _, item := range l {
		s, err := checkString(Param{Type: "string", Enum: p.Enum}, item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func checkValue(p Param, v any) (any, error) {
	switch p.Type {
	case "string", "text":
		return checkString(p, v)
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return nil, errors.New("must be a whole number")
		}
		i, err := strconv.ParseInt(string(n), 10, 64)
		if err != nil || i < 0 || p.Max > 0 && i > int64(p.Max) {
			if p.Max > 0 {
				return nil, fmt.Errorf("must be a whole number from 0 to %d", p.Max)
			}
			return nil, errors.New("must be a whole number of 0 or more")
		}
		return json.Number(strconv.FormatInt(i, 10)), nil
	case "boolean":
		b, ok := v.(bool)
		if !ok {
			return nil, errors.New("must be true or false")
		}
		return b, nil
	case "strings":
		return checkStrings(p, v, p.Max)
	case "value":
		return checkSettingValue(v)
	case "pairs":
		l, ok := v.([]any)
		if !ok {
			return nil, errors.New("must be a list of {name, value}")
		}
		limit := p.Max
		if limit == 0 {
			limit = 50
		}
		if len(l) > limit {
			return nil, fmt.Errorf("has more than %d items", limit)
		}
		out := make([]Pair, 0, len(l))
		for _, item := range l {
			m, ok := item.(map[string]any)
			if !ok || len(m) != 2 {
				return nil, errors.New("each item must be {name, value}")
			}
			name, err := checkString(Param{Type: "string", Max: 128}, m["name"])
			if err != nil {
				return nil, fmt.Errorf("name %w", err)
			}
			val, ok := m["value"]
			if !ok {
				return nil, errors.New("each item must be {name, value}")
			}
			cv, err := checkSettingValue(val)
			if err != nil {
				return nil, fmt.Errorf("%s %w", name, err)
			}
			out = append(out, Pair{Name: name, Value: cv})
		}
		return out, nil
	}
	return nil, errors.New("has an unknown type")
}

func checkSettingValue(v any) (any, error) {
	switch x := v.(type) {
	case string:
		return checkString(Param{Type: "text", Max: 4096}, x)
	case json.Number, bool:
		return x, nil
	case []any:
		return checkStrings(Param{}, x, 0)
	}
	return nil, errors.New("must be a string, number, boolean or list of strings")
}

// BuildCall maps checked input to the panel API call: query parameters for
// GET, a JSON body otherwise. account is the account an account's own login
// works on ("" for others).
func (t *Tool) BuildCall(in Input, account string) (Call, error) {
	c := Call{Method: t.Method, Path: t.Path, Query: url.Values{}, Body: map[string]any{}}
	values := map[string]any{}
	for k, v := range in {
		values[k] = v
	}
	if t.Account != NoAccount && account != "" {
		values[AccountParam] = account
	}
	for k, v := range t.Fixed {
		values[k] = v
	}
	if t.Wait > 0 {
		values["wait"] = json.Number(strconv.Itoa(t.Wait))
	}
	// Path parameters.
	for {
		i := strings.IndexByte(c.Path, '{')
		if i < 0 {
			break
		}
		j := strings.IndexByte(c.Path[i:], '}')
		if j < 0 {
			return c, errors.New("panelai: bad path template")
		}
		name := c.Path[i+1 : i+j]
		s, ok := values[name].(string)
		if !ok || s == "" || strings.ContainsAny(s, "/?#%") || s == "." || s == ".." {
			return c, fmt.Errorf("%s needs a valid %q", t.Name, name)
		}
		c.Path = c.Path[:i] + url.PathEscape(s) + c.Path[i+j+1:]
		delete(values, name)
	}
	rename := map[string]string{}
	for _, p := range t.Params {
		if p.Query != "" {
			rename[p.Name] = p.Query
		}
	}
	for k, v := range values {
		key := k
		if r, ok := rename[k]; ok {
			key = r
		}
		if t.Method == "GET" {
			switch x := v.(type) {
			case string:
				c.Query.Set(key, x)
			case json.Number:
				c.Query.Set(key, string(x))
			case bool:
				if x {
					c.Query.Set(key, "1")
				} else {
					c.Query.Set(key, "0")
				}
			default:
				return c, fmt.Errorf("panelai: %s cannot go into a query", k)
			}
			continue
		}
		c.Body[key] = jsonValue(v)
	}
	if t.Method == "GET" {
		c.Body = nil
	}
	return c, nil
}

// jsonValue turns checked input into what encoding/json writes as the
// panel expects: json.Number stays a number.
func jsonValue(v any) any {
	switch x := v.(type) {
	case []Pair:
		m := map[string]any{}
		for _, p := range x {
			m[p.Name] = p.Value
		}
		return m
	}
	return v
}
