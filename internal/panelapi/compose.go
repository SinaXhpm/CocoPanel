package panelapi

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Docker Compose files. Most software that comes as containers comes with
// one. It becomes a container app: the service that answers visitors is the
// app, and the others are its services, reached by their names as before.
// Named volumes become folders of the app. What a container here cannot
// have (the server's own files, devices, its network) is left out, and the
// notes say so. The agent checks the app when it is saved, as any other.

// composeOptions say where the app goes, and what the file leaves open.
type composeOptions struct {
	Name, Root, Domain, Path string
	// Service answers visitors, on Port; empty and 0 find them in the file.
	Service string
	Port    int
	// Variables are the values of ${NAME} in the file.
	Variables map[string]string
}

// composeService is what a service of the file becomes.
type composeService struct {
	acctbackup.AppService
	build     bool
	ports     []int
	published int // how many of ports, the first ones, are for visitors
	hasLimits bool
}

type composeReader struct {
	opt     composeOptions
	missing []string
	notes   []string
	names   map[string][]string // others that the file gives a service
}

func (c *composeReader) note(format string, args ...any) {
	if n := fmt.Sprintf(format, args...); !slices.Contains(c.notes, n) {
		c.notes = append(c.notes, n)
	}
}

// What a file can say that does not matter here, or is done anyway.
var composeIgnored = []string{"image", "build", "command", "entrypoint", "environment", "user", "working_dir", "volumes", "ports",
	"expose", "depends_on", "restart", "container_name", "hostname", "labels", "annotations", "networks", "logging", "healthcheck",
	"deploy", "mem_limit", "memswap_limit", "mem_reservation", "cpus", "cpu_shares", "pids_limit", "stop_grace_period",
	"stop_signal", "platform", "pull_policy", "init", "shm_size", "tty", "stdin_open", "links", "profiles", "env_file", "x-", "security_opt"}

// composeApp turns a Compose file into a container app.
func composeApp(text string, opt composeOptions) (appSettings, []string, error) {
	c := &composeReader{opt: opt, names: map[string][]string{}}
	app := appSettings{Name: opt.Name, Kind: "container", Root: opt.Root, Domain: opt.Domain, Path: opt.Path, Enabled: true}
	if app.Root == "" {
		app.Root = "apps/" + opt.Name
	}
	app.fillIn()
	var file struct {
		Services yaml.Node      `yaml:"services"`
		Include  any            `yaml:"include"`
		Rest     map[string]any `yaml:",inline"`
	}
	if err := yaml.Unmarshal([]byte(text), &file); err != nil {
		return app, nil, fmt.Errorf("this is not a Compose file: %w", err)
	}
	if file.Include != nil {
		return app, nil, errors.New("the file includes others; put everything into one (docker compose config does that)")
	}
	if file.Services.Kind != yaml.MappingNode || len(file.Services.Content) == 0 {
		return app, nil, errors.New("the file has no services")
	}
	var services []composeService
	// Pairs of name and settings, in the file's order.
	for i := 0; i+1 < len(file.Services.Content); i += 2 {
		name := file.Services.Content[i].Value
		var raw map[string]any
		if err := file.Services.Content[i+1].Decode(&raw); err != nil {
			return app, nil, fmt.Errorf("service %s: %w", name, err)
		}
		if raw["profiles"] != nil && name != opt.Service {
			c.note("%s only starts with a profile, so it is left out", name)
			continue
		}
		s, err := c.service(name, raw)
		if err != nil {
			return app, nil, fmt.Errorf("service %s: %w", name, err)
		}
		services = append(services, s)
	}
	if len(c.missing) > 0 {
		return app, nil, fmt.Errorf("the file needs values for %s: send them in variables", strings.Join(slices.Sorted(slices.Values(c.missing)), ", "))
	}
	own, err := c.pickOwn(services)
	if err != nil {
		return app, nil, err
	}
	limited := 0
	for i, s := range services {
		if s.hasLimits {
			limited++
		}
		if i == own {
			continue
		}
		if s.build || s.Image == "" {
			return app, nil, fmt.Errorf("service %s is built from source; only the app itself can be, so push its image to a registry first", s.Name)
		}
		app.Services = append(app.Services, s.AppService)
	}
	m := services[own]
	app.Args, app.Entrypoint, app.User, app.Workdir, app.Volumes = m.Args, m.Entrypoint, m.User, m.Workdir, m.Volumes
	if !m.build {
		app.Image = m.Image
	}
	if m.Env != nil {
		app.Env = m.Env
	}
	if app.Port = opt.Port; app.Port == 0 && len(m.ports) > 0 {
		app.Port = m.ports[0]
		if m.published > 1 {
			c.note("%s has more than one port; visitors get %d", m.Name, app.Port)
		}
	}
	if app.Domain != "" && app.Port == 0 {
		return app, nil, fmt.Errorf("the file does not say on which port %s listens: say it in port", m.Name)
	}
	// Limits of the app are for all of its containers together.
	if m.hasLimits {
		if len(services) == 1 {
			app.Limits = m.Limits
		} else {
			c.note("the limits of %s are left out: those of an app are for all its containers together", m.Name)
		}
	}
	c.clashes(services)
	c.otherNames(services)
	return app, c.notes, nil
}

// pickOwn finds the service that answers visitors.
func (c *composeReader) pickOwn(services []composeService) (int, error) {
	names, published := []string{}, []int{}
	for i, s := range services {
		names = append(names, s.Name)
		if s.Name == c.opt.Service {
			return i, nil
		}
		if s.published > 0 {
			published = append(published, i)
		}
	}
	switch {
	case len(services) == 0:
		return 0, errors.New("the file has no services")
	case c.opt.Service != "":
		return 0, fmt.Errorf("the file has no service %s, but %s", c.opt.Service, strings.Join(names, ", "))
	case len(services) == 1:
		return 0, nil
	case len(published) == 1:
		return published[0], nil
	}
	return 0, fmt.Errorf("say in service which of these answers visitors: %s", strings.Join(names, ", "))
}

// clashes warns of services that cannot both have their port, since an app's
// containers share one address.
func (c *composeReader) clashes(services []composeService) {
	used := map[int]string{}
	for _, s := range services {
		for _, p := range s.ports {
			if other, ok := used[p]; ok && other != s.Name {
				c.note("%s and %s both use port %d, and all containers of an app share one address: give one of them another port", other, s.Name, p)
			}
			used[p] = s.Name
		}
	}
}

// otherNames warns of settings that use another name of a container than its
// service has: here only that one leads to it.
func (c *composeReader) otherNames(services []composeService) {
	for _, s := range services {
		for _, name := range c.names[s.Name] {
			if slices.ContainsFunc(services, func(o composeService) bool { return o.Name == name }) {
				continue
			}
			uses := regexp.MustCompile(`(^|[^\w.-])` + regexp.QuoteMeta(name) + `($|[^\w.-])`)
			for _, o := range services {
				said := slices.Concat(slices.Collect(maps.Values(o.Env)), o.Args)
				if o.Name != s.Name && slices.ContainsFunc(said, uses.MatchString) {
					c.note("%s has %s in its settings; if that means the container of %s, its name here is %s", o.Name, name, s.Name, s.Name)
				}
			}
		}
	}
}

func (c *composeReader) service(name string, raw map[string]any) (composeService, error) {
	s := composeService{}
	s.Name = name
	c.gatherNames(name, raw)
	for _, key := range slices.Sorted(maps.Keys(raw)) {
		v := raw[key]
		if !slices.ContainsFunc(composeIgnored, func(k string) bool { return key == k || k == "x-" && strings.HasPrefix(key, k) }) && v != nil && v != false {
			c.note("%s: %s has no meaning here and is left out", name, key)
		}
	}
	if raw["env_file"] != nil {
		c.note("%s: the variables in env_file are not in this file; add them to the app", name)
	}
	if raw["restart"] == "no" {
		c.runsOnce(name)
	}
	if others, ok := raw["depends_on"].(map[string]any); ok {
		for _, other := range slices.Sorted(maps.Keys(others)) {
			if o, ok := others[other].(map[string]any); ok && o["condition"] == "service_completed_successfully" {
				c.runsOnce(other)
			}
		}
	}
	var err error
	if s.Image, err = c.text(raw["image"]); err != nil {
		return s, fmt.Errorf("image: %w", err)
	}
	s.build = raw["build"] != nil
	if b, ok := raw["build"].(map[string]any); ok && (b["args"] != nil || b["target"] != nil || b["dockerfile"] != nil && b["dockerfile"] != "Dockerfile") {
		c.note("%s: its build has options of its own; put them into a file coco-build.sh that runs podman build --tag \"$IMAGE\" with them", name)
	}
	if s.Args, err = c.command(raw["command"]); err != nil {
		return s, fmt.Errorf("command: %w", err)
	}
	if s.Entrypoint, err = c.command(raw["entrypoint"]); err != nil {
		return s, fmt.Errorf("entrypoint: %w", err)
	}
	if s.User, err = c.text(raw["user"]); err != nil {
		return s, fmt.Errorf("user: %w", err)
	}
	if s.Workdir, err = c.text(raw["working_dir"]); err != nil {
		return s, fmt.Errorf("working_dir: %w", err)
	}
	if s.Env, err = c.environment(name, raw["environment"]); err != nil {
		return s, err
	}
	if err = c.ports(&s, raw); err != nil {
		return s, err
	}
	for _, v := range list(raw["volumes"]) {
		vol, err := c.volume(name, v)
		if err != nil {
			return s, err
		}
		if vol != nil {
			s.Volumes = append(s.Volumes, *vol)
		}
	}
	return s, c.limits(&s, raw)
}

func (c *composeReader) runsOnce(service string) {
	c.note("%s is meant to run once; here it starts again whenever it ends, so remove it and use run instead", service)
}

// gatherNames notes what else a service is called, and calls others.
func (c *composeReader) gatherNames(service string, raw map[string]any) {
	add := func(service string, v any) {
		if name, ok := v.(string); ok && name != "" {
			c.names[service] = append(c.names[service], name)
		}
	}
	add(service, raw["container_name"])
	if networks, ok := raw["networks"].(map[string]any); ok {
		for _, n := range networks {
			if n, ok := n.(map[string]any); ok {
				for _, alias := range list(n["aliases"]) {
					add(service, alias)
				}
			}
		}
	}
	for _, l := range list(raw["links"]) {
		if l, ok := l.(string); ok {
			other, alias, _ := strings.Cut(l, ":")
			add(other, alias)
		}
	}
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

// text is a scalar of the file with its variables filled in.
func (c *composeReader) text(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "", nil
	case string:
		return c.fill(x)
	case int, int64, uint64, float64, bool:
		return fmt.Sprint(x), nil
	}
	return "", errors.New("not a plain value")
}

var composeVarRe = regexp.MustCompile(`\$(?:\$|([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^{}]*))?\})`)

// fill replaces $NAME, ${NAME} and ${NAME:-default}; $$ is a dollar sign.
func (c *composeReader) fill(s string) (string, error) {
	var bad error
	out := composeVarRe.ReplaceAllStringFunc(s, func(m string) string {
		if m == "$$" {
			return "$"
		}
		g := composeVarRe.FindStringSubmatch(m)
		name, op, rest := g[1]+g[2], g[3], g[4]
		value, set := c.opt.Variables[name]
		if strings.HasPrefix(op, ":") && value == "" {
			set = false
		}
		switch {
		case strings.HasSuffix(op, "+"):
			if set {
				return rest
			}
			return ""
		case set:
			return value
		case strings.HasSuffix(op, "-"):
			return rest
		}
		if !slices.Contains(c.missing, name) {
			c.missing = append(c.missing, name)
		}
		return ""
	})
	if strings.Contains(out, "${") && !strings.Contains(s, "$$") {
		bad = fmt.Errorf("%q has a variable this panel cannot read", s)
	}
	return out, bad
}

// command is a list of words, or one line that Docker splits as a shell does.
func (c *composeReader) command(v any) ([]string, error) {
	if l, ok := v.([]any); ok {
		var out []string
		for _, x := range l {
			t, err := c.text(x)
			if err != nil {
				return nil, err
			}
			out = append(out, t)
		}
		return out, nil
	}
	t, err := c.text(v)
	if err != nil || t == "" {
		return nil, err
	}
	return splitWords(t)
}

// splitWords splits a line into words, with quotes and backslashes as in a
// shell, and nothing else of it.
func splitWords(s string) ([]string, error) {
	var out []string
	var word strings.Builder
	in, quote, escaped := false, rune(0), false
	for _, r := range s {
		switch {
		case escaped:
			if quote == '"' && !strings.ContainsRune("\"\\$`", r) {
				word.WriteRune('\\')
			}
			word.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped, in = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, in = r, true
		case strings.ContainsRune(" \t\r\n", r):
			if in {
				out = append(out, word.String())
				word.Reset()
				in = false
			}
		default:
			word.WriteRune(r)
			in = true
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("a quote is not closed")
	}
	if in {
		out = append(out, word.String())
	}
	return out, nil
}

// environment is {NAME: value} or ["NAME=value"]. A name alone takes the
// value of the variable with that name, or is left out, as Docker does.
func (c *composeReader) environment(service string, v any) (map[string]string, error) {
	values := map[string]any{}
	switch x := v.(type) {
	case nil:
		return nil, nil
	case map[string]any:
		values = x
	case []any:
		for _, e := range x {
			line, ok := e.(string)
			if !ok {
				return nil, errors.New("environment: not NAME=value")
			}
			name, value, has := strings.Cut(line, "=")
			if values[name] = nil; has {
				values[name] = value
			}
		}
	default:
		return nil, errors.New("environment: neither a map nor a list")
	}
	out := map[string]string{}
	var open []string
	for _, name := range slices.Sorted(maps.Keys(values)) {
		if values[name] == nil {
			if t, ok := c.opt.Variables[name]; ok {
				out[name] = t
			} else {
				open = append(open, name)
			}
			continue
		}
		t, err := c.text(values[name])
		if err != nil {
			return nil, fmt.Errorf("environment %s: %w", name, err)
		}
		out[name] = t
	}
	if len(open) > 0 {
		c.note("%s: left out, because the file has no value for them: %s", service, strings.Join(open, ", "))
	}
	return out, nil
}

// ports reads the container's side of every published and exposed port.
func (c *composeReader) ports(s *composeService, raw map[string]any) error {
	published := list(raw["ports"])
	for i, v := range append(slices.Clone(published), list(raw["expose"])...) {
		if m, ok := v.(map[string]any); ok {
			v = m["target"]
		}
		t, err := c.text(v)
		if err != nil {
			return fmt.Errorf("ports: %w", err)
		}
		t, udp := strings.CutSuffix(t, "/udp")
		if udp {
			c.note("%s: port %s over UDP is left out", s.Name, t)
			continue
		}
		t = strings.TrimSuffix(t, "/tcp")
		p, err := strconv.Atoi(t[strings.LastIndex(t, ":")+1:])
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("ports: %q is not one port", t)
		}
		if !slices.Contains(s.ports, p) {
			s.ports = append(s.ports, p)
			if i < len(published) {
				s.published++
			}
		}
	}
	return nil
}

var volumeNameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// volume is "from:to:ro", or the same in fields. Folders beside the file are
// in the app's folder, and named volumes get one there.
func (c *composeReader) volume(service string, v any) (*acctbackup.AppVolume, error) {
	var from, to string
	readOnly := false
	if m, ok := v.(map[string]any); ok {
		var err error
		if from, err = c.text(m["source"]); err != nil {
			return nil, fmt.Errorf("volumes: %w", err)
		}
		if to, err = c.text(m["target"]); err != nil {
			return nil, fmt.Errorf("volumes: %w", err)
		}
		readOnly = m["read_only"] == true
		if m["type"] == "tmpfs" {
			c.note("%s: %s is kept in the container, not in memory", service, to)
			return nil, nil
		}
	} else {
		t, err := c.text(v)
		if err != nil {
			return nil, fmt.Errorf("volumes: %w", err)
		}
		parts := strings.Split(t, ":")
		switch len(parts) {
		case 1:
			to = parts[0]
		case 2, 3:
			from, to = parts[0], parts[1]
			readOnly = len(parts) == 3 && slices.Contains(strings.Split(parts[2], ","), "ro")
		default:
			return nil, fmt.Errorf("volumes: %q is not from:to", t)
		}
	}
	switch {
	case from == "":
		from = "volumes/" + service + strings.TrimRight(volumeNameRe.ReplaceAllString(to, "-"), "-")
	case strings.HasPrefix(from, "/"):
		c.note("%s: %s of the server is not given to a container", service, from)
		return nil, nil
	case strings.HasPrefix(from, "~/"):
	case strings.HasPrefix(from, "."):
		from = path.Clean(from)
		if from == ".." || strings.HasPrefix(from, "../") {
			c.note("%s: %s is outside the app's folder and left out", service, from)
			return nil, nil
		}
	default:
		from = "volumes/" + from
	}
	return &acctbackup.AppVolume{From: from, To: to, ReadOnly: readOnly}, nil
}

// limits reads deploy.resources.limits and its older forms.
func (c *composeReader) limits(s *composeService, raw map[string]any) error {
	var l acctbackup.AppLimits
	get := map[string]any{"memory": raw["mem_limit"], "cpus": raw["cpus"], "pids": raw["pids_limit"]}
	if deploy, ok := raw["deploy"].(map[string]any); ok {
		if n, ok := deploy["replicas"].(int); ok && n > 1 {
			c.note("%s runs once, not %d times", s.Name, n)
		}
		if res, ok := deploy["resources"].(map[string]any); ok {
			if limits, ok := res["limits"].(map[string]any); ok {
				for k, v := range limits {
					get[k] = v
				}
			}
		}
	}
	t, err := c.text(get["memory"])
	if err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if t != "" {
		b, err := parseBytes(t)
		if err != nil {
			return err
		}
		l.MemoryMiB = int(math.Ceil(b / (1 << 20)))
	}
	if t, err = c.text(get["cpus"]); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if t != "" {
		n, err := strconv.ParseFloat(t, 64)
		if err != nil || n <= 0 || n > 1000 {
			return fmt.Errorf("limits: %q is not a number of CPUs", t)
		}
		l.CPUPercent = int(math.Ceil(n * 100))
	}
	if t, err = c.text(get["pids"]); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	if t != "" {
		l.Processes, _ = strconv.Atoi(t)
	}
	if l != (acctbackup.AppLimits{}) {
		s.Limits, s.hasLimits = &l, true
	}
	return nil
}

// parseBytes reads 512m, 1.5gb or 1073741824.
func parseBytes(t string) (float64, error) {
	num := strings.TrimRight(strings.ToLower(strings.TrimSpace(t)), "bi")
	unit := 1.0
	for suffix, size := range map[string]float64{"k": 1 << 10, "m": 1 << 20, "g": 1 << 30} {
		if rest, ok := strings.CutSuffix(num, suffix); ok {
			num, unit = rest, size
			break
		}
	}
	n, err := strconv.ParseFloat(num, 64)
	if err != nil || n <= 0 || n*unit > 1<<50 {
		return 0, fmt.Errorf("limits: %q is not an amount of memory", t)
	}
	return n * unit, nil
}

// POST /api/v1/apps/compose {account, name, root, domain, path, service,
// port, file, variables}: reads a Docker Compose file and answers with the app it
// makes and notes on what it leaves out. Nothing is saved: send the app to
// POST /api/v1/apps, and then install it.
func (s *Server) handleComposeApp(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account   string            `json:"account"`
		Name      string            `json:"name"`
		Root      string            `json:"root"`
		Domain    string            `json:"domain"`
		Path      string            `json:"path"`
		Service   string            `json:"service"`
		Port      int               `json:"port"`
		File      string            `json:"file"`
		Variables map[string]string `json:"variables"`
	}
	if err := decodeJSON(r, 512<<10, &body); err != nil || body.File == "" {
		writeErr(w, http.StatusBadRequest, "need an account, a name and the text of the Compose file")
		return
	}
	if _, ok := s.managedAccountFor(w, r, sess, body.Account); !ok {
		return
	}
	if !appNameRe.MatchString(body.Name) {
		writeErr(w, http.StatusBadRequest, "an app name is 1 to 32 lowercase letters, digits and dashes")
		return
	}
	app, notes, err := composeApp(body.File, composeOptions{Name: body.Name, Root: body.Root, Domain: body.Domain, Path: body.Path,
		Service: body.Service, Port: body.Port, Variables: body.Variables})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "app": app, "notes": nonNil(notes)})
}
