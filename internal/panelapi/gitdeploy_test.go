package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func gitDetails(s string) (agentclient.Response, error) {
	return agentclient.Response{OK: true, Details: json.RawMessage(s)}, nil
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestGitDeployment(t *testing.T) {
	e := newCertEnv(t, Config{})
	var block atomic.Bool
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "git-op" {
			return agentclient.Response{OK: true}, nil
		}
		switch req["Op"] {
		case "key":
			return gitDetails(`{"public_key":"ssh-ed25519 AAAAC3Nza adios-deploy"}`)
		case "clone":
			if !strings.HasPrefix(req["Url"].(string), "https://") {
				return agentclient.Response{}, errors.New("use an https://, ssh:// or git@host:path address")
			}
			return gitDetails(`{"branch":"main","commit":"abc123","subject":"First","date":"2026-12-01T10:00:00+00:00"}`)
		case "pull":
			started <- struct{}{}
			if block.Load() {
				<-release
			}
			return gitDetails(`{"branch":"main","commit":"def456","subject":"Second","date":"2026-12-02T10:00:00+00:00"}`)
		case "deploy":
			return gitDetails(`{"deployed":"HEAD","commit":"def456","target":"public_html"}`)
		}
		return gitDetails(`{}`)
	}
	git := func(body map[string]any) (int, map[string]any) {
		body["account"] = "alice"
		return e.alice.do("POST", "/api/v1/git", body)
	}

	code, out := git(map[string]any{"op": "key"})
	if code != 200 || !strings.HasPrefix(out["public_key"].(string), "ssh-ed25519 ") {
		t.Fatalf("deploy key: %d %v", code, out)
	}
	if code, _ := git(map[string]any{"op": "clone", "path": "../elsewhere", "url": "https://git.example/site.git"}); code != 400 {
		t.Fatal("a path outside the home")
	}
	if code, out := git(map[string]any{"op": "clone", "path": "repositories/site", "url": "file:///etc"}); code != 400 || !strings.Contains(out["error"].(string), "https://") {
		t.Fatalf("the agent's refusal: %d %v", code, out)
	}
	code, out = git(map[string]any{"op": "clone", "path": "repositories/site", "url": "https://git.example/site.git"})
	if code != 200 {
		t.Fatalf("clone: %d %v", code, out)
	}
	repo := out["repo"].(map[string]any)
	id := repo["id"].(string)
	if repo["commit"] != "abc123" || repo["subject"] != "First" || len(id) != 12 {
		t.Fatalf("cloned repo: %v", repo)
	}
	clones := e.actions("git-op")
	if last := clones[len(clones)-1]; last["Op"] != "clone" || last["Owner"] != "seller1" || last["Path"] != "repositories/site" {
		t.Fatalf("clone request: %v", last)
	}
	if code, _ := git(map[string]any{"op": "clone", "path": "repositories/site", "url": "https://git.example/other.git"}); code != 409 {
		t.Fatal("a second repository in the same folder")
	}
	if code, _ := e.alice.do("POST", "/api/v1/git", map[string]any{"account": "bob", "op": "key"}); code != 403 {
		t.Fatal("another account's repositories")
	}

	// Settings: the folder must be outside the repository.
	if code, _ := git(map[string]any{"op": "settings", "id": id, "target": "repositories/site/www"}); code != 400 {
		t.Fatal("deploying into the repository")
	}
	if code, _ := git(map[string]any{"op": "settings", "id": id, "target": "public_html", "branch": "bad branch"}); code != 400 {
		t.Fatal("a bad branch name")
	}
	if code, _ := git(map[string]any{"op": "deploy", "id": id}); code != 400 {
		t.Fatal("deploy without a folder")
	}
	if code, out := git(map[string]any{"op": "settings", "id": id, "target": "public_html", "auto_deploy": true}); code != 200 || out["repo"].(map[string]any)["auto_deploy"] != true {
		t.Fatalf("settings: %d %v", code, out)
	}

	// A pull deploys too.
	code, out = git(map[string]any{"op": "pull", "id": id})
	if code != 200 {
		t.Fatalf("pull: %d %v", code, out)
	}
	<-started
	repo = out["repo"].(map[string]any)
	if repo["commit"] != "def456" || repo["deployed"] != "def456" || repo["last_error"] != "" {
		t.Fatalf("after pull: %v", repo)
	}
	ops := e.actions("git-op")
	if ops[len(ops)-2]["Op"] != "pull" || ops[len(ops)-1]["Op"] != "deploy" || ops[len(ops)-1]["Target"] != "public_html" {
		t.Fatalf("pull then deploy: %v", ops[len(ops)-2:])
	}

	// The webhook address is shown once and never stored in the clear.
	code, out = git(map[string]any{"op": "webhook", "id": id})
	if code != 200 {
		t.Fatalf("webhook: %d %v", code, out)
	}
	hookURL := out["url"].(string)
	path := hookURL[strings.Index(hookURL, "/api/v1/git/hook/"):]
	key := path[strings.LastIndexByte(path, '/')+1:]
	if !strings.HasPrefix(path, "/api/v1/git/hook/alice/"+id+"/") || len(key) != 48 {
		t.Fatalf("webhook address: %s", hookURL)
	}
	if raw, _ := e.auth.GetMeta(context.Background(), "git_repos:alice"); strings.Contains(raw, key) {
		t.Fatal("the webhook key is stored in the clear")
	}
	_, out = e.alice.do("GET", "/api/v1/git?account=alice", nil)
	listed := out["repos"].([]any)[0].(map[string]any)
	if listed["webhook"] != true || listed["hook_hash"] != nil {
		t.Fatalf("listed: %v", listed)
	}
	hook := func(p string, header map[string]string) int {
		r := httptest.NewRequest("POST", p, strings.NewReader(`{"ref":"refs/heads/main"}`))
		r.RemoteAddr = here
		for k, v := range header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := hook("/api/v1/git/hook/alice/"+id+"/"+strings.Repeat("0", 48), nil); code != 404 {
		t.Fatalf("a wrong key: %d", code)
	}
	if code := hook("/api/v1/git/hook/bob/"+id+"/"+key, nil); code != 404 {
		t.Fatalf("another account: %d", code)
	}
	if code := hook(path, map[string]string{"X-GitHub-Event": "ping"}); code != 200 {
		t.Fatalf("ping: %d", code)
	}

	// Pushes during a pull make one more pull, not one each.
	block.Store(true)
	if code := hook(path, nil); code != 202 {
		t.Fatalf("hook: %d", code)
	}
	<-started
	if code := hook(path, nil); code != 202 {
		t.Fatal("a second push")
	}
	if code := hook(path, nil); code != 202 {
		t.Fatal("a third push")
	}
	if code, _ := git(map[string]any{"op": "pull", "id": id}); code != 409 {
		t.Fatal("a pull from the panel during a webhook's")
	}
	close(release)
	<-started
	idle := func() bool {
		e.srv.git.mu.Lock()
		defer e.srv.git.mu.Unlock()
		return !e.srv.git.running["alice/"+id]
	}
	waitUntil(t, "the webhook runs", idle)
	waitUntil(t, "the audit entries", func() bool { return len(e.audits(t, "git-hook")) == 2 })
	select {
	case <-started:
		t.Fatal("a third pull")
	default:
	}

	// Turned off, the old address stops working.
	if code, _ := git(map[string]any{"op": "webhook", "id": id, "off": true}); code != 200 {
		t.Fatal("webhook off")
	}
	if code := hook(path, nil); code != 404 {
		t.Fatalf("an old webhook address: %d", code)
	}

	// Terminating the account forgets its repositories.
	root := e.root(t)
	if code, out := root.do("POST", "/api/v1/accounts/action", map[string]any{"account": "alice", "action": "terminate"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	if raw, _ := e.auth.GetMeta(context.Background(), "git_repos:alice"); raw != "" {
		t.Fatalf("repositories kept after termination: %s", raw)
	}
}

func TestGitRemove(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		return gitDetails(`{"commit":"abc"}`)
	}
	_, out := e.alice.do("POST", "/api/v1/git", map[string]any{"account": "alice", "op": "clone", "path": "repo", "url": "https://git.example/r.git"})
	id := out["repo"].(map[string]any)["id"].(string)
	if code, out := e.alice.do("POST", "/api/v1/git", map[string]any{"account": "alice", "op": "remove", "id": id}); code != 200 || !strings.Contains(out["note"].(string), "repo") {
		t.Fatalf("remove: %d %v", code, out)
	}
	if _, out := e.alice.do("GET", "/api/v1/git?account=alice", nil); len(out["repos"].([]any)) != 0 {
		t.Fatalf("after remove: %v", out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/git", map[string]any{"account": "alice", "op": "pull", "id": id}); code != 404 {
		t.Fatal("pull of a removed repository")
	}
	for _, p := range []string{"repositories/site", "public_html", "a.b/c_d-e"} {
		if !validHomePath(p) {
			t.Errorf("%s refused", p)
		}
	}
	for _, p := range []string{"", "/etc", "../x", "a/../b", "-rf", "a//b", "a b", "a/./b"} {
		if validHomePath(p) {
			t.Errorf("%q accepted", p)
		}
	}
	for _, b := range []string{"main", "origin/production", "release-1.2"} {
		if !validBranch(b) {
			t.Errorf("%s refused", b)
		}
	}
	for _, b := range []string{"", "-x", "a..b", "a@{1}", "x.lock", "a b", "/a", "a/"} {
		if validBranch(b) {
			t.Errorf("%q accepted", b)
		}
	}
}
