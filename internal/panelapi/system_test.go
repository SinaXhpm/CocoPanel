package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestServiceManagerAndProcesses(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "service-status":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"services":[{"unit":"nginx.service","active":"active"},{"unit":"pdns.service","active":"failed"}]}`)}, nil
		case "service-action":
			if req["Unit"] == "evil.service" {
				return agentclient.Response{}, errors.New("this service is not managed from the panel")
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"services":[{"unit":"pdns.service","active":"active"}]}`)}, nil
		case "service-logs":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"unit":"pdns.service","log":"line 1\nline 2\n"}`)}, nil
		case "process-list":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"processes":[{"pid":812,"account":"alice"}]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	root := e.root(t)

	// Admin only: status, actions, logs.
	for _, call := range [][2]string{{"GET", "/api/v1/system/services"}, {"POST", "/api/v1/system/services"}, {"GET", "/api/v1/system/services/logs?unit=pdns.service"}} {
		if code, _ := e.alice.do(call[0], call[1], map[string]any{"unit": "pdns.service", "action": "restart"}); code != 403 {
			t.Fatalf("a user reached %s: %d", call[1], code)
		}
	}
	code, out := root.do("GET", "/api/v1/system/services", nil)
	if code != 200 || len(out["services"].([]any)) != 2 {
		t.Fatalf("status: %d %v", code, out)
	}
	if code, _ := root.do("POST", "/api/v1/system/services", map[string]any{"unit": "pdns.service", "action": "kill"}); code != 400 {
		t.Fatal("an unknown action")
	}
	if code, _ := root.do("POST", "/api/v1/system/services", map[string]any{"unit": "pdns.service", "action": "restart"}); code != 200 {
		t.Fatal("restart")
	}
	if code, out := root.do("POST", "/api/v1/system/services", map[string]any{"unit": "evil.service", "action": "restart"}); code != 400 || out["error"] == nil {
		t.Fatalf("a service off the list: %d %v", code, out)
	}
	code, out = root.do("GET", "/api/v1/system/services/logs?unit=pdns.service&lines=9999", nil)
	if code != 200 || out["log"] != "line 1\nline 2\n" {
		t.Fatalf("logs: %d %v", code, out)
	}
	sent := e.actions("service-logs")
	if len(sent) != 1 || sent[0]["Lines"] != float64(500) {
		t.Fatalf("lines are capped: %v", sent)
	}
	if n := len(e.audits(t, "service-restart")); n != 2 {
		t.Fatalf("restarts audited: %d", n)
	}

	// Processes: admins see all; users their own account only.
	if code, _ := root.do("GET", "/api/v1/system/processes", nil); code != 200 {
		t.Fatal("admin process list")
	}
	if code, _ := e.alice.do("GET", "/api/v1/system/processes", nil); code != 400 {
		t.Fatal("a user listed every process")
	}
	if code, _ := e.alice.do("GET", "/api/v1/system/processes?account=bob", nil); code != 403 {
		t.Fatal("a user listed another account's processes")
	}
	code, out = e.alice.do("GET", "/api/v1/system/processes?account=alice", nil)
	if code != 200 || len(out["processes"].([]any)) != 1 {
		t.Fatalf("own processes: %d %v", code, out)
	}
	if last := e.actions("process-list"); last[len(last)-1]["Account"] != "alice" || last[len(last)-1]["Owner"] != "seller1" {
		t.Fatalf("scope sent to the agent: %v", last)
	}
	if code, _ := e.alice.do("POST", "/api/v1/system/processes/kill", map[string]any{"pid": 812}); code != 400 {
		t.Fatal("a user stopped a process without naming the account")
	}
	if code, _ := e.alice.do("POST", "/api/v1/system/processes/kill", map[string]any{"pid": 812, "account": "alice"}); code != 200 {
		t.Fatal("kill own")
	}
	if k := e.actions("kill-process"); len(k) != 1 || k[0]["Account"] != "alice" || k[0]["Pid"] != float64(812) {
		t.Fatalf("kill request: %v", k)
	}
	_ = panelauth.RoleAdmin
	_ = context.Background
}
