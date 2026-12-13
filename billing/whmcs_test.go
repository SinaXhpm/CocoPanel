package billing

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWHMCSSyncMatchesModuleOnSharedAddress(t *testing.T) {
	const cp = `{"id":11,"hostname":"shared.example.test","module":"cpanel"}`
	const da = `{"id":22,"hostname":"shared.example.test","module":"directadmin","type":"cpanel"}`
	for _, tc := range []struct {
		name, discovery, mutation string
	}{
		{"same host, two modules", `{"result":"success","servers":[` + cp + "," + da + `]}`, "UpdateServer"},
		{"only other module", `{"result":"success","servers":[` + cp + `]}`, "AddServer"},
		{"empty list", `{"result":"success","servers":[]}`, "AddServer"},
		{"missing list", `{"result":"success"}`, ""},
		{"unknown module", `{"result":"success","servers":[{"id":22,"hostname":"shared.example.test"}]}`, ""},
		{"ambiguous servers", `{"result":"success","servers":[` + da + `,{"id":23,"hostname":"shared.example.test","module":"directadmin"}]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mutations []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				action := r.FormValue("action")
				if action == "GetServers" {
					_, _ = w.Write([]byte(tc.discovery))
					return
				}
				mutations = append(mutations, action)
				if action == "UpdateServer" && r.FormValue("id") != "22" {
					t.Errorf("updated wrong server %q", r.FormValue("id"))
				}
				_, _ = w.Write([]byte(`{"result":"success","serverid":29}`))
			}))
			defer srv.Close()
			c, err := NewWHMCSConnector(WHMCSConfig{Endpoint: srv.URL, Identifier: "fixture", Secret: "secret", AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.SyncServerConnection(context.Background(), WHMCSSyncRequest{Hostname: "shared.example.test", Protocol: "directadmin", Owner: "seller", AccessHash: "fixture-token"})
			if (err != nil) != (tc.mutation == "") || strings.Join(mutations, ",") != tc.mutation {
				t.Fatalf("unexpected sync result: mutations=%v err=%v", mutations, err)
			}
		})
	}
}

func TestWHMCSConnectorSyncsAndRedactsSecrets(t *testing.T) {
	var seenActions []string
	var lastAccessHash, lastServerID string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.FormValue("identifier") != "id123" || r.FormValue("secret") != "sec456" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		act := r.FormValue("action")
		seenActions = append(seenActions, act)
		w.Header().Set("Content-Type", "application/json")
		switch act {
		case "GetServers":
			json.NewEncoder(w).Encode(map[string]any{
				"result": "success",
				"servers": map[string]any{
					"server": []map[string]any{
						{
							"id":        42,
							"name":      "Node01",
							"hostname":  "panel.example.test",
							"ipaddress": "203.0.113.50",
							"type":      "cpanel",
						},
					},
				},
			})
		case "UpdateServer":
			lastServerID = r.FormValue("id")
			lastAccessHash = r.FormValue("accesshash")
			json.NewEncoder(w).Encode(map[string]any{"result": "success"})
		case "AddServer":
			lastAccessHash = r.FormValue("accesshash")
			json.NewEncoder(w).Encode(map[string]any{"result": "success", "serverid": 99})
		default:
			json.NewEncoder(w).Encode(map[string]any{"result": "error", "message": "secret=sec456 bad"})
		}
	}))
	defer srv.Close()

	if _, err := ValidateWHMCSURL("http://insecure.example.test/includes/api.php", false); err == nil {
		t.Fatal("expected http:// to be rejected when AllowInsecureHTTP is false")
	}

	conn, err := NewWHMCSConnector(WHMCSConfig{
		Endpoint:          srv.URL,
		Identifier:        "id123",
		Secret:            "sec456",
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := conn.SyncServerConnection(context.Background(), WHMCSSyncRequest{
		ServerName: "AdiosNode",
		Hostname:   "panel.example.test",
		IPAddress:  "203.0.113.50",
		Protocol:   "whm",
		Owner:      "seller",
		AccessHash: "tok_abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "updated" || res.ServerID != 42 || res.Port != 2087 || lastServerID != "42" || lastAccessHash != "tok_abc" {
		t.Fatalf("unexpected update result: %+v", res)
	}

	addRes, err := conn.SyncServerConnection(context.Background(), WHMCSSyncRequest{
		ServerName: "DA Node",
		Hostname:   "da2.example.test",
		IPAddress:  "203.0.113.60",
		Protocol:   "directadmin",
		Owner:      "admin",
		AccessHash: "tok_da",
	})
	if err != nil {
		t.Fatal(err)
	}
	if addRes.Action != "added" || addRes.ServerID != 99 || addRes.Port != 2222 || addRes.ServerType != "directadmin" {
		t.Fatalf("unexpected add result: %+v", addRes)
	}
	if len(seenActions) != 4 {
		t.Fatalf("unexpected API calls: %v", seenActions)
	}

	_, err = conn.callAPI(context.Background(), "TriggerErr", nil)
	if err == nil || strings.Contains(err.Error(), "sec456") {
		t.Fatalf("expected error with secret redacted, got %v", err)
	}

	plan := BuildCompatibilityPlan("whm", "panel.example.test", "203.0.113.50", "seller", []Plan{{Name: "pro"}})
	if plan.Port != 2087 || plan.WHMCSModule != "cpanel" || len(plan.Packages) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}
