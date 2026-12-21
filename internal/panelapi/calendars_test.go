package panelapi

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The exact JSON the panel sends; the agent's protocol tests parse it too.
func TestDavWireFormat(t *testing.T) {
	name, desc, color := "Team", "", "#3a87ad"
	for _, c := range []struct {
		req  agentclient.ManageDavRequest
		want string
	}{
		{agentclient.ManageDavRequest{Action: "manage-dav", Account: "alice", Owner: "seller1", Email: "info@alice.test", Op: "list", Generation: 7},
			`{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"list","Generation":7}`},
		{agentclient.ManageDavRequest{Action: "manage-dav", Account: "alice", Owner: "seller1", Email: "info@alice.test", Op: "create",
			Kind: "addressbook", ID: "6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a", Name: &name, Description: &desc, Color: &color, Generation: 7},
			`{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"create","Kind":"addressbook","Id":"6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a","Name":"Team","Description":"","Color":"#3a87ad","Generation":7}`},
	} {
		if got, _ := json.Marshal(c.req); string(got) != c.want {
			t.Fatalf("wire format changed:\n got %s\nwant %s", got, c.want)
		}
	}
}

func TestNewDavID(t *testing.T) {
	v4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for range 200 {
		id := newDavID()
		if !v4.MatchString(id) || seen[id] {
			t.Fatalf("id %q", id)
		}
		seen[id] = true
	}
}

func TestCalendars(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	const box = "info@alice.example.test"
	const workID = "6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a"
	inner := e.hook
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "manage-dav" {
			return inner(req)
		}
		if req["Name"] == "No" {
			return agentclient.Response{}, &agentclient.Rejected{Reason: "a mailbox can have at most 100 calendars and address books"}
		}
		var details any = map[string]any{"id": req["Id"]}
		if req["Op"] == "list" {
			details = map[string]any{"collections": []any{
				map[string]any{"id": workID, "kind": "calendar", "name": "Work", "description": "", "color": "#3a87adff",
					"components": []any{"VEVENT", "VTODO"}, "items": 3, "bytes": 1200},
				map[string]any{"id": "A1B2 PHONE", "kind": "addressbook", "name": "Contacts", "description": "", "color": "",
					"components": nil, "items": 0, "bytes": 0},
			}}
		}
		b, _ := json.Marshal(details)
		return agentclient.Response{OK: true, Details: b}, nil
	}
	if code, out := e.alice.do("POST", "/api/v1/email/mailbox", map[string]any{"action": "create", "account": "alice",
		"email": box, "password": subPassword}); code != 201 {
		t.Fatalf("mailbox: %d %v", code, out)
	}

	// The owner's view: what the agent lists, with addresses to connect to.
	code, out := e.alice.do("GET", "/api/v1/email/calendars?email=Info@Alice.example.test", nil)
	if code != 200 || out["email"] != box {
		t.Fatalf("list: %d %v", code, out)
	}
	list := out["collections"].([]any)
	work, phone := list[0].(map[string]any), list[1].(map[string]any)
	connect := out["connect"].(map[string]any)
	home := connect["home"].(string)
	if len(list) != 2 || work["name"] != "Work" || work["items"] != float64(3) ||
		!strings.HasPrefix(home, "https://") || !strings.HasSuffix(home, ":2080/"+box+"/") ||
		work["url"] != home+workID+"/" || phone["url"] != home+"A1B2%20PHONE/" ||
		phone["components"] == nil || connect["username"] != box {
		t.Fatalf("list: %v", out)
	}
	if l := e.last(t, "manage-dav"); l["Op"] != "list" || l["Email"] != box || l["Account"] != "alice" || l["Owner"] != "seller1" {
		t.Fatalf("list asked %v", l)
	}

	// Made with an ID the panel picks, or the one a retry names again.
	change := func(c *testClient, path string, body map[string]any) (int, map[string]any, map[string]any) {
		t.Helper()
		n := len(e.actions("manage-dav"))
		code, out := c.do("POST", path, body)
		if all := e.actions("manage-dav"); len(all) > n {
			return code, out, all[len(all)-1]
		}
		return code, out, nil
	}
	code, out, sent := change(e.alice, "/api/v1/email/calendars", map[string]any{"email": box, "action": "create", "kind": "calendar", "name": "Work"})
	if code != 200 || sent == nil || sent["Op"] != "create" || sent["Kind"] != "calendar" || sent["Name"] != "Work" ||
		sent["Id"] != out["id"] || len(out["id"].(string)) != 36 {
		t.Fatalf("create: %d %v %v", code, out, sent)
	}
	if _, has := sent["Color"]; has {
		t.Fatalf("a color left out is sent: %v", sent)
	}
	if code, out, sent = change(e.alice, "/api/v1/email/calendars", map[string]any{"email": box, "action": "create", "kind": "addressbook",
		"id": workID, "name": "Team", "color": "#3a87ad"}); code != 200 || sent["Id"] != workID || out["id"] != workID || sent["Color"] != "#3a87ad" {
		t.Fatalf("create again: %d %v %v", code, out, sent)
	}
	// Changes name what changes, and leave the rest out.
	if code, out, sent = change(e.alice, "/api/v1/email/calendars", map[string]any{"email": box, "action": "update", "id": workID, "description": ""}); code != 200 ||
		sent["Op"] != "update" || sent["Id"] != workID || sent["Description"] != "" {
		t.Fatalf("update: %d %v %v", code, out, sent)
	}
	if _, has := sent["Name"]; has {
		t.Fatalf("a name left out is sent: %v", sent)
	}
	if code, _, sent = change(e.alice, "/api/v1/email/calendars", map[string]any{"email": box, "action": "delete", "id": workID}); code != 200 || sent["Op"] != "delete" {
		t.Fatalf("delete: %d %v", code, sent)
	}
	// Requests the panel can tell are wrong never reach the agent.
	for _, bad := range []map[string]any{
		{"email": box, "action": "create", "kind": "todo", "name": "x"},
		{"email": box, "action": "update", "name": "x"},
		{"email": box, "action": "delete"},
		{"email": box, "action": "list"},
		{"email": box, "action": "rename", "id": workID},
	} {
		if code, out, sent := change(e.alice, "/api/v1/email/calendars", bad); code != 400 || sent != nil {
			t.Fatalf("%v: %d %v %v", bad, code, out, sent)
		}
	}
	// The agent's reason reaches the user, and the audit log says so.
	if code, out, _ := change(e.alice, "/api/v1/email/calendars", map[string]any{"email": box, "action": "create", "kind": "calendar", "name": "No"}); code != 400 ||
		!strings.Contains(out["error"].(string), "at most 100") {
		t.Fatalf("refused: %d %v", code, out)
	}
	if a := e.audits(t, "mail-calendar-create"); len(a) != 3 || a[0].Status != "failed" || a[0].Target != box {
		t.Fatalf("audit: %v", a)
	}

	// Another account's mailboxes are out of reach.
	ctx := context.Background()
	if _, err := e.auth.CreateUser(ctx, "bob", panelauth.RoleUser, "seller2", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	bob := login(t, h, "bob", "Password-1234!", "")
	if code, _ := bob.do("GET", "/api/v1/email/calendars?email="+box, nil); code != 404 {
		t.Fatalf("bob listed alice's calendars: %d", code)
	}
	if code, _, sent := change(bob, "/api/v1/email/calendars", map[string]any{"email": box, "action": "delete", "id": workID}); code != 404 || sent != nil {
		t.Fatalf("bob deleted alice's calendar: %d %v", code, sent)
	}

	// The mailbox's own login: its own calendars only.
	e.turnOn(t, e.alice, panelauth.RoleMailbox, box, true)
	_, m := signIn(t, h, box, subPassword)
	if m == nil {
		t.Fatal("sign-in failed")
	}
	if code, out := m.do("GET", "/api/v1/sub/mailbox/calendars", nil); code != 200 || len(out["collections"].([]any)) != 2 || out["email"] != box {
		t.Fatalf("own list: %d %v", code, out)
	}
	if code, out, sent := change(m, "/api/v1/sub/mailbox/calendars", map[string]any{"email": "sales@alice.example.test", "action": "create", "kind": "calendar", "name": "Mine"}); code != 200 ||
		sent["Email"] != box || out["email"] != box {
		t.Fatalf("own create: %d %v %v", code, out, sent)
	}
	if code, _ := m.do("GET", "/api/v1/email/calendars?email="+box, nil); code != 403 {
		t.Fatalf("a mailbox login used the owners' endpoint: %d", code)
	}
}
