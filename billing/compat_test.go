package billing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

type recorder struct {
	calls []Change
	err   error
}

func (s *recorder) Accounts(context.Context) ([]Account, error) {
	return []Account{{
		User:         "alice",
		Owner:        "reseller",
		Domain:       "example.test",
		Plan:         "starter",
		IP:           "192.0.2.10",
		ExtraDomains: []string{"shop.example.test"},
		Subdomains:   []string{"blog.example.test"},
	}}, s.err
}
func (s *recorder) Plans(context.Context) ([]Plan, error) { return []Plan{{Name: "starter"}}, s.err }
func (s *recorder) Zones(context.Context, string) ([]DNSRecord, error) {
	return []DNSRecord{{Name: "example.test.", Type: "A", Address: "192.0.2.10", TTL: 300}}, s.err
}
func (s *recorder) CreateSession(_ context.Context, user, service string) (string, error) {
	return "https://panel.example.test/sso?user=" + user + "&svc=" + service, s.err
}
func (s *recorder) Apply(_ context.Context, c Change) (Account, error) {
	s.calls = append(s.calls, c)
	return Account{User: c.User, Plan: c.Plan, IP: "192.0.2.10"}, s.err
}

// Exercise the exported HTTP entry points, including caller identity and encoding.
func request(backend Service, path, body string, authenticated bool) *httptest.ResponseRecorder {
	method := "POST"
	if body == "" {
		method = "GET"
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "192.0.2.1:1234"
	auth := func(_ context.Context, _, _, user, token string, peer netip.Addr) Service {
		if user == "reseller" && token == "secret" && peer.String() == "192.0.2.1" {
			return backend
		}
		return nil
	}
	var handler http.Handler
	if strings.HasPrefix(path, "/json-api/") {
		handler = WHM(auth)
		if authenticated {
			r.Header.Set("Authorization", "whm reseller:secret")
		}
	} else {
		handler = DirectAdmin(auth)
		if authenticated {
			r.SetBasicAuth("reseller", "secret")
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestLifecycle(t *testing.T) {
	for _, tc := range []struct {
		path, body string
		change     Change
	}{
		{"/json-api/createacct?api.version=1", "username=alice&domain=example.test&plan=starter&password=x%2By", Change{Operation: "create", User: "alice", Domain: "example.test", Plan: "starter", Password: "x+y"}},
		{"/CMD_API_ACCOUNT_USER", "action=create&username=alice&domain=example.test&package=starter&passwd=x%2By&passwd2=x%2By", Change{Operation: "create", User: "alice", Domain: "example.test", Plan: "starter", Password: "x+y"}},
		{"/json-api/suspendacct?api.version=1", "user=alice&reason=late", Change{Operation: "suspend", User: "alice", Reason: "late"}},
		{"/CMD_SELECT_USERS", "select0=alice&dosuspend=1&reason=late", Change{Operation: "suspend", User: "alice", Reason: "late"}},
		{"/json-api/unsuspendacct?api.version=1", "user=alice", Change{Operation: "resume", User: "alice"}},
		{"/CMD_API_SELECT_USERS", "select0=alice&dounsuspend=1", Change{Operation: "resume", User: "alice"}},
		{"/json-api/changepackage?api.version=1", "user=alice&pkg=large", Change{Operation: "change-plan", User: "alice", Plan: "large"}},
		{"/CMD_API_MODIFY_USER", "user=alice&action=package&package=large", Change{Operation: "change-plan", User: "alice", Plan: "large"}},
		{"/json-api/passwd?api.version=1", "user=alice&password=test", Change{Operation: "password", User: "alice", Password: "test"}},
		{"/CMD_API_USER_PASSWD", "username=alice&passwd=test&passwd2=test", Change{Operation: "password", User: "alice", Password: "test"}},
		{"/json-api/removeacct?api.version=1", "user=alice&keepdns=1", Change{Operation: "terminate", User: "alice", KeepDNS: true}},
		{"/CMD_API_SELECT_USERS", "select0=alice&delete=yes&confirmed=Confirm", Change{Operation: "terminate", User: "alice"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			s := new(recorder)
			w := request(s, tc.path, tc.body, true)
			if w.Code != 200 || len(s.calls) != 1 || s.calls[0] != tc.change {
				t.Fatalf("unexpected dispatch or status: %v", w.Code)
			}
			if strings.HasPrefix(tc.path, "/json-api/") {
				var v struct {
					Metadata struct {
						Result, Version int
						Command         string
					}
				}
				err := json.Unmarshal(w.Body.Bytes(), &v)
				if err != nil || v.Metadata.Result != 1 || v.Metadata.Version != 1 || v.Metadata.Command == "" {
					t.Fatal("WHM response")
				}
			} else {
				values, err := url.ParseQuery(w.Body.String())
				if err != nil || values.Get("error") != "0" {
					t.Fatal("DirectAdmin response")
				}
			}
		})
	}
}

func TestRejectBeforeDispatch(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"/json-api/removeacct?api.version=1&user=bob", "user=alice"},
		{"/json-api/createacct?api.version=1", "username=alice&owner=root&reseller=1"},
		{"/CMD_SELECT_USERS", "select0=alice&delete=yes"},
		{"/CMD_API_SELECT_USERS", "select0=alice&select1=bob&delete=yes&confirmed=Confirm"},
		{"/CMD_API_SELECT_USERS", "select0=alice&dosuspend=1&dounsuspend=1"},
		{"/CMD_API_USER_PASSWD", "username=alice&passwd=abc&passwd2=xyz"},
	} {
		s := new(recorder)
		w := request(s, tc.path, tc.body, true)
		if len(s.calls) != 0 || !(strings.Contains(w.Body.String(), "error=1") || strings.Contains(w.Body.String(), `"result":0`)) {
			t.Fatal(tc.path)
		}
		if request(s, tc.path, tc.body, false).Code != 401 {
			t.Fatal("missing authentication accepted")
		}
	}
}

func TestListingAndBackendFailure(t *testing.T) {
	s := new(recorder)
	for _, tc := range []struct{ path, want string }{
		{"/json-api/listpkgs?api.version=1", `"pkg":[{"name":"starter"}]`},
		{"/json-api/accountsummary?api.version=1&user=alice", `"domain":"example.test"`},
		{"/json-api/listaccts?api.version=1", `"owner":"reseller"`},
		{"/CMD_API_SHOW_USERS", "list%5B%5D=alice"},
		{"/CMD_API_PACKAGES_USER", "list%5B%5D=starter"},
		{"/CMD_API_SHOW_USER_CONFIG?user=alice", "creator=reseller"},
	} {
		if !strings.Contains(request(s, tc.path, "", true).Body.String(), tc.want) {
			t.Fatal(tc.path)
		}
	}
	s.err = errors.New("private backend details")
	w := request(s, "/json-api/removeacct?api.version=1", "user=alice", true)
	if !strings.Contains(w.Body.String(), `"result":0`) || strings.Contains(w.Body.String(), "private") {
		t.Fatal("backend failure not handled")
	}
}

func TestExtendedMigrationAndWhmcsEndpoints(t *testing.T) {
	s := new(recorder)
	for _, tc := range []struct{ path, want string }{
		{"/json-api/version?api.version=1", `"panel":"adios"`},
		{"/json-api/resellerstats?api.version=1&user=reseller", `"acct_count":1`},
		{"/json-api/domainuserdata?api.version=1&domain=shop.example.test", `"homedir":"/home/alice"`},
		{"/json-api/listzones?api.version=1", `"zonefile":"shop.example.test.db"`},
		{"/json-api/dumpzone?api.version=1&domain=example.test", `"address":"192.0.2.10"`},
		{"/json-api/create_user_session?api.version=1&user=alice&service=cpaneld", `"url":"https://panel.example.test/sso?user=alice`},
		{"/CMD_API_SYSTEM_INFO", "panel=AdiosPanel"},
		{"/CMD_API_DOMAIN?user=alice", "blog.example.test"},
		{"/CMD_API_DNS_CONTROL?domain=example.test", "192.0.2.10"},
	} {
		w := request(s, tc.path, "", true)
		if w.Code != 200 || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s -> code=%d body=%s", tc.path, w.Code, w.Body.String())
		}
	}
	if !strings.Contains(request(s, "/json-api/dumpzone?api.version=1&domain=stranger.test", "", true).Body.String(), `"result":0`) {
		t.Fatal("expected unowned domain dumpzone to be rejected")
	}
}
