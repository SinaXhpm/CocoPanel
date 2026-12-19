package agentclient

import (
	"context"
	"encoding/json"
	"net"
	"regexp"
	"strings"
	"testing"
)

func TestSHA512CryptFormatAndDeterministicRounds(t *testing.T) {
	h1, err := SHA512Crypt("CorrectHorseBattery", "MockSalt12345678", 5000)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := SHA512Crypt("CorrectHorseBattery", "MockSalt12345678", 5000)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatal("expected deterministic hash for fixed salt and rounds")
	}
	matched, err := regexp.MatchString(`^\$6\$rounds=5000\$MockSalt12345678\$[./0-9A-Za-z]{86}$`, h1)
	if err != nil || !matched {
		t.Fatalf("unexpected SHA-512 crypt format: %q", h1)
	}

	randA, err := HashPasswordSHA512("HunterTwo!99")
	if err != nil {
		t.Fatal(err)
	}
	randB, err := HashPasswordSHA512("HunterTwo!99")
	if err != nil {
		t.Fatal(err)
	}
	if randA == randB || !strings.HasPrefix(randA, "$6$rounds=10000$") {
		t.Fatalf("expected unique random-salted hashes, got %q vs %q", randA, randB)
	}
	if _, err := HashPasswordSHA512("bad\x00pass"); err == nil {
		t.Fatal("expected NUL password rejection")
	}
}

// The agent parses exactly these (parses_go_client_dnssec_key_requests in
// crates/adios-agent-core/src/protocol.rs).
func TestDnssecKeyRequestsWire(t *testing.T) {
	const private = "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	for _, c := range []struct {
		req  any
		want string
	}{
		{DnssecKeysRequest{Action: "dnssec-keys", Account: "alice", Owner: "seller1", Domain: "alice.example.test", Generation: 4},
			`{"Action":"dnssec-keys","Account":"alice","Owner":"seller1","Domain":"alice.example.test","Generation":4}`},
		{DnssecKeyRequest{Action: "dnssec-key", Account: "alice", Owner: "seller1", Domain: "alice.example.test", KeyOp: "activate", KeyID: 3, Retire: 2, Generation: 4},
			`{"Action":"dnssec-key","Account":"alice","Owner":"seller1","Domain":"alice.example.test","KeyOp":"activate","KeyId":3,"Retire":2,"Generation":4}`},
		{DnssecKeyRequest{Action: "dnssec-key", Account: "alice", Owner: "seller1", Domain: "alice.example.test", KeyOp: "add-zsk", Generation: 4},
			`{"Action":"dnssec-key","Account":"alice","Owner":"seller1","Domain":"alice.example.test","KeyOp":"add-zsk","Generation":4}`},
		{ImportDnssecKeysRequest{Action: "import-dnssec-keys", Account: "alice", Owner: "seller1", Domain: "alice.example.test",
			Keys: []DnssecKeyMaterial{{Flags: 257, Algorithm: 13, Active: true, Published: true, Private: private}}, Generation: 7},
			`{"Action":"import-dnssec-keys","Account":"alice","Owner":"seller1","Domain":"alice.example.test","Keys":[{"Flags":257,"Algorithm":13,"Active":true,"Published":true,"Private":"Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"}],"Generation":7}`},
	} {
		got, err := json.Marshal(c.req)
		if err != nil || string(got) != c.want {
			t.Fatalf("got %s (%v)\nwant %s", got, err, c.want)
		}
	}
}

func TestApplyDialRoundTripAndRejection(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	var got CreateAccountRequest
	go func() {
		defer close(done)
		defer serverConn.Close()
		if err := json.NewDecoder(serverConn).Decode(&got); err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(serverConn).Encode(Response{
			OK: true,
			Account: &AccountSummary{
				Account:    got.Account,
				Owner:      got.Owner,
				UID:        got.UID,
				Project:    got.Project,
				Plan:       got.Plan,
				Status:     "active",
				Generation: got.Generation,
			},
		})
	}()

	reply, err := applyDial(context.Background(), func(context.Context) (net.Conn, error) {
		return clientConn, nil
	}, CreateAccountRequest{
		Action:     "create-account",
		Account:    "alice",
		Owner:      "seller",
		UID:        40000,
		Project:    100000,
		Domain:     "alice.example.test",
		Plan:       "starter",
		Generation: 1,
	})
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if !reply.OK || reply.Account == nil || reply.Account.UID != 40000 || got.Domain != "alice.example.test" {
		t.Fatalf("unexpected response: %+v", reply)
	}

	// Verify agent rejection surfaces cleanly.
	s2, c2 := net.Pipe()
	go func() {
		defer s2.Close()
		var raw map[string]any
		_ = json.NewDecoder(s2).Decode(&raw)
		_ = json.NewEncoder(s2).Encode(Response{OK: false, Error: "internal failure"})
	}()
	if _, err := applyDial(context.Background(), func(context.Context) (net.Conn, error) {
		return c2, nil
	}, ResumeAccountRequest{Action: "resume-account", Account: "alice", Owner: "seller", Generation: 2}); err == nil {
		t.Fatal("expected error on ok=false reply")
	}

	// Verify DiagnoseMailRequest and Response.Details round-trip cleanly.
	s3, c3 := net.Pipe()
	var gotDiag DiagnoseMailRequest
	doneDiag := make(chan struct{})
	go func() {
		defer close(doneDiag)
		defer s3.Close()
		_ = json.NewDecoder(s3).Decode(&gotDiag)
		_ = json.NewEncoder(s3).Encode(Response{
			OK:      true,
			Details: json.RawMessage(`{"domain":"alice.example.test","score":95,"grade":"A"}`),
		})
	}()
	diagReply, err := applyDial(context.Background(), func(context.Context) (net.Conn, error) {
		return c3, nil
	}, DiagnoseMailRequest{
		Action: "diagnose-mail", Account: "alice", Owner: "seller",
		Domain: "alice.example.test", ServerHostname: "srv1.example.net",
		ServerIPv4: "203.0.113.25", AutoFixDNS: true, Generation: 3,
	})
	<-doneDiag
	if err != nil || !gotDiag.AutoFixDNS || len(diagReply.Details) == 0 {
		t.Fatalf("unexpected mail diagnose round-trip: err=%v gotDiag=%+v reply=%+v", err, gotDiag, diagReply)
	}
}
