// Package acmetest runs Pebble, Let's Encrypt's test CA, for tests.
package acmetest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Pebble is a running test CA that requires EAB.
type Pebble struct {
	Directory string
	Client    *http.Client
	KID       string
	MAC       string
}

// Start runs Pebble and a DNS server that answers 127.0.0.1 for every name,
// and serves challengeDir on 127.0.0.1:5002 as /.well-known/acme-challenge/.
// It skips the test unless these are set:
//
//	ADIOS_PEBBLE_BIN  folder with the pebble and pebble-challtestsrv binaries
//	ADIOS_PEBBLE_SRC  Pebble's source folder (for its test certificates)
//
// Build them with: go install github.com/letsencrypt/pebble/v2/cmd/...@v2.10.1
// Pebble uses fixed ports, so run one package at a time: go test -p 1.
func Start(t testing.TB, challengeDir string) *Pebble {
	t.Helper()
	bin, src := os.Getenv("ADIOS_PEBBLE_BIN"), os.Getenv("ADIOS_PEBBLE_SRC")
	if bin == "" || src == "" {
		t.Skip("set ADIOS_PEBBLE_BIN and ADIOS_PEBBLE_SRC to run against Pebble")
	}
	p := &Pebble{
		Directory: "https://127.0.0.1:14000/dir",
		// Pebble's own published test EAB key (test/config in its source).
		KID: "kid-1",
		MAC: "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W",
	}
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress":                  "127.0.0.1:14000",
		"managementListenAddress":        "127.0.0.1:15000",
		"certificate":                    filepath.Join(src, "test", "certs", "localhost", "cert.pem"),
		"privateKey":                     filepath.Join(src, "test", "certs", "localhost", "key.pem"),
		"httpPort":                       5002,
		"tlsPort":                        5001,
		"externalAccountBindingRequired": true,
		"externalAccountMACKeys":         map[string]string{p.KID: p.MAC},
	}}
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(t.TempDir(), "pebble.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	dns := exec.Command(filepath.Join(bin, "pebble-challtestsrv"),
		"-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", "127.0.0.1:8053",
		"-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-management", "127.0.0.1:8055")
	ca := exec.Command(filepath.Join(bin, "pebble"), "-config", cfgPath, "-dnsserver", "127.0.0.1:8053")
	ca.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0")
	for _, c := range []*exec.Cmd{dns, ca} {
		if testing.Verbose() {
			c.Stdout, c.Stderr = os.Stderr, os.Stderr
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	}

	web := &http.Server{Handler: http.StripPrefix("/.well-known/acme-challenge/", http.FileServer(http.Dir(challengeDir)))}
	ln, err := net.Listen("tcp", "127.0.0.1:5002")
	if err != nil {
		t.Fatal(err)
	}
	go web.Serve(ln)
	t.Cleanup(func() { _ = web.Close() })

	roots := x509.NewCertPool()
	rootPEM, err := os.ReadFile(filepath.Join(src, "test", "certs", "pebble.minica.pem"))
	if err != nil || !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("cannot read Pebble's test root", err)
	}
	p.Client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	for i := 0; ; i++ {
		resp, err := p.Client.Get(p.Directory)
		if err == nil {
			resp.Body.Close()
			return p
		}
		if i == 50 {
			t.Fatal("Pebble did not start:", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TXT publishes DNS-01 answers in Pebble's test DNS server, which Pebble
// asks when it checks them.
type TXT struct{}

// challtestsrv's management API (see Start).
const txtAPI = "http://127.0.0.1:8055"

func txtCall(ctx context.Context, path string, body map[string]string) error {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, txtAPI+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return nil
}

// Present replaces the TXT values of _acme-challenge.<domain>.
func (TXT) Present(ctx context.Context, domain string, values []string) error {
	host := "_acme-challenge." + domain + "."
	if err := txtCall(ctx, "/clear-txt", map[string]string{"host": host}); err != nil {
		return err
	}
	for _, v := range values {
		if err := txtCall(ctx, "/set-txt", map[string]string{"host": host, "value": v}); err != nil {
			return err
		}
	}
	return nil
}

// CleanUp removes them.
func (TXT) CleanUp(ctx context.Context, domain string) error {
	return txtCall(ctx, "/clear-txt", map[string]string{"host": "_acme-challenge." + domain + "."})
}
