package acmeissue

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// EAB is an External Account Binding key, as the CA shows it.
type EAB struct {
	KID     string `json:"kid"`
	HMACKey string `json:"hmac_key"` // base64url
}

// Account is this server's ACME account at one CA.
type Account struct {
	CA  CA
	Key crypto.Signer
	EAB *EAB
}

// Certificate is an issued certificate with its new private key.
type Certificate struct {
	CA        string
	Names     []string
	CertPEM   string // leaf first, then the chain
	KeyPEM    string // PKCS #8
	NotBefore time.Time
	NotAfter  time.Time
	Leaf      *x509.Certificate
}

// DNSSolver publishes DNS-01 answers (RFC 8555 section 8.4) as TXT records
// at _acme-challenge.<domain>.
type DNSSolver interface {
	// Present replaces the TXT values of _acme-challenge.<domain>.
	Present(ctx context.Context, domain string, values []string) error
	// CleanUp removes them.
	CleanUp(ctx context.Context, domain string) error
}

// Issuer gets certificates with HTTP-01 challenges, or DNS-01 when DNS is
// set.
type Issuer struct {
	// ChallengeDir is served by the web server as /.well-known/acme-challenge/
	// for every domain.
	ChallengeDir string
	// DNS answers every name with DNS-01 instead of HTTP-01. Wildcard names
	// need it.
	DNS DNSSolver
	// DNSWait, when set, returns once published answers can be seen in
	// public DNS, so a record that never shows up does not cost a failed
	// check at the CA (CAs limit those).
	DNSWait func(ctx context.Context, domain string, values []string) error
	// HTTPClient talks to the CA; nil uses http.DefaultClient.
	HTTPClient *http.Client
}

// IsWildcard tells whether a certificate name is a wildcard ("*.example.com").
func IsWildcard(name string) bool { return strings.HasPrefix(name, "*.") }

// Attempt is one CA's result during fallback.
type Attempt struct {
	CA  string `json:"ca"`
	Err string `json:"error,omitempty"`
}

// tokenRe is the HTTP-01 token alphabet (base64url, RFC 8555 section 8.3).
var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)

// NewAccountKey makes an ACME account key and returns it with its PEM form.
func NewAccountKey() (crypto.Signer, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// ParseAccountKey reads a key made by NewAccountKey.
func ParseAccountKey(keyPEM string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PKCS #8 private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("key cannot sign")
	}
	return signer, nil
}

// IssueFirst asks each account's CA in turn and returns the first
// certificate issued, with what happened at each CA tried.
func (is *Issuer) IssueFirst(ctx context.Context, accounts []Account, names []string) (*Certificate, []Attempt, error) {
	var tries []Attempt
	for _, acct := range accounts {
		if err := ctx.Err(); err != nil {
			return nil, tries, err
		}
		if acct.CA.WWWOnly && slices.ContainsFunc(names, IsWildcard) {
			tries = append(tries, Attempt{CA: acct.CA.ID, Err: acct.CA.Name + "'s free certificates do not cover wildcard names"})
			continue
		}
		cert, err := is.Issue(ctx, acct, NamesFor(acct.CA, names))
		if err == nil {
			return cert, append(tries, Attempt{CA: acct.CA.ID}), nil
		}
		tries = append(tries, Attempt{CA: acct.CA.ID, Err: err.Error()})
	}
	if len(tries) == 0 {
		return nil, nil, errors.New("no certificate authority is set up")
	}
	return nil, tries, errors.New("every certificate authority failed: " + tries[len(tries)-1].Err)
}

// Issue gets one certificate for names from acct's CA.
func (is *Issuer) Issue(ctx context.Context, acct Account, names []string) (*Certificate, error) {
	if len(names) == 0 {
		return nil, errors.New("no names to certify")
	}
	if is.DNS == nil && slices.ContainsFunc(names, IsWildcard) {
		return nil, errors.New("wildcard names can only be checked over DNS")
	}
	if acct.CA.NeedsEAB && acct.EAB == nil {
		return nil, fmt.Errorf("%s needs an EAB key; add it in the SSL settings", acct.CA.Name)
	}
	client := &acme.Client{
		Key:          acct.Key,
		DirectoryURL: acct.CA.Directory,
		HTTPClient:   is.HTTPClient,
		UserAgent:    "adiospanel",
	}
	reg := &acme.Account{}
	if acct.EAB != nil {
		hmacKey, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(acct.EAB.HMACKey), "="))
		if err != nil || len(hmacKey) == 0 {
			return nil, errors.New("the EAB HMAC key is not valid base64url")
		}
		reg.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: strings.TrimSpace(acct.EAB.KID), Key: hmacKey}
	}
	// Registering again with the same key just finds the existing account.
	if _, err := client.Register(ctx, reg, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("account: %w", err)
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	if is.DNS != nil {
		if err := is.solveDNS(ctx, client, order.AuthzURLs); err != nil {
			return nil, err
		}
	} else {
		for _, zurl := range order.AuthzURLs {
			if err := is.solve(ctx, client, zurl); err != nil {
				return nil, err
			}
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{DNSNames: names}
	if len(names[0]) <= 64 {
		tmpl.Subject = pkix.Name{CommonName: names[0]}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	ders, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return buildCertificate(acct.CA.ID, names, ders, key)
}

// solve answers one authorization with an HTTP-01 challenge file.
func (is *Issuer) solve(ctx context.Context, client *acme.Client, zurl string) error {
	z, err := client.GetAuthorization(ctx, zurl)
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	name := z.Identifier.Value
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == "http-01" {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("%s: the CA offers no HTTP check", name)
	}
	if !tokenRe.MatchString(chal.Token) {
		return fmt.Errorf("%s: the CA sent an unusable token", name)
	}
	body, err := client.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return err
	}
	path := filepath.Join(is.ChallengeDir, chal.Token)
	if err := writeChallenge(path, body); err != nil {
		return fmt.Errorf("challenge file: %w", err)
	}
	defer os.Remove(path)
	if _, err := client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("%s: %s", name, plainError(err))
	}
	return nil
}

// solveDNS answers every authorization with DNS-01. A domain and its
// wildcard share one record name, so all answers are published first, and
// only then is the CA asked to check them.
func (is *Issuer) solveDNS(ctx context.Context, client *acme.Client, zurls []string) error {
	type pending struct {
		name, uri string
		chal      *acme.Challenge
	}
	var todo []pending
	values := map[string][]string{}
	var names []string
	for _, zurl := range zurls {
		z, err := client.GetAuthorization(ctx, zurl)
		if err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		// A wildcard's identifier is its base name (RFC 8555 section 7.1.4).
		name := strings.TrimPrefix(strings.ToLower(z.Identifier.Value), "*.")
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "dns-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return fmt.Errorf("%s: the CA offers no DNS check", name)
		}
		if !tokenRe.MatchString(chal.Token) {
			return fmt.Errorf("%s: the CA sent an unusable token", name)
		}
		rec, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return err
		}
		if _, seen := values[name]; !seen {
			names = append(names, name)
		}
		values[name] = append(values[name], rec)
		todo = append(todo, pending{name: name, uri: z.URI, chal: chal})
	}
	if len(todo) == 0 {
		return nil
	}
	// The records go away even when ctx has ended.
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		for _, name := range names {
			_ = is.DNS.CleanUp(cctx, name)
		}
	}()
	for _, name := range names {
		if err := is.DNS.Present(ctx, name, values[name]); err != nil {
			return fmt.Errorf("%s: DNS record: %w", name, err)
		}
	}
	if is.DNSWait != nil {
		for _, name := range names {
			if err := is.DNSWait(ctx, name, values[name]); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	for _, p := range todo {
		if _, err := client.Accept(ctx, p.chal); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
	}
	for _, p := range todo {
		if _, err := client.WaitAuthorization(ctx, p.uri); err != nil {
			return fmt.Errorf("%s: %s", p.name, plainError(err))
		}
	}
	return nil
}

// writeChallenge creates the file fresh, so an old file or link is never
// written through.
func writeChallenge(path, body string) error {
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// plainError turns a failed authorization into the CA's own explanation,
// such as "connection refused" or "DNS problem: NXDOMAIN".
func plainError(err error) string {
	var ae *acme.AuthorizationError
	if errors.As(err, &ae) && len(ae.Errors) > 0 {
		var e *acme.Error
		if errors.As(ae.Errors[0], &e) && e.Detail != "" {
			return e.Detail
		}
		return ae.Errors[0].Error()
	}
	return err.Error()
}

func buildCertificate(ca string, names []string, ders [][]byte, key *ecdsa.PrivateKey) (*Certificate, error) {
	if len(ders) == 0 {
		return nil, errors.New("the CA sent no certificate")
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the certificate does not match the requested key")
	}
	for _, n := range names {
		if err := leaf.VerifyHostname(n); err != nil {
			return nil, fmt.Errorf("the certificate does not cover %s", n)
		}
	}
	var chain strings.Builder
	for _, der := range ders {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Certificate{
		CA:        ca,
		Names:     names,
		CertPEM:   chain.String(),
		KeyPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		Leaf:      leaf,
	}, nil
}
