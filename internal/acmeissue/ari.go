package acmeissue

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// Window is the CA's suggested renewal window (ACME Renewal Information,
// RFC 9773). A CA moves it earlier when a certificate must be replaced
// soon, for example before a mass revocation.
type Window struct {
	Start time.Time
	End   time.Time
}

// CertID is the RFC 9773 identifier of a certificate: its authority key ID
// and serial number, both base64url.
func CertID(leaf *x509.Certificate) (string, error) {
	if len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return "", errors.New("certificate has no authority key ID or serial")
	}
	// The serial as DER INTEGER content: big-endian, with a leading zero
	// byte when the high bit is set.
	serial := leaf.SerialNumber.Bytes()
	if serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(leaf.AuthorityKeyId) + "." + enc.EncodeToString(serial), nil
}

// RenewalWindow asks the CA when to renew the certificate with this CertID.
// ok is false when the CA does not offer renewal information.
func RenewalWindow(ctx context.Context, hc *http.Client, directory, certID string) (w Window, ok bool, err error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	var dir struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if err := getJSON(ctx, hc, directory, &dir); err != nil {
		return w, false, err
	}
	if dir.RenewalInfo == "" {
		return w, false, nil
	}
	if !strings.HasPrefix(dir.RenewalInfo, "https://") {
		return w, false, errors.New("renewal information URL is not HTTPS")
	}
	if certID == "" || strings.ContainsAny(certID, "/?#") {
		return w, false, errors.New("invalid certificate ID")
	}
	var info struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
	}
	if err := getJSON(ctx, hc, strings.TrimRight(dir.RenewalInfo, "/")+"/"+certID, &info); err != nil {
		return w, false, err
	}
	w = Window{Start: info.SuggestedWindow.Start, End: info.SuggestedWindow.End}
	if w.Start.IsZero() || !w.End.After(w.Start) {
		return Window{}, false, errors.New("the CA sent an invalid renewal window")
	}
	return w, true, nil
}

// RenewAt picks when to renew: a random moment in the CA's window, or, without
// one, when a third of the lifetime is left. Short lifetimes (47 days by 2029)
// then renew about 16 days before expiry.
func RenewAt(notBefore, notAfter time.Time, w *Window) time.Time {
	if w != nil && w.End.After(w.Start) {
		return w.Start.Add(time.Duration(rand.Int64N(int64(w.End.Sub(w.Start)))))
	}
	return notBefore.Add(notAfter.Sub(notBefore) * 2 / 3)
}

func getJSON(ctx context.Context, hc *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "adiospanel")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("the CA answered " + resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(v)
}
