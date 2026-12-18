// Package acmeissue gets free TLS certificates from ACME certificate
// authorities (RFC 8555) with HTTP-01 challenges, or DNS-01 for wildcard
// names. It tries the authorities in the admin's order and falls back to the
// next one when one fails.
//
// The ACME protocol and its signatures come from golang.org/x/crypto/acme;
// this package only drives it and reads the CA's renewal hints (RFC 9773).
package acmeissue

// CA is a certificate authority that issues free certificates over ACME.
type CA struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Directory string `json:"directory"`
	// NeedsEAB: the CA links ACME accounts to an account on its website
	// (External Account Binding); the admin enters that key once.
	NeedsEAB bool `json:"needs_eab"`
	// WWWOnly: free certificates cover the domain and its www name only.
	WWWOnly bool `json:"www_only"`
	// Steps tell the admin where to get the EAB key.
	Steps string `json:"steps,omitempty"`
	// CAA is the CA's identifier in DNS CAA records (RFC 8659).
	CAA string `json:"caa,omitempty"`
}

// Catalog lists the free ACME authorities, checked in December 2026. Buypass
// ended its free service in 2025 and is not listed.
var Catalog = []CA{
	{
		ID:        "letsencrypt",
		Name:      "Let's Encrypt",
		Directory: "https://acme-v02.api.letsencrypt.org/directory",
		CAA:       "letsencrypt.org",
	},
	{
		ID:        "google",
		Name:      "Google Trust Services",
		Directory: "https://dv.acme-v02.api.pki.goog/directory",
		CAA:       "pki.goog",
		NeedsEAB:  true,
		Steps: "In Google Cloud, open a project and turn on the Public Certificate Authority API. " +
			"Then run: gcloud publicca external-account-keys create. Paste the keyId and b64MacKey here.",
	},
	{
		ID:        "zerossl",
		Name:      "ZeroSSL",
		Directory: "https://acme.zerossl.com/v2/DV90",
		CAA:       "sectigo.com", // ZeroSSL's certificates come from Sectigo
		NeedsEAB:  true,
		Steps:     "Sign in at app.zerossl.com, open Developer, and press Generate under EAB Credentials. Paste the EAB KID and EAB HMAC key here.",
	},
	{
		ID:        "sslcom",
		Name:      "SSL.com",
		Directory: "https://acme.ssl.com/sslcom-dv-ecc",
		CAA:       "ssl.com",
		NeedsEAB:  true,
		WWWOnly:   true,
		Steps:     "Sign in at ssl.com and open your account's ACME credentials. Copy the account key (KID) and HMAC key here.",
	},
	{
		ID:        "actalis",
		Name:      "Actalis",
		Directory: "https://acme-api.actalis.com/acme/directory",
		CAA:       "actalis.it",
		NeedsEAB:  true,
		WWWOnly:   true,
		Steps:     "Create a free account at actalis.com and ask for ACME credentials. Paste the KID and HMAC key they give you here.",
	},
}

// Lookup finds a CA in the catalog.
func Lookup(catalog []CA, id string) (CA, bool) {
	for _, c := range catalog {
		if c.ID == id {
			return c, true
		}
	}
	return CA{}, false
}

// NamesFor returns the names to request from ca: all of them, or only the
// domain and its www name when the CA's free certificates are limited to
// that. names[0] must be the domain itself.
func NamesFor(ca CA, names []string) []string {
	if !ca.WWWOnly || len(names) == 0 {
		return names
	}
	out := []string{names[0]}
	for _, n := range names[1:] {
		if n == "www."+names[0] {
			out = append(out, n)
		}
	}
	return out
}
