package remotemig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"

	"github.com/adios-panel/adiospanel/internal/acctbackup"
)

// Keep the source mapping and original BIND data separate from the public
// report and from the destination's rewritten zone files.
type domainBackup struct {
	Account string               `json:"account"`
	Primary string               `json:"primary_domain"`
	Domains []acctbackup.Domain  `json:"domains"`
	Zones   []acctbackup.DNSZone `json:"dns_zones"`
}

func saveDomainBackup(dir string, b *acctbackup.Bundle) (string, error) {
	data, err := json.MarshalIndent(domainBackup{b.Account, b.PrimaryDomain, b.Domains, b.DNSZones}, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-domains-%x.json", b.Account, sha256.Sum256(data)))
	tmp, err := os.CreateTemp(dir, ".domains-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	// Publish only complete files. A resync with changed records gets a new
	// name and identical retries must verify the previously published copy.
	if err = os.Link(tmp.Name(), path); err != nil {
		if !os.IsExist(err) {
			return "", err
		}
		prior, readErr := os.ReadFile(path)
		if readErr != nil || !bytes.Equal(prior, data) {
			return "", fmt.Errorf("domain backup failed verification: %s", path)
		}
	}
	return path, nil
}

var probeHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

func siteProbe(domain, address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || !probeHost.MatchString(domain) {
		return ""
	}
	target := ip.String()
	if ip.Is6() {
		target = "[" + target + "]"
	}
	return fmt.Sprintf("curl --noproxy '*' --resolve %s:443:%s --head https://%s/", domain, target, domain)
}
