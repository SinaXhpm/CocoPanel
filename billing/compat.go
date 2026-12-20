// Package billing adapts reseller provisioning requests to the panel account service.
package billing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type Account struct {
	User, Domain, Owner, Plan, Email, IP string
	Suspended                            bool
	Role                                 string // user, reseller or admin; empty means ordinary user
	Disk                                 *DiskUsage
	MonthlyBandwidthBytes                *uint64 // current billing period
	ExtraDomains                         []string
	Subdomains                           []string
}
type DNSRecord struct {
	Name, Type, Address string
	TTL, Priority       int
}
type ZoneReader interface {
	Zones(ctx context.Context, domain string) ([]DNSRecord, error)
}
type SessionCreator interface {
	CreateSession(ctx context.Context, user, service string) (string, error)
}
type DiskUsage struct {
	UsedBytes uint64
	LimitMiB  uint64 // zero means unlimited
}
type Plan struct {
	Name        string
	Reseller    bool
	Permissions *PlanPermissions
	Limits      *PlanLimits
}
type PlanPermissions struct{ Creatable, Editable, Viewable bool }

// Each limit is nil when unobserved, -1 for unlimited, or a nonnegative amount.
type PlanLimits struct {
	DiskMiB, MonthlyTrafficMiB, Mailboxes, Databases, FTPAccounts, Subdomains *int64
}
type Change struct {
	Operation, User, Domain, Plan, Email, Password, IP, Reason string
	KeepDNS, Notify                                            bool
}

// Service is bound to the authenticated credential. Implementations check ownership
// and operation grants in the same transaction as the change and return success
// only after provisioning completes. Never include secret values in returned errors.
type Service interface {
	Accounts(context.Context) ([]Account, error)
	Plans(context.Context) ([]Plan, error)
	Apply(context.Context, Change) (Account, error)
}

// Authorize verifies the token's expiry, listener, source IP allow-list and
// requested command. A nil service denies access.
type Authorize func(ctx context.Context, protocol, command, user, token string, peer netip.Addr) Service

type listener struct {
	whm       bool
	authorize Authorize
}

func WHM(authorize Authorize) http.Handler         { return listener{true, authorize} }
func DirectAdmin(authorize Authorize) http.Handler { return listener{false, authorize} }

// PublicError is a reason the caller may read as it is. All others stay
// behind "Account operation failed".
type PublicError string

func (e PublicError) Error() string { return string(e) }

var invalid = errors.New("Invalid or unsupported parameters")
var unsupported = errors.New("Unsupported command")

func (l listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	prefix, protocol := "/CMD_", "directadmin"
	if l.whm {
		prefix, protocol = "/json-api/", "whm"
	}
	cmd, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok || cmd == "" || strings.Contains(cmd, "/") || l.authorize == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(405)
		return
	}
	user, token, valid := r.BasicAuth()
	if l.whm {
		scheme, value, found := strings.Cut(r.Header.Get("Authorization"), " ")
		user, token, valid = strings.Cut(value, ":")
		valid = valid && found && strings.EqualFold(scheme, "whm")
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	var svc Service
	if valid && token != "" && user != "" && err == nil {
		svc = l.authorize(r.Context(), protocol, cmd, user, token, peer.Addr().Unmap())
	}
	if svc == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	err = r.ParseForm()
	for _, v := range r.Form {
		if len(v) != 1 {
			err = invalid
		}
	}
	if len(r.URL.RawQuery) > 64<<10 || len(r.Form) > 128 {
		err = invalid
	}
	var data any
	reply := url.Values{}
	if err != nil {
		err = invalid
	} else if l.whm {
		data, err = whmRequest(r.Context(), svc, cmd, r.Form)
	} else {
		reply, err = daRequest(r.Context(), svc, user, cmd, r.Method, r.Form)
	}
	// Backend diagnostics may contain service data or secrets. Only return
	// stable public errors across the billing boundary.
	reason := "OK"
	if err != nil {
		reason = "Account operation failed"
		var public PublicError
		if err == invalid || err == unsupported {
			reason = err.Error()
		} else if errors.As(err, &public) {
			reason = public.Error()
		}
	}
	if l.whm {
		result := 1
		if err != nil {
			result = 0
		}
		response := map[string]any{"metadata": map[string]any{"command": cmd, "version": 1, "result": result, "reason": reason}}
		if data != nil && err == nil {
			response["data"] = data
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	} else {
		if err != nil {
			reply = url.Values{"error": {"1"}, "text": {reason}, "details": {""}}
		}
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
		w.Write([]byte(reply.Encode()))
	}
}

func only(f url.Values, keys ...string) bool {
	allowed := map[string]bool{}
	for _, key := range keys {
		allowed[key] = true
	}
	for key := range f {
		if !allowed[key] {
			return false
		}
	}
	return true
}
