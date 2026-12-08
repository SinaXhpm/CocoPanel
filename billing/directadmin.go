package billing

import (
	"context"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func daRequest(ctx context.Context, svc Service, caller, cmd, method string, f url.Values) (url.Values, error) {
	reply := url.Values{}
	c := Change{User: f.Get("user")}
	switch cmd {
	case "API_LOGIN_TEST":
		if !only(f) {
			return nil, invalid
		}
		return url.Values{"error": {"0"}, "text": {"Login OK"}, "details": {"none"}}, nil
	case "API_SYSTEM_INFO":
		if !only(f) {
			return nil, invalid
		}
		return url.Values{"error": {"0"}, "panel": {"AdiosPanel"}, "version": {"1.67.5"}}, nil
	case "API_DOMAIN":
		if !only(f, "user", "domain", "action") {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range accounts {
			if c.User != "" && a.User != c.User {
				continue
			}
			if a.Domain != "" {
				reply.Add("list[]", a.Domain)
			}
			for _, extra := range a.ExtraDomains {
				if extra != "" {
					reply.Add("list[]", extra)
				}
			}
			for _, sub := range a.Subdomains {
				if sub != "" {
					reply.Add("list[]", sub)
				}
			}
		}
		return reply, nil
	case "API_DNS_CONTROL":
		dom := strings.ToLower(strings.TrimSpace(f.Get("domain")))
		if !only(f, "domain") || dom == "" {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range accounts {
			if strings.EqualFold(a.Domain, dom) {
				if a.IP != "" {
					reply.Add("A", dom+".="+a.IP)
				}
				return reply, nil
			}
		}
		return nil, invalid
	case "API_SHOW_RESELLER_IPS":
		if !only(f) {
			return nil, invalid
		}
		reader, ok := svc.(interface {
			ResellerIPs(context.Context) ([]netip.Addr, error)
		})
		if !ok {
			return nil, unsupported
		}
		ips, err := reader.ResellerIPs(ctx)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			reply.Add("list[]", ip.String())
		}
		return reply, nil
	case "API_SHOW_USERS", "API_SHOW_ALL_USERS", "API_SHOW_RESELLERS", "API_SHOW_USER_CONFIG", "API_SHOW_USER_USAGE":
		detail := cmd == "API_SHOW_USER_CONFIG" || cmd == "API_SHOW_USER_USAGE"
		if detail {
			if !only(f, "user") || c.User == "" {
				return nil, invalid
			}
		} else if !(cmd == "API_SHOW_USERS" && only(f, "reseller")) && !only(f) {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		owner := f.Get("reseller")
		if owner == "" {
			owner = caller
		}
		for _, a := range accounts {
			if !detail {
				if cmd == "API_SHOW_RESELLERS" && a.Role != "reseller" {
					continue
				}
				if cmd == "API_SHOW_USERS" && a.Owner != owner {
					continue
				}
				reply.Add("list[]", a.User)
				continue
			}
			if a.User == c.User {
				if cmd == "API_SHOW_USER_USAGE" {
					if a.Disk == nil || a.MonthlyBandwidthBytes == nil {
						return nil, errUsageUnavailable
					}
					return url.Values{"quota": {mib(a.Disk.UsedBytes)}, "bandwidth": {mib(*a.MonthlyBandwidthBytes)}}, nil
				}
				suspended := "no"
				if a.Suspended {
					suspended = "yes"
				}
				return url.Values{"username": {a.User}, "domain": {a.Domain}, "creator": {a.Owner}, "package": {a.Plan}, "ip": {a.IP}, "email": {a.Email}, "suspended": {suspended}}, nil
			}
		}
		if detail {
			return nil, invalid
		}
		return reply, nil
	case "API_PACKAGES_USER", "API_PACKAGES_RESELLER":
		return daPlans(ctx, svc, cmd == "API_PACKAGES_RESELLER", f)
	case "API_ACCOUNT_USER":
		if !only(f, "action", "username", "passwd", "passwd2", "domain", "package", "ip", "email", "notify", "add") || f.Get("action") != "create" {
			return nil, invalid
		}
		c = Change{Operation: "create", User: f.Get("username"), Plan: f.Get("package"), Domain: f.Get("domain"), Email: f.Get("email"), IP: f.Get("ip"), Password: f.Get("passwd")}
		if c.Domain == "" || c.Plan == "" || c.Password == "" || c.Password != f.Get("passwd2") {
			return nil, invalid
		}
		switch f.Get("notify") {
		case "yes":
			c.Notify = true
		case "no", "":
		default:
			return nil, invalid
		}
	case "API_SELECT_USERS", "SELECT_USERS":
		if method != "POST" || !only(f, "select0", "dosuspend", "dounsuspend", "delete", "reason", "confirmed", "location") {
			return nil, invalid
		}
		c.User = f.Get("select0")
		switch {
		case f.Has("delete"):
			if f.Has("dosuspend") || f.Has("dounsuspend") || f.Get("delete") != "yes" || !strings.EqualFold(f.Get("confirmed"), "Confirm") {
				return nil, invalid
			}
			c.Operation = "terminate"
		case f.Has("dosuspend") && !f.Has("dounsuspend"):
			c.Operation, c.Reason = "suspend", f.Get("reason")
		case f.Has("dounsuspend") && !f.Has("dosuspend"):
			c.Operation = "resume"
		default:
			return nil, invalid
		}
	case "API_MODIFY_USER":
		if method != "POST" || !only(f, "action", "user", "package") || f.Get("action") != "package" || f.Get("package") == "" {
			return nil, invalid
		}
		c.Operation, c.Plan = "change-plan", f.Get("package")
	case "API_USER_PASSWD":
		if method != "POST" || !only(f, "username", "passwd", "passwd2") || f.Get("passwd") == "" || f.Get("passwd") != f.Get("passwd2") {
			return nil, invalid
		}
		c.Operation, c.User, c.Password = "password", f.Get("username"), f.Get("passwd")
	default:
		return nil, unsupported
	}
	if c.User == "" {
		return nil, invalid
	}
	_, err := svc.Apply(ctx, c)
	return url.Values{"error": {"0"}, "text": {"Account updated"}, "details": {""}}, err
}

func mib(bytes uint64) string {
	return strconv.FormatFloat(float64(bytes)/(1<<20), 'f', -1, 64)
}
