package billing

import (
	"context"
	"net/url"
	"strconv"
	"strings"
)

func whmRequest(ctx context.Context, svc Service, cmd string, f url.Values) (any, error) {
	if f.Get("api.version") != "1" {
		return nil, invalid
	}
	delete(f, "api.version")
	c := Change{User: f.Get("user")}
	switch cmd {
	case "version":
		if !only(f) {
			return nil, invalid
		}
		return map[string]any{"version": "11.122.0.99", "panel": "adios"}, nil
	case "showbw":
		return showBandwidth(ctx, svc, f)
	case "listpkgs":
		return whmPlans(ctx, svc, f)
	case "resellerstats":
		if !only(f, "user") {
			return nil, invalid
		}
		targetOwner := f.Get("user")
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		var diskUsedBytes, bwBytes uint64
		var acctCount int
		for _, a := range accounts {
			if targetOwner != "" && a.Owner != targetOwner && a.User != targetOwner {
				continue
			}
			acctCount++
			if a.Disk != nil {
				diskUsedBytes += a.Disk.UsedBytes
			}
			if a.MonthlyBandwidthBytes != nil {
				bwBytes += *a.MonthlyBandwidthBytes
			}
		}
		return map[string]any{
			"reseller": map[string]any{
				"user":             targetOwner,
				"acct_count":       acctCount,
				"diskused":         strconv.FormatUint(diskUsedBytes>>20, 10) + "M",
				"totalbwused":      strconv.FormatUint(bwBytes>>20, 10) + "M",
			},
		}, nil
	case "domainuserdata":
		dom := strings.ToLower(strings.TrimSpace(f.Get("domain")))
		if !only(f, "domain") || dom == "" {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range accounts {
			if whmAccountOwnsDomain(a, dom) {
				return map[string]any{
					"userdata": map[string]any{
						"user":         a.User,
						"domain":       dom,
						"ip":           a.IP,
						"homedir":      "/home/" + a.User,
						"documentroot": "/home/" + a.User + "/public_html",
					},
				}, nil
			}
		}
		return nil, invalid
	case "listzones":
		if !only(f) {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		zones := make([]map[string]any, 0, len(accounts))
		for _, a := range accounts {
			if a.Domain != "" {
				zones = append(zones, map[string]any{"domain": a.Domain, "zonefile": a.Domain + ".db"})
			}
			for _, extra := range a.ExtraDomains {
				if extra != "" {
					zones = append(zones, map[string]any{"domain": extra, "zonefile": extra + ".db"})
				}
			}
		}
		return map[string]any{"zone": zones}, nil
	case "dumpzone":
		dom := strings.ToLower(strings.TrimSpace(f.Get("domain")))
		if !only(f, "domain") || dom == "" {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		var ownerAcct *Account
		for i := range accounts {
			if whmAccountOwnsDomain(accounts[i], dom) {
				ownerAcct = &accounts[i]
				break
			}
		}
		if ownerAcct == nil {
			return nil, invalid
		}
		var records []DNSRecord
		if zr, ok := svc.(ZoneReader); ok {
			records, err = zr.Zones(ctx, dom)
			if err != nil {
				return nil, err
			}
		}
		if len(records) == 0 && ownerAcct.IP != "" {
			records = []DNSRecord{{Name: dom + ".", Type: "A", Address: ownerAcct.IP, TTL: 300}}
		}
		out := make([]map[string]any, 0, len(records))
		for i, r := range records {
			out = append(out, map[string]any{
				"Line":    i + 1,
				"name":    r.Name,
				"type":    r.Type,
				"address": r.Address,
				"ttl":     r.TTL,
			})
		}
		return map[string]any{"zone": []map[string]any{{"record": out}}}, nil
	case "create_user_session":
		if !only(f, "user", "service") || c.User == "" || f.Get("service") == "" {
			return nil, invalid
		}
		accounts, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		found := false
		for _, a := range accounts {
			if a.User == c.User && !a.Suspended {
				found = true
				break
			}
		}
		if !found {
			return nil, invalid
		}
		creator, ok := svc.(SessionCreator)
		if !ok {
			return nil, unsupported
		}
		sessURL, err := creator.CreateSession(ctx, c.User, f.Get("service"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"url": sessURL, "service": f.Get("service")}, nil
	case "listaccts", "accountsummary":
		if cmd == "accountsummary" {
			if !only(f, "user") || c.User == "" {
				return nil, invalid
			}
		} else if !only(f, "want", "search", "searchtype", "searchmethod") {
			return nil, invalid
		}
		match, err := accountFilter(f)
		if err != nil {
			return nil, err
		}
		accounts, err := svc.Accounts(ctx)
		rows := make([]map[string]any, 0, len(accounts))
		for _, a := range accounts {
			if cmd == "accountsummary" && a.User != c.User || !match(a) {
				continue
			}
			suspended := 0
			if a.Suspended {
				suspended = 1
			}
			row := map[string]any{"user": a.User, "domain": a.Domain, "owner": a.Owner, "plan": a.Plan, "email": a.Email, "ip": a.IP, "suspended": suspended}
			if a.Disk != nil {
				row["diskused"] = strconv.FormatUint(a.Disk.UsedBytes>>20, 10) + "M"
				row["disklimit"] = a.Disk.LimitMiB
				if a.Disk.LimitMiB == 0 {
					row["disklimit"] = "unlimited"
				}
			}
			if want := f.Get("want"); want != "" {
				selected := map[string]any{}
				for _, key := range strings.Split(want, ",") {
					v, ok := row[key]
					if !ok {
						return nil, invalid
					}
					selected[key] = v
				}
				row = selected
			}
			rows = append(rows, row)
		}
		if cmd == "accountsummary" && len(rows) == 0 && err == nil {
			return nil, invalid
		}
		return map[string]any{"acct": rows}, err
	case "createacct":
		if !only(f, "username", "domain", "plan", "password", "contactemail") {
			return nil, invalid
		}
		c = Change{Operation: "create", User: f.Get("username"), Domain: f.Get("domain"), Plan: f.Get("plan"), Password: f.Get("password"), Email: f.Get("contactemail")}
		if c.Plan == "" {
			c.Plan = "default"
		}
		if c.Domain == "" || c.Password == "" {
			return nil, invalid
		}
	case "suspendacct":
		if !only(f, "user", "reason") {
			return nil, invalid
		}
		c.Operation, c.Reason = "suspend", f.Get("reason")
	case "unsuspendacct":
		if !only(f, "user") {
			return nil, invalid
		}
		c.Operation = "resume"
	case "removeacct":
		if !only(f, "user", "keepdns") {
			return nil, invalid
		}
		switch f.Get("keepdns") {
		case "1":
			c.KeepDNS = true
		case "0", "":
		default:
			return nil, invalid
		}
		c.Operation = "terminate"
	case "changepackage":
		if !only(f, "user", "pkg") || f.Get("pkg") == "" {
			return nil, invalid
		}
		c.Operation, c.Plan = "change-plan", f.Get("pkg")
	case "passwd":
		if !only(f, "user", "password") || f.Get("password") == "" {
			return nil, invalid
		}
		c.Operation, c.Password = "password", f.Get("password")
	default:
		return nil, unsupported
	}
	if c.User == "" {
		return nil, invalid
	}
	a, err := svc.Apply(ctx, c)
	if cmd == "createacct" && err == nil {
		return map[string]string{"ip": a.IP, "package": a.Plan}, nil
	}
	return nil, err
}

func whmAccountOwnsDomain(a Account, dom string) bool {
	if strings.EqualFold(a.Domain, dom) {
		return true
	}
	for _, extra := range a.ExtraDomains {
		if strings.EqualFold(extra, dom) {
			return true
		}
	}
	for _, sub := range a.Subdomains {
		if strings.EqualFold(sub, dom) {
			return true
		}
	}
	return false
}
