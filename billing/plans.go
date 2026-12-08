package billing

import (
	"context"
	"net/url"
	"strconv"
)

type limitField struct {
	whm, da string
	value   *int64
}

func (p *PlanLimits) fields() []limitField {
	if p == nil {
		return nil
	}
	return []limitField{
		{"QUOTA", "quota", p.DiskMiB}, {"BWLIMIT", "bandwidth", p.MonthlyTrafficMiB},
		{"MAXPOP", "nemails", p.Mailboxes}, {"MAXSQL", "mysql", p.Databases},
		{"MAXFTP", "ftp", p.FTPAccounts}, {"MAXSUB", "nsubdomains", p.Subdomains},
	}
}
func (p *PlanLimits) Valid() bool {
	for _, f := range p.fields() {
		if f.value != nil && *f.value < -1 {
			return false
		}
	}
	return true
}
func whmPlans(ctx context.Context, svc Service, f url.Values) (any, error) {
	if !only(f, "want") {
		return nil, invalid
	}
	want := f.Get("want")
	switch want {
	case "", "all", "creatable", "editable", "viewable":
	default:
		return nil, invalid
	}
	plans, err := svc.Plans(ctx)
	if err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(plans))
	for _, p := range plans {
		if p.Reseller {
			continue
		}
		if want != "" && want != "all" {
			perm := p.Permissions
			if perm == nil {
				return nil, unsupported
			}
			if want == "creatable" && !perm.Creatable || want == "editable" && !perm.Editable || want == "viewable" && !perm.Viewable {
				continue
			}
		}
		if !p.Limits.Valid() {
			return nil, invalid
		}
		row := map[string]any{"name": p.Name}
		for _, field := range p.Limits.fields() {
			if field.value != nil {
				if *field.value == -1 {
					row[field.whm] = "unlimited"
				} else {
					row[field.whm] = *field.value
				}
			}
		}
		rows = append(rows, row)
	}
	return map[string]any{"pkg": rows}, nil
}
func daPlans(ctx context.Context, svc Service, reseller bool, f url.Values) (url.Values, error) {
	if !only(f, "package") || f.Has("package") && f.Get("package") == "" {
		return nil, invalid
	}
	plans, err := svc.Plans(ctx)
	if err != nil {
		return nil, err
	}
	reply := url.Values{}
	for _, p := range plans {
		if p.Reseller != reseller {
			continue
		}
		if !f.Has("package") {
			reply.Add("list[]", p.Name)
			continue
		}
		if p.Name != f.Get("package") {
			continue
		}
		if !p.Limits.Valid() {
			return nil, invalid
		}
		for _, field := range p.Limits.fields() {
			if field.value == nil {
				continue
			}
			limit := *field.value
			unlimited := "OFF"
			if limit == -1 {
				unlimited = "ON"
				limit = 0
			}
			reply.Set(field.da, strconv.FormatInt(limit, 10))
			reply.Set("u"+field.da, unlimited)
		}
		if len(reply) == 0 {
			return nil, unsupported
		}
		return reply, nil
	}
	if f.Has("package") {
		return nil, invalid
	}
	return reply, nil
}
