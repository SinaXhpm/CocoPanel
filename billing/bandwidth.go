package billing

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
)

var errUsageUnavailable = errors.New("usage unavailable")

// BandwidthReader supplies an authorized snapshot, including deleted accounts
// relevant to the period. Zero year/month request the service's local defaults.
type BandwidthReader interface {
	Bandwidth(ctx context.Context, year, month int, reseller string) (BandwidthReport, error)
}
type BandwidthReport struct {
	Year, Month int
	Reseller    string
	Accounts    []AccountBandwidth
}
type AccountBandwidth struct {
	Account           Account
	Deleted           bool
	Bytes, LimitBytes uint64
	Domains           []DomainBandwidth
}
type DomainBandwidth struct {
	Domain  string
	Deleted bool
	Bytes   uint64
}

func accountFilter(f url.Values) (func(Account) bool, error) {
	field, pattern := f.Get("searchtype"), f.Get("search")
	if field == "" || pattern == "" {
		return func(Account) bool { return true }, nil
	}
	var value func(Account) string
	switch field {
	case "user":
		value = func(a Account) string { return a.User }
	case "domain":
		value = func(a Account) string { return a.Domain }
	case "owner":
		value = func(a Account) string { return a.Owner }
	case "ip":
		value = func(a Account) string { return a.IP }
	case "package":
		value = func(a Account) string { return a.Plan }
	default:
		return nil, invalid
	}
	switch f.Get("searchmethod") {
	case "exact":
		return func(a Account) bool { return value(a) == pattern }, nil
	case "", "regex":
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, invalid
		}
		return func(a Account) bool { return re.MatchString(value(a)) }, nil
	default:
		return nil, invalid
	}
}

func flag(b bool) int {
	if b {
		return 1
	}
	return 0
}

func showBandwidth(ctx context.Context, svc Service, f url.Values) (any, error) {
	if !only(f, "month", "year", "showres", "search", "searchtype") {
		return nil, invalid
	}
	var month, year int
	var err error
	if f.Has("month") {
		month, err = strconv.Atoi(f.Get("month"))
		if err != nil || month < 1 || month > 12 {
			return nil, invalid
		}
	}
	if f.Has("year") {
		year, err = strconv.Atoi(f.Get("year"))
		if err != nil || year < 1 || year > 9999 {
			return nil, invalid
		}
	}
	match, err := accountFilter(f)
	if err != nil {
		return nil, err
	}
	reader, ok := svc.(BandwidthReader)
	if !ok {
		return nil, errUsageUnavailable
	}
	report, err := reader.Bandwidth(ctx, year, month, f.Get("showres"))
	if err != nil {
		return nil, err
	}
	if report.Accounts == nil || report.Month < 1 || report.Month > 12 || report.Year < 1 || (month != 0 && month != report.Month) || (year != 0 && year != report.Year) {
		return nil, errUsageUnavailable
	}
	rows := make([]map[string]any, 0, len(report.Accounts))
	var total uint64
	for _, record := range report.Accounts {
		a := record.Account
		if !match(a) || f.Get("showres") != "" && a.Owner != f.Get("showres") {
			continue
		}
		if ^uint64(0)-total < record.Bytes {
			return nil, errUsageUnavailable
		}
		total += record.Bytes
		row := map[string]any{"user": a.User, "owner": a.Owner, "maindomain": a.Domain, "reseller": flag(a.Role == "reseller"), "deleted": flag(record.Deleted), "limit": record.LimitBytes, "totalbytes": record.Bytes}
		if record.Domains != nil {
			domains := make([]map[string]any, 0, len(record.Domains))
			for _, d := range record.Domains {
				domains = append(domains, map[string]any{"domain": d.Domain, "usage": d.Bytes, "deleted": flag(d.Deleted)})
			}
			row["bwusage"] = domains
		}
		rows = append(rows, row)
	}
	return map[string]any{"acct": rows, "month": report.Month, "year": report.Year, "reseller": report.Reseller, "totalused": total}, nil
}
