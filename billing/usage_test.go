package billing

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
)

type metered struct {
	recorder
	accounts    []Account
	report      BandwidthReport
	year, month int
	reseller    string
}

func (s *metered) Accounts(context.Context) ([]Account, error) { return s.accounts, s.err }
func (s *metered) Bandwidth(_ context.Context, year, month int, reseller string) (BandwidthReport, error) {
	s.year, s.month, s.reseller = year, month, reseller
	return s.report, s.err
}

func TestUsageAndSync(t *testing.T) {
	bytes := uint64(2 << 20)
	a := Account{User: "alice", Owner: "reseller", Domain: "a.test", Disk: &DiskUsage{UsedBytes: 3 << 19}, MonthlyBandwidthBytes: &bytes}
	s := &metered{accounts: []Account{a, {User: "other", Role: "reseller", Owner: "root"}}}
	for _, tc := range []struct{ path, key, value string }{
		{"/CMD_API_SHOW_RESELLERS", "list[]", "other"},
		{"/CMD_API_SHOW_USERS", "list[]", "alice"},
		{"/CMD_API_SHOW_USERS?reseller=root", "list[]", "other"},
		{"/CMD_API_SHOW_USER_USAGE?user=alice", "quota", "1.5"},
		{"/CMD_API_SHOW_USER_USAGE?user=alice", "bandwidth", "2"},
		{"/CMD_API_SHOW_USER_USAGE?user=other", "error", "1"},
		{"/CMD_API_SHOW_USER_USAGE?user=unknown", "error", "1"},
	} {
		v, err := url.ParseQuery(request(s, tc.path, "", true).Body.String())
		if err != nil || len(v[tc.key]) != 1 || v.Get(tc.key) != tc.value {
			t.Fatalf("%s: %v", tc.path, v)
		}
	}
	w := request(s, "/json-api/listaccts?api.version=1&searchtype=user&searchmethod=exact&search=alice&want=diskused,disklimit", "", true)
	var list struct {
		Data struct{ Acct []map[string]string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Data.Acct) != 1 {
		t.Fatal(w.Body.String())
	}
	row := list.Data.Acct[0]
	if len(row) != 2 || row["diskused"] != "1M" || row["disklimit"] != "unlimited" {
		t.Fatal(row)
	}
	s.report = BandwidthReport{Year: 2026, Month: 11, Reseller: "reseller", Accounts: []AccountBandwidth{
		{Account: a, Bytes: 123, LimitBytes: 456, Domains: []DomainBandwidth{{Domain: "a.test", Bytes: 123}}},
		{Account: Account{User: "bob", Owner: "different"}, Bytes: 999},
	}}
	w = request(s, "/json-api/showbw?api.version=1&year=2026&month=11&showres=reseller", "", true)
	var bw struct {
		Data struct {
			Totalused uint64
			Acct      []struct {
				Totalbytes, Limit uint64
				Bwusage           []struct {
					Domain string
					Usage  uint64
				}
			}
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &bw); err != nil || s.year != 2026 || s.month != 11 || s.reseller != "reseller" || bw.Data.Totalused != 123 || len(bw.Data.Acct) != 1 {
		t.Fatal(w.Body.String())
	}
	rec := bw.Data.Acct[0]
	if rec.Limit != 456 || rec.Totalbytes != 123 || len(rec.Bwusage) != 1 || rec.Bwusage[0].Usage != 123 {
		t.Fatal(rec)
	}
	for _, query := range []string{"year=2025", "month=13", "searchtype=user&search=%5B"} {
		w = request(s, "/json-api/showbw?api.version=1&"+query, "", true)
		var failure struct {
			Metadata struct{ Result *int }
			Data     json.RawMessage
		}
		if json.Unmarshal(w.Body.Bytes(), &failure) != nil || failure.Metadata.Result == nil || *failure.Metadata.Result != 0 || failure.Data != nil {
			t.Fatal(w.Body.String())
		}
	}
}
