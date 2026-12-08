package billingstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/billing"
	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/quotaclient"
)

var unavailable = errors.New("package change unavailable")

// Each phase takes SQLite's immediate write lock across both protocol listeners.
// Committing the intent first gives retries the same generation after a lost reply.
func (s scoped) Apply(ctx context.Context, change billing.Change) (billing.Account, error) {
	if agentclient.IsAbsPath(s.store.AgentSocket) {
		return s.applyAgentLifecycle(ctx, change)
	}
	if change.Operation != "change-plan" || s.command != packageCommand[s.protocol] || !agentclient.IsAbsPath(s.store.QuotaSocket) {
		return billing.Account{}, unavailable
	}
	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return billing.Account{}, err
	}
	defer tx.Rollback()
	_, _, req, err := s.prepare(ctx, tx, change)
	if err != nil {
		return billing.Account{}, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO package_changes VALUES(?,?,?,?,0,(SELECT as_of FROM inventory WHERE owner=?))
		ON CONFLICT(owner,account) DO UPDATE SET plan=excluded.plan,confirmed_at=0,observed=excluded.observed,
		generation=CASE WHEN observed=excluded.observed AND plan=excluded.plan AND confirmed_at=0 THEN generation
		ELSE max(generation+1,excluded.generation) END RETURNING generation`,
		change.User, s.owner, change.Plan, time.Now().UnixNano(), s.owner).Scan(&req.Generation)
	if err != nil {
		return billing.Account{}, err
	}
	if err = tx.Commit(); err != nil {
		return billing.Account{}, err
	}

	tx, err = s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return billing.Account{}, err
	}
	defer tx.Rollback()
	accounts, index, live, err := s.prepare(ctx, tx, change)
	if err != nil {
		return billing.Account{}, err
	}
	var current int64
	if err = tx.QueryRowContext(ctx, "SELECT generation FROM package_changes JOIN inventory USING(owner) WHERE owner=? AND account=? AND plan=? AND observed=as_of", s.owner, change.User, change.Plan).Scan(&current); err != nil {
		return billing.Account{}, err
	}
	if current != req.Generation || *req.Billing != *live.Billing {
		return billing.Account{}, unavailable
	}
	if err = quotaclient.Apply(ctx, s.store.QuotaSocket, req); err != nil {
		return billing.Account{}, err
	}
	account := &accounts[index]
	account.Plan = change.Plan
	if account.Disk != nil {
		account.Disk.LimitMiB = uint64(req.Billing.DiskMiB)
	}
	data, err := json.Marshal(accounts)
	if err != nil {
		return billing.Account{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE inventory SET accounts=? WHERE owner=?", data, s.owner); err != nil {
		return billing.Account{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE package_changes SET confirmed_at=? WHERE owner=? AND account=?", time.Now().UnixNano(), s.owner, change.User); err != nil {
		return billing.Account{}, err
	}
	return *account, tx.Commit()
}

func (s scoped) prepare(ctx context.Context, tx *sql.Tx, change billing.Change) ([]billing.Account, int, quotaclient.Request, error) {
	var req quotaclient.Request
	var grants string
	if err := tx.QueryRowContext(ctx, "SELECT commands FROM credentials WHERE digest=? AND owner=? AND protocol=? AND expires>?", s.hash[:], s.owner, s.protocol, time.Now().Unix()).Scan(&grants); err != nil || !includes(strings.Split(grants, ","), s.command) {
		return nil, 0, req, unavailable
	}
	var accountData, planData []byte
	if err := tx.QueryRowContext(ctx, "SELECT accounts,plans FROM inventory WHERE owner=?", s.owner).Scan(&accountData, &planData); err != nil {
		return nil, 0, req, err
	}
	var accounts []billing.Account
	var plans []billing.Plan
	if err := json.Unmarshal(accountData, &accounts); err != nil {
		return nil, 0, req, err
	}
	if err := json.Unmarshal(planData, &plans); err != nil {
		return nil, 0, req, err
	}
	for i, a := range accounts {
		if a.User != change.User || a.Owner != s.owner || (a.Role != "" && a.Role != "user") {
			continue
		}
		var old, target *billing.PlanLimits
		for _, p := range plans {
			if p.Reseller {
				continue
			}
			if p.Name == a.Plan {
				old = p.Limits
			}
			if p.Name == change.Plan {
				target = p.Limits
			}
		}
		if old == nil || target == nil || target.DiskMiB == nil {
			break
		}
		before, after := *old, *target
		before.DiskMiB, after.DiskMiB = nil, nil
		if !reflect.DeepEqual(before, after) {
			break
		}
		disk := *target.DiskMiB
		if disk == 0 || disk < -1 || disk > math.MaxUint32 {
			break
		}
		if disk == -1 {
			disk = 0
		}
		req = quotaclient.Request{Account: a.User, Plan: change.Plan, Billing: &quotaclient.Binding{Owner: s.owner, DiskMiB: uint32(disk)}}
		return accounts, i, req, nil
	}
	return nil, 0, req, unavailable
}
