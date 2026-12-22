package billingstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/billing"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/quotaclient"
)

func (s *Store) applyAgentFn() func(context.Context, string, any) (agentclient.Response, error) {
	if s.ApplyAgent != nil {
		return s.ApplyAgent
	}
	return agentclient.Apply
}

func (s *Store) reserveIDFn() func(context.Context, string, string, string) (uint32, uint32, error) {
	if s.ReserveID != nil {
		return s.ReserveID
	}
	return agentclient.ReserveIdentity
}

func (s *Store) retireIDFn() func(context.Context, string, string, string) error {
	if s.RetireID != nil {
		return s.RetireID
	}
	return agentclient.RetireIdentity
}

func commandAllowsOp(command, operation string) bool {
	switch operation {
	case "create":
		return command == "createacct" || command == "API_ACCOUNT_USER"
	case "suspend":
		return command == "suspendacct" || command == "API_SELECT_USERS" || command == "SELECT_USERS"
	case "resume":
		return command == "unsuspendacct" || command == "API_SELECT_USERS" || command == "SELECT_USERS"
	case "terminate":
		return command == "removeacct" || command == "API_SELECT_USERS" || command == "SELECT_USERS"
	case "change-plan":
		return command == "changepackage" || command == "API_MODIFY_USER"
	case "password":
		return command == "passwd" || command == "API_USER_PASSWD"
	default:
		return false
	}
}

func findPlanDiskMiB(plans []billing.Plan, name string) (uint32, bool) {
	for _, p := range plans {
		if p.Reseller || p.Name != name || p.Limits == nil || p.Limits.DiskMiB == nil {
			continue
		}
		disk := *p.Limits.DiskMiB
		if disk == 0 || disk < -1 || disk > math.MaxUint32 {
			return 0, false
		}
		if disk == -1 {
			return 0, true
		}
		return uint32(disk), true
	}
	return 0, false
}

func lifecycleFingerprint(c billing.Change) string {
	return strings.Join([]string{
		c.Operation,
		c.User,
		c.Domain,
		c.Plan,
		c.Reason,
		fmt.Sprintf("%t", c.KeepDNS),
	}, "|")
}

func (s scoped) loadAuthorizedInventory(ctx context.Context, tx *sql.Tx) ([]billing.Account, []billing.Plan, int64, error) {
	var grants string
	err := tx.QueryRowContext(
		ctx,
		"SELECT commands FROM credentials WHERE digest=? AND owner=? AND protocol=? AND expires>?",
		s.hash[:], s.owner, s.protocol, time.Now().Unix(),
	).Scan(&grants)
	if err != nil || !includes(strings.Split(grants, ","), s.command) {
		return nil, nil, 0, unavailable
	}
	var asOf int64
	var accountData, planData []byte
	if err = tx.QueryRowContext(ctx, "SELECT as_of,accounts,plans FROM inventory WHERE owner=?", s.owner).Scan(&asOf, &accountData, &planData); err != nil {
		return nil, nil, 0, err
	}
	var accounts []billing.Account
	var plans []billing.Plan
	if err = json.Unmarshal(accountData, &accounts); err != nil {
		return nil, nil, 0, err
	}
	if err = json.Unmarshal(planData, &plans); err != nil {
		return nil, nil, 0, err
	}
	return accounts, plans, asOf, nil
}

func (s scoped) applyAgentLifecycle(ctx context.Context, change billing.Change) (billing.Account, error) {
	if !agentclient.IsAbsPath(s.store.AgentSocket) || !commandAllowsOp(s.command, change.Operation) || change.User == "" {
		return billing.Account{}, unavailable
	}

	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return billing.Account{}, err
	}
	defer tx.Rollback()

	accounts, plans, asOf, err := s.loadAuthorizedInventory(ctx, tx)
	if err != nil {
		return billing.Account{}, err
	}

	fp := lifecycleFingerprint(change)
	var diskMiB uint32
	existingIdx := -1
	for i, a := range accounts {
		if a.User == change.User {
			existingIdx = i
			break
		}
	}

	switch change.Operation {
	case "create":
		if change.Domain == "" || change.Plan == "" || change.Password == "" {
			return billing.Account{}, unavailable
		}
		var ok bool
		if diskMiB, ok = findPlanDiskMiB(plans, change.Plan); !ok {
			return billing.Account{}, unavailable
		}
		if existingIdx >= 0 {
			// Permit retry ONLY if an unconfirmed create at the same fingerprint is pending.
			var prevOp, prevFP string
			var prevConfirmed int64
			err = tx.QueryRowContext(
				ctx,
				"SELECT op,fingerprint,confirmed_at FROM account_ops WHERE owner=? AND account=?",
				s.owner, change.User,
			).Scan(&prevOp, &prevFP, &prevConfirmed)
			if err != nil || prevOp != "create" || prevFP != fp || prevConfirmed != 0 {
				return billing.Account{}, unavailable
			}
		}
	case "change-plan":
		if existingIdx < 0 || accounts[existingIdx].Owner != s.owner || (accounts[existingIdx].Role != "" && accounts[existingIdx].Role != "user") {
			return billing.Account{}, unavailable
		}
		var ok bool
		if diskMiB, ok = findPlanDiskMiB(plans, change.Plan); !ok {
			return billing.Account{}, unavailable
		}
	case "password":
		if change.Password == "" || existingIdx < 0 || accounts[existingIdx].Owner != s.owner || (accounts[existingIdx].Role != "" && accounts[existingIdx].Role != "user") {
			return billing.Account{}, unavailable
		}
	case "suspend", "resume", "terminate":
		if existingIdx < 0 {
			if change.Operation == "terminate" {
				var prevOp, prevFP string
				var prevConfirmed int64
				err = tx.QueryRowContext(
					ctx,
					"SELECT op,fingerprint,confirmed_at FROM account_ops WHERE owner=? AND account=?",
					s.owner, change.User,
				).Scan(&prevOp, &prevFP, &prevConfirmed)
				if err != nil || prevOp != "terminate" || prevFP != fp || prevConfirmed != 0 {
					return billing.Account{}, unavailable
				}
			} else {
				return billing.Account{}, unavailable
			}
		} else if accounts[existingIdx].Owner != s.owner || (accounts[existingIdx].Role != "" && accounts[existingIdx].Role != "user") {
			return billing.Account{}, unavailable
		}
	default:
		return billing.Account{}, unavailable
	}

	var gen int64
	err = tx.QueryRowContext(ctx, `INSERT INTO account_ops(owner,account,op,fingerprint,generation,observed,confirmed_at)
		VALUES(?,?,?,?,1,?,0)
		ON CONFLICT(owner,account) DO UPDATE SET
			op=excluded.op,
			fingerprint=excluded.fingerprint,
			observed=excluded.observed,
			confirmed_at=0,
			generation=CASE
				WHEN account_ops.observed=excluded.observed AND account_ops.op=excluded.op AND account_ops.fingerprint=excluded.fingerprint AND account_ops.confirmed_at=0
				THEN account_ops.generation
				ELSE account_ops.generation+1
			END
		RETURNING generation`,
		s.owner, change.User, change.Operation, fp, asOf,
	).Scan(&gen)
	if err != nil {
		return billing.Account{}, err
	}
	if err = tx.Commit(); err != nil {
		return billing.Account{}, err
	}

	var agentReq any
	switch change.Operation {
	case "create":
		uid, project, err := s.store.reserveIDFn()(ctx, s.store.IdentityDir, s.owner, change.User)
		if err != nil {
			return billing.Account{}, err
		}
		hash, err := agentclient.HashPasswordSHA512(change.Password)
		if err != nil {
			return billing.Account{}, err
		}
		agentReq = agentclient.CreateAccountRequest{
			Action:       "create-account",
			Account:      change.User,
			Owner:        s.owner,
			UID:          uid,
			Project:      project,
			Domain:       change.Domain,
			Plan:         change.Plan,
			Shell:        agentclient.ShellSFTP,
			PasswordHash: hash,
			Generation:   gen,
			Billing:      &quotaclient.Binding{Owner: s.owner, DiskMiB: diskMiB},
		}
	case "suspend":
		agentReq = agentclient.SuspendAccountRequest{
			Action:     "suspend-account",
			Account:    change.User,
			Owner:      s.owner,
			Reason:     change.Reason,
			Generation: gen,
		}
	case "resume":
		agentReq = agentclient.ResumeAccountRequest{
			Action:     "resume-account",
			Account:    change.User,
			Owner:      s.owner,
			Generation: gen,
		}
	case "terminate":
		agentReq = agentclient.TerminateAccountRequest{
			Action:     "terminate-account",
			Account:    change.User,
			Owner:      s.owner,
			KeepDNS:    change.KeepDNS,
			Generation: gen,
		}
	case "change-plan":
		agentReq = agentclient.ChangePlanRequest{
			Action:     "change-plan",
			Account:    change.User,
			Owner:      s.owner,
			Plan:       change.Plan,
			Generation: gen,
			Billing:    &quotaclient.Binding{Owner: s.owner, DiskMiB: diskMiB},
		}
	case "password":
		hash, err := agentclient.HashPasswordSHA512(change.Password)
		if err != nil {
			return billing.Account{}, err
		}
		agentReq = agentclient.SetPasswordRequest{
			Action:       "set-password",
			Account:      change.User,
			Owner:        s.owner,
			PasswordHash: hash,
			Generation:   gen,
		}
	}

	_, err = s.store.applyAgentFn()(ctx, s.store.AgentSocket, agentReq)
	if create, ok := agentReq.(agentclient.CreateAccountRequest); ok && agentclient.IsRetiredIdentity(err) {
		// The registry still had the IDs of a deleted account of this name.
		if err = s.store.retireIDFn()(ctx, s.store.IdentityDir, s.owner, change.User); err == nil {
			if create.UID, create.Project, err = s.store.reserveIDFn()(ctx, s.store.IdentityDir, s.owner, change.User); err == nil {
				_, err = s.store.applyAgentFn()(ctx, s.store.AgentSocket, create)
			}
		}
	}
	if err != nil {
		return billing.Account{}, err
	}
	if change.Operation == "terminate" {
		// The name is free again: the next account of it gets new IDs. On
		// failure the next create of the name retires them instead.
		_ = s.store.retireIDFn()(ctx, s.store.IdentityDir, s.owner, change.User)
	}

	tx, err = s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return billing.Account{}, err
	}
	defer tx.Rollback()

	accounts, plans, _, err = s.loadAuthorizedInventory(ctx, tx)
	if err != nil {
		return billing.Account{}, err
	}
	var currentGen int64
	var currentOp, currentFP string
	if err = tx.QueryRowContext(
		ctx,
		"SELECT generation,op,fingerprint FROM account_ops WHERE owner=? AND account=?",
		s.owner, change.User,
	).Scan(&currentGen, &currentOp, &currentFP); err != nil {
		return billing.Account{}, err
	}
	if currentGen != gen || currentOp != change.Operation || currentFP != fp {
		return billing.Account{}, unavailable
	}

	var result billing.Account
	switch change.Operation {
	case "create":
		d, ok := findPlanDiskMiB(plans, change.Plan)
		if !ok {
			return billing.Account{}, unavailable
		}
		created := billing.Account{
			User:   change.User,
			Domain: change.Domain,
			Owner:  s.owner,
			Plan:   change.Plan,
			Email:  change.Email,
			Role:   "user",
			Disk:   &billing.DiskUsage{LimitMiB: uint64(d)},
		}
		replaced := false
		for i := range accounts {
			if accounts[i].User == change.User {
				accounts[i] = created
				replaced = true
				break
			}
		}
		if !replaced {
			accounts = append(accounts, created)
		}
		result = created
	case "suspend", "resume", "change-plan", "password":
		found := false
		for i := range accounts {
			if accounts[i].User != change.User {
				continue
			}
			found = true
			if change.Operation == "suspend" {
				accounts[i].Suspended = true
			} else if change.Operation == "resume" {
				accounts[i].Suspended = false
			} else if change.Operation == "change-plan" {
				d, ok := findPlanDiskMiB(plans, change.Plan)
				if !ok {
					return billing.Account{}, unavailable
				}
				accounts[i].Plan = change.Plan
				if accounts[i].Disk != nil {
					accounts[i].Disk.LimitMiB = uint64(d)
				} else {
					accounts[i].Disk = &billing.DiskUsage{LimitMiB: uint64(d)}
				}
			}
			result = accounts[i]
			break
		}
		if !found {
			return billing.Account{}, unavailable
		}
	case "terminate":
		filtered := make([]billing.Account, 0, len(accounts))
		for _, a := range accounts {
			if a.User == change.User {
				result = a
				continue
			}
			filtered = append(filtered, a)
		}
		accounts = filtered
	}

	data, err := json.Marshal(accounts)
	if err != nil {
		return billing.Account{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE inventory SET accounts=? WHERE owner=?", data, s.owner); err != nil {
		return billing.Account{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE account_ops SET confirmed_at=? WHERE owner=? AND account=?", time.Now().UnixNano(), s.owner, change.User); err != nil {
		return billing.Account{}, err
	}
	return result, tx.Commit()
}
