package panelauth

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// AccountAddress is what an account has of its own IP addresses, and how
// far DNS and its mail follow them.
type AccountAddress struct {
	Account string `json:"account"`
	// IPv4 is the address on this server's interface. PublicIPv4 is the one
	// the internet knows; the two differ behind NAT.
	IPv4       string `json:"ipv4,omitempty"`
	PublicIPv4 string `json:"public_ipv4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	// Mail: the domains' mail is to leave from the IPv4 address.
	Mail  bool         `json:"mail"`
	State AddressState `json:"state"`
}

// AddressState is what the panel found out and did last.
type AddressState struct {
	DNS []AddressDNS `json:"dns,omitempty"`
	// MailDomains send from the address now. MailWaiting are those that
	// still send from the server's own, each with the reason.
	MailDomains []string      `json:"mail_domains,omitempty"`
	MailWaiting []MailWaiting `json:"mail_waiting,omitempty"`
	// MailNote says why no domain can send from it yet.
	MailNote string `json:"mail_note,omitempty"`
	// Helo is the name the address's reverse DNS has.
	Helo      string `json:"helo,omitempty"`
	CheckedAt int64  `json:"checked_at,omitempty"`
}

// AddressDNS is how one domain's zone followed: updated, unchanged,
// elsewhere (its DNS is not on this server) or failed.
type AddressDNS struct {
	Domain string `json:"domain"`
	State  string `json:"state"`
	Note   string `json:"note,omitempty"`
}

// MailWaiting is a domain that does not send from the address yet.
type MailWaiting struct {
	Domain string `json:"domain"`
	Reason string `json:"reason"`
}

// ErrAddressTaken is returned for an address another account has.
var ErrAddressTaken = errors.New("another account has this address")

const addressColumns = "account, ipv4, public_ipv4, ipv6, mail, state_json"

func scanAddress(scan func(...any) error) (AccountAddress, error) {
	var a AccountAddress
	var mail int
	var state string
	if err := scan(&a.Account, &a.IPv4, &a.PublicIPv4, &a.IPv6, &mail, &state); err != nil {
		return a, err
	}
	a.Mail = mail == 1
	return a, json.Unmarshal([]byte(state), &a.State)
}

// GetAccountAddress returns an account's own addresses, if it has any.
func (s *Store) GetAccountAddress(ctx context.Context, account string) (AccountAddress, bool, error) {
	a, err := scanAddress(s.db.QueryRowContext(ctx, "SELECT "+addressColumns+" FROM account_addresses WHERE account=?", account).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return AccountAddress{Account: account}, false, nil
	}
	return a, err == nil, err
}

// ListAccountAddresses returns the accounts that have addresses of their own.
func (s *Store) ListAccountAddresses(ctx context.Context) ([]AccountAddress, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+addressColumns+" FROM account_addresses ORDER BY account")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccountAddress{}
	for rows.Next() {
		a, err := scanAddress(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveAccountAddress stores an account's addresses. An address belongs to
// one account at a time, and only to one that exists.
func (s *Store) SaveAccountAddress(ctx context.Context, a AccountAddress) error {
	state, err := json.Marshal(a.State)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var taken int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_addresses WHERE account<>?1 AND
		((?2<>'' AND ipv4=?2) OR (?3<>'' AND public_ipv4=?3) OR (?4<>'' AND ipv6=?4))`,
		a.Account, a.IPv4, a.PublicIPv4, a.IPv6).Scan(&taken); err != nil {
		return err
	}
	if taken > 0 {
		return ErrAddressTaken
	}
	// The panel may still be busy with an account that was just deleted; its
	// addresses must stay free.
	res, err := tx.ExecContext(ctx, `INSERT INTO account_addresses(`+addressColumns+`)
		SELECT account,?,?,?,?,? FROM managed_accounts WHERE account=?
		ON CONFLICT(account) DO UPDATE SET ipv4=excluded.ipv4, public_ipv4=excluded.public_ipv4,
		  ipv6=excluded.ipv6, mail=excluded.mail, state_json=excluded.state_json`,
		a.IPv4, a.PublicIPv4, a.IPv6, boolToInt(a.Mail), string(state), a.Account)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmp.Or(err, sql.ErrNoRows)
	}
	return tx.Commit()
}

// DeleteAccountAddress forgets an account's addresses.
func (s *Store) DeleteAccountAddress(ctx context.Context, account string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM account_addresses WHERE account=?", account)
	return err
}
