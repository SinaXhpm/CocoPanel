// Package billingstore publishes reconciled account inventory to billing clients.
package billingstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/billing"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	_ "modernc.org/sqlite"
)

type Store struct {
	db          *sql.DB
	QuotaSocket string
	AgentSocket string
	IdentityDir string
	ApplyAgent  func(context.Context, string, any) (agentclient.Response, error)
	ReserveID   func(context.Context, string, string, string) (uint32, uint32, error)
	RetireID    func(context.Context, string, string, string) error
}

// Open uses a private directory owned by the service operator. A fixed database
// filename prevents a caller's path from being interpreted as SQLite options.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("state directory required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("state directory must be private (0700)")
	}
	dbPath := filepath.Join(abs, "billing.sqlite3")
	if filepath.VolumeName(dbPath) != "" {
		dbPath = "/" + filepath.ToSlash(dbPath)
	}
	u := url.URL{Scheme: "file", Path: dbPath}
	db, err := sql.Open("sqlite", u.String()+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	var mode string
	if err = db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		db.Close()
		return nil, fmt.Errorf("cannot enable SQLite WAL mode (%s)", mode)
	}
	for _, pragma := range []string{
		"PRAGMA synchronous=NORMAL",
		"PRAGMA temp_store=MEMORY",
		"PRAGMA cache_size=-8192",
		"PRAGMA foreign_keys=ON",
		"PRAGMA secure_delete=ON",
		"PRAGMA auto_vacuum=INCREMENTAL",
	} {
		if _, err = db.Exec(pragma); err != nil {
			db.Close()
			return nil, err
		}
	}
	_, err = db.Exec(`
	CREATE TABLE IF NOT EXISTS inventory (
	  owner TEXT PRIMARY KEY, as_of INTEGER NOT NULL, accounts BLOB NOT NULL, plans BLOB NOT NULL
	);
	CREATE TABLE IF NOT EXISTS traffic (
	  owner TEXT NOT NULL, year INTEGER NOT NULL, month INTEGER NOT NULL, report BLOB NOT NULL,
	  PRIMARY KEY(owner, year, month)
	);
	CREATE TABLE IF NOT EXISTS credentials (
	  digest BLOB PRIMARY KEY, owner TEXT NOT NULL, protocol TEXT NOT NULL,
	  network TEXT NOT NULL, expires INTEGER NOT NULL, commands TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS reseller_networks (
	  owner TEXT PRIMARY KEY, ips BLOB NOT NULL
	);
	CREATE TABLE IF NOT EXISTS latest_publication (
	  owner TEXT PRIMARY KEY, digest BLOB NOT NULL
	);
	CREATE TABLE IF NOT EXISTS package_changes (
	  account TEXT NOT NULL, owner TEXT NOT NULL, plan TEXT NOT NULL, generation INTEGER NOT NULL,
	  confirmed_at INTEGER NOT NULL, observed INTEGER NOT NULL, PRIMARY KEY(owner, account)
	);
	CREATE TABLE IF NOT EXISTS account_ops (
	  owner TEXT NOT NULL, account TEXT NOT NULL, op TEXT NOT NULL,
	  fingerprint TEXT NOT NULL, generation INTEGER NOT NULL,
	  observed INTEGER NOT NULL, confirmed_at INTEGER NOT NULL,
	  PRIMARY KEY(owner, account)
	);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}
func (s *Store) Close() error { return s.db.Close() }

// BackupTo writes a transactionally consistent hot snapshot of billing.sqlite3 via VACUUM INTO.
func (s *Store) BackupTo(ctx context.Context, destPath string) error {
	if destPath == "" || strings.ContainsAny(destPath, "\x00\n\r") {
		return errors.New("invalid snapshot destination path")
	}
	abs, err := filepath.Abs(destPath)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "VACUUM INTO ?", abs)
	return err
}

// Snapshot is the complete visible inventory of one reseller. Reports carries
// only periods being published; previously published periods remain available.
type Snapshot struct {
	Owner       string
	AsOf        time.Time
	Accounts    []billing.Account
	Plans       []billing.Plan
	Reports     []billing.BandwidthReport
	ResellerIPs []netip.Addr
}

func (s *Store) Publish(ctx context.Context, snap Snapshot) error {
	if snap.Owner == "" || snap.AsOf.IsZero() || snap.AsOf.After(time.Now()) || snap.Accounts == nil || snap.Plans == nil {
		return errors.New("owner, valid observation time and explicit inventories required")
	}
	users := map[string]bool{}
	for _, a := range snap.Accounts {
		if a.User == "" || a.Owner != snap.Owner || users[a.User] {
			return errors.New("invalid or duplicate account in inventory")
		}
		users[a.User] = true
	}
	type planKey struct {
		name     string
		reseller bool
	}
	plans := map[planKey]bool{}
	for _, p := range snap.Plans {
		key := planKey{p.Name, p.Reseller}
		if p.Name == "" || plans[key] || !p.Limits.Valid() {
			return errors.New("invalid or duplicate plan")
		}
		plans[key] = true
	}
	accounts, err := json.Marshal(snap.Accounts)
	if err != nil {
		return err
	}
	packages, err := json.Marshal(snap.Plans)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	h := sha256.New()
	if err = json.NewEncoder(h).Encode(snap); err != nil {
		return err
	}
	digest := h.Sum(nil)
	update, err := tx.ExecContext(ctx, `INSERT INTO inventory VALUES(?,?,?,?)
	ON CONFLICT(owner) DO UPDATE SET as_of=excluded.as_of,accounts=excluded.accounts,plans=excluded.plans
	WHERE excluded.as_of>inventory.as_of`, snap.Owner, snap.AsOf.UnixNano(), accounts, packages)
	if err != nil {
		return err
	}
	n, err := update.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		var matches int
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM latest_publication WHERE owner=? AND digest=?", snap.Owner, digest).Scan(&matches); err != nil {
			return err
		}
		if matches == 1 {
			return nil
		}
		return errors.New("a newer or equal snapshot already exists")
	}
	var overlapping bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM package_changes WHERE owner=? AND max(generation,confirmed_at)>=?)", snap.Owner, snap.AsOf.UnixNano()).Scan(&overlapping); err != nil {
		return err
	}
	if overlapping {
		return errors.New("publication overlaps a package change; retry with a fresh observation after confirmation")
	}
	periods := map[[2]int]bool{}
	for _, r := range snap.Reports {
		period := [2]int{r.Year, r.Month}
		if r.Reseller != snap.Owner || r.Year < 1 || r.Year > 9999 || r.Month < 1 || r.Month > 12 || r.Accounts == nil || periods[period] {
			return errors.New("invalid or duplicate reseller bandwidth report")
		}
		periods[period] = true
		seen := map[string]bool{}
		for _, a := range r.Accounts {
			if a.Account.Owner != snap.Owner || a.Account.User == "" || seen[a.Account.User] {
				return errors.New("invalid bandwidth account")
			}
			seen[a.Account.User] = true
		}
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO traffic VALUES(?,?,?,?)", snap.Owner, r.Year, r.Month, data); err != nil {
			return err
		}
	}
	if snap.ResellerIPs == nil {
		if _, err = tx.ExecContext(ctx, "DELETE FROM reseller_networks WHERE owner=?", snap.Owner); err != nil {
			return err
		}
	} else {
		seen := map[netip.Addr]bool{}
		for _, ip := range snap.ResellerIPs {
			if !ip.IsValid() || ip.Zone() != "" || seen[ip.Unmap()] {
				return errors.New("invalid or duplicate reseller IP")
			}
			seen[ip.Unmap()] = true
		}
		data, err := json.Marshal(snap.ResellerIPs)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO reseller_networks VALUES(?,?)", snap.Owner, data); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO latest_publication VALUES(?,?)", snap.Owner, digest); err != nil {
		return err
	}
	return tx.Commit()
}

var readCommands = map[string][]string{
	"whm":         {"version", "listpkgs", "listaccts", "accountsummary", "showbw", "resellerstats", "domainuserdata", "listzones", "dumpzone", "create_user_session"},
	"directadmin": {"API_LOGIN_TEST", "API_SYSTEM_INFO", "API_SHOW_RESELLER_IPS", "API_SHOW_USERS", "API_SHOW_ALL_USERS", "API_SHOW_RESELLERS", "API_SHOW_USER_CONFIG", "API_SHOW_USER_USAGE", "API_PACKAGES_USER", "API_PACKAGES_RESELLER", "API_DOMAIN", "API_DNS_CONTROL"},
}
var packageCommand = map[string]string{"whm": "changepackage", "directadmin": "API_MODIFY_USER"}
var lifecycleCommands = map[string][]string{
	"whm":         {"createacct", "suspendacct", "unsuspendacct", "removeacct", "changepackage", "passwd"},
	"directadmin": {"API_ACCOUNT_USER", "API_SELECT_USERS", "SELECT_USERS", "API_MODIFY_USER", "API_USER_PASSWD"},
}

// DefaultCommands returns all read and plan-change commands permitted for a billing protocol.
func DefaultCommands(protocol string) []string {
	base := append([]string(nil), readCommands[protocol]...)
	if pkg := packageCommand[protocol]; pkg != "" {
		base = append(base, pkg)
	}
	return base
}

// AllWHMCSCommands returns all read and full lifecycle provisioning commands for a protocol.
func AllWHMCSCommands(protocol string) []string {
	seen := map[string]bool{}
	var out []string
	for _, cmd := range append(append([]string(nil), readCommands[protocol]...), lifecycleCommands[protocol]...) {
		if cmd != "" && !seen[cmd] {
			seen[cmd] = true
			out = append(out, cmd)
		}
	}
	return out
}

func includes(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (s *Store) Issue(ctx context.Context, owner, protocol string, network netip.Prefix, expires time.Time, commands []string) (string, error) {
	if owner == "" || !network.IsValid() || !expires.After(time.Now()) || len(commands) == 0 {
		return "", errors.New("owner, network, future expiry and commands required")
	}
	for _, cmd := range commands {
		if !includes(readCommands[protocol], cmd) && !includes(lifecycleCommands[protocol], cmd) && (cmd == "" || cmd != packageCommand[protocol]) {
			return "", errors.New("unsupported billing grant")
		}
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(secret[:])
	hash := sha256.Sum256([]byte(key))
	_, err := s.db.ExecContext(ctx, "INSERT INTO credentials VALUES(?,?,?,?,?,?)", hash[:], owner, protocol, network.Masked().String(), expires.Unix(), strings.Join(commands, ","))
	if err != nil {
		return "", err
	}
	return key, nil
}

// Revoke invalidates all keys on the named reseller's specified protocol.
func (s *Store) Revoke(ctx context.Context, owner, protocol string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM credentials WHERE owner=? AND protocol=?", owner, protocol)
	return err
}

func (s *Store) Authorize(ctx context.Context, protocol, cmd, owner, token string, peer netip.Addr) billing.Service {
	hash := sha256.Sum256([]byte(token))
	var network, commands string
	err := s.db.QueryRowContext(ctx, "SELECT network,commands FROM credentials WHERE digest=? AND owner=? AND protocol=? AND expires>?", hash[:], owner, protocol, time.Now().Unix()).Scan(&network, &commands)
	if err != nil || !includes(strings.Split(commands, ","), cmd) {
		return nil
	}
	cidr, err := netip.ParsePrefix(network)
	if err != nil || !cidr.Contains(peer) {
		return nil
	}
	return scoped{s, owner, hash, protocol, cmd}
}

type scoped struct {
	store             *Store
	owner             string
	hash              [32]byte
	protocol, command string
}

func (s scoped) ResellerIPs(ctx context.Context) ([]netip.Addr, error) {
	var data []byte
	if err := s.store.db.QueryRowContext(ctx, "SELECT ips FROM reseller_networks WHERE owner=?", s.owner).Scan(&data); err != nil {
		return nil, err
	}
	var ips []netip.Addr
	err := json.Unmarshal(data, &ips)
	return ips, err
}

func (s scoped) Accounts(ctx context.Context) ([]billing.Account, error) {
	var data []byte
	var timestamp int64
	if err := s.store.db.QueryRowContext(ctx, "SELECT accounts,as_of FROM inventory WHERE owner=?", s.owner).Scan(&data, &timestamp); err != nil {
		return nil, err
	}
	var rows []billing.Account
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	now := time.Now()
	when := time.Unix(0, timestamp).In(now.Location())
	if now.Year() != when.Year() || now.Month() != when.Month() {
		for i := range rows {
			rows[i].MonthlyBandwidthBytes = nil
		}
	}
	return rows, nil
}
func (s scoped) Plans(ctx context.Context) ([]billing.Plan, error) {
	var data []byte
	if err := s.store.db.QueryRowContext(ctx, "SELECT plans FROM inventory WHERE owner=?", s.owner).Scan(&data); err != nil {
		return nil, err
	}
	var plans []billing.Plan
	err := json.Unmarshal(data, &plans)
	return plans, err
}
func (s scoped) Bandwidth(ctx context.Context, year, month int, reseller string) (billing.BandwidthReport, error) {
	var report billing.BandwidthReport
	if reseller != "" && reseller != s.owner {
		return report, errors.New("outside reseller scope")
	}
	now := time.Now()
	if year == 0 {
		year = now.Year()
	}
	if month == 0 {
		month = int(now.Month())
	}
	var data []byte
	if err := s.store.db.QueryRowContext(ctx, "SELECT report FROM traffic WHERE owner=? AND year=? AND month=?", s.owner, year, month).Scan(&data); err != nil {
		return report, err
	}
	err := json.Unmarshal(data, &report)
	return report, err
}
