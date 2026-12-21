package panelapi

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Databases (cPanel's MySQL and PostgreSQL Databases). Adding one makes the
// database, a user of the same name and a password, in one step. Nobody
// keeps the password: it is shown once, and a new one can be made any time.

type databaseView struct {
	Engine string `json:"engine"` // mariadb or postgresql
	Name   string `json:"name"`
	User   string `json:"user"`
	Host   string `json:"host"`
}

// databaseServers is how programs reach the databases.
var databaseServers = map[string]map[string]any{
	"mariadb":    {"host": "localhost", "port": 3306},
	"postgresql": {"host": "localhost", "port": 5432},
}

var databaseNameRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// databasePrefix starts the names of an account's databases and their users.
func databasePrefix(account string) string { return strings.ToLower(account) + "_" }

// passwordLetters leaves out what is easily mixed up.
const passwordLetters = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// newPassword makes a random password of letters and digits, which no
// program has to escape; 24 of them are 139 random bits.
func newPassword() string {
	out := make([]byte, 0, 24)
	buf := make([]byte, 64)
	for len(out) < cap(out) {
		_, _ = rand.Read(buf)
		for _, b := range buf {
			// Every letter is equally likely.
			if int(b) < 256/len(passwordLetters)*len(passwordLetters) && len(out) < cap(out) {
				out = append(out, passwordLetters[int(b)%len(passwordLetters)])
			}
		}
	}
	return string(out)
}

// GET /api/v1/databases?account=
func (s *Server) handleListDatabases(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, d, ok := s.ownAccount(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	list := []databaseView{}
	for _, db := range d.Databases {
		list = append(list, databaseView{db.Engine, db.DbName, db.DbUser, db.Host})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "databases": list, "max": d.Limits.MaxDatabases, "prefix": databasePrefix(acct.Account),
		"read_only": d.DBReadOnly, "connect": databaseServers, "available": d.has("databases")})
}

// POST /api/v1/databases {account, op, name, engine, password, host}. op is
// add, password (a new one) or delete. The name may be given with or
// without the account's prefix. Without a password one is made.
func (s *Server) handleDatabaseAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string `json:"account"`
		Op       string `json:"op"`
		Name     string `json:"name"`
		Engine   string `json:"engine"`
		Password string `json:"password"`
		Host     string `json:"host"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if !slices.Contains([]string{"add", "password", "delete"}, body.Op) {
		writeErr(w, http.StatusBadRequest, "op must be add, password or delete")
		return
	}
	acct, d, ok := s.ownAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	if !d.has("databases") {
		writeErr(w, http.StatusBadRequest, "this server has no database server")
		return
	}
	prefix := databasePrefix(acct.Account)
	short := strings.TrimPrefix(strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(body.Name))), prefix)
	if !databaseNameRe.MatchString(short) {
		writeErr(w, http.StatusBadRequest, "name the database: up to 40 letters, digits and _, such as shop")
		return
	}
	name := prefix + short
	// The same name on both servers means two databases.
	var found []databaseDetails
	for _, db := range d.Databases {
		if db.DbName == name && (body.Engine == "" || db.Engine == body.Engine) {
			found = append(found, db)
		}
	}
	if len(found) > 1 && found[0].Engine != found[len(found)-1].Engine {
		writeErr(w, http.StatusConflict, "there is a MariaDB and a PostgreSQL database with this name; say which engine")
		return
	}

	out := map[string]any{"ok": true}
	var err error
	switch body.Op {
	case "add":
		if len(found) > 0 {
			writeErr(w, http.StatusConflict, "there is already a database "+name)
			return
		}
		db := databaseDetails{Engine: body.Engine, DbName: name, DbUser: name, Host: body.Host}
		if db.Engine == "" {
			db.Engine = "mariadb"
		}
		if db.Host == "" {
			db.Host = "localhost"
		}
		if slices.ContainsFunc(d.Databases, func(x databaseDetails) bool { return x.Engine == db.Engine && x.DbUser == name }) {
			writeErr(w, http.StatusConflict, "another database already has a user with this name")
			return
		}
		err = s.setDatabase(r, acct, db, body.Password, out)
	case "password":
		if len(found) == 0 {
			writeErr(w, http.StatusNotFound, "there is no database "+name)
			return
		}
		// A user with several hosts has one password.
		password := body.Password
		for _, db := range found {
			if err = s.setDatabase(r, acct, db, password, out); err != nil {
				break
			}
			password, _ = out["password"].(string)
		}
		var others []string
		for _, db := range d.Databases {
			if db.DbName != name && db.Engine == found[0].Engine && db.DbUser == found[0].DbUser {
				others = append(others, db.DbName)
			}
		}
		if err == nil {
			s.keepWordpressDB(r.Context(), acct.Account, name)
		}
		if err == nil && len(others) > 0 {
			out["also"] = others // the same user opens these
		}
	case "delete":
		if len(found) == 0 {
			writeErr(w, http.StatusNotFound, "there is no database "+name)
			return
		}
		for _, db := range found {
			err = s.applyAccountChange(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
				return agentclient.DropDatabaseRequest{Action: "drop-database", Account: a.Account, Owner: a.Owner,
					Engine: db.Engine, DbName: db.DbName, DbUser: db.DbUser, Host: db.Host, Generation: gen}
			})
			if err != nil {
				break
			}
		}
	}
	s.auditResult(r, sess, "database-"+body.Op, name, err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// setDatabase makes a database with its user, or gives the user another
// password, and puts what a program needs to connect into out.
func (s *Server) setDatabase(r *http.Request, acct panelauth.ManagedAccount, db databaseDetails, password string, out map[string]any) error {
	if password == "" {
		password = newPassword()
	} else if len(password) < 16 || len(password) > 128 || strings.ContainsFunc(password, func(c rune) bool { return c < 0x21 || c > 0x7e || strings.ContainsRune("'\"\\;`", c) }) {
		return errCode(http.StatusBadRequest, "a database password is 16 to 128 letters, digits and signs, without quotes, backslashes, semicolons and spaces; leave it out to get a random one")
	}
	err := s.applyAccountChange(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ProvisionDatabaseRequest{Action: "provision-database", Account: a.Account, Owner: a.Owner,
			Engine: db.Engine, DbName: db.DbName, DbUser: db.DbUser, Host: db.Host, Secret: password, Generation: gen}
	})
	if err != nil {
		return err
	}
	out["database"] = databaseView{db.Engine, db.DbName, db.DbUser, db.Host}
	out["password"] = password
	out["connect"] = databaseServers[db.Engine]
	out["note"] = fmt.Sprintf("the password is shown only now; programs use the server %v, the database %s, the user %s and this password", databaseServers[db.Engine]["host"], db.DbName, db.DbUser)
	return nil
}
