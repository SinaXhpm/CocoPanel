package acctbackup

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
)

// The statements psql runs from cPanel's psql_users.sql and psql_grants.sql,
// in the forms PostgreSQL accepts; anything else is skipped.
func TestParsePGGrants(t *testing.T) {
	const md5 = "md50123456789abcdef0123456789abcdef"
	users := strings.Join([]string{
		`CREATE USER "bob" WITH PASSWORD E'` + md5 + `';`,
		`CREATE USER "bob_app" WITH PASSWORD E'` + rfcSecret + `';` + "\r",
		`create user Bob_Plain with password '` + md5 + `'`,
		`CREATE USER "bob_none" WITH PASSWORD NULL;`,
		`CREATE USER "a""b" PASSWORD NULL;`,
		`CREATE USER "bob_esc" WITH PASSWORD E'md5\'x';`,
		`CREATE USER "bob_until" WITH PASSWORD 'md5x' VALID UNTIL 'infinity';`,
		`-- CREATE USER "bob_comment" WITH PASSWORD 'md5x';`,
		``,
	}, "\n")
	grants := strings.Join([]string{
		`GRANT "bob_shop" TO "bob";`,
		`GRANT "bob_shop" TO "bob_app";` + "\r",
		`grant all on database Bob_Shop to bob_plain`,
		`GRANT ALL PRIVILEGES ON DATABASE "bob_shop" TO "bob_none" ;`,
		`GRANT "bob_shop" TO "bob_app";`,
		`GRANT "bob_logs" TO "bob";`,
		`GRANT SELECT ON TABLE t TO "bob_app";`,
		`GRANT "bob_shop" TO "bob_admin" WITH ADMIN OPTION;`,
	}, "\n")
	hashes, dbUsers := parsePGGrants(users, grants)
	if !reflect.DeepEqual(hashes, map[string]string{"bob": md5, "bob_app": rfcSecret, "bob_plain": md5, "bob_none": "", `a"b`: ""}) {
		t.Fatalf("users: %q", hashes)
	}
	if !reflect.DeepEqual(dbUsers, map[string][]string{"bob_shop": {"bob", "bob_app", "bob_plain", "bob_none"}, "bob_logs": {"bob"}}) {
		t.Fatalf("grants: %q", dbUsers)
	}
}

// A cPanel backup's PostgreSQL databases come with their users and hashes,
// whether the users and grants are at the top of the archive (as cPanel's
// archives have them) or in psql/ (as its documentation says). The
// account's own user is left out, and the plan creates the others.
func TestCPanelPostgreSQLUsers(t *testing.T) {
	const md5 = "md50123456789abcdef0123456789abcdef"
	users := `CREATE USER "bob" WITH PASSWORD E'` + md5 + `';
CREATE USER "bob_app" WITH PASSWORD E'` + rfcSecret + `';
CREATE USER "bob_old" WITH PASSWORD E'` + md5 + `';
CREATE USER "bob_ro" WITH PASSWORD NULL;
`
	grants := `GRANT "bob_logs" TO "bob";
GRANT "bob_shop" TO "bob";
GRANT "bob_shop" TO "bob_app";
GRANT "bob_shop" TO "bob_old";
GRANT "bob_shop" TO "bob_ro";
`
	for _, at := range []string{"cpmove-bob/", "cpmove-bob/psql/"} {
		arc := gz(t, mkTar(t,
			dir("cpmove-bob/"),
			file("cpmove-bob/version", "pkgacct version: 10\narchive version: 4\n"),
			file("cpmove-bob/cp/bob", "DNS=example.com\nOWNER=root\n"),
			file("cpmove-bob/shadow", sha512Hash+"\n"),
			file("cpmove-bob/userdata/main", "---\nmain_domain: example.com\n"),
			file("cpmove-bob/userdata/example.com", "---\ndocumentroot: /home/bob/public_html\n"),
			file("cpmove-bob/psql/bob_logs.tar", "logs dump"),
			file("cpmove-bob/psql/bob_shop.tar", "shop dump"),
			file(at+"psql_users.sql", users),
			file(at+"psql_grants.sql", grants),
		))
		res, _, dumps := readInto(t, arc, ProductAuto)
		g := res.Bundle
		want := []Database{
			{Engine: "postgresql", Name: "bob_logs", Dump: "postgresql/bob_logs.tar"},
			{Engine: "postgresql", Name: "bob_shop", Dump: "postgresql/bob_shop.tar", Users: []DBUser{
				{Name: "bob_app", Host: "localhost", PasswordHash: rfcSecret},
				{Name: "bob_old", Host: "localhost", PasswordHash: md5},
				{Name: "bob_ro", Host: "localhost"},
			}},
		}
		if !reflect.DeepEqual(g.Databases, want) {
			t.Fatalf("%s: databases %+v", at, g.Databases)
		}
		if d := readTree(t, dumps); d["postgresql/bob_shop.tar"] != "shop dump" || d["postgresql/bob_logs.tar"] != "logs dump" {
			t.Fatalf("%s: dumps %v", at, d)
		}
		if !has(g.Warnings, "own PostgreSQL user bob ", "sign in to PostgreSQL as bob") || has(g.Warnings, "has a dump but no database user") || len(g.Holds) != 0 {
			t.Fatalf("%s: warnings %q holds %q", at, g.Warnings, g.Holds)
		}

		plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res), RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
		if err != nil || !plan.Report.ReadyToExecute {
			t.Fatalf("%s: plan %v %q", at, err, plan.Report.Holds)
		}
		made := map[string]string{}
		for _, op := range plan.Operations {
			var r agentclient.ProvisionDatabaseRequest
			if err := json.Unmarshal(op, &r); err != nil {
				t.Fatal(err)
			}
			if r.Action == "provision-database" {
				made[r.DbUser] = r.Engine + " " + r.DbName + " " + r.PasswordHash
			}
		}
		if !reflect.DeepEqual(made, map[string]string{"bob_app": "postgresql bob_shop " + rfcSecret, "bob_old": "postgresql bob_shop " + md5}) {
			t.Fatalf("%s: provisioned %q", at, made)
		}
		for _, w := range [][]string{{"bob_old", "MD5"}, {"bob_ro", "no usable password hash"}, {"bob_logs", "no database user"}} {
			if !has(plan.Report.Warnings, w...) {
				t.Fatalf("%s: no warning with %q in %q", at, w, plan.Report.Warnings)
			}
		}
	}
}
