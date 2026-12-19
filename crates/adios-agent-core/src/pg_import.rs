//! PostgreSQL dumps restored into an account's database. Everything here is
//! pure; the agent runs the programs (`backupjob.rs`).
//!
//! A dump comes from a backup, so it gets no more rights than the account:
//! - psql runs as the account's own user, in a sandbox whose only network
//!   is this server's loopback, so its `\` commands could do no more than
//!   the account's own programs. On top of that the agent starts the script
//!   with `\restrict` and a random key, which locks those commands out, and
//!   stops when psql does not know `\restrict` (`ImportTarget::prefix`).
//! - psql logs in as a temporary login that may only connect to the
//!   database and switch to its owner, one of the account's own users, so
//!   everything the dump creates belongs to that owner (`ImportTarget`).
//! - A pg_dump script does not drop what it creates, so the database is
//!   dropped and created again, from template0, before the import.

use crate::account_backup::{civil_from_days, clean_note};
use crate::db::validate_db_identifier;
use crate::Result;
use std::io::{self, BufRead, BufReader, Read, Write};

/// Name of a temporary login for an import. Account database users are
/// `<account>_<suffix>` in lower-case letters, digits and underscores, so a
/// name with hyphens is never one of them: no account can create a user of
/// that name and so take over the login, or set its password.
pub fn import_login(hex: &str) -> Result<String> {
    if hex.is_empty() || hex.len() > 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid import login suffix".into());
    }
    Ok(format!("adios-import-{}", hex.to_ascii_lowercase()))
}

fn validate_import_login(name: &str) -> Result<()> {
    match name.strip_prefix("adios-import-") {
        Some(hex) if import_login(hex).is_ok_and(|n| n == name) => Ok(()),
        _ => Err("invalid import login".into()),
    }
}

fn validate_hex(s: &str, what: &str) -> Result<()> {
    if (16..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!("invalid {what}").into())
    }
}

/// `YYYY-MM-DD HH:MM:SS+00` for a Unix time.
fn utc(unix: i64) -> String {
    let (y, m, d) = civil_from_days(unix.div_euclid(86_400));
    let s = unix.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}+00",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

/// SQL that names a database's owner (run by the administrator).
pub fn owner_query(account: &str, db: &str) -> Result<String> {
    validate_db_identifier(account, db)?;
    Ok(format!(
        "SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname = '{db}';\n"
    ))
}

/// One import: the database, its owner, every account user of the
/// database (the owner among them) and the temporary login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportTarget {
    pub db: String,
    pub owner: String,
    pub users: Vec<String>,
    pub login: String,
}

impl ImportTarget {
    /// Checks every name: the database, its owner and its users belong to
    /// `account`, the owner is one of the users, and `login` is a name from
    /// `import_login`.
    pub fn new(
        account: &str,
        db: &str,
        owner: &str,
        users: &[String],
        login: &str,
    ) -> Result<Self> {
        validate_db_identifier(account, db)?;
        validate_db_identifier(account, owner)?;
        for u in users {
            validate_db_identifier(account, u)?;
        }
        if !users.iter().any(|u| u == owner) {
            return Err(
                format!("database {db} is not owned by one of its users in this account").into(),
            );
        }
        validate_import_login(login)?;
        let mut users = users.to_vec();
        users.sort();
        users.dedup();
        Ok(Self {
            db: db.into(),
            owner: owner.into(),
            users,
            login: login.into(),
        })
    }

    /// Makes the temporary login, in one transaction that first checks
    /// that the database still belongs to its owner, that the owner has no
    /// administrator rights and is a member of no other role (the dump gets
    /// the owner's rights), and that every user exists (a missing one would
    /// stop `reset_sql` after the drop). The login may connect to the
    /// database and switch to its owner, nothing else; its password expires
    /// at `expires` (Unix time) in case the agent never removes it. A
    /// second session is allowed, so the import is never refused while the
    /// check's session is still closing. Server messages are in English, so
    /// the agent can count errors.
    pub fn setup_sql(&self, password: &str, expires: i64) -> Result<String> {
        validate_hex(password, "import password")?;
        let Self {
            db,
            owner,
            users,
            login,
        } = self;
        let list = users
            .iter()
            .map(|u| format!("'{u}'"))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(format!(
            "BEGIN;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid = d.datdba
            WHERE d.datname = '{db}' AND r.rolname = '{owner}'
            AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid)) THEN
        RAISE EXCEPTION 'database {db} is not owned by {owner}, or {owner} has administrator rights or is a member of another role';
    END IF;
    IF (SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ({list})) <> {n} THEN
        RAISE EXCEPTION 'a user of database {db} does not exist';
    END IF;
END
$$;
CREATE ROLE \"{login}\" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2 VALID UNTIL '{until}' PASSWORD '{password}';
ALTER ROLE \"{login}\" SET lc_messages TO 'C';
GRANT CONNECT ON DATABASE \"{db}\" TO \"{login}\";
GRANT \"{owner}\" TO \"{login}\";
COMMIT;
",
            n = users.len(),
            until = utc(expires),
        ))
    }

    /// Drops the database and creates it again, empty, with the same owner
    /// and users. `WITH (FORCE)` ends open sessions. Run in the `postgres`
    /// database, one statement at a time: neither command runs inside a
    /// transaction.
    pub fn reset_sql(&self) -> String {
        let Self {
            db,
            owner,
            users,
            login,
        } = self;
        let mut sql = format!(
            "DROP DATABASE IF EXISTS \"{db}\" WITH (FORCE);
CREATE DATABASE \"{db}\" OWNER \"{owner}\" TEMPLATE template0;
REVOKE ALL ON DATABASE \"{db}\" FROM PUBLIC;
"
        );
        for u in users {
            sql.push_str(&format!(
                "GRANT ALL PRIVILEGES ON DATABASE \"{db}\" TO \"{u}\";\n"
            ));
        }
        sql.push_str(&format!(
            "GRANT CONNECT ON DATABASE \"{db}\" TO \"{login}\";\n"
        ));
        sql
    }

    /// Removes the temporary login. In the database (`in_db`), whatever it
    /// came to own is given to the database's owner first. The owner may
    /// have given that database settings that every session there starts
    /// with, so the session first takes back the administrator's role and
    /// empties its search path. Elsewhere the login only loses its rights
    /// and goes.
    pub fn cleanup_sql(&self, in_db: bool) -> String {
        let Self { owner, login, .. } = self;
        let mut sql = format!(
            "SET ROLE NONE;
SELECT pg_catalog.set_config('search_path', '', false);
SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = '{login}';
"
        );
        if in_db {
            sql.push_str(&format!("REASSIGN OWNED BY \"{login}\" TO \"{owner}\";\n"));
        }
        sql.push_str(&format!(
            "DROP OWNED BY \"{login}\";\nDROP ROLE \"{login}\";\n"
        ));
        sql
    }

    /// The password file line psql reads (PGPASSFILE).
    pub fn passfile(&self, port: u16, password: &str) -> Result<String> {
        validate_hex(password, "import password")?;
        Ok(format!("127.0.0.1:{port}:*:{}:{password}\n", self.login))
    }

    /// The lines that go before the dump. They switch to the database's
    /// owner, so that the owner owns what the dump creates, and stop psql
    /// if that fails. Then they lock psql's `\` commands with `key` and
    /// check that the lock took: a psql that knows `\restrict` refuses the
    /// `\q` and reads on; one that does not quits there, before anything
    /// from a dump. `PsqlLog` tells the two apart. Alone, they are the check
    /// the agent runs before it drops the database.
    pub fn prefix(&self, key: &str) -> Result<String> {
        if !(16..=64).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("invalid restrict key".into());
        }
        Ok(format!(
            "\\set ON_ERROR_STOP on\nSET ROLE \"{}\";\n\\set ON_ERROR_STOP off\n\\restrict {key}\n\\q\n",
            self.owner
        ))
    }
}

/// What kind of file a PostgreSQL dump is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpKind {
    /// Plain SQL, read by psql.
    Script,
    /// A pg_dump archive in custom ("PGDMP") or tar format, turned into
    /// SQL by pg_restore. cPanel keeps its PostgreSQL dumps as tar files.
    Archive,
}

/// Tells a dump's kind from its first 512 bytes.
pub fn dump_kind(head: &[u8]) -> DumpKind {
    if head.starts_with(b"PGDMP") || head.get(257..262) == Some(b"ustar".as_slice()) {
        DumpKind::Archive
    } else {
        DumpKind::Script
    }
}

/// Lines longer than this are passed on without a look; the lines the
/// filter acts on are short.
const INSPECT: usize = 64 << 10;

/// Copies a SQL script from `src` to `dst` without its own `\restrict` and
/// `\unrestrict` lines: pg_dump 17.6 and later write them with their own
/// key, and psql, already locked with the agent's key, would refuse each
/// and count an error. Rows of `COPY ... FROM stdin` data are passed on
/// untouched. Memory stays bounded whatever the line lengths.
pub fn pump_script<R: Read, W: Write>(src: R, dst: &mut W) -> io::Result<()> {
    let mut r = BufReader::with_capacity(1 << 20, src);
    let mut filter = ScriptFilter::default();
    // The start of the current line, while it may still be looked at.
    let mut line: Vec<u8> = Vec::new();
    // The current line is too long to look at: pass the rest through.
    let mut streaming = false;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let (n, ends) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        let chunk = &buf[..n];
        if streaming {
            dst.write_all(chunk)?;
        } else if line.len() + n > INSPECT {
            dst.write_all(&line)?;
            dst.write_all(chunk)?;
            line.clear();
            streaming = true;
        } else {
            line.extend_from_slice(chunk);
            if ends {
                if filter.keep(&line) {
                    dst.write_all(&line)?;
                }
                line.clear();
            }
        }
        if ends {
            streaming = false;
        }
        r.consume(n);
    }
    if !line.is_empty() && filter.keep(&line) {
        dst.write_all(&line)?;
    }
    Ok(())
}

#[derive(Debug, Default)]
struct ScriptFilter {
    in_copy: bool,
}

impl ScriptFilter {
    /// Whether to send `line` (with its line break) on.
    fn keep(&mut self, line: &[u8]) -> bool {
        let mut t = line;
        while let [rest @ .., b'\n' | b'\r'] = t {
            t = rest;
        }
        if self.in_copy {
            if t == b"\\." {
                self.in_copy = false;
            }
            return true;
        }
        let copy = t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"COPY "));
        let from_stdin = t
            .len()
            .checked_sub(12)
            .is_some_and(|i| t[i..].eq_ignore_ascii_case(b" FROM stdin;"));
        if copy && from_stdin {
            self.in_copy = true;
            return true;
        }
        let key = t
            .strip_prefix(b"\\restrict ")
            .or_else(|| t.strip_prefix(b"\\unrestrict "));
        !matches!(key, Some(k) if !k.is_empty() && k.iter().all(u8::is_ascii_alphanumeric))
    }
}

/// Reads `r` line by line, each cut to `max` bytes, as text.
pub fn bounded_lines<R: BufRead>(mut r: R, max: usize, mut f: impl FnMut(&str)) -> io::Result<()> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let (n, ends) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        let room = max.saturating_sub(line.len());
        line.extend_from_slice(&buf[..n.min(room)]);
        r.consume(n);
        if ends {
            f(String::from_utf8_lossy(&line).trim_end_matches(['\n', '\r']));
            line.clear();
        }
    }
    if !line.is_empty() {
        f(String::from_utf8_lossy(&line).trim_end_matches(['\n', '\r']));
    }
    Ok(())
}

/// What psql (or pg_restore) reported on its error output.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PsqlLog {
    /// psql refused the `\q` of `ImportTarget::prefix`: its `\` commands
    /// are locked.
    pub restricted: bool,
    /// psql does not know `\restrict`; it quit at the `\q`.
    pub too_old: bool,
    /// Statements the server or psql refused, after the check.
    pub errors: u64,
    /// The first of them.
    pub first_error: Option<String>,
    /// The last line, for when psql stops altogether.
    pub last_line: Option<String>,
}

impl PsqlLog {
    /// Takes one line of psql's error output.
    pub fn line(&mut self, line: &str) {
        let msg = strip_locus(line);
        if msg.is_empty() {
            return;
        }
        if !self.restricted && !self.too_old {
            if msg.contains("backslash commands are restricted") {
                self.restricted = true;
                return;
            }
            if msg.contains("invalid command \\restrict") {
                self.too_old = true;
                return;
            }
        }
        if ["ERROR:", "FATAL:", "PANIC:", "error:", "fatal:"]
            .iter()
            .any(|p| msg.starts_with(p))
        {
            self.errors += 1;
            if self.first_error.is_none() {
                self.first_error = Some(clean_note(msg));
            }
        }
        self.last_line = Some(clean_note(msg));
    }

    /// Why psql stopped, for an error message.
    pub fn reason(&self) -> String {
        self.first_error
            .clone()
            .or_else(|| self.last_line.clone())
            .unwrap_or_else(|| "psql gave no reason".into())
    }
}

/// `psql:<stdin>:12: ERROR:  ...`, `psql: error: ...` and
/// `pg_restore: error: ...` without the part that says where.
fn strip_locus(line: &str) -> &str {
    let l = line.trim();
    if let Some(msg) = l.strip_prefix("pg_restore: ") {
        return msg.trim_start();
    }
    if let Some(rest) = l.strip_prefix("psql:") {
        if let Some(msg) = rest.strip_prefix(' ') {
            return msg.trim_start();
        }
        if let Some(i) = rest.find(": ") {
            return rest[i + 2..].trim_start();
        }
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> ImportTarget {
        ImportTarget::new(
            "alice",
            "alice_shop",
            "alice_web",
            &["alice_web".into(), "alice_ro".into(), "alice_web".into()],
            &import_login("0a1b2c3d4e").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn logins_cannot_be_account_users() {
        let login = import_login("0A1b2c3d4e").unwrap();
        assert_eq!(login, "adios-import-0a1b2c3d4e");
        // An account named adios_import could create adios_import_<x>, never
        // a name with hyphens.
        assert!(validate_db_identifier("adios_import", &login).is_err());
        for bad in ["", "xyz", "0a1b;", &"a".repeat(33)] {
            assert!(import_login(bad).is_err(), "{bad}");
        }
        assert!(validate_import_login(&login).is_ok());
        assert!(validate_import_login("adios-import-0A1B").is_err());
        assert!(validate_import_login("alice_web").is_err());
    }

    #[test]
    fn targets_hold_only_the_accounts_names() {
        let t = target();
        assert_eq!(
            t.users,
            vec!["alice_ro".to_string(), "alice_web".to_string()]
        );
        let login = import_login("ab").unwrap();
        let users = ["alice_web".to_string()];
        // Another account's database, user or owner, an owner that is not a
        // user, and a login that is not an import login are refused.
        assert!(ImportTarget::new("alice", "bob_shop", "alice_web", &users, &login).is_err());
        assert!(ImportTarget::new(
            "alice",
            "alice_shop",
            "bob_web",
            &["bob_web".into()],
            &login
        )
        .is_err());
        assert!(ImportTarget::new(
            "alice",
            "alice_shop",
            "alice_web",
            &["alice_ro".into()],
            &login
        )
        .is_err());
        assert!(ImportTarget::new("alice", "alice_shop", "alice_web", &users, "postgres").is_err());
        assert!(ImportTarget::new("alice", "alice_shop\"", "alice_web", &users, &login).is_err());
        assert!(owner_query("alice", "alice_shop")
            .unwrap()
            .contains("datname = 'alice_shop'"));
        assert!(owner_query("alice", "x'; DROP").is_err());
    }

    #[test]
    fn setup_checks_the_owner_before_the_login_exists() {
        let sql = target().setup_sql(&"f".repeat(32), 1_797_199_738).unwrap();
        let check = sql.find("RAISE EXCEPTION 'database alice_shop").unwrap();
        let create = sql
            .find("CREATE ROLE \"adios-import-0a1b2c3d4e\" LOGIN NOINHERIT NOSUPERUSER")
            .unwrap();
        assert!(sql.starts_with("BEGIN;") && sql.trim_end().ends_with("COMMIT;"));
        assert!(check < create);
        assert!(sql.contains("pg_auth_members m WHERE m.member = r.oid"));
        assert!(sql.contains("rolname IN ('alice_ro', 'alice_web')) <> 2"));
        assert!(
            sql.contains("CONNECTION LIMIT 2 VALID UNTIL '2026-12-13 22:08:58+00' PASSWORD 'ffff")
        );
        assert!(sql.contains("GRANT \"alice_web\" TO \"adios-import-0a1b2c3d4e\";"));
        assert!(sql
            .contains("GRANT CONNECT ON DATABASE \"alice_shop\" TO \"adios-import-0a1b2c3d4e\";"));
        assert!(sql.contains("SET lc_messages TO 'C'"));
        assert!(target().setup_sql("short", 0).is_err());
        assert!(target().setup_sql(&"x'".repeat(10), 0).is_err());
    }

    #[test]
    fn reset_and_cleanup() {
        let t = target();
        assert_eq!(
            t.reset_sql(),
            "DROP DATABASE IF EXISTS \"alice_shop\" WITH (FORCE);
CREATE DATABASE \"alice_shop\" OWNER \"alice_web\" TEMPLATE template0;
REVOKE ALL ON DATABASE \"alice_shop\" FROM PUBLIC;
GRANT ALL PRIVILEGES ON DATABASE \"alice_shop\" TO \"alice_ro\";
GRANT ALL PRIVILEGES ON DATABASE \"alice_shop\" TO \"alice_web\";
GRANT CONNECT ON DATABASE \"alice_shop\" TO \"adios-import-0a1b2c3d4e\";
"
        );
        let inside = t.cleanup_sql(true);
        assert!(inside.starts_with(
            "SET ROLE NONE;\nSELECT pg_catalog.set_config('search_path', '', false);"
        ));
        assert!(inside.contains(
            "REASSIGN OWNED BY \"adios-import-0a1b2c3d4e\" TO \"alice_web\";\nDROP OWNED BY"
        ));
        assert!(inside
            .trim_end()
            .ends_with("DROP ROLE \"adios-import-0a1b2c3d4e\";"));
        assert!(!t.cleanup_sql(false).contains("REASSIGN"));
        assert_eq!(
            t.passfile(5432, &"0".repeat(32)).unwrap(),
            format!(
                "127.0.0.1:5432:*:adios-import-0a1b2c3d4e:{}\n",
                "0".repeat(32)
            )
        );
    }

    #[test]
    fn the_script_starts_locked() {
        let key = "K".repeat(32);
        assert_eq!(
            target().prefix(&key).unwrap(),
            format!("\\set ON_ERROR_STOP on\nSET ROLE \"alice_web\";\n\\set ON_ERROR_STOP off\n\\restrict {key}\n\\q\n")
        );
        for bad in [
            "short",
            &"k".repeat(65),
            &format!("{}\n\\! id", "k".repeat(16)),
        ] {
            assert!(target().prefix(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn dump_kinds() {
        assert_eq!(dump_kind(b"PGDMP\x01\x0e\x00"), DumpKind::Archive);
        let mut tar = vec![0u8; 512];
        tar[..7].copy_from_slice(b"toc.dat");
        tar[257..263].copy_from_slice(b"ustar\0");
        assert_eq!(dump_kind(&tar), DumpKind::Archive);
        assert_eq!(
            dump_kind(b"--\n-- PostgreSQL database dump\n"),
            DumpKind::Script
        );
        assert_eq!(dump_kind(b""), DumpKind::Script);
    }

    fn pump(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        pump_script(src, &mut out).unwrap();
        out
    }

    #[test]
    fn the_dumps_own_lock_lines_go() {
        let dump = b"--\n\\restrict abc123\nSET x = 1;\r\n\\unrestrict abc123\r\nCOPY public.t (a) FROM stdin;\n\\restrict inside\n\\N\n\\.\n\\restrict after\n\\restrict not-alnum\n\\restrict \n\\! id\ncopy t from STDIN;\n\\restrict row\n\\.\nend";
        assert_eq!(
            String::from_utf8(pump(dump)).unwrap(),
            "--\nSET x = 1;\r\nCOPY public.t (a) FROM stdin;\n\\restrict inside\n\\N\n\\.\n\\restrict not-alnum\n\\restrict \n\\! id\ncopy t from STDIN;\n\\restrict row\n\\.\nend"
        );
        // A line too long to look at is passed on whole, and the next line
        // is looked at again.
        let mut long = vec![b'x'; INSPECT + 10];
        long.extend_from_slice(b"\n\\restrict k\nSELECT 1;\n");
        let out = pump(&long);
        assert_eq!(out.len(), INSPECT + 11 + 10);
        assert!(out.ends_with(b"x\nSELECT 1;\n"));
        assert_eq!(pump(b""), b"");
    }

    #[test]
    fn lines_are_bounded() {
        let mut seen = Vec::new();
        bounded_lines(&b"short\r\n0123456789abc\nlast"[..], 10, |l| {
            seen.push(l.to_string())
        })
        .unwrap();
        assert_eq!(seen, ["short", "0123456789", "last"]);
    }

    #[test]
    fn psql_output() {
        let mut log = PsqlLog::default();
        for l in [
            "psql:<stdin>:5: error: backslash commands are restricted; only \\unrestrict is allowed",
            "psql:<stdin>:40: ERROR:  role \"cp_old\" does not exist",
            "psql:<stdin>:41: error: backslash commands are restricted; only \\unrestrict is allowed",
            "psql:<stdin>:52: NOTICE:  extension \"plpgsql\" already exists, skipping",
            "psql:<stdin>:60: ERROR:  must be owner of extension plpgsql\x1b[2J",
        ] {
            log.line(l);
        }
        assert!(log.restricted && !log.too_old);
        assert_eq!(log.errors, 3);
        assert_eq!(
            log.first_error.as_deref(),
            Some("ERROR:  role \"cp_old\" does not exist")
        );
        assert_eq!(
            log.last_line.as_deref(),
            Some("ERROR:  must be owner of extension plpgsql [2J")
        );

        let mut old = PsqlLog::default();
        old.line("psql:<stdin>:4: error: invalid command \\restrict");
        assert!(old.too_old && !old.restricted && old.errors == 0);

        let mut refused = PsqlLog::default();
        refused.line("psql: error: connection to server at \"127.0.0.1\", port 5432 failed: FATAL:  password authentication failed");
        assert!(!refused.restricted && refused.errors == 1);
        assert!(refused.reason().starts_with("error: connection to server"));
        assert_eq!(PsqlLog::default().reason(), "psql gave no reason");

        let mut restore = PsqlLog::default();
        restore.line("pg_restore: warning: archive was made on a machine with larger integers");
        restore.line("pg_restore: error: unsupported version (1.16) in file header");
        assert_eq!(
            restore.reason(),
            "error: unsupported version (1.16) in file header"
        );
    }
}
