use crate::validate::{validate_account_name, validate_cidr};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbEngine {
    #[serde(rename = "mariadb")]
    MariaDb,
    #[serde(rename = "postgresql")]
    PostgreSql,
}

impl DbEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            DbEngine::MariaDb => "mariadb",
            DbEngine::PostgreSql => "postgresql",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbHashScheme {
    MysqlNativePassword,
    MariaDbEd25519,
    PostgresScramSha256,
    PostgresMd5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct DbResourceLimits {
    pub max_connections: u32,
    pub max_queries_per_hour: u32,
    pub max_updates_per_hour: u32,
    pub max_statement_secs: u32,
    pub require_tls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SanitizedDumpReport {
    pub sanitized_sql: String,
    pub collations_rewritten: usize,
    pub definer_clauses_stripped: usize,
    pub warnings: Vec<String>,
    pub hold_reasons: Vec<String>,
}

/// Validates `<account>_<suffix>` database and DB user names per `PROMPT.md` §10.6.
pub fn validate_db_identifier(account: &str, ident: &str) -> Result<()> {
    validate_account_name(account)?;
    if ident.is_empty() || ident.len() > 63 {
        return Err("database identifier must be 1..=63 bytes".into());
    }
    let expected_prefix = format!("{}_", account.to_ascii_lowercase().replace('-', "_"));
    let suffix = ident
        .strip_prefix(&expected_prefix)
        .ok_or("database identifier must start with <account>_ prefix")?;
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("database identifier suffix must use [a-z0-9_]".into());
    }
    Ok(())
}

/// How much of a database's name MariaDB keeps with the rights on it.
const GRANT_NAME_CHARS: usize = 64;

/// A database's name as a GRANT or REVOKE of MariaDB takes it. In those `_`
/// stands for any character: rights on web_hop_main would open webshop_main,
/// which is another account's.
///
/// `\_` is two characters, and MariaDB refuses a name that gets too long that
/// way. No new database may have such a name (`grant_name_fits`). For one from
/// before, as many `_` as fit are exact, from the left.
pub fn grant_name(db_name: &str) -> String {
    let mut room = GRANT_NAME_CHARS.saturating_sub(db_name.len());
    let mut exact = String::with_capacity(GRANT_NAME_CHARS);
    for c in db_name.chars() {
        if c == '_' && room > 0 {
            exact.push('\\');
            room -= 1;
        }
        exact.push(c);
    }
    exact
}

/// Whether MariaDB has room for the exact name of this database.
pub fn grant_name_fits(db_name: &str) -> bool {
    db_name.len() + db_name.matches('_').count() <= GRANT_NAME_CHARS
}

/// SQL that gives the rights on these databases, and those of their users,
/// the exact names: earlier versions granted them on the plain ones. What the
/// rights allow stays as it is, and so do patterns with `%`, which only an
/// administrator can have made. Empty when there is nothing to look at.
pub fn render_exact_grants_sql<'a>(names: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let word = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let names: Vec<(&str, &str)> = names
        .into_iter()
        .filter(|(db, user)| word(db) && word(user))
        .collect();
    let list = |of: Vec<&str>| {
        let mut of: Vec<String> = of.iter().map(|s| format!("'{s}'")).collect();
        of.sort();
        of.dedup();
        of.join(",")
    };
    let mut sql = String::new();
    // CHAR(92) is a backslash, whatever the SQL mode takes `\` for.
    for some in names.chunks(500) {
        // MariaDB would cut a name that gets too long, and its user would
        // lose the database.
        let which = format!(
            "INSTR(Db, '_') > 0 AND INSTR(Db, CHAR(92)) = 0 AND INSTR(Db, '%') = 0 AND CHAR_LENGTH(REPLACE(Db, '_', '__')) <= {GRANT_NAME_CHARS} AND (Db IN ({}) OR User IN ({}))",
            list(some.iter().map(|n| n.0).collect()),
            list(some.iter().map(|n| n.1).collect())
        );
        // Those that have the exact name too go by what that says.
        sql.push_str(&format!(
            "UPDATE IGNORE mysql.db SET Db = REPLACE(Db, '_', CONCAT(CHAR(92), '_')) WHERE {which};\nDELETE FROM mysql.db WHERE {which};\n"
        ));
    }
    let mut long: Vec<&str> = names.iter().map(|n| n.0).collect();
    long.retain(|db| !grant_name_fits(db));
    long.sort();
    long.dedup();
    for db in long {
        let exact = grant_name(db).replace('\\', "|");
        sql.push_str(&format!(
            "UPDATE IGNORE mysql.db SET Db = REPLACE('{exact}', '|', CHAR(92)) WHERE Db = '{db}';\nDELETE FROM mysql.db WHERE Db = '{db}';\n"
        ));
    }
    if !sql.is_empty() {
        sql.push_str("FLUSH PRIVILEGES;\n");
    }
    sql
}

/// Validates allowed DB client host specification.
pub fn validate_db_host(engine: DbEngine, host: &str) -> Result<String> {
    if host == "localhost" || host == "127.0.0.1" {
        return Ok(host.to_string());
    }
    if engine == DbEngine::PostgreSql {
        return Err("PostgreSQL roles only allow localhost or 127.0.0.1 in core policy".into());
    }
    if host == "::1" {
        return Ok(host.to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if host.contains('/') {
        let _ = validate_cidr(host)?;
        return Ok(host.to_string());
    }
    Err("invalid database host pattern".into())
}

/// Validates a generated database credential token (never logged or stored in SQLite).
pub fn validate_db_secret(secret: &str) -> Result<()> {
    if !(16..=128).contains(&secret.len()) {
        return Err("database password length must be 16..=128 bytes".into());
    }
    if !secret
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && !b"'\"\\;`\r\n".contains(&b))
    {
        return Err("database password contains unsafe or whitespace characters".into());
    }
    Ok(())
}

/// Validates an imported database password hash against target engine compatibility rules.
pub fn validate_db_password_hash(engine: DbEngine, hash: &str) -> Result<DbHashScheme> {
    if hash.is_empty() || hash.len() > 256 || !hash.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("database password hash contains unsafe characters or invalid length".into());
    }
    if hash.bytes().any(|b| b"'\"\\;".contains(&b)) {
        return Err("database password hash contains disallowed quote or delimiter".into());
    }
    match engine {
        DbEngine::MariaDb => {
            if hash.starts_with("$A$") {
                return Err(
                    "MySQL 8 caching_sha2_password hash is incompatible with MariaDB 11.8; reset DB password before cutover"
                        .into(),
                );
            }
            if hash.len() == 41
                && hash.starts_with('*')
                && hash[1..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Ok(DbHashScheme::MysqlNativePassword);
            }
            if hash.len() == 43
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
            {
                return Ok(DbHashScheme::MariaDbEd25519);
            }
            Err("unsupported MariaDB password hash format".into())
        }
        DbEngine::PostgreSql => {
            // PostgreSQL takes any other string as a password to hash.
            if is_scram_secret(hash) {
                Ok(DbHashScheme::PostgresScramSha256)
            } else if hash.len() == 35
                && hash.starts_with("md5")
                && hash[3..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                Ok(DbHashScheme::PostgresMd5)
            } else {
                Err("unsupported PostgreSQL password hash format".into())
            }
        }
    }
}

/// `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, the last
/// three in Base64, as PostgreSQL keeps SCRAM-SHA-256 passwords.
fn is_scram_secret(hash: &str) -> bool {
    let b64 = |s: &str| {
        let body = s.trim_end_matches('=');
        !body.is_empty()
            && s.len() - body.len() <= 2
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    };
    let Some((iterations, rest)) = hash
        .strip_prefix("SCRAM-SHA-256$")
        .and_then(|r| r.split_once(':'))
    else {
        return false;
    };
    let Some((salt, keys)) = rest.split_once('$') else {
        return false;
    };
    let Some((stored, server)) = keys.split_once(':') else {
        return false;
    };
    (1..=10).contains(&iterations.len())
        && !iterations.starts_with('0')
        && iterations.bytes().all(|b| b.is_ascii_digit())
        && b64(salt)
        && b64(stored)
        && b64(server)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbAuth<'a> {
    Secret(&'a str),
    PasswordHash(&'a str),
}

impl<'a> DbAuth<'a> {
    pub fn from_parts(secret: Option<&'a str>, password_hash: Option<&'a str>) -> Result<Self> {
        match (secret, password_hash) {
            (Some(sec), None) => Ok(Self::Secret(sec)),
            (None, Some(hash)) => Ok(Self::PasswordHash(hash)),
            _ => Err(
                "database provisioning requires either a plaintext secret or a migrated hash"
                    .into(),
            ),
        }
    }
}

/// Renders parameterized-by-construction SQL statements for provisioning a database and user
/// with resource limits, supporting either a plaintext secret or a migrated engine hash.
pub fn render_provision_sql_with_options(
    engine: DbEngine,
    account: &str,
    db_name: &str,
    db_user: &str,
    host: &str,
    auth: DbAuth<'_>,
    limits: DbResourceLimits,
) -> Result<String> {
    validate_db_identifier(account, db_name)?;
    validate_db_identifier(account, db_user)?;
    let host = validate_db_host(engine, host)?;

    let (auth_clause_maria, pg_auth) = match auth {
        DbAuth::Secret(sec) => {
            validate_db_secret(sec)?;
            (
                format!("IDENTIFIED BY '{sec}'"),
                format!("PASSWORD '{sec}'"),
            )
        }
        DbAuth::PasswordHash(hash) => {
            let scheme = validate_db_password_hash(engine, hash)?;
            match scheme {
                DbHashScheme::MysqlNativePassword => {
                    let upper = hash.to_ascii_uppercase();
                    (
                        format!("IDENTIFIED VIA mysql_native_password USING '{upper}'"),
                        String::new(),
                    )
                }
                DbHashScheme::MariaDbEd25519 => (
                    format!("IDENTIFIED VIA ed25519 USING '{hash}'"),
                    String::new(),
                ),
                DbHashScheme::PostgresScramSha256 | DbHashScheme::PostgresMd5 => {
                    (String::new(), format!("ENCRYPTED PASSWORD '{hash}'"))
                }
            }
        }
    };

    let sql = match engine {
        DbEngine::MariaDb => {
            let exact = grant_name(db_name);
            let mut with_parts = vec![format!("MAX_USER_CONNECTIONS {}", limits.max_connections)];
            if limits.max_queries_per_hour > 0 {
                with_parts.push(format!(
                    "MAX_QUERIES_PER_HOUR {}",
                    limits.max_queries_per_hour
                ));
            }
            if limits.max_updates_per_hour > 0 {
                with_parts.push(format!(
                    "MAX_UPDATES_PER_HOUR {}",
                    limits.max_updates_per_hour
                ));
            }
            if limits.max_statement_secs > 0 {
                with_parts.push(format!("MAX_STATEMENT_TIME {}", limits.max_statement_secs));
            }
            let with_clause = with_parts.join(" ");
            let tls_clause = if limits.require_tls {
                " REQUIRE SSL"
            } else {
                ""
            };
            format!(
                "CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n\
CREATE USER IF NOT EXISTS '{db_user}'@'{host}' {auth_clause_maria}{tls_clause};\n\
ALTER USER '{db_user}'@'{host}' {auth_clause_maria}{tls_clause} WITH {with_clause};\n\
GRANT ALL PRIVILEGES ON `{exact}`.* TO '{db_user}'@'{host}';\n\
FLUSH PRIVILEGES;\n"
            )
        }
        DbEngine::PostgreSql => {
            let stmt_ms = limits.max_statement_secs.saturating_mul(1000);
            let timeout_sql = if stmt_ms > 0 {
                format!("\nALTER ROLE \"{db_user}\" SET statement_timeout = '{stmt_ms}';")
            } else {
                String::new()
            };
            // CREATE DATABASE cannot run inside a DO block (a function), so
            // psql's \gexec runs it when the database is missing.
            format!(
                "DO $$ BEGIN\n\
IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{db_user}') THEN\n\
    CREATE ROLE \"{db_user}\" WITH LOGIN {pg_auth} CONNECTION LIMIT {conns};\n\
ELSE\n\
    ALTER ROLE \"{db_user}\" WITH LOGIN {pg_auth} CONNECTION LIMIT {conns};\n\
END IF;\n\
END $$;{timeout_sql}\n\
SELECT 'CREATE DATABASE \"{db_name}\" OWNER \"{db_user}\"' \
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '{db_name}')\\gexec\n\
REVOKE ALL ON DATABASE \"{db_name}\" FROM PUBLIC;\n\
GRANT ALL PRIVILEGES ON DATABASE \"{db_name}\" TO \"{db_user}\";\n",
                conns = limits.max_connections
            )
        }
    };
    Ok(sql)
}

/// Backward-compatible provision SQL helper using secret + max connections.
pub fn render_provision_sql(
    engine: DbEngine,
    account: &str,
    db_name: &str,
    db_user: &str,
    host: &str,
    secret: &str,
    max_connections: u32,
) -> Result<String> {
    render_provision_sql_with_options(
        engine,
        account,
        db_name,
        db_user,
        host,
        DbAuth::Secret(secret),
        DbResourceLimits {
            max_connections,
            ..Default::default()
        },
    )
}

/// Renders SQL statements for dropping a database and its user safely.
pub fn render_drop_sql(
    engine: DbEngine,
    account: &str,
    db_name: &str,
    db_user: &str,
    host: &str,
) -> Result<String> {
    validate_db_identifier(account, db_name)?;
    validate_db_identifier(account, db_user)?;
    let host = validate_db_host(engine, host)?;

    let sql = match engine {
        DbEngine::MariaDb => format!(
            "DROP DATABASE IF EXISTS `{db_name}`;\n\
DROP USER IF EXISTS '{db_user}'@'{host}';\n\
FLUSH PRIVILEGES;\n"
        ),
        DbEngine::PostgreSql => format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE);\n\
DROP ROLE IF EXISTS \"{db_user}\";\n"
        ),
    };
    Ok(sql)
}

/// Renders SQL dropping only a database, for a user still bound to another
/// database. Its rights go too: with them it could make the database again,
/// where nobody sees it.
pub fn render_drop_database_sql(
    engine: DbEngine,
    account: &str,
    db_name: &str,
    db_user: &str,
    host: &str,
) -> Result<String> {
    validate_db_identifier(account, db_name)?;
    validate_db_identifier(account, db_user)?;
    let host = validate_db_host(engine, host)?;
    Ok(match engine {
        DbEngine::MariaDb => format!(
            "DROP DATABASE IF EXISTS `{db_name}`;\n{}",
            render_no_rights_sql(db_name, db_user, &host)
        ),
        DbEngine::PostgreSql => format!("DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE);\n"),
    })
}

/// MariaDB refuses a REVOKE for a user without a right on the database, so
/// it gets one first.
fn render_no_rights_sql(db_name: &str, db_user: &str, host: &str) -> String {
    let exact = grant_name(db_name);
    format!(
        "GRANT SELECT ON `{exact}`.* TO '{db_user}'@'{host}';\n\
REVOKE ALL PRIVILEGES ON `{exact}`.* FROM '{db_user}'@'{host}';\n"
    )
}

/// Returns read-only SQL yielding `<database>\t<bytes>` rows for per-account storage accounting.
pub fn render_db_usage_query_sql(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::MariaDb => {
            "SELECT s.SCHEMA_NAME, COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0) \
             FROM information_schema.SCHEMATA s \
             LEFT JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = s.SCHEMA_NAME \
             WHERE s.SCHEMA_NAME NOT IN ('information_schema','mysql','performance_schema','sys') \
             GROUP BY s.SCHEMA_NAME;"
        }
        DbEngine::PostgreSql => {
            "SELECT datname, pg_database_size(datname) FROM pg_database WHERE datistemplate = false;"
        }
    }
}

/// Parses tab-separated `<db_name>\t<bytes>` output from `mariadb -N -B` or `psql -A -t -F $'\t'`.
pub fn parse_db_sizes_tsv(bytes: &[u8]) -> Result<BTreeMap<String, u64>> {
    let text = std::str::from_utf8(bytes).map_err(|_| "DB size query output is not valid UTF-8")?;
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once('\t') else {
            continue;
        };
        let clean_name = name.trim();
        if clean_name.is_empty() {
            continue;
        }
        let size_bytes: u64 = val.trim().parse().map_err(|_| "invalid DB byte count")?;
        map.insert(clean_name.to_string(), size_bytes);
    }
    Ok(map)
}

/// Renders SQL that locks or unlocks writes when an account exceeds its database storage cap.
///
/// MariaDB keeps reads and DELETE, so sites still load and data can be pruned.
/// Every other privilege is revoked, including INDEX, which can grow a table.
/// Open connections keep their old privileges until they reconnect, so the
/// agent also ends them after locking.
///
/// PostgreSQL has no per-role write lock that the role cannot undo: role
/// defaults such as `default_transaction_read_only` can be switched off with
/// `SET`, and owners can grant themselves privileges back. So an over-quota
/// role is refused logins and its sessions are ended; an administrator raises
/// the quota or the account drops data to unlock it.
pub fn render_db_write_lock_sql(
    engine: DbEngine,
    account: &str,
    db_name: &str,
    db_user: &str,
    host: &str,
    read_only: bool,
) -> Result<String> {
    validate_db_identifier(account, db_name)?;
    validate_db_identifier(account, db_user)?;
    let host = validate_db_host(engine, host)?;
    let exact = grant_name(db_name);
    let sql = match (engine, read_only) {
        (DbEngine::MariaDb, true) => format!(
            "{}\
GRANT SELECT, DELETE, LOCK TABLES, SHOW VIEW ON `{exact}`.* TO '{db_user}'@'{host}';\n\
FLUSH PRIVILEGES;\n",
            render_no_rights_sql(db_name, db_user, &host)
        ),
        (DbEngine::MariaDb, false) => format!(
            "GRANT ALL PRIVILEGES ON `{exact}`.* TO '{db_user}'@'{host}';\n\
FLUSH PRIVILEGES;\n"
        ),
        (DbEngine::PostgreSql, true) => format!(
            "ALTER ROLE \"{db_user}\" NOLOGIN;\n\
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{db_user}';\n"
        ),
        (DbEngine::PostgreSql, false) => format!(
            "ALTER ROLE \"{db_user}\" LOGIN;\n\
ALTER ROLE \"{db_user}\" RESET default_transaction_read_only;\n"
        ),
    };
    Ok(sql)
}

/// Splits an account's connection budget per engine across its database users,
/// so the account as a whole never holds more than `budget` connections.
/// Per-user limits alone would let an account with five users open five times
/// its plan and lock every other site out of the server.
pub fn connection_share(budget: u32, users: usize) -> Result<u32> {
    if users == 0 {
        return Ok(budget.max(1));
    }
    let users = u32::try_from(users).map_err(|_| "too many database users")?;
    if users > budget {
        return Err(
            "plan MaxDbConnections is smaller than the account's number of database users".into(),
        );
    }
    Ok(budget / users)
}

/// Renders SQL that sets one database user's connection limit.
pub fn render_connection_limit_sql(
    engine: DbEngine,
    account: &str,
    db_user: &str,
    host: &str,
    limit: u32,
) -> Result<String> {
    validate_db_identifier(account, db_user)?;
    let host = validate_db_host(engine, host)?;
    Ok(match engine {
        DbEngine::MariaDb => {
            format!("ALTER USER '{db_user}'@'{host}' WITH MAX_USER_CONNECTIONS {limit};\n")
        }
        DbEngine::PostgreSql => format!("ALTER ROLE \"{db_user}\" CONNECTION LIMIT {limit};\n"),
    })
}

/// One running statement reported by the database server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningStatement {
    /// MariaDB thread ID or PostgreSQL backend PID.
    pub id: u64,
    pub user: String,
    pub seconds: u64,
}

/// SQL listing running statements as `<id>\t<user>\t<seconds>` rows.
///
/// Both engines let a session raise its own statement time limit
/// (`SET max_statement_time` / `SET statement_timeout`), so the agent's
/// watchdog enforces the plan limit from outside the session. MariaDB calls
/// only some of them queries: PHP's own prepared statements are `Execute`,
/// and events, which no limit of a user holds, are `Connect`.
pub fn render_running_statements_sql(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::MariaDb => {
            "SELECT ID, USER, TIME FROM information_schema.PROCESSLIST WHERE INFO IS NOT NULL;"
        }
        DbEngine::PostgreSql => {
            "SELECT pid, usename, COALESCE(EXTRACT(EPOCH FROM (now() - query_start))::bigint, 0) \
             FROM pg_stat_activity WHERE state = 'active' AND backend_type = 'client backend' \
             AND usename IS NOT NULL;"
        }
    }
}

/// SQL listing every session, idle ones included, as `<id>\t<user>\t<seconds>` rows.
pub fn render_sessions_sql(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::MariaDb => "SELECT ID, USER, TIME FROM information_schema.PROCESSLIST;",
        DbEngine::PostgreSql => {
            "SELECT pid, usename, 0 FROM pg_stat_activity \
             WHERE backend_type = 'client backend' AND usename IS NOT NULL;"
        }
    }
}

/// Parses rows from [`render_running_statements_sql`]; malformed rows are skipped.
pub fn parse_running_statements(bytes: &[u8]) -> Vec<RunningStatement> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let id = cols.next()?.trim().parse().ok()?;
            let user = cols.next()?.trim().to_string();
            let seconds = cols.next()?.trim().parse::<i64>().ok()?.max(0) as u64;
            (!user.is_empty()).then_some(RunningStatement { id, user, seconds })
        })
        .collect()
}

/// IDs of statements that ran longer than their user's limit. Users missing
/// from `limits` (server and system accounts) are never touched.
pub fn overdue_statements(
    running: &[RunningStatement],
    limits: &BTreeMap<String, u32>,
) -> Vec<u64> {
    running
        .iter()
        .filter(|s| {
            limits
                .get(&s.user)
                .is_some_and(|&max| max > 0 && s.seconds > u64::from(max))
        })
        .map(|s| s.id)
        .collect()
}

/// SQL that stops the given statements (or, with `whole_session`, ends the sessions).
pub fn render_stop_statements_sql(engine: DbEngine, ids: &[u64], whole_session: bool) -> String {
    let mut out = String::new();
    for id in ids {
        match (engine, whole_session) {
            (DbEngine::MariaDb, false) => out.push_str(&format!("KILL QUERY {id};\n")),
            (DbEngine::MariaDb, true) => out.push_str(&format!("KILL CONNECTION {id};\n")),
            (DbEngine::PostgreSql, false) => {
                out.push_str(&format!("SELECT pg_cancel_backend({id});\n"))
            }
            (DbEngine::PostgreSql, true) => {
                out.push_str(&format!("SELECT pg_terminate_backend({id});\n"))
            }
        }
    }
    out
}

/// Renders hardened, fast MariaDB 11.8 configuration tuned for host RAM (`ram_mib`).
pub fn render_mariadb_tuning_cnf(ram_mib: u32, max_connections: u32) -> Result<String> {
    if ram_mib < 512 || !(16..=4096).contains(&max_connections) {
        return Err("host RAM or max_connections out of safe bounds".into());
    }
    let pool_mib = (ram_mib / 4).clamp(128, 16_384);
    let log_mib = (pool_mib / 4).clamp(64, 2048);
    Ok(format!(
        "[mysqld]\n\
bind-address = 127.0.0.1\n\
skip-name-resolve = 1\n\
local-infile = 0\n\
symbolic-links = 0\n\
character-set-server = utf8mb4\n\
collation-server = utf8mb4_unicode_ci\n\
sql_mode = STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION\n\
max_connections = {max_connections}\n\
innodb_buffer_pool_size = {pool_mib}M\n\
innodb_log_file_size = {log_mib}M\n\
innodb_flush_log_at_trx_commit = 1\n\
innodb_flush_method = O_DIRECT\n\
innodb_file_per_table = 1\n\
slow_query_log = 1\n\
long_query_time = 2\n"
    ))
}

/// Renders hardened, fast PostgreSQL 17 tuning snippet (`99-coco.conf`).
pub fn render_postgres_tuning_conf(ram_mib: u32, max_connections: u32) -> Result<String> {
    if ram_mib < 512 || !(16..=2048).contains(&max_connections) {
        return Err("host RAM or max_connections out of safe bounds".into());
    }
    let shared_mib = (ram_mib / 8).clamp(64, 8192);
    let eff_cache_mib = (ram_mib / 2).clamp(256, 32_768);
    Ok(format!(
        "listen_addresses = 'localhost'\n\
ssl = on\n\
password_encryption = scram-sha-256\n\
max_connections = {max_connections}\n\
shared_buffers = {shared_mib}MB\n\
effective_cache_size = {eff_cache_mib}MB\n\
work_mem = 4MB\n\
maintenance_work_mem = 64MB\n\
synchronous_commit = on\n\
log_min_duration_statement = 1000\n"
    ))
}

/// Sanitizes MySQL 5.x/8.x SQL dumps for MariaDB 11.8 LTS compatibility, mapping MySQL 8
/// collations, flagging incompatible authentication/global-privilege statements, and rewriting
/// privileged `DEFINER` clauses onto the account user safely.
pub fn sanitize_mysql_dump_for_mariadb(
    sql: &str,
    target_user: &str,
) -> Result<SanitizedDumpReport> {
    if sql.len() > 64 * 1024 * 1024 {
        return Err("inline SQL buffer exceeds 64 MiB limit".into());
    }
    let mut collations_rewritten = 0usize;
    let mut definer_clauses_stripped = 0usize;
    let mut warnings = Vec::new();
    let mut hold_reasons = Vec::new();
    let mut out = String::with_capacity(sql.len());

    let collation_maps = [
        ("utf8mb4_0900_ai_ci", "utf8mb4_unicode_ci"),
        ("utf8mb4_0900_as_cs", "utf8mb4_bin"),
        ("utf8mb4_0900_as_ci", "utf8mb4_unicode_ci"),
        ("utf8_0900_ai_ci", "utf8_unicode_ci"),
        ("utf8mb3_general_ci", "utf8_general_ci"),
        ("utf8mb3_unicode_ci", "utf8_unicode_ci"),
        ("CHARSET=utf8mb3", "CHARSET=utf8"),
    ];

    for raw_line in sql.lines() {
        let mut line = raw_line.to_string();
        for (old, new) in collation_maps {
            if line.contains(old) {
                let count = line.matches(old).count();
                collations_rewritten += count;
                line = line.replace(old, new);
            }
        }
        let upper = line.to_ascii_uppercase();
        if upper.contains("CACHING_SHA2_PASSWORD") {
            hold_reasons.push(
                "SQL dump references MySQL 8 caching_sha2_password; incompatible with MariaDB 11.8"
                    .to_string(),
            );
        }
        if upper.contains("SET @@GLOBAL.") || upper.contains("SET GLOBAL ") {
            warnings.push("skipped privileged SET GLOBAL statement in dump".to_string());
            continue;
        }
        if upper.contains("DEFINER=`ROOT`@") || upper.contains("DEFINER='ROOT'@") {
            if let Some(rewritten) = replace_root_definer(&line, target_user) {
                line = rewritten;
                definer_clauses_stripped += 1;
            } else {
                hold_reasons.push("unable to safely rewrite root DEFINER clause".to_string());
            }
        }
        out.push_str(&line);
        out.push('\n');
    }

    Ok(SanitizedDumpReport {
        sanitized_sql: out,
        collations_rewritten,
        definer_clauses_stripped,
        warnings,
        hold_reasons,
    })
}

fn replace_root_definer(line: &str, target_user: &str) -> Option<String> {
    let upper = line.to_ascii_uppercase();
    for pat in ["DEFINER=`ROOT`@`LOCALHOST`", "DEFINER='ROOT'@'LOCALHOST'"] {
        if let Some(pos) = upper.find(pat) {
            let mut out = String::with_capacity(line.len() + target_user.len());
            out.push_str(&line[..pos]);
            out.push_str(&format!("DEFINER=`{target_user}`@`localhost`"));
            out.push_str(&line[pos + pat.len()..]);
            return Some(out);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_prefix_limits_and_migrated_hashes() {
        let sql = render_provision_sql_with_options(
            DbEngine::MariaDb,
            "alice",
            "alice_wp",
            "alice_wpuser",
            "localhost",
            DbAuth::Secret("StrongTokenValue1234"),
            DbResourceLimits {
                max_connections: 15,
                max_queries_per_hour: 50_000,
                max_updates_per_hour: 10_000,
                max_statement_secs: 30,
                require_tls: true,
            },
        )
        .unwrap();
        assert!(sql.contains("REQUIRE SSL"));
        assert!(sql.contains("MAX_USER_CONNECTIONS 15 MAX_QUERIES_PER_HOUR 50000"));
        assert!(sql.contains("MAX_STATEMENT_TIME 30"));

        let legacy_hash = "*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9";
        let mig_sql = render_provision_sql_with_options(
            DbEngine::MariaDb,
            "alice",
            "alice_app",
            "alice_appu",
            "localhost",
            DbAuth::PasswordHash(legacy_hash),
            DbResourceLimits {
                max_connections: 10,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(mig_sql.contains(
            "IDENTIFIED VIA mysql_native_password USING '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9'"
        ));

        assert!(validate_db_password_hash(
            DbEngine::MariaDb,
            "$A$005$saltsaltsaltsalt1234567890abcdef"
        )
        .is_err());

        let pg_sql = render_provision_sql_with_options(
            DbEngine::PostgreSql,
            "alice",
            "alice_pg",
            "alice_pgu",
            "127.0.0.1",
            DbAuth::PasswordHash("SCRAM-SHA-256$4096:c2FsdA==$a2V5:c2ln"),
            DbResourceLimits {
                max_connections: 10,
                max_statement_secs: 20,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(pg_sql.contains("ENCRYPTED PASSWORD 'SCRAM-SHA-256$4096:c2FsdA==$a2V5:c2ln'"));
        // PostgreSQL would take these as passwords, not as hashes.
        for not_a_hash in [
            "SCRAM-SHA-256$4096:c2FsdA==$a2V5c2lna2V5c2lna2V5c2ln",
            "SCRAM-SHA-256$0096:c2FsdA==$a2V5:c2ln",
            "SCRAM-SHA-256$4096:c2Fs$dA==$a2V5:c2ln",
            "SCRAM-SHA-256$:c2FsdA==$a2V5:c2ln",
            "md5ABCDEF0123456789ABCDEF0123456789",
        ] {
            assert!(
                validate_db_password_hash(DbEngine::PostgreSql, not_a_hash).is_err(),
                "{not_a_hash}"
            );
        }
        assert_eq!(
            validate_db_password_hash(DbEngine::PostgreSql, "md5abcdef0123456789abcdef0123456789")
                .unwrap(),
            DbHashScheme::PostgresMd5
        );
        assert!(pg_sql.contains("statement_timeout = '20000'"));

        assert!(validate_db_identifier("alice", "bob_wp").is_err());
        assert!(validate_db_secret("bad'quote1234567890").is_err());
    }

    #[test]
    fn sanitizes_mysql8_dumps_and_renders_hardened_configs() {
        let dump = "SET @@GLOBAL.GTID_PURGED='abc';\n\
CREATE TABLE t (a INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;\n\
CREATE DEFINER=`root`@`localhost` VIEW v AS SELECT 1;\n";
        let report = sanitize_mysql_dump_for_mariadb(dump, "alice").unwrap();
        assert_eq!(report.collations_rewritten, 1);
        assert_eq!(report.definer_clauses_stripped, 1);
        assert!(report.hold_reasons.is_empty());
        assert!(report.sanitized_sql.contains("COLLATE=utf8mb4_unicode_ci"));
        assert!(report.sanitized_sql.contains("DEFINER=`alice`@`localhost`"));
        assert!(!report.sanitized_sql.contains("GTID_PURGED"));

        let maria = render_mariadb_tuning_cnf(4096, 150).unwrap();
        assert!(maria.contains("local-infile = 0"));
        assert!(maria.contains("innodb_buffer_pool_size = 1024M"));
        let pg = render_postgres_tuning_conf(4096, 100).unwrap();
        assert!(pg.contains("password_encryption = scram-sha-256"));
    }

    #[test]
    fn enforces_pg_public_isolation_db_sizes_and_write_lock_sql() {
        let pg_sql = render_provision_sql_with_options(
            DbEngine::PostgreSql,
            "alice",
            "alice_app",
            "alice_u",
            "localhost",
            DbAuth::Secret("StrongTokenValue1234"),
            DbResourceLimits::default(),
        )
        .unwrap();
        assert!(pg_sql.contains("REVOKE ALL ON DATABASE \"alice_app\" FROM PUBLIC;"));
        // Not inside a DO block, where PostgreSQL refuses CREATE DATABASE.
        assert!(pg_sql.contains("\nSELECT 'CREATE DATABASE \"alice_app\" OWNER \"alice_u\"' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'alice_app')\\gexec\n"));
        let do_blocks: Vec<&str> = pg_sql.split("DO $$").skip(1).collect();
        assert!(do_blocks.iter().all(|b| !b
            .split("END $$")
            .next()
            .unwrap()
            .contains("CREATE DATABASE")));

        let tsv = b"alice_app\t2097152\nalice_logs\t1048576\nbob_app\t9999999\n";
        let map = parse_db_sizes_tsv(tsv).unwrap();
        assert_eq!(map["alice_app"], 2 << 20);
        assert_eq!(map.len(), 3);

        let lock_maria = render_db_write_lock_sql(
            DbEngine::MariaDb,
            "alice",
            "alice_app",
            "alice_u",
            "localhost",
            true,
        )
        .unwrap();
        // Everything but reads and DELETE goes, including INDEX.
        assert!(lock_maria
            .contains("REVOKE ALL PRIVILEGES ON `alice\\_app`.* FROM 'alice_u'@'localhost';"));
        assert!(lock_maria
            .contains("GRANT SELECT, DELETE, LOCK TABLES, SHOW VIEW ON `alice\\_app`.* TO"));

        // A role default would be undone with SET; the lock refuses logins instead.
        let lock_pg = render_db_write_lock_sql(
            DbEngine::PostgreSql,
            "alice",
            "alice_app",
            "alice_u",
            "127.0.0.1",
            true,
        )
        .unwrap();
        assert!(lock_pg.contains("ALTER ROLE \"alice_u\" NOLOGIN;"));
        assert!(lock_pg
            .contains("pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'alice_u'"));
        assert!(!lock_pg.contains("default_transaction_read_only = on"));
        let unlock_pg = render_db_write_lock_sql(
            DbEngine::PostgreSql,
            "alice",
            "alice_app",
            "alice_u",
            "127.0.0.1",
            false,
        )
        .unwrap();
        assert!(unlock_pg.contains("ALTER ROLE \"alice_u\" LOGIN;"));
    }

    #[test]
    fn rights_are_on_exact_names() {
        let maria = DbEngine::MariaDb;
        let limits = DbResourceLimits::default();
        let pass = DbAuth::Secret("StrongTokenValue1234");
        let args = ("web", "web_hop_main", "web_u", "localhost");
        let all = [
            render_provision_sql_with_options(maria, args.0, args.1, args.2, args.3, pass, limits),
            render_drop_database_sql(maria, args.0, args.1, args.2, args.3),
            render_db_write_lock_sql(maria, args.0, args.1, args.2, args.3, true),
            render_db_write_lock_sql(maria, args.0, args.1, args.2, args.3, false),
        ];
        for sql in all {
            let sql = sql.unwrap();
            let rights: Vec<&str> = sql
                .lines()
                .filter(|l| l.starts_with("GRANT") || l.starts_with("REVOKE"))
                .collect();
            assert!(!rights.is_empty(), "{sql}");
            for l in rights {
                assert!(l.contains(" ON `web\\_hop\\_main`.* "), "{l}");
            }
        }

        assert_eq!(render_exact_grants_sql([]), "");
        let sql = render_exact_grants_sql([
            ("web_main", "web_u"),
            ("web_hop_main", "web_u"),
            ("a'b_c", "web_u"),
        ]);
        assert!(sql.contains("(Db IN ('web_hop_main','web_main') OR User IN ('web_u'));\nDELETE"));
        assert!(!sql.contains("a'b"));
        assert!(sql.ends_with("FLUSH PRIVILEGES;\n"));
    }

    #[test]
    fn a_long_name_keeps_its_rights() {
        assert!(grant_name_fits(&"a_".repeat(21)));
        assert!(!grant_name_fits(&"a_".repeat(22)));

        // 62 characters: MariaDB has room for two more.
        let long = "long_account_name_of_32_letters_shop_a_b_c_d_e_f_g_h_i_j_k_l_m";
        let exact = grant_name(long);
        assert_eq!(exact, long.replacen('_', "\\_", 2));
        assert_eq!(exact.len(), GRANT_NAME_CHARS);

        let sql = render_exact_grants_sql([
            (long, "long_u"),
            ("Web_WordPress", "web_u"),
            (long, "long_ro"),
        ]);
        let own: Vec<&str> = sql
            .lines()
            .filter(|l| l.contains(&format!("WHERE Db = '{long}';")))
            .collect();
        assert_eq!(own.len(), 2, "{sql}");
        assert!(own[0].contains(" SET Db = REPLACE('long|_account|_name_of_32_letters_shop_a_b"));
        assert!(own[1].starts_with("DELETE FROM mysql.db WHERE "));
        // The rule for all names leaves it out.
        assert!(sql.contains("CHAR_LENGTH(REPLACE(Db, '_', '__')) <= 64 AND (Db IN ("));
        assert!(!sql.contains("WHERE Db = 'Web_WordPress'"));
    }

    /// Tries the rights on a real server. `COCO_MARIADB` is the command that
    /// opens its client as the administrator, such as `mariadb -uroot`.
    #[test]
    #[ignore = "needs a MariaDB server"]
    fn rights_on_a_real_mariadb() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let client = std::env::var("COCO_MARIADB").expect("COCO_MARIADB is not set");
        let secret = "StrongTokenValue1234";
        let run = |user: &str, sql: &str| -> std::result::Result<String, String> {
            let mut cmd = Command::new(client.split_whitespace().next().unwrap());
            cmd.args(client.split_whitespace().skip(1))
                .args(["-N", "-B"]);
            if !user.is_empty() {
                cmd.args([format!("-u{user}"), format!("-p{secret}")]);
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A client that was refused no longer reads.
            let _ = child.stdin.take().unwrap().write_all(sql.as_bytes());
            let out = child.wait_with_output().unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
            match out.status.success() {
                true => Ok(text(&out.stdout)),
                false => Err(text(&out.stderr)),
            }
        };
        let admin = |sql: &str| run("", sql).unwrap_or_else(|e| panic!("{sql}{e}"));
        let maria = DbEngine::MariaDb;
        let limits = DbResourceLimits::default();
        let provision = |account: &str, db: &str, user: &str| {
            let auth = DbAuth::Secret(secret);
            render_provision_sql_with_options(maria, account, db, user, "localhost", auth, limits)
                .unwrap()
        };
        let lock = |db: &str, on: bool| {
            render_db_write_lock_sql(maria, "web", db, "web_u", "localhost", on).unwrap()
        };
        let old = |sql: String| sql.replace("\\_", "_");
        let long = "web_shop_a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s_t_u_v_w_x_y_z";
        assert!(!grant_name_fits(long));

        let all = ["webshop_main", "web_hop_main", "web_new", long];
        for db in all {
            admin(&format!("DROP DATABASE IF EXISTS `{db}`;"));
        }
        admin("DROP USER IF EXISTS 'webshop_u'@'localhost', 'web_u'@'localhost', 'web_admin'@'localhost';");

        // As earlier versions left it: web reads what webshop has.
        admin(&provision("webshop", "webshop_main", "webshop_u"));
        admin(&old(provision("web", "web_hop_main", "web_u")));
        admin(&old(provision("web", long, "web_u")));
        for db in ["webshop_main", "web_hop_main", long] {
            admin(&format!(
                "CREATE TABLE `{db}`.t(a INT); INSERT INTO `{db}`.t VALUES(42);"
            ));
        }
        admin("CREATE USER 'web_admin'@'localhost'; GRANT SELECT ON `web%`.* TO 'web_admin'@'localhost';");
        let theirs = "SELECT a FROM webshop_main.t;";
        assert_eq!(run("web_u", theirs).as_deref(), Ok("42"));

        let write = |db: &str| run("web_u", &format!("INSERT INTO `{db}`.t VALUES(1);"));
        let correct = render_exact_grants_sql([("web_hop_main", "web_u"), (long, "web_u")]);
        let rights =
            "SELECT User, HEX(Db), Insert_priv FROM mysql.db WHERE User LIKE 'web%' ORDER BY 1, 2;";
        admin(&correct);
        let after = admin(rights);
        admin(&correct);
        assert_eq!(admin(rights), after, "a second time changes nothing");
        assert!(after.contains("web_admin\t77656225\tN"), "{after}");
        admin(&provision("web", "web_new", "web_u"));
        admin("CREATE TABLE web_new.t(a INT);");
        assert!(run("web_u", theirs).unwrap_err().contains("denied"));
        for db in ["web_hop_main", "web_new", long] {
            write(db).unwrap();
            // Over its limit: reading and deleting only, and the
            // correction leaves it so.
            admin(&lock(db, true));
            admin(&correct);
            assert!(write(db).unwrap_err().contains("denied"), "{db}");
            run(
                "web_u",
                &format!("SELECT a FROM `{db}`.t; DELETE FROM `{db}`.t;"),
            )
            .unwrap();
            admin(&lock(db, false));
            write(db).unwrap();
        }
        for db in ["web_new", long] {
            admin(&render_drop_database_sql(maria, "web", db, "web_u", "localhost").unwrap());
            let again = run("web_u", &format!("CREATE DATABASE `{db}`;"));
            assert!(again.unwrap_err().contains("denied"), "{db}");
        }
        write("web_hop_main").unwrap();
    }

    #[test]
    fn splits_connection_budget_across_users() {
        assert_eq!(connection_share(20, 0).unwrap(), 20);
        assert_eq!(connection_share(20, 1).unwrap(), 20);
        assert_eq!(connection_share(20, 3).unwrap(), 6);
        assert_eq!(connection_share(20, 20).unwrap(), 1);
        assert!(connection_share(20, 21).is_err());
        assert_eq!(
            render_connection_limit_sql(DbEngine::MariaDb, "alice", "alice_u", "localhost", 6)
                .unwrap(),
            "ALTER USER 'alice_u'@'localhost' WITH MAX_USER_CONNECTIONS 6;\n"
        );
        assert_eq!(
            render_connection_limit_sql(DbEngine::PostgreSql, "alice", "alice_u", "localhost", 6)
                .unwrap(),
            "ALTER ROLE \"alice_u\" CONNECTION LIMIT 6;\n"
        );
        assert!(
            render_connection_limit_sql(DbEngine::MariaDb, "alice", "bob_u", "localhost", 6)
                .is_err()
        );
    }

    #[test]
    fn finds_overdue_statements_of_tenant_users_only() {
        // Not only those that MariaDB calls queries.
        assert!(!render_running_statements_sql(DbEngine::MariaDb).contains("COMMAND"));
        let rows = parse_running_statements(
            b"11\talice_u\t75\n12\talice_u\t5\n13\troot\t9999\n14\tbob_u\t61\nbad row\n15\tbob_u\t-3\n",
        );
        assert_eq!(rows.len(), 5);
        let limits = BTreeMap::from([("alice_u".to_string(), 60), ("bob_u".to_string(), 0)]);
        // bob_u has no limit (0); root is not a tenant user.
        assert_eq!(overdue_statements(&rows, &limits), vec![11]);
        assert_eq!(
            render_stop_statements_sql(DbEngine::MariaDb, &[11, 12], false),
            "KILL QUERY 11;\nKILL QUERY 12;\n"
        );
        assert_eq!(
            render_stop_statements_sql(DbEngine::PostgreSql, &[11], true),
            "SELECT pg_terminate_backend(11);\n"
        );
    }
}
