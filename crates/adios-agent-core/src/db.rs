use crate::validate::{validate_account_name, validate_cidr};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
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
            if hash.starts_with("SCRAM-SHA-256$") && hash.len() >= 32 {
                Ok(DbHashScheme::PostgresScramSha256)
            } else if hash.len() == 35
                && hash.starts_with("md5")
                && hash[3..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                Ok(DbHashScheme::PostgresMd5)
            } else {
                Err("unsupported PostgreSQL password hash format".into())
            }
        }
    }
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
GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{db_user}'@'{host}';\n\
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
            format!(
                "DO $$ BEGIN\n\
IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{db_user}') THEN\n\
    CREATE ROLE \"{db_user}\" WITH LOGIN {pg_auth} CONNECTION LIMIT {conns};\n\
ELSE\n\
    ALTER ROLE \"{db_user}\" WITH LOGIN {pg_auth} CONNECTION LIMIT {conns};\n\
END IF;\n\
END $$;{timeout_sql}\n\
DO $$ BEGIN\n\
IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '{db_name}') THEN\n\
    CREATE DATABASE \"{db_name}\" OWNER \"{db_user}\";\n\
END IF;\n\
END $$;\n\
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
            "DROP DATABASE IF EXISTS \"{db_name}\";\n\
DROP ROLE IF EXISTS \"{db_user}\";\n"
        ),
    };
    Ok(sql)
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

/// Sums total database storage bytes belonging strictly to `<account>_*` schemas/databases.
pub fn sum_account_db_bytes(account: &str, sizes: &BTreeMap<String, u64>) -> u64 {
    let prefix = format!("{}_", account.to_ascii_lowercase().replace('-', "_"));
    sizes
        .iter()
        .filter(|(name, _)| name.starts_with(&prefix))
        .fold(0u64, |acc, (_, &sz)| acc.saturating_add(sz))
}

/// Renders SQL toggling read-only enforcement when an account exceeds its database storage cap
/// (reads and DELETEs remain permitted so applications load and data can be pruned cleanly).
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
    let sql = match (engine, read_only) {
        (DbEngine::MariaDb, true) => format!(
            "REVOKE INSERT, UPDATE, CREATE, ALTER, DROP ON `{db_name}`.* FROM '{db_user}'@'{host}';\n\
GRANT SELECT, DELETE ON `{db_name}`.* TO '{db_user}'@'{host}';\n\
FLUSH PRIVILEGES;\n"
        ),
        (DbEngine::MariaDb, false) => format!(
            "GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{db_user}'@'{host}';\n\
FLUSH PRIVILEGES;\n"
        ),
        (DbEngine::PostgreSql, true) => {
            format!("ALTER ROLE \"{db_user}\" SET default_transaction_read_only = on;\n")
        }
        (DbEngine::PostgreSql, false) => {
            format!("ALTER ROLE \"{db_user}\" RESET default_transaction_read_only;\n")
        }
    };
    Ok(sql)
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

/// Renders hardened, fast PostgreSQL 17 tuning snippet (`99-adios.conf`).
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

        let tsv = b"alice_app\t2097152\nalice_logs\t1048576\nbob_app\t9999999\n";
        let map = parse_db_sizes_tsv(tsv).unwrap();
        assert_eq!(sum_account_db_bytes("alice", &map), 3 * 1024 * 1024);

        let lock_maria = render_db_write_lock_sql(
            DbEngine::MariaDb,
            "alice",
            "alice_app",
            "alice_u",
            "localhost",
            true,
        )
        .unwrap();
        assert!(lock_maria.contains("REVOKE INSERT, UPDATE"));
        assert!(lock_maria.contains("GRANT SELECT, DELETE"));

        let lock_pg = render_db_write_lock_sql(
            DbEngine::PostgreSql,
            "alice",
            "alice_app",
            "alice_u",
            "127.0.0.1",
            true,
        )
        .unwrap();
        assert!(lock_pg.contains("default_transaction_read_only = on"));
    }
}
