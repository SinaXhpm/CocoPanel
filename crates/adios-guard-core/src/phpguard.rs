//! PHP runtime protection with Snuffleupagus: rule rendering and log parsing.
//!
//! Each account gets its own rules file, loaded by that account's PHP-FPM
//! master. The rules aim at what attackers do after finding a hole (shell
//! commands, `LD_PRELOAD` tricks, sendmail argument injection, including
//! uploaded images or logs as code) while leaving ordinary applications alone.
//!
//! Features that break typical shared-hosting sites are not used:
//! `readonly_exec` (every site file belongs to the PHP user), `unserialize_hmac`
//! (breaks stored serialized data such as WordPress options) and
//! `global_strict`.
//!
//! In detect-only mode every blocking rule carries `.simulation()`, so it logs
//! and lets the call through.

use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PhpGuardMode {
    Off,
    /// Log what would be blocked. Migrated accounts start here.
    #[default]
    DetectOnly,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PhpGuardProfile {
    /// Blocks dangerous arguments; ordinary uses of each function still work.
    #[default]
    Standard,
    /// Also blocks the shell functions outright and world-writable chmod.
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct PhpGuardPolicy {
    #[serde(default)]
    pub mode: PhpGuardMode,
    #[serde(default)]
    pub profile: PhpGuardProfile,
    /// Functions exempt from every managed rule (for an application that needs one).
    #[serde(default)]
    pub allow_functions: Vec<String>,
    /// Extra functions to block completely.
    #[serde(default)]
    pub deny_functions: Vec<String>,
}

const MAX_FUNCTIONS: usize = 64;

/// Shell metacharacters that turn a fixed command into an injected one.
const SHELL_META: &str = r#"[$|;&`\\n\\(\\)\\\\<>]"#;
/// Shell functions and the name of their command parameter in PHP 8.
const SHELL_FUNCS: [&str; 6] = [
    "system",
    "exec",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
];
/// Inclusion of non-code files and stream wrappers used in exploits.
const INCLUDE_RX: &str = r#"\\.(?:jpe?g|png|gif|ico|bmp|webp|svg|txt|log|tmp|bak|zip)$|^(?:php|data|phar|zip|expect|glob|ftp)://"#;
const INCLUDES: [&str; 4] = ["include", "include_once", "require", "require_once"];

fn valid_function(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && (name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0] == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl PhpGuardPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.allow_functions.len() > MAX_FUNCTIONS || self.deny_functions.len() > MAX_FUNCTIONS {
            return Err("too many functions in PHP protection policy".into());
        }
        for f in self.allow_functions.iter().chain(&self.deny_functions) {
            if !valid_function(f) {
                return Err(format!("invalid PHP function name: {f}").into());
            }
        }
        let allow: BTreeSet<&str> = self.allow_functions.iter().map(String::as_str).collect();
        if let Some(f) = self
            .deny_functions
            .iter()
            .find(|f| allow.contains(f.as_str()))
        {
            return Err(format!("function is both allowed and denied: {f}").into());
        }
        Ok(())
    }
}

/// Renders the account's Snuffleupagus rules. Returns `None` when protection is off.
pub fn render_rules(account: &str, policy: &PhpGuardPolicy) -> Result<Option<String>> {
    policy.validate()?;
    if policy.mode == PhpGuardMode::Off {
        return Ok(None);
    }
    if account.is_empty()
        || account.len() > 32
        || !account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("invalid account name".into());
    }
    let sim = if policy.mode == PhpGuardMode::DetectOnly {
        ".simulation()"
    } else {
        ""
    };
    let allowed = |f: &str| policy.allow_functions.iter().any(|a| a == f);
    let mode = match policy.mode {
        PhpGuardMode::DetectOnly => "detect-only",
        _ => "enforce",
    };
    let profile = match policy.profile {
        PhpGuardProfile::Standard => "standard",
        PhpGuardProfile::Strict => "strict",
    };

    let mut o = String::new();
    let _ = writeln!(
        o,
        "# Managed by AdiosPanel for account {account}: {profile} profile, {mode}.\n\
# Local changes are overwritten.\n\
sp.log_media(\"syslog\");\n\
sp.harden_random.enable();\n\
sp.xxe_protection.enable();\n\
sp.auto_cookie_secure.enable();\n"
    );

    o.push_str("# Shell command injection.\n");
    for f in SHELL_FUNCS {
        if allowed(f) {
            continue;
        }
        if policy.profile == PhpGuardProfile::Strict {
            let _ = writeln!(o, "sp.disable_function.function(\"{f}\").drop(){sim};");
        } else {
            let _ = writeln!(
                o,
                "sp.disable_function.function(\"{f}\").param(\"command\").value_r(\"{SHELL_META}\").drop(){sim};"
            );
        }
    }
    if !allowed("pcntl_exec") {
        let _ = writeln!(
            o,
            "sp.disable_function.function(\"pcntl_exec\").drop(){sim};"
        );
    }

    o.push_str("# Bypasses of disabled functions through the environment.\n");
    if !allowed("putenv") {
        let _ = writeln!(
            o,
            "sp.disable_function.function(\"putenv\").param(\"assignment\").value_r(\"^(?:LD_|GCONV_PATH|PHPRC|PATH=)\").drop(){sim};"
        );
    }

    o.push_str(
        "# Sendmail argument injection (-X writes files, -C and -O change configuration).\n",
    );
    for f in ["mail", "mb_send_mail"] {
        if !allowed(f) {
            let _ = writeln!(
                o,
                "sp.disable_function.function(\"{f}\").param(\"additional_params\").value_r(\"-[XCO]\").drop(){sim};"
            );
        }
    }

    o.push_str("# Including uploads, logs or stream wrappers as code.\n");
    for f in INCLUDES {
        let _ = writeln!(
            o,
            "sp.disable_function.function(\"{f}\").value_r(\"{INCLUDE_RX}\").drop(){sim};"
        );
    }

    o.push_str("# Shell functions called from eval().\n");
    let eval_list: Vec<&str> = SHELL_FUNCS
        .iter()
        .copied()
        .chain(["pcntl_exec", "assert"])
        .filter(|f| !allowed(f))
        .collect();
    if !eval_list.is_empty() {
        let _ = writeln!(
            o,
            "sp.eval_blacklist.list(\"{}\"){sim};",
            eval_list.join(",")
        );
    }

    if policy.profile == PhpGuardProfile::Strict {
        o.push_str("# World-writable permissions (0777 and 0666).\n");
        if !allowed("chmod") {
            for v in ["511", "438"] {
                let _ = writeln!(
                    o,
                    "sp.disable_function.function(\"chmod\").param(\"permissions\").value(\"{v}\").drop(){sim};"
                );
            }
        }
        if policy.mode == PhpGuardMode::Enforce {
            // The wrapper list has no simulation mode, so it is enforce-only.
            o.push_str("sp.wrappers_whitelist.list(\"file,php,glob,data,http,https,ftps,compress.zlib,zip\");\n");
        }
    }

    if !policy.deny_functions.is_empty() {
        o.push_str("# Blocked by the account policy.\n");
        let deny: BTreeSet<&str> = policy.deny_functions.iter().map(String::as_str).collect();
        for f in deny {
            let _ = writeln!(o, "sp.disable_function.function(\"{f}\").drop(){sim};");
        }
    }
    Ok(Some(o))
}

/// One Snuffleupagus log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PhpGuardEvent {
    pub client_ip: String,
    /// Snuffleupagus feature, e.g. `disabled_function`.
    pub feature: String,
    /// `drop`, `simulation` or `log`.
    pub action: String,
    /// Display-safe message, truncated.
    pub message: String,
    /// Script path and line, when the message names one.
    pub location: Option<String>,
}

fn safe(s: &str, n: usize) -> String {
    s.chars()
        .take(n)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Parses `[snuffleupagus][IP][feature][action] message`.
pub fn parse_log(msg: &str) -> Option<PhpGuardEvent> {
    let rest = msg.strip_prefix("[snuffleupagus][")?;
    let (ip, rest) = rest.split_once("][")?;
    let (feature, rest) = rest.split_once("][")?;
    let (action, message) = rest.split_once("] ")?;
    let field_ok = |s: &str, n: usize| {
        s.len() <= n
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    };
    if !field_ok(ip, 45) || !field_ok(feature, 64) || !field_ok(action, 16) {
        return None;
    }
    let location = message
        .rsplit_once(" in ")
        .map(|(_, loc)| loc.trim_end_matches('.'))
        .filter(|loc| loc.starts_with('/') && loc.contains(':'))
        .map(|loc| safe(loc, 256));
    Some(PhpGuardEvent {
        client_ip: ip.to_string(),
        feature: feature.to_string(),
        action: action.to_string(),
        message: safe(message, 300),
        location,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_detect_only_simulates_every_blocking_rule() {
        let r = render_rules("alice", &PhpGuardPolicy::default())
            .unwrap()
            .unwrap();
        assert!(r.contains("standard profile, detect-only"));
        assert!(r.contains(
            r#"sp.disable_function.function("system").param("command").value_r("[$|;&`\\n\\(\\)\\\\<>]").drop().simulation();"#
        ));
        assert!(r.contains(r#"sp.eval_blacklist.list("system,exec,shell_exec,passthru,popen,proc_open,pcntl_exec,assert").simulation();"#));
        for line in r.lines().filter(|l| l.contains(".drop()")) {
            assert!(line.ends_with(".drop().simulation();"), "{line}");
        }
        assert!(!r.contains("wrappers_whitelist"));
        assert!(!r.contains("readonly_exec") && !r.contains("unserialize_hmac"));
    }

    #[test]
    fn strict_enforce_blocks_outright_and_honours_allow_list() {
        let p = PhpGuardPolicy {
            mode: PhpGuardMode::Enforce,
            profile: PhpGuardProfile::Strict,
            allow_functions: vec!["exec".into()],
            deny_functions: vec!["phpinfo".into()],
        };
        let r = render_rules("bob_2", &p).unwrap().unwrap();
        assert!(r.contains("sp.disable_function.function(\"system\").drop();"));
        assert!(!r.contains("function(\"exec\")"));
        assert!(r.contains("sp.eval_blacklist.list(\"system,shell_exec,passthru,popen,proc_open,pcntl_exec,assert\");"));
        assert!(r.contains("value(\"511\").drop();"));
        assert!(r.contains("sp.wrappers_whitelist.list("));
        assert!(r.contains("sp.disable_function.function(\"phpinfo\").drop();"));
        assert!(!r.contains("simulation"));
    }

    #[test]
    fn off_and_invalid_input() {
        let off = PhpGuardPolicy {
            mode: PhpGuardMode::Off,
            ..Default::default()
        };
        assert!(render_rules("a", &off).unwrap().is_none());
        for bad in ["System", "a\");sp.x(\"", "", "1abc"] {
            let p = PhpGuardPolicy {
                deny_functions: vec![bad.into()],
                ..Default::default()
            };
            assert!(render_rules("a", &p).is_err(), "{bad}");
        }
        let both = PhpGuardPolicy {
            allow_functions: vec!["exec".into()],
            deny_functions: vec!["exec".into()],
            ..Default::default()
        };
        assert!(both.validate().is_err());
        assert!(render_rules("../x", &PhpGuardPolicy::default()).is_err());
    }

    #[test]
    fn parses_log_lines() {
        let e = parse_log("[snuffleupagus][203.0.113.5][disabled_function][drop] Aborted execution on call of the function 'system', because its argument 'command' content (id;ls) matched a rule in /home/alice/public_html/x.php:3").unwrap();
        assert_eq!(e.client_ip, "203.0.113.5");
        assert_eq!(e.feature, "disabled_function");
        assert_eq!(e.action, "drop");
        assert_eq!(
            e.location.as_deref(),
            Some("/home/alice/public_html/x.php:3")
        );
        let e = parse_log(
            "[snuffleupagus][::1][eval][simulation] A call to 'system' was tried in eval.",
        )
        .unwrap();
        assert_eq!(e.location, None);
        assert!(parse_log("[snuffleupagus][x y][a][b] m").is_none());
        assert!(parse_log("PHP Warning: something").is_none());
    }
}
