//! Zero-allocation parsers for authentication events.
//!
//! Each parser takes one log message and returns borrowed fields. Unknown
//! lines return `None`. Usernames are attacker-controlled: callers must hash
//! or escape them before display.

use crate::net::canonical_ip;
use crate::proxy::Via;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Longest username kept from a log line. Longer values are dropped.
pub const MAX_USER_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Service {
    Ssh,
    Ftp,
    Smtp,
    Imap,
    Pop3,
    /// Calendars and contacts (CalDAV, CardDAV), with the mailbox's password.
    Dav,
    Webmail,
    Panel,
    Wordpress,
    WordpressXmlrpc,
    Joomla,
    Drupal,
    Magento,
    Prestashop,
    Opencart,
}

/// Services that share one failure counter and one response ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    Ssh,
    Mail,
    Ftp,
    Webmail,
    Panel,
    CmsLogin,
    Xmlrpc,
}

impl Family {
    pub const ALL: [Family; 7] = [
        Family::Ssh,
        Family::Mail,
        Family::Ftp,
        Family::Webmail,
        Family::Panel,
        Family::CmsLogin,
        Family::Xmlrpc,
    ];

    /// Web families can be answered with a delay or a browser challenge.
    pub fn is_web(self) -> bool {
        matches!(self, Family::CmsLogin | Family::Xmlrpc)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Family::Ssh => "ssh",
            Family::Mail => "mail",
            Family::Ftp => "ftp",
            Family::Webmail => "webmail",
            Family::Panel => "panel",
            Family::CmsLogin => "cms-login",
            Family::Xmlrpc => "xmlrpc",
        }
    }
}

impl Service {
    pub fn family(self) -> Family {
        match self {
            Service::Ssh => Family::Ssh,
            Service::Ftp => Family::Ftp,
            Service::Smtp | Service::Imap | Service::Pop3 | Service::Dav => Family::Mail,
            Service::Webmail => Family::Webmail,
            Service::Panel => Family::Panel,
            Service::WordpressXmlrpc => Family::Xmlrpc,
            Service::Wordpress
            | Service::Joomla
            | Service::Drupal
            | Service::Magento
            | Service::Prestashop
            | Service::Opencart => Family::CmsLogin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// The server rejected the credentials.
    Failure,
    /// A login request whose result the log cannot show. Counted like a
    /// failure, against a higher threshold.
    Attempt,
    Success,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthEvent<'a> {
    pub service: Service,
    pub outcome: Outcome,
    pub ip: IpAddr,
    /// Login name, when the log shows one.
    pub user: Option<&'a str>,
    /// Website host for web logins.
    pub host: Option<&'a str>,
    /// Whose address `ip` is. Parsers say `Direct`; `Shared::on_web` finds out.
    pub via: Via,
    /// The request's `CF-Connecting-IP`, for web logins.
    pub forwarded: Option<&'a str>,
    /// Number of attempts the line represents (Dovecot reports several).
    pub weight: u32,
}

impl<'a> AuthEvent<'a> {
    fn new(service: Service, outcome: Outcome, ip: IpAddr) -> Self {
        AuthEvent {
            service,
            outcome,
            ip: canonical_ip(ip),
            user: None,
            host: None,
            via: Via::Direct,
            forwarded: None,
            weight: 1,
        }
    }

    fn with_user(mut self, user: Option<&'a str>) -> Self {
        self.user = user.filter(|u| !u.is_empty() && u.len() <= MAX_USER_LEN);
        self
    }
}

/// Parses a journald/syslog message using its `SYSLOG_IDENTIFIER`.
pub fn parse_syslog<'a>(ident: &str, msg: &'a str) -> Option<AuthEvent<'a>> {
    match ident {
        "sshd" | "sshd-session" => parse_sshd(msg),
        "dovecot" => parse_dovecot(msg),
        "radicale" => parse_radicale(msg),
        "pure-ftpd" => parse_pure_ftpd(msg),
        "roundcube" => parse_roundcube(msg),
        "coco-panel" => parse_panel(msg),
        _ if ident.starts_with("postfix/") && ident.ends_with("smtpd") => parse_postfix(msg),
        _ => None,
    }
}

/// Reads an IP address that starts at `s` and ends at a delimiter.
fn ip_at(s: &str) -> Option<IpAddr> {
    let end = s
        .find(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
        .unwrap_or(s.len());
    s[..end].parse().ok()
}

fn after<'a>(s: &'a str, pat: &str) -> Option<&'a str> {
    s.find(pat).map(|i| &s[i + pat.len()..])
}

/// OpenSSH (`sshd` and `sshd-session` on OpenSSH 9.8+).
pub fn parse_sshd(msg: &str) -> Option<AuthEvent<'_>> {
    if let Some(rest) = msg.strip_prefix("Failed ") {
        // "Failed password for [invalid user ]NAME from IP port N ssh2"
        let (method, rest) = rest.split_once(" for ")?;
        if method == "none" || method == "publickey" {
            return None;
        }
        if rest.starts_with("invalid user ") {
            // Already counted by the preceding "Invalid user" line.
            return None;
        }
        let (user, rest) = rest.rsplit_once(" from ")?;
        let ip = ip_at(rest)?;
        return Some(AuthEvent::new(Service::Ssh, Outcome::Failure, ip).with_user(Some(user)));
    }
    if let Some(rest) = msg.strip_prefix("Invalid user ") {
        // "Invalid user NAME from IP port N"; NAME may be empty or contain spaces.
        let (user, rest) = rest.rsplit_once(" from ")?;
        let ip = ip_at(rest)?;
        return Some(AuthEvent::new(Service::Ssh, Outcome::Failure, ip).with_user(Some(user)));
    }
    for prefix in [
        "Connection closed by authenticating user ",
        "Disconnected from authenticating user ",
    ] {
        if let Some(rest) = msg.strip_prefix(prefix) {
            // "... user NAME IP port N [preauth]"
            if !msg.ends_with("[preauth]") {
                return None;
            }
            let rest = rest.strip_suffix(" [preauth]")?;
            let (head, _port) = rest.rsplit_once(" port ")?;
            let (user, ip_s) = head.rsplit_once(' ')?;
            let ip: IpAddr = ip_s.parse().ok()?;
            return Some(AuthEvent::new(Service::Ssh, Outcome::Failure, ip).with_user(Some(user)));
        }
    }
    if let Some(rest) = msg.strip_prefix("error: maximum authentication attempts exceeded for ") {
        let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
        let (user, rest) = rest.rsplit_once(" from ")?;
        let ip = ip_at(rest)?;
        return Some(AuthEvent::new(Service::Ssh, Outcome::Failure, ip).with_user(Some(user)));
    }
    if let Some(rest) = msg.strip_prefix("Accepted ") {
        let (_method, rest) = rest.split_once(" for ")?;
        let (user, rest) = rest.rsplit_once(" from ")?;
        let ip = ip_at(rest)?;
        return Some(AuthEvent::new(Service::Ssh, Outcome::Success, ip).with_user(Some(user)));
    }
    None
}

/// Dovecot 2.3 and 2.4 login processes (`imap-login`, `pop3-login`, `submission-login`).
pub fn parse_dovecot(msg: &str) -> Option<AuthEvent<'_>> {
    let (proc_name, rest) = msg.split_once(": ")?;
    let service = match proc_name {
        "imap-login" | "managesieve-login" => Service::Imap,
        "pop3-login" => Service::Pop3,
        "submission-login" => Service::Smtp,
        _ => return None,
    };
    let rip = after(rest, "rip=")?;
    let ip = ip_at(rip)?;
    let user = after(rest, "user=<")
        .and_then(|u| u.split_once('>'))
        .map(|(u, _)| u);

    if rest.starts_with("Login: ") || rest.starts_with("Logged in: ") {
        return Some(AuthEvent::new(service, Outcome::Success, ip).with_user(user));
    }
    let detail = after(rest, "(auth failed, ")?;
    // "(auth failed, 3 attempts in 15 secs)"
    let attempts = detail
        .split_once(' ')
        .and_then(|(n, _)| n.parse::<u32>().ok())
        .unwrap_or(1)
        .clamp(1, 100);
    let mut ev = AuthEvent::new(service, Outcome::Failure, ip).with_user(user);
    ev.weight = attempts;
    Some(ev)
}

/// Radicale (calendars and contacts), which checks a mailbox's password by
/// logging in to Dovecot's IMAP on loopback. Only failures carry an address:
/// `Failed login attempt from 127.0.0.1 (forwarded for '203.0.113.5'): 'user' (imap)`.
/// A successful login is logged without one, so the DAV port cannot grant the
/// larger allowance a success gives; the same client's IMAP success does.
pub fn parse_radicale(msg: &str) -> Option<AuthEvent<'_>> {
    let rest = msg.strip_prefix("Failed login attempt from ")?;
    let (from, login) = rest.split_once(": ")?;
    let conn = ip_at(from)?;
    // Radicale answers on loopback only, behind the management web server,
    // which overwrites whatever address the client claimed. So the forwarded
    // address is trusted exactly when the request really came over loopback.
    let ip = if conn.is_loopback() {
        let fwd = after(from, "(forwarded for ")?;
        ip_at(fwd.trim_start_matches(['\'', '"']))?
    } else {
        conn
    };
    // Nothing is counted against the server itself: a loopback attempt either
    // comes from a local program or from a proxy that reported no client.
    if ip.is_loopback() {
        return None;
    }
    Some(AuthEvent::new(Service::Dav, Outcome::Failure, ip).with_user(Some(radicale_login(login))))
}

/// Takes the login out of the `repr()` Python printed for it, without the
/// `(imap)` note that names how it was checked. The login is the attacker's
/// own text, so nothing but the quotes is assumed.
fn radicale_login(s: &str) -> &str {
    let quote = match s.chars().next() {
        Some(q @ ('\'' | '"')) => q,
        _ => return s,
    };
    let body = &s[1..];
    match body.rfind(quote) {
        Some(end) => &body[..end],
        None => body,
    }
}

/// Postfix smtpd SASL failures and successes.
pub fn parse_postfix(msg: &str) -> Option<AuthEvent<'_>> {
    if let Some(rest) = msg.strip_prefix("warning: ") {
        // "warning: host[IP]: SASL LOGIN authentication failed: ...[, sasl_username=NAME]"
        let (client, tail) = rest.split_once("]: SASL ")?;
        if !tail.contains(" authentication failed") {
            return None;
        }
        let (_, ip_s) = client.rsplit_once('[')?;
        let ip: IpAddr = ip_s.parse().ok()?;
        let user = after(tail, "sasl_username=").map(|u| u.split(',').next().unwrap_or(u));
        return Some(AuthEvent::new(Service::Smtp, Outcome::Failure, ip).with_user(user));
    }
    // "QUEUEID: client=host[IP], sasl_method=PLAIN, sasl_username=NAME"
    let client = after(msg, "client=")?;
    let user = after(client, "sasl_username=")?;
    let (_, ip_part) = client.split_once('[')?;
    let ip = ip_at(ip_part)?;
    let user = user.split(',').next().unwrap_or(user);
    Some(AuthEvent::new(Service::Smtp, Outcome::Success, ip).with_user(Some(user)))
}

/// Pure-FTPd: `(?@IP) [WARNING] Authentication failed for user [NAME]`.
pub fn parse_pure_ftpd(msg: &str) -> Option<AuthEvent<'_>> {
    let rest = msg.strip_prefix('(')?;
    let (who, rest) = rest.split_once(") ")?;
    let (_, ip_s) = who.rsplit_once('@')?;
    let ip: IpAddr = ip_s.parse().ok()?;
    if let Some(r) = rest.strip_prefix("[WARNING] Authentication failed for user [") {
        let user = r.strip_suffix(']');
        return Some(AuthEvent::new(Service::Ftp, Outcome::Failure, ip).with_user(user));
    }
    if let Some(r) = rest.strip_prefix("[INFO] ") {
        let user = r.strip_suffix(" is now logged in")?;
        return Some(AuthEvent::new(Service::Ftp, Outcome::Success, ip).with_user(Some(user)));
    }
    None
}

/// Roundcube with `log_logins = true` and `log_driver = 'syslog'`.
pub fn parse_roundcube(msg: &str) -> Option<AuthEvent<'_>> {
    let (outcome, rest) = match (
        after(msg, "Failed login for "),
        after(msg, "Successful login for "),
    ) {
        (Some(r), _) => (Outcome::Failure, r),
        (None, Some(r)) => (Outcome::Success, r),
        (None, None) => return None,
    };
    let (user, rest) = rest.split_once(" from ")?;
    // A successful login line includes " (ID: n)" after the user.
    let user = user.split(" (ID: ").next().unwrap_or(user);
    let ip = ip_at(rest)?;
    Some(AuthEvent::new(Service::Webmail, outcome, ip).with_user(Some(user)))
}

/// CocoPanel login results: `auth-failure ip=IP user=NAME` or `auth-success ...`.
pub fn parse_panel(msg: &str) -> Option<AuthEvent<'_>> {
    let (outcome, rest) = match (
        msg.strip_prefix("auth-failure "),
        msg.strip_prefix("auth-success "),
    ) {
        (Some(r), _) => (Outcome::Failure, r),
        (None, Some(r)) => (Outcome::Success, r),
        (None, None) => return None,
    };
    // The panel writes `ip=` first and reduces the user name to a safe
    // character set; only the first `ip=` and `user=` fields are trusted.
    let rest = rest.strip_prefix("ip=")?;
    let (ip_s, rest) = rest.split_once(' ')?;
    let ip: IpAddr = ip_s.parse().ok()?;
    let user = rest.strip_prefix("user=")?;
    if user.contains(' ') {
        return None;
    }
    Some(AuthEvent::new(Service::Panel, outcome, ip).with_user(Some(user)))
}

/// nginx `http` block directives that send every POST to the guard as one
/// syslog datagram. Fields are tab-separated; nginx escapes control
/// characters inside values, so a tab always separates fields:
/// `$remote_addr $host $request_method $uri $args $status $coco_forwarded`,
/// the last being Cloudflare's `CF-Connecting-IP`, or `-` when it does not
/// look like an address.
pub fn render_nginx_log_snippet(weblog_socket: &str) -> crate::Result<String> {
    let ok = weblog_socket.starts_with('/')
        && weblog_socket.len() <= 108
        && weblog_socket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if !ok {
        return Err("invalid web log socket path".into());
    }
    Ok(format!(
        "# Managed by CocoPanel.\n\
map $http_cf_connecting_ip $coco_forwarded {{ \"~^[0-9A-Fa-f:.]{{2,45}}$\" $http_cf_connecting_ip; default \"-\"; }}\n\
log_format coco_guard escape=default '$remote_addr\t$host\t$request_method\t$uri\t$args\t$status\t$coco_forwarded';\n\
map $request_method $coco_guard_log {{ POST 1; default 0; }}\n\
access_log syslog:server=unix:{weblog_socket},tag={NGINX_LOG_TAG},nohostname coco_guard if=$coco_guard_log;\n"
    ))
}

/// Syslog tag of the front nginx login log.
pub const NGINX_LOG_TAG: &str = "coco_guard";

/// Extracts the message from an nginx syslog datagram
/// (`<PRI>Mmm dd hh:mm:ss coco_guard: MESSAGE`).
pub fn strip_nginx_syslog(datagram: &str) -> Option<&str> {
    let rest = datagram.strip_prefix('<')?;
    let (_, rest) = rest.split_once('>')?;
    let (_, msg) = rest.split_once(" coco_guard: ")?;
    Some(msg.trim_end_matches(['\n', '\0']))
}

/// The part of a path that names the PHP script the account's web server
/// runs: `/wp-login.php/x` runs `/wp-login.php`.
fn script(uri: &str) -> &str {
    match uri.find(".php/") {
        Some(i) => &uri[..i + 4],
        None => uri,
    }
}

/// Classifies a POST request from the front web server as a CMS login. The
/// URLs that name a login by themselves are [`crate::gate::LOGIN_LOCATION`]'s.
/// What a request says only in its body is not in the log.
pub fn parse_web_login(line: &str) -> Option<AuthEvent<'_>> {
    let mut f = line.splitn(7, '\t');
    let ip: IpAddr = f.next()?.parse().ok()?;
    let host = f.next()?;
    let method = f.next()?;
    let uri = f.next()?;
    let args = f.next()?;
    let status: u16 = f.next()?.trim_end().parse().ok()?;
    // Not in the lines of an nginx that still has the older format.
    let forwarded = f.next().map(str::trim_end).filter(|v| *v != "-");
    if method != "POST" || host.is_empty() || host.len() > 253 {
        return None;
    }
    let args = if args == "-" { "" } else { args };
    let redirect = matches!(status, 301 | 302 | 303 | 307);
    // Login forms re-render with 200 on failure and redirect on success.
    let form_outcome = if status == 200 {
        Outcome::Failure
    } else if redirect {
        Outcome::Success
    } else {
        Outcome::Attempt
    };

    let php = script(uri);
    let (service, outcome) = if php.ends_with("/wp-login.php") {
        // WordPress takes an action it does not know for a login, and one in
        // the body before the one in the address. So nothing after `action=`
        // makes a request harmless, but its answer no longer tells a good
        // password from a bad one (a lost password also redirects).
        let named = arg_value(args, "action").is_some_and(|a| a != "login");
        let outcome = if named {
            Outcome::Attempt
        } else {
            form_outcome
        };
        (Service::Wordpress, outcome)
    } else if php.ends_with("/xmlrpc.php") {
        (Service::WordpressXmlrpc, Outcome::Attempt)
    } else if (php.ends_with("/administrator/index.php") || uri.ends_with("/administrator/"))
        && arg_value(args, "option").is_none_or(|o| o == "com_login")
    {
        // Joomla's other admin forms name their component (option=...).
        (Service::Joomla, Outcome::Attempt)
    } else if arg_value(args, "task") == Some("user.login") {
        (Service::Joomla, Outcome::Attempt)
    } else if uri.trim_end_matches('/').ends_with("/user/login") {
        (Service::Drupal, form_outcome)
    } else if uri.contains("/customer/account/loginPost") || uri.contains("/admin/index/index") {
        (Service::Magento, Outcome::Attempt)
    } else if matches!(
        arg_value(args, "controller"),
        Some("AdminLogin") | Some("authentication")
    ) {
        (Service::Prestashop, Outcome::Attempt)
    } else {
        match arg_value(args, "route")? {
            "common/login" | "account/login" => (Service::Opencart, form_outcome),
            "common/login.login" | "account/login.login" => (Service::Opencart, Outcome::Attempt),
            _ => return None,
        }
    };
    let mut ev = AuthEvent::new(service, outcome, ip);
    ev.host = Some(host);
    ev.forwarded = forwarded;
    Some(ev)
}

/// Returns the raw value of `key` in a query string.
fn arg_value<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn sshd_lines() {
        let e = parse_syslog(
            "sshd-session",
            "Failed password for root from 203.0.113.5 port 52814 ssh2",
        )
        .unwrap();
        assert_eq!(
            (e.service, e.outcome, e.ip, e.user),
            (
                Service::Ssh,
                Outcome::Failure,
                ip("203.0.113.5"),
                Some("root")
            )
        );
        let e = parse_sshd("Invalid user ad min from 2001:db8::7 port 4022").unwrap();
        assert_eq!((e.ip, e.user), (ip("2001:db8::7"), Some("ad min")));
        assert!(
            parse_sshd("Failed password for invalid user admin from 203.0.113.5 port 1 ssh2")
                .is_none()
        );
        assert!(parse_sshd(
            "Failed publickey for root from 203.0.113.5 port 1 ssh2: ED25519 SHA256:x"
        )
        .is_none());
        let e = parse_sshd(
            "Connection closed by authenticating user git 198.51.100.9 port 22 [preauth]",
        )
        .unwrap();
        assert_eq!((e.user, e.ip), (Some("git"), ip("198.51.100.9")));
        assert!(
            parse_sshd("Connection closed by authenticating user git 198.51.100.9 port 22")
                .is_none()
        );
        let e = parse_sshd("error: maximum authentication attempts exceeded for invalid user x from 198.51.100.9 port 2 ssh2 [preauth]").unwrap();
        assert_eq!(e.user, Some("x"));
        let e = parse_sshd(
            "Accepted publickey for deploy from 192.0.2.4 port 5 ssh2: ED25519 SHA256:abc",
        )
        .unwrap();
        assert_eq!((e.outcome, e.user), (Outcome::Success, Some("deploy")));
        assert!(parse_sshd("Received disconnect from 192.0.2.4 port 5:11: bye").is_none());
    }

    #[test]
    fn dovecot_lines() {
        let e = parse_syslog(
            "dovecot",
            "imap-login: Login aborted: Logged out (auth failed, 3 attempts in 15 secs) (auth_failed): user=<info@example.com>, method=PLAIN, rip=203.0.113.5, lip=192.0.2.10, TLS, session=<x>",
        )
        .unwrap();
        assert_eq!(
            (e.service, e.weight, e.user),
            (Service::Imap, 3, Some("info@example.com"))
        );
        let e = parse_dovecot("pop3-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a>, method=PLAIN, rip=2001:db8::2, lip=::1").unwrap();
        assert_eq!((e.service, e.ip), (Service::Pop3, ip("2001:db8::2")));
        let e = parse_dovecot("imap-login: Logged in: user=<a@b.c>, method=PLAIN, rip=192.0.2.1, lip=192.0.2.2, mpid=1, TLS").unwrap();
        assert_eq!(e.outcome, Outcome::Success);
        assert!(parse_dovecot(
            "imap-login: Disconnected (no auth attempts in 0 secs): user=<>, rip=192.0.2.1"
        )
        .is_none());
        assert!(parse_dovecot("auth: passwd-file(a,192.0.2.1): unknown user").is_none());
    }

    #[test]
    fn radicale_lines() {
        let e = parse_syslog(
            "radicale",
            "Failed login attempt from 127.0.0.1 (forwarded for '203.0.113.5'): 'info@example.com' (imap)",
        )
        .unwrap();
        assert_eq!(
            (e.service, e.outcome, e.ip, e.user),
            (
                Service::Dav,
                Outcome::Failure,
                ip("203.0.113.5"),
                Some("info@example.com")
            )
        );
        assert_eq!(e.service.family(), Family::Mail);
        // An IPv6 client, and a login name with a colon and quotes in it.
        let e = parse_radicale(
            "Failed login attempt from 127.0.0.1 (forwarded for '2001:db8::7, 10.0.0.1'): \"a: 'b'\" (imap)",
        )
        .unwrap();
        assert_eq!((e.ip, e.user), (ip("2001:db8::7"), Some("a: 'b'")));
        // Older versions log no note after the login.
        let e =
            parse_radicale("Failed login attempt from 127.0.0.1 (forwarded for '192.0.2.8'): 'x'")
                .unwrap();
        assert_eq!((e.ip, e.user), (ip("192.0.2.8"), Some("x")));
        // Nothing is counted against the server itself.
        assert!(parse_radicale("Failed login attempt from 127.0.0.1: 'x' (imap)").is_none());
        assert!(parse_radicale(
            "Failed login attempt from 127.0.0.1 (forwarded for '127.0.0.1'): 'x' (imap)"
        )
        .is_none());
        // A request that did not come over loopback cannot name another address.
        let e = parse_radicale(
            "Failed login attempt from 198.51.100.4 (forwarded for '192.0.2.9'): 'x' (imap)",
        )
        .unwrap();
        assert_eq!(e.ip, ip("198.51.100.4"));
        // Successes carry no address, and other lines are not logins.
        assert!(parse_radicale("Successful login: 'info@example.com' (imap)").is_none());
        assert!(parse_radicale("1 potential security problem found").is_none());
        assert!(parse_syslog("radicale", "Failed login attempt from unknown: 'x'").is_none());
    }

    #[test]
    fn postfix_ftp_roundcube_panel() {
        let e = parse_syslog("postfix/submission/smtpd", "warning: unknown[203.0.113.8]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=sales@example.com").unwrap();
        assert_eq!(
            (e.service, e.ip, e.user),
            (Service::Smtp, ip("203.0.113.8"), Some("sales@example.com"))
        );
        let e = parse_postfix("warning: unknown[2001:db8::5]: SASL PLAIN authentication failed: authentication failure").unwrap();
        assert_eq!((e.ip, e.user), (ip("2001:db8::5"), None));
        let e = parse_postfix(
            "4Xyz: client=mail.example[192.0.2.9], sasl_method=PLAIN, sasl_username=a@example.com",
        )
        .unwrap();
        assert_eq!(
            (e.outcome, e.user),
            (Outcome::Success, Some("a@example.com"))
        );
        assert!(
            parse_postfix("warning: hostname x does not resolve to address 192.0.2.1").is_none()
        );

        let e = parse_pure_ftpd("(?@203.0.113.5) [WARNING] Authentication failed for user [admin]")
            .unwrap();
        assert_eq!((e.service, e.user), (Service::Ftp, Some("admin")));
        let e = parse_pure_ftpd("(bob@2001:db8::9) [INFO] bob is now logged in").unwrap();
        assert_eq!((e.outcome, e.ip), (Outcome::Success, ip("2001:db8::9")));

        let e = parse_roundcube(
            "<abc> Failed login for x@example.com from 198.51.100.3 in session abc (error: 0)",
        )
        .unwrap();
        assert_eq!(
            (e.service, e.user),
            (Service::Webmail, Some("x@example.com"))
        );
        let e = parse_roundcube(
            "<abc> Successful login for x@example.com (ID: 4) from 198.51.100.3 in session abc",
        )
        .unwrap();
        assert_eq!(
            (e.outcome, e.user),
            (Outcome::Success, Some("x@example.com"))
        );

        let e = parse_panel("auth-failure ip=192.0.2.7 user=reseller1").unwrap();
        assert_eq!((e.service, e.user), (Service::Panel, Some("reseller1")));
        assert!(parse_panel("auth-failure user=x").is_none());
        // A user name cannot carry a second address.
        assert!(parse_panel("auth-failure ip=192.0.2.7 user=x ip=203.0.113.9").is_none());
        assert!(parse_panel("auth-failure user=x ip=203.0.113.9").is_none());
    }

    #[test]
    fn oversized_user_is_dropped() {
        let long = "a".repeat(MAX_USER_LEN + 1);
        let line = format!("Invalid user {long} from 192.0.2.1 port 1");
        assert_eq!(parse_sshd(&line).unwrap().user, None);
    }

    #[test]
    fn nginx_snippet_and_syslog_framing() {
        let n = render_nginx_log_snippet("/run/coco-guard/weblog.sock").unwrap();
        assert!(n.contains(
            "'$remote_addr\t$host\t$request_method\t$uri\t$args\t$status\t$coco_forwarded'"
        ));
        // The installer copies this file.
        let shipped = include_str!("../../../deploy/nginx/coco-guard.conf").replace('\r', "");
        assert_eq!(n, shipped);
        assert!(
            n.contains("syslog:server=unix:/run/coco-guard/weblog.sock,tag=coco_guard,nohostname")
        );
        assert!(render_nginx_log_snippet("/run/x;y").is_err());
        let d =
            "<190>Dec 14 10:00:01 coco_guard: 203.0.113.5\texample.com\tPOST\t/wp-login.php\t\t200";
        let msg = strip_nginx_syslog(d).unwrap();
        assert_eq!(parse_web_login(msg).unwrap().service, Service::Wordpress);
        assert!(strip_nginx_syslog("no header").is_none());
    }

    #[test]
    fn web_logins() {
        let e = parse_web_login("203.0.113.5\texample.com\tPOST\t/wp-login.php\t-\t200").unwrap();
        assert_eq!(
            (e.service, e.outcome, e.host),
            (Service::Wordpress, Outcome::Failure, Some("example.com"))
        );
        let e =
            parse_web_login("203.0.113.5\texample.com\tPOST\t/blog/wp-login.php\t\t302").unwrap();
        assert_eq!(e.outcome, Outcome::Success);
        // An action in the address proves nothing: WordPress takes one it
        // does not know, or one the body overrules, for a login.
        for action in ["zzz", "lostpassword"] {
            for status in [200, 302] {
                let line = format!(
                    "203.0.113.5\texample.com\tPOST\t/wp-login.php\taction={action}\t{status}"
                );
                let e = parse_web_login(&line).unwrap();
                assert_eq!(
                    (e.service, e.outcome),
                    (Service::Wordpress, Outcome::Attempt)
                );
            }
        }
        // The account's web server runs the script whatever follows its name.
        for (uri, service) in [
            ("/wp-login.php/x", Service::Wordpress),
            ("/blog/wp-login.php/", Service::Wordpress),
            ("/xmlrpc.php/a/b.php/c", Service::WordpressXmlrpc),
            ("/administrator/index.php/x", Service::Joomla),
            ("/administrator/", Service::Joomla),
            ("/user/login/", Service::Drupal),
            ("/index.php/user/login", Service::Drupal),
        ] {
            let line = format!("203.0.113.5\texample.com\tPOST\t{uri}\t\t200");
            assert_eq!(parse_web_login(&line).unwrap().service, service, "{uri}");
        }
        assert!(parse_web_login("1.2.3.4\th\tPOST\t/index.php/wp-login.phpx\t\t200").is_none());
        let e = parse_web_login("203.0.113.5\texample.com\tPOST\t/xmlrpc.php\t\t200").unwrap();
        assert_eq!(
            (e.service, e.outcome),
            (Service::WordpressXmlrpc, Outcome::Attempt)
        );
        assert_eq!(
            parse_web_login("1.2.3.4\th\tPOST\t/administrator/index.php\t\t303")
                .unwrap()
                .service,
            Service::Joomla
        );
        assert!(parse_web_login(
            "1.2.3.4\th\tPOST\t/administrator/index.php\toption=com_content\t303"
        )
        .is_none());
        for args in ["x=1", "option=com_login"] {
            let line = format!("1.2.3.4\th\tPOST\t/administrator/index.php\t{args}\t303");
            assert_eq!(parse_web_login(&line).unwrap().service, Service::Joomla);
        }
        assert_eq!(
            parse_web_login("1.2.3.4\th\tPOST\t/user/login\t\t200")
                .unwrap()
                .service,
            Service::Drupal
        );
        assert_eq!(
            parse_web_login("1.2.3.4\th\tPOST\t/customer/account/loginPost/\t\t302")
                .unwrap()
                .service,
            Service::Magento
        );
        assert_eq!(
            parse_web_login(
                "1.2.3.4\th\tPOST\t/admin1x/index.php\tcontroller=AdminLogin&token=t\t200"
            )
            .unwrap()
            .service,
            Service::Prestashop
        );
        let e =
            parse_web_login("1.2.3.4\th\tPOST\t/admin/index.php\troute=common/login\t200").unwrap();
        assert_eq!(
            (e.service, e.outcome),
            (Service::Opencart, Outcome::Failure)
        );
        let line = "172.68.1.2\th\tPOST\t/wp-login.php\t\t200\t203.0.113.5";
        let e = parse_web_login(line).unwrap();
        assert_eq!((e.ip, e.forwarded), (ip("172.68.1.2"), Some("203.0.113.5")));
        let e = parse_web_login("1.2.3.4\th\tPOST\t/wp-login.php\t\t200\t-").unwrap();
        assert_eq!((e.outcome, e.forwarded), (Outcome::Failure, None));
        assert!(parse_web_login("1.2.3.4\th\tGET\t/wp-login.php\t\t200").is_none());
        assert!(parse_web_login("1.2.3.4\th\tPOST\t/contact\t\t200").is_none());
        assert!(parse_web_login("garbage").is_none());
    }
}
