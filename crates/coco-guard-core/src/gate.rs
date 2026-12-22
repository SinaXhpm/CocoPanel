//! Browser challenge for web logins, and for every request to a site in
//! under-attack mode.
//!
//! The front nginx asks the guard daemon about each login request through
//! `auth_request`. When the engine wants a challenge, the visitor gets a small
//! page that waits a few seconds in JavaScript, then posts a one-time token
//! back. A valid token earns a pass cookie bound to the visitor's address
//! (IPv6 /64) and the site. A site in under-attack mode asks about every
//! request, and only visitors with a pass get through.
//!
//! Tokens and passes are random values kept in memory. Nothing is signed, so
//! no cryptography is involved; a token is valid only if the daemon issued it.
//! Both tables are bounded and expire oldest-first.

use crate::engine::{Engine, WebVerdict};
use crate::net::{canonical_ip, IpKey};
use crate::proxy::{Client, Via};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;

pub const PASS_COOKIE: &str = "coco_pass";
pub const TOKEN_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLimits {
    /// Seconds the page must wait before a token is accepted.
    pub min_wait_secs: u64,
    pub token_ttl_secs: u64,
    pub pass_ttl_secs: u64,
    pub max_tokens: usize,
    pub max_passes: usize,
}

impl Default for GateLimits {
    fn default() -> Self {
        GateLimits {
            min_wait_secs: 3,
            token_ttl_secs: 120,
            pass_ttl_secs: 3600,
            max_tokens: 100_000,
            max_passes: 200_000,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    key: IpKey,
    host: u64,
    /// Issue time for tokens, expiry for passes.
    at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    Unknown,
    TooEarly,
    Expired,
    WrongClient,
}

pub struct Gate {
    limits: GateLimits,
    hasher: RandomState,
    tokens: HashMap<[u8; TOKEN_BYTES], Entry>,
    token_order: VecDeque<([u8; TOKEN_BYTES], u64)>,
    passes: HashMap<[u8; TOKEN_BYTES], Entry>,
    pass_order: VecDeque<([u8; TOKEN_BYTES], u64)>,
}

pub fn to_hex(b: &[u8; TOKEN_BYTES]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(TOKEN_BYTES * 2);
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 15) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Option<[u8; TOKEN_BYTES]> {
    let s = s.as_bytes();
    if s.len() != TOKEN_BYTES * 2 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; TOKEN_BYTES];
    for (i, o) in out.iter_mut().enumerate() {
        *o = nib(s[2 * i])? << 4 | nib(s[2 * i + 1])?;
    }
    Some(out)
}

/// Finds a cookie value in a `Cookie` header.
pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

impl Gate {
    pub fn new(limits: GateLimits) -> Self {
        Gate {
            limits,
            hasher: RandomState::new(),
            tokens: HashMap::new(),
            token_order: VecDeque::new(),
            passes: HashMap::new(),
            pass_order: VecDeque::new(),
        }
    }

    pub fn limits(&self) -> GateLimits {
        self.limits
    }

    fn host_hash(&self, host: &str) -> u64 {
        self.hasher
            .hash_one(host.trim_end_matches('.').to_ascii_lowercase())
    }

    /// Stores a fresh token (random bytes from the caller) for the challenge page.
    pub fn issue(&mut self, ip: IpAddr, host: &str, now: u64, random: [u8; TOKEN_BYTES]) -> String {
        self.sweep(now);
        while self.tokens.len() >= self.limits.max_tokens {
            match self.token_order.pop_front() {
                Some((t, _)) => {
                    self.tokens.remove(&t);
                }
                None => break,
            }
        }
        let e = Entry {
            key: IpKey::of(canonical_ip(ip)),
            host: self.host_hash(host),
            at: now,
        };
        self.tokens.insert(random, e);
        self.token_order.push_back((random, now));
        to_hex(&random)
    }

    /// Redeems a token for a pass. Tokens are single-use, even when the attempt fails.
    pub fn verify(
        &mut self,
        token_hex: &str,
        ip: IpAddr,
        host: &str,
        now: u64,
        random: [u8; TOKEN_BYTES],
    ) -> Result<String, VerifyError> {
        let token = from_hex(token_hex).ok_or(VerifyError::Unknown)?;
        let e = self.tokens.remove(&token).ok_or(VerifyError::Unknown)?;
        if e.key != IpKey::of(canonical_ip(ip)) || e.host != self.host_hash(host) {
            return Err(VerifyError::WrongClient);
        }
        if now < e.at + self.limits.min_wait_secs {
            return Err(VerifyError::TooEarly);
        }
        if now > e.at + self.limits.token_ttl_secs {
            return Err(VerifyError::Expired);
        }
        while self.passes.len() >= self.limits.max_passes {
            match self.pass_order.pop_front() {
                Some((p, _)) => {
                    self.passes.remove(&p);
                }
                None => break,
            }
        }
        let until = now + self.limits.pass_ttl_secs;
        self.passes.insert(
            random,
            Entry {
                key: e.key,
                host: e.host,
                at: until,
            },
        );
        self.pass_order.push_back((random, until));
        Ok(to_hex(&random))
    }

    /// True when the `Cookie` header carries a live pass for this client and site.
    pub fn has_pass(&self, cookie_header: &str, ip: IpAddr, host: &str, now: u64) -> bool {
        let Some(v) = cookie_value(cookie_header, PASS_COOKIE) else {
            return false;
        };
        let Some(p) = from_hex(v) else {
            return false;
        };
        self.passes.get(&p).is_some_and(|e| {
            e.at > now && e.key == IpKey::of(canonical_ip(ip)) && e.host == self.host_hash(host)
        })
    }

    /// Ends every pass held by a source, on one site or on all (used when
    /// it is banned).
    pub fn revoke(&mut self, key: IpKey, site: Option<&str>) {
        let host = site.map(|s| self.host_hash(s));
        self.passes
            .retain(|_, e| e.key != key || host.is_some_and(|h| h != e.host));
    }

    pub fn sweep(&mut self, now: u64) {
        let ttl = self.limits.token_ttl_secs;
        while let Some(&(t, at)) = self.token_order.front() {
            if at + ttl >= now {
                break;
            }
            self.token_order.pop_front();
            if self.tokens.get(&t).is_some_and(|e| e.at == at) {
                self.tokens.remove(&t);
            }
        }
        while let Some(&(p, until)) = self.pass_order.front() {
            if until > now {
                break;
            }
            self.pass_order.pop_front();
            self.passes.remove(&p);
        }
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.tokens.len(), self.passes.len())
    }

    /// Decides one request. Bans and login delays come first. On a site in
    /// under-attack mode every other request needs a pass, except from
    /// loopback and the allow list; elsewhere only a login the engine wants
    /// challenged does.
    pub fn answer(&self, engine: &Engine, ask: &Ask<'_>, now: u64) -> Answer {
        let ip = ask.client.ip;
        let trusted = ask.client.via == Via::Direct && engine.trusted(ip);
        match engine.web_verdict(ask.client, ask.host, ask.login, now) {
            WebVerdict::Delay(secs) => Answer::Delay(secs),
            WebVerdict::Block => Answer::Block,
            WebVerdict::Allow if !ask.whole_site => Answer::Pass,
            _ if ask.whole_site && trusted => Answer::Pass,
            _ if self.has_pass(ask.cookie, ip, ask.host, now) => Answer::Pass,
            _ => Answer::Challenge,
        }
    }
}

/// One request nginx asks the gate about.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    pub client: Client,
    pub host: &'a str,
    /// A login URL.
    pub login: bool,
    /// The site is in under-attack mode.
    pub whole_site: bool,
    /// The request's `Cookie` header.
    pub cookie: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Pass,
    /// Show the challenge page.
    Challenge,
    /// Too many failed logins: wait this many seconds.
    Delay(u32),
    Block,
}

/// `Set-Cookie` value for a pass.
pub fn pass_cookie(pass_hex: &str, secure: bool, max_age: u64) -> String {
    format!(
        "{PASS_COOKIE}={pass_hex}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{}",
        if secure { "; Secure" } else { "" }
    )
}

/// The challenge page, for a login or (`whole_site`) any page of a site in
/// under-attack mode. The script is a separate file so sites with a strict
/// Content Security Policy (`script-src 'self'`) still work.
pub fn challenge_page(token_hex: &str, wait_secs: u64, whole_site: bool) -> String {
    debug_assert!(token_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    let why = if whole_site {
        "This site is protecting itself from an attack."
    } else {
        "This site is receiving many login attempts."
    };
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\"><title>One moment</title>\
<style>body{{font:16px/1.5 system-ui,sans-serif;color:#222;background:#f6f7f9;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}}main{{max-width:28rem;padding:2rem;background:#fff;border-radius:8px;box-shadow:0 1px 4px rgba(0,0,0,.08)}}</style>\
</head><body><main id=\"coco-challenge\" data-token=\"{token_hex}\" data-wait=\"{wait_secs}\">\
<h1>Checking your browser</h1>\
<p id=\"coco-msg\">{why} You will continue in a few seconds.</p>\
<noscript><p>Please turn on JavaScript to continue.</p></noscript>\
</main><script src=\"/__coco/challenge.js\"></script></body></html>\n"
    )
}

pub const CHALLENGE_JS: &str = "(function(){\
var m=document.getElementById('coco-challenge');if(!m)return;\
var t=m.getAttribute('data-token'),w=parseInt(m.getAttribute('data-wait'),10)||3;\
setTimeout(function(){var x=new XMLHttpRequest();x.open('POST','/__coco/verify',true);\
x.setRequestHeader('Content-Type','application/x-www-form-urlencoded');\
x.onload=function(){if(x.status===204){location.reload();}else{document.getElementById('coco-msg').textContent='The check did not pass. Reload the page to try again.';}};\
x.send('token='+encodeURIComponent(t));},w*1000+250);})();\n";

/// Login URLs routed through the gate: WordPress (`wp-login.php`, `xmlrpc.php`),
/// Joomla administrator and Drupal. Subdirectory installs match too, and so
/// does anything after a script's name: the account's web server runs
/// `/wp-login.php/x` as `wp-login.php`. `/administrator/` runs its
/// `index.php`. [`crate::logparse::parse_web_login`] counts the same URLs.
pub const LOGIN_LOCATION: &str = r"~ (?:^|/)(?:(?:wp-login|xmlrpc)\.php(?:/|$)|administrator/(?:index\.php(?:/|$)|$)|user/login/?$)";

/// A gate socket path nginx can take in `proxy_pass http://unix:...`.
pub fn check_socket(gate_socket: &str) -> crate::Result<()> {
    let ok = gate_socket.starts_with('/')
        && gate_socket.len() <= 108
        && gate_socket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if !ok {
        return Err("invalid gate socket path".into());
    }
    Ok(())
}

/// What every request to the gate carries. The visitor's own headers stay
/// behind (`proxy_pass_request_headers off`): the gate needs none but the
/// cookies, and a visitor who sent it more than it takes would get past the
/// check, which opens when the gate does not answer.
const COMMON: [&str; 5] = [
    "proxy_pass_request_headers off;",
    "proxy_set_header X-Coco-IP $remote_addr;",
    // Counts only from Cloudflare: see proxy.rs.
    "proxy_set_header X-Coco-Forwarded $http_cf_connecting_ip;",
    "proxy_set_header X-Coco-Host $host;",
    "proxy_set_header X-Coco-Proto $scheme;",
];

/// Server-block locations for the gate. `backend` is the `proxy_pass` block
/// that serves the site normally. nginx refuses a path after the socket in
/// named locations, so those change the address first (`rewrite ... break`).
pub fn render_nginx_locations(gate_socket: &str, backend: &str) -> crate::Result<String> {
    check_socket(gate_socket)?;
    let common = COMMON.join("\n        ");
    Ok(format!(
        "    location = /__coco/challenge.js {{\n\
        proxy_pass http://unix:{gate_socket}:/challenge.js;\n\
    }}\n\
    location = /__coco/verify {{\n\
        {common}\n\
        proxy_pass http://unix:{gate_socket}:/verify;\n\
    }}\n\
    location = /__coco_gate {{\n\
        internal;\n\
        proxy_pass_request_body off;\n\
        proxy_set_header Content-Length \"\";\n\
        proxy_set_header Cookie $http_cookie;\n\
        proxy_set_header X-Coco-Login 1;\n\
        {common}\n\
        proxy_pass http://unix:{gate_socket}:/check;\n\
    }}\n\
    location @coco_challenge {{\n\
        proxy_method GET;\n\
        proxy_pass_request_body off;\n\
        proxy_set_header Content-Length \"\";\n\
        {common}\n\
        rewrite ^ /challenge? break;\n\
        proxy_pass http://unix:{gate_socket};\n\
    }}\n\
    location @coco_denied {{\n\
        proxy_method GET;\n\
        proxy_pass_request_body off;\n\
        proxy_set_header Content-Length \"\";\n\
        proxy_set_header X-Coco-Verdict $coco_verdict;\n\
        proxy_set_header X-Coco-Retry $coco_retry;\n\
        {common}\n\
        rewrite ^ /denied? break;\n\
        proxy_pass http://unix:{gate_socket};\n\
    }}\n\
    location {LOGIN_LOCATION} {{\n\
        auth_request /__coco_gate;\n\
        auth_request_set $coco_verdict $upstream_http_x_coco_verdict;\n\
        auth_request_set $coco_retry $upstream_http_retry_after;\n\
        error_page 401 = @coco_challenge;\n\
        error_page 403 = @coco_denied;\n\
        # If the guard is unreachable, serve the login normally.\n\
        error_page 500 502 503 504 = @coco_open;\n\
{backend}    }}\n\
    location @coco_open {{\n\
{backend}    }}\n"
    ))
}

/// The gate's checks for a site in under-attack mode: ordinary requests and
/// logins.
pub const SITE_GATE: &str = "/__coco_site_gate";
pub const SITE_GATE_LOGIN: &str = "/__coco_site_gate_login";
/// Header the checks of a site in under-attack mode carry.
pub const SITE_HEADER: &str = "X-Coco-Site";
/// The challenge of a site in under-attack mode answers 503 with this
/// `Retry-After`, so crawlers and feed readers come back later instead of
/// taking the page for gone.
pub const SITE_RETRY_SECS: u32 = 300;
/// The most paths an owner may exempt from the check, per site.
pub const MAX_EXEMPT_PATHS: usize = 10;

/// What a site in under-attack mode answers while the guard is down: it
/// stays closed rather than letting the attack through.
const CLOSED_PAGE: &str = "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width, initial-scale=1\"><meta name=robots content=noindex><title>Temporarily unavailable</title></head><body><h1>Temporarily unavailable</h1><p>This site checks every visitor while it is under attack, and the check is not answering right now. Please try again in a minute.</p></body></html>";

/// A path an owner may exempt from the check, such as `/api` or
/// `/webhooks/stripe`: `/` and segments of letters, digits, `.`, `_`, `~`
/// and `-` (not `.` or `..`), at most 200 bytes. `/.well-known` is always
/// exempt and the gate's own `/__coco` paths never are, so neither may be
/// named, and a login URL keeps its brute-force check. Nothing in an
/// accepted path needs quoting in nginx.
pub fn valid_exempt_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('/') else {
        return false;
    };
    let lower = p.to_ascii_lowercase();
    let first = lower[1..].split('/').next().unwrap_or("");
    // As LOGIN_LOCATION has them, also with more path behind the script.
    let slashed = format!("{lower}/");
    let login = [
        "/wp-login.php/",
        "/xmlrpc.php/",
        "/administrator/index.php/",
    ]
    .iter()
    .any(|l| slashed.contains(l))
        || slashed.ends_with("/user/login/");
    p.len() <= 200
        && !rest.is_empty()
        && first != ".well-known"
        && !first.starts_with("__coco")
        && !login
        && rest.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}

/// The lines every location of a site in under-attack mode starts with:
/// the gate decides; its 403s (a challenge, a block) show its page; while
/// it is down the site is closed. 401 is left alone, so a password prompt
/// of a protected folder still reaches the browser.
pub fn site_check(login: bool) -> String {
    lines(&[
        format!(
            "auth_request {};",
            if login { SITE_GATE_LOGIN } else { SITE_GATE }
        ),
        "auth_request_set $coco_verdict $upstream_http_x_coco_verdict;".into(),
        "auth_request_set $coco_retry $upstream_http_retry_after;".into(),
        "error_page 403 = @coco_denied;".into(),
        "error_page 500 = @coco_closed;".into(),
    ])
}

/// Directives inside a location, one per line.
fn lines(directives: &[String]) -> String {
    directives
        .iter()
        .map(|d| format!("        {d}\n"))
        .collect()
}

fn location(head: &str, body: &str) -> String {
    format!("    location {head} {{\n{body}    }}\n")
}

/// Server-block locations for a site in under-attack mode, in place of
/// [`render_nginx_locations`]. Every other location of the server that
/// passes requests on must start with [`site_check`]. `backend` passes a
/// request on. `/.well-known/` (certificate challenges, also when a site
/// sends them on to HTTPS, MTA-STS policies, `security.txt`, app links)
/// goes to the site without the check, unless `well_known` is false (a
/// protected folder of that name has the location). So do the `exempt`
/// paths: `/a` exempts `/a` and everything below `/a/`, where login URLs
/// and hotlink rules still match first.
pub fn render_site_locations(
    gate_socket: &str,
    backend: &str,
    exempt: &[String],
    well_known: bool,
) -> crate::Result<String> {
    check_socket(gate_socket)?;
    if exempt.len() > MAX_EXEMPT_PATHS {
        return Err("too many exempt paths".into());
    }
    let sock = |path: &str| format!("proxy_pass http://unix:{gate_socket}:{path};");
    let common = COMMON.map(String::from);
    let without_body = [
        "proxy_pass_request_body off;".to_string(),
        "proxy_set_header Content-Length \"\";".into(),
    ];
    let check = |path: &str, login: bool| {
        let mut d = vec!["internal;".to_string()];
        d.extend(without_body.iter().cloned());
        d.push("proxy_set_header Cookie $http_cookie;".into());
        d.push(format!("proxy_set_header {SITE_HEADER} 1;"));
        if login {
            d.push("proxy_set_header X-Coco-Login 1;".into());
        }
        d.extend(common.iter().cloned());
        // A gate that hangs closes the site within seconds, as one that is
        // down does, instead of holding every visitor for a minute.
        d.push("proxy_connect_timeout 1s;".into());
        d.push("proxy_read_timeout 3s;".into());
        d.push(sock("/check"));
        location(&format!("= {path}"), &lines(&d))
    };
    let mut verify = common.to_vec();
    verify.push(sock("/verify"));
    let mut denied = vec!["proxy_method GET;".to_string()];
    denied.extend(without_body.iter().cloned());
    denied.push("proxy_set_header X-Coco-Verdict $coco_verdict;".into());
    denied.push("proxy_set_header X-Coco-Retry $coco_retry;".into());
    denied.extend(common.iter().cloned());
    // nginx takes no URI in `proxy_pass` inside a named location.
    denied.push("rewrite ^ /denied? break;".into());
    denied.push(format!("proxy_pass http://unix:{gate_socket};"));
    let closed = [
        "default_type text/html;".to_string(),
        "add_header Retry-After 60 always;".into(),
        "add_header Cache-Control no-store always;".into(),
        format!("return 503 '{CLOSED_PAGE}';"),
    ];
    let mut out = [
        location("= /__coco/challenge.js", &lines(&[sock("/challenge.js")])),
        location("= /__coco/verify", &lines(&verify)),
        check(SITE_GATE, false),
        check(SITE_GATE_LOGIN, true),
        location("@coco_denied", &lines(&denied)),
        location("@coco_closed", &lines(&closed)),
        location(LOGIN_LOCATION, &format!("{}{backend}", site_check(true))),
    ]
    .concat();
    if well_known {
        out.push_str(&location("^~ /.well-known/", backend));
    }
    for (i, p) in exempt.iter().enumerate() {
        if !valid_exempt_path(p) || exempt[..i].contains(p) {
            return Err(format!("{p:?} is not a path to exempt from the check").into());
        }
        out.push_str(&location(&format!("= {p}"), backend));
        out.push_str(&location(&format!("{p}/"), backend));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn rnd(n: u8) -> [u8; TOKEN_BYTES] {
        [n; TOKEN_BYTES]
    }

    #[test]
    fn hex_round_trip() {
        let b: [u8; 16] = core::array::from_fn(|i| (i * 17) as u8);
        assert_eq!(from_hex(&to_hex(&b)), Some(b));
        assert!(from_hex("00").is_none());
        assert!(from_hex(&"G".repeat(32)).is_none());
        assert!(
            from_hex(&"A".repeat(32)).is_none(),
            "uppercase is not issued"
        );
    }

    #[test]
    fn token_flow() {
        let mut g = Gate::new(GateLimits::default());
        let t = g.issue(ip("203.0.113.5"), "Shop.example", 100, rnd(1));
        assert_eq!(
            g.verify(&t, ip("203.0.113.5"), "shop.example", 101, rnd(2)),
            Err(VerifyError::TooEarly)
        );
        // Single use: the failed attempt consumed the token.
        assert_eq!(
            g.verify(&t, ip("203.0.113.5"), "shop.example", 105, rnd(2)),
            Err(VerifyError::Unknown)
        );

        let t = g.issue(ip("203.0.113.5"), "shop.example", 200, rnd(3));
        assert_eq!(
            g.verify(&t, ip("203.0.113.6"), "shop.example", 204, rnd(4)),
            Err(VerifyError::WrongClient)
        );
        let t = g.issue(ip("203.0.113.5"), "shop.example", 200, rnd(5));
        assert_eq!(
            g.verify(&t, ip("203.0.113.5"), "other.example", 204, rnd(4)),
            Err(VerifyError::WrongClient)
        );
        let t = g.issue(ip("203.0.113.5"), "shop.example", 200, rnd(6));
        let pass = g
            .verify(&t, ip("203.0.113.5"), "shop.example.", 204, rnd(7))
            .unwrap();

        let cookie = format!("a=b; {PASS_COOKIE}={pass}; c=d");
        assert!(g.has_pass(&cookie, ip("203.0.113.5"), "shop.example", 300));
        assert!(!g.has_pass(&cookie, ip("203.0.113.6"), "shop.example", 300));
        assert!(!g.has_pass(&cookie, ip("203.0.113.5"), "other.example", 300));
        assert!(!g.has_pass(&cookie, ip("203.0.113.5"), "shop.example", 204 + 3600));
        assert!(!g.has_pass("coco_pass=zz", ip("203.0.113.5"), "shop.example", 300));
        g.revoke(IpKey::of(ip("203.0.113.5")), Some("other.example"));
        assert!(g.has_pass(&cookie, ip("203.0.113.5"), "shop.example", 300));
        g.revoke(IpKey::of(ip("203.0.113.5")), Some("Shop.example"));
        assert!(!g.has_pass(&cookie, ip("203.0.113.5"), "shop.example", 300));
    }

    #[test]
    fn ipv6_pass_covers_the_64() {
        let mut g = Gate::new(GateLimits::default());
        let t = g.issue(ip("2001:db8:1:2::1"), "a.example", 0, rnd(1));
        let p = g
            .verify(&t, ip("2001:db8:1:2::99"), "a.example", 5, rnd(2))
            .unwrap();
        assert!(g.has_pass(
            &format!("coco_pass={p}"),
            ip("2001:db8:1:2::abc"),
            "a.example",
            6
        ));
    }

    #[test]
    fn tables_are_bounded_and_expire() {
        let limits = GateLimits {
            max_tokens: 4,
            max_passes: 2,
            ..GateLimits::default()
        };
        let mut g = Gate::new(limits);
        let first = g.issue(ip("192.0.2.1"), "a.example", 0, rnd(0));
        for i in 1..10u8 {
            g.issue(ip("192.0.2.1"), "a.example", 0, rnd(i));
        }
        assert_eq!(g.counts().0, 4);
        assert_eq!(
            g.verify(&first, ip("192.0.2.1"), "a.example", 5, rnd(50)),
            Err(VerifyError::Unknown)
        );
        g.sweep(1000);
        assert_eq!(g.counts(), (0, 0));
        for i in 0..5u8 {
            let t = g.issue(ip("192.0.2.1"), "a.example", 1000, rnd(100 + i));
            g.verify(&t, ip("192.0.2.1"), "a.example", 1005, rnd(200 + i))
                .unwrap();
        }
        assert_eq!(g.counts().1, 2);
    }

    #[test]
    fn page_cookie_and_nginx() {
        let page = challenge_page("00ff", 3, false);
        assert!(page.contains("data-token=\"00ff\" data-wait=\"3\""));
        assert!(page.contains("src=\"/__coco/challenge.js\""));
        assert!(!page.contains("<script>"));
        assert!(page.contains("many login attempts"));
        assert!(challenge_page("00ff", 3, true).contains("protecting itself from an attack"));
        assert!(page.len() < 1500, "the page stays small");
        assert_eq!(
            pass_cookie("ab", true, 3600),
            "coco_pass=ab; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax; Secure"
        );
        assert_eq!(
            cookie_value("x=1;  coco_pass=f00 ;y=2", PASS_COOKIE),
            Some("f00")
        );
        let n = render_nginx_locations(
            "/run/coco-guard/gate.sock",
            "        proxy_pass http://unix:/run/a.sock;\n",
        )
        .unwrap();
        assert!(n.contains("location ~ (?:^|/)(?:(?:wp-login|xmlrpc)\\.php(?:/|$)|administrator/(?:index\\.php(?:/|$)|$)|user/login/?$) {"));
        // Every request to the gate leaves the visitor's headers behind.
        assert_eq!(
            n.matches("proxy_pass_request_headers off;").count(),
            n.matches("proxy_set_header X-Coco-IP $remote_addr;")
                .count()
        );
        assert!(n.contains("auth_request /__coco_gate;"));
        assert!(n.contains("        proxy_pass http://unix:/run/a.sock;\n    }\n"));
        assert!(n.contains("error_page 500 502 503 504 = @coco_open;"));
        assert!(n.contains(
            "location @coco_open {\n        proxy_pass http://unix:/run/a.sock;\n    }\n"
        ));
        // nginx takes no path behind the socket in a named location.
        for named in n.split("    location @").skip(1) {
            let body = named.split("\n    }").next().unwrap();
            assert!(
                body.lines()
                    .filter(|l| l.contains("proxy_pass http://unix:"))
                    .all(|l| !l.contains(".sock:")),
                "{body}"
            );
        }
        assert!(render_nginx_locations("/run/x sock", "").is_err());
    }

    #[test]
    fn whole_site_needs_a_pass() {
        use crate::engine::{BanScope, Engine, Policy};
        use crate::net::IpSet;
        let allow = IpSet::parse_list("198.51.100.0/24\n", 10).unwrap();
        let mut engine = Engine::new(Policy::default(), allow).unwrap();
        let mut g = Gate::new(GateLimits::default());
        let ask = |addr: &'static str, host: &'static str, cookie: &'static str| Ask {
            client: Client::direct(ip(addr)),
            host,
            login: false,
            whole_site: true,
            cookie,
        };
        let visitor = ask("203.0.113.5", "shop.example", "");
        // A first visit gets the challenge; the same visitor on a site
        // without the mode does not.
        assert_eq!(g.answer(&engine, &visitor, 100), Answer::Challenge);
        let off = Ask {
            whole_site: false,
            ..visitor
        };
        assert_eq!(g.answer(&engine, &off, 100), Answer::Pass);
        assert_eq!(
            g.answer(&engine, &Ask { login: true, ..off }, 100),
            Answer::Pass
        );

        // The token, then the pass, then the site.
        let t = g.issue(visitor.client.ip, visitor.host, 100, rnd(1));
        let p = g
            .verify(&t, visitor.client.ip, visitor.host, 104, rnd(2))
            .unwrap();
        let cookie: &'static str = format!("theme=dark; {PASS_COOKIE}={p}").leak();
        let with = ask("203.0.113.5", "shop.example", cookie);
        assert_eq!(g.answer(&engine, &with, 105), Answer::Pass);
        assert_eq!(
            g.answer(
                &engine,
                &Ask {
                    login: true,
                    ..with
                },
                105
            ),
            Answer::Pass
        );
        // Not for another site, another address or after it ran out.
        for (other, at) in [
            (ask("203.0.113.5", "blog.example", cookie), 105),
            (ask("203.0.113.6", "shop.example", cookie), 105),
            (with, 104 + GateLimits::default().pass_ttl_secs),
        ] {
            assert_eq!(g.answer(&engine, &other, at), Answer::Challenge);
        }
        // The server itself and the allow list need none.
        for addr in ["127.0.0.1", "::1", "198.51.100.7"] {
            assert_eq!(
                g.answer(&engine, &ask(addr, "shop.example", ""), 105),
                Answer::Pass
            );
        }
        // A ban wins over a pass.
        engine
            .manual_ban(with.client.ip, 600, BanScope::All, 106)
            .unwrap();
        assert_eq!(g.answer(&engine, &with, 107), Answer::Block);
    }

    #[test]
    fn whole_site_with_full_tables() {
        use crate::engine::{Engine, Policy};
        use crate::net::IpSet;
        let engine = Engine::new(Policy::default(), IpSet::default()).unwrap();
        let limits = GateLimits {
            max_tokens: 3,
            max_passes: 2,
            ..GateLimits::default()
        };
        let mut g = Gate::new(limits);
        let mut cookies = Vec::new();
        for i in 0..3u8 {
            let addr = ip(&format!("192.0.2.{i}"));
            let t = g.issue(addr, "shop.example", 0, rnd(i));
            let p = g.verify(&t, addr, "shop.example", 5, rnd(100 + i)).unwrap();
            cookies.push((addr, format!("{PASS_COOKIE}={p}")));
        }
        // The oldest pass made room for the newest: its visitor sees the
        // challenge again, the others pass.
        let answer = |g: &Gate, (addr, c): &(IpAddr, String)| {
            g.answer(
                &engine,
                &Ask {
                    client: Client::direct(*addr),
                    host: "shop.example",
                    login: false,
                    whole_site: true,
                    cookie: c,
                },
                6,
            )
        };
        assert_eq!(g.counts().1, 2);
        assert_eq!(answer(&g, &cookies[0]), Answer::Challenge);
        assert_eq!(answer(&g, &cookies[1]), Answer::Pass);
        assert_eq!(answer(&g, &cookies[2]), Answer::Pass);
        // A flood of challenges pushes out older tokens, never passes.
        let early = g.issue(ip("192.0.2.9"), "shop.example", 6, rnd(50));
        for i in 0..10u8 {
            g.issue(ip("203.0.113.1"), "shop.example", 6, rnd(60 + i));
        }
        assert_eq!(g.counts(), (3, 2));
        assert_eq!(
            g.verify(&early, ip("192.0.2.9"), "shop.example", 10, rnd(90)),
            Err(VerifyError::Unknown)
        );
        assert_eq!(answer(&g, &cookies[2]), Answer::Pass);
    }

    const SOCK: &str = "/run/coco-guard/gate.sock";
    const BACKEND: &str = "        proxy_pass http://unix:/run/a.sock;\n";

    /// nginx refuses a URI in `proxy_pass` inside a named or regex location
    /// ("cannot have URI part"): the guard's paths come from `rewrite`.
    fn assert_loadable(n: &str) {
        let mut head = "";
        let mut named = 0;
        for l in n.lines().map(str::trim) {
            if l.starts_with("location ") && l.ends_with('{') {
                head = l;
            } else if let Some(url) = l.strip_prefix("proxy_pass http://unix:") {
                if head.starts_with("location @") || head.starts_with("location ~") {
                    named += 1;
                    assert!(!url.contains(':'), "{head} has a URI in proxy_pass: {l}");
                }
            }
        }
        assert!(named > 0);
    }

    #[test]
    fn named_locations_pass_no_uri() {
        let login = render_nginx_locations(SOCK, BACKEND).unwrap();
        assert_loadable(&login);
        assert!(login.contains(
            "rewrite ^ /challenge? break;\nproxy_pass http://unix:/run/coco-guard/gate.sock;\n"
        ));
        assert!(login.contains(
            "rewrite ^ /denied? break;\nproxy_pass http://unix:/run/coco-guard/gate.sock;\n"
        ));
        let site = render_site_locations(SOCK, BACKEND, &["/api".into()], true).unwrap();
        assert_loadable(&site);
        assert!(site.contains("        rewrite ^ /denied? break;\n        proxy_pass http://unix:/run/coco-guard/gate.sock;\n"));
    }

    #[test]
    fn site_locations() {
        let n = render_site_locations(SOCK, BACKEND, &["/api".into(), "/hooks/pay".into()], true)
            .unwrap();
        assert!(n.contains(
            "    location = /__coco_site_gate {\n        internal;\n        proxy_pass_request_body off;\n        proxy_set_header Content-Length \"\";\n        proxy_set_header Cookie $http_cookie;\n        proxy_set_header X-Coco-Site 1;\n        proxy_pass_request_headers off;\n        proxy_set_header X-Coco-IP $remote_addr;\n        proxy_set_header X-Coco-Forwarded $http_cf_connecting_ip;\n        proxy_set_header X-Coco-Host $host;\n        proxy_set_header X-Coco-Proto $scheme;\n        proxy_connect_timeout 1s;\n        proxy_read_timeout 3s;\n        proxy_pass http://unix:/run/coco-guard/gate.sock:/check;\n    }\n"
        ));
        assert!(n.contains(
            "proxy_set_header X-Coco-Site 1;\n        proxy_set_header X-Coco-Login 1;\n"
        ));
        // Logins keep their brute-force check, now with the site's.
        assert!(n.contains(&format!(
            "    location {LOGIN_LOCATION} {{\n        auth_request /__coco_site_gate_login;\n"
        )));
        assert!(n.contains("    location @coco_closed {\n        default_type text/html;\n        add_header Retry-After 60 always;\n        add_header Cache-Control no-store always;\n        return 503 '<!doctype html>"));
        assert!(n.contains(
            "    location ^~ /.well-known/ {\n        proxy_pass http://unix:/run/a.sock;\n    }\n"
        ));
        assert!(n.contains("    location = /api {\n        proxy_pass http://unix:/run/a.sock;\n    }\n    location /api/ {\n        proxy_pass http://unix:/run/a.sock;\n    }\n"));
        assert!(n.contains("    location = /hooks/pay {\n"));
        // Nothing of the login-only gate: a 401 is a password prompt here.
        assert!(!n.contains("@coco_challenge") && !n.contains("@coco_open"));
        assert!(!n.contains("error_page 401"));
        let check = site_check(false);
        assert_eq!(
            check,
            "        auth_request /__coco_site_gate;\n        auth_request_set $coco_verdict $upstream_http_x_coco_verdict;\n        auth_request_set $coco_retry $upstream_http_retry_after;\n        error_page 403 = @coco_denied;\n        error_page 500 = @coco_closed;\n"
        );
        assert!(site_check(true).contains("auth_request /__coco_site_gate_login;"));
        // A protected folder called .well-known has that location already.
        let n = render_site_locations(SOCK, BACKEND, &[], false).unwrap();
        assert!(!n.contains("/.well-known/"));
        // The page needs no quoting in nginx.
        assert!(!CLOSED_PAGE.contains(['\'', '$', '{', '}', '\\', '\n']));
        assert!(render_site_locations("/run/x sock", BACKEND, &[], true).is_err());
    }

    #[test]
    fn exempt_paths_are_checked() {
        for good in [
            "/api",
            "/webhooks/stripe",
            "/feed.xml",
            "/~user",
            "/a-b_c/D.1",
            "/user/login/help",
            "/wp-login.php5",
        ] {
            assert!(valid_exempt_path(good), "{good} was refused");
        }
        let long = format!("/{}", "a".repeat(200));
        let bad = [
            "",
            "/",
            "api",
            "/api/",
            "//x",
            "/a//b",
            "/../x",
            "/a/..",
            "/./x",
            "/a b",
            "/a;b",
            "/a{b",
            "/a}",
            "/a$b",
            "/a'b",
            "/a\"b",
            "/a\nb",
            "/a#b",
            "/a%2e",
            "/a?b",
            "/a*",
            "/a\\b",
            "/é",
            "/.well-known",
            "/.Well-Known/x",
            "/__coco/verify",
            "/__COCO_site_gate",
            "/wp-login.php",
            "/blog/WP-Login.php",
            "/xmlrpc.php",
            "/user/login",
            "/site/administrator/index.php",
            "/wp-login.php/api",
            "/blog/XMLRPC.php/x/y",
            "/administrator/index.php/x",
            &long,
        ];
        for p in bad {
            assert!(!valid_exempt_path(p), "{p:?} was accepted");
            assert!(render_site_locations(SOCK, BACKEND, &[p.to_string()], true).is_err());
        }
        let twice = ["/api".to_string(), "/api".to_string()];
        assert!(render_site_locations(SOCK, BACKEND, &twice, true).is_err());
        let many: Vec<String> = (0..=MAX_EXEMPT_PATHS).map(|i| format!("/p{i}")).collect();
        assert!(render_site_locations(SOCK, BACKEND, &many, true).is_err());
        assert!(render_site_locations(SOCK, BACKEND, &many[1..], true).is_ok());
    }

    /// What one check costs the gate with both tables full. Run with
    /// `cargo test -p coco-guard-core --release -- --ignored --nocapture check_rate`.
    #[test]
    #[ignore]
    fn check_rate() {
        use crate::engine::{Engine, Policy};
        use crate::net::IpSet;
        use std::time::Instant;
        let limits = GateLimits::default();
        let mut g = Gate::new(limits);
        let engine = Engine::new(Policy::default(), IpSet::default()).unwrap();
        let client = |i: u32| IpAddr::from((0xc000_0000u32 + i).to_be_bytes());
        let mut cookies = Vec::new();
        for i in 0..limits.max_passes as u32 {
            let mut r = [0u8; TOKEN_BYTES];
            r[..4].copy_from_slice(&i.to_be_bytes());
            let t = g.issue(client(i), "shop.example", 0, r);
            r[4] = 1;
            let p = g.verify(&t, client(i), "shop.example", 5, r).unwrap();
            if i % 1000 == 0 {
                cookies.push((i, format!("_ga=GA1.2.3; {PASS_COOKIE}={p}; theme=dark")));
            }
        }
        for i in 0..limits.max_tokens as u32 {
            let mut r = [2u8; TOKEN_BYTES];
            r[..4].copy_from_slice(&i.to_be_bytes());
            g.issue(client(i), "shop.example", 10, r);
        }
        assert_eq!(g.counts(), (limits.max_tokens, limits.max_passes));
        let rounds = 2_000_000u32;
        let start = Instant::now();
        let mut passed = 0u32;
        for n in 0..rounds {
            let (i, cookie) = &cookies[n as usize % cookies.len()];
            // Every other check comes from a visitor without a pass.
            let ask = Ask {
                client: Client::direct(client(*i + n % 2)),
                host: "shop.example",
                login: false,
                whole_site: true,
                cookie,
            };
            if g.answer(&engine, &ask, 20) == Answer::Pass {
                passed += 1;
            }
        }
        let secs = start.elapsed().as_secs_f64();
        assert_eq!(passed, rounds / 2);
        println!(
            "{rounds} checks in {secs:.3} s: {:.0} checks per second",
            f64::from(rounds) / secs
        );
    }
}
