//! Browser challenge for web logins.
//!
//! The front nginx asks the guard daemon about each login request through
//! `auth_request`. When the engine wants a challenge, the visitor gets a small
//! page that waits a few seconds in JavaScript, then posts a one-time token
//! back. A valid token earns a pass cookie bound to the visitor's address
//! (IPv6 /64) and the site.
//!
//! Tokens and passes are random values kept in memory. Nothing is signed, so
//! no cryptography is involved; a token is valid only if the daemon issued it.
//! Both tables are bounded and expire oldest-first.

use crate::net::{canonical_ip, IpKey};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;

pub const PASS_COOKIE: &str = "adios_pass";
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

    /// Ends every pass held by a source (used when it is banned).
    pub fn revoke(&mut self, key: IpKey) {
        self.passes.retain(|_, e| e.key != key);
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
}

/// `Set-Cookie` value for a pass.
pub fn pass_cookie(pass_hex: &str, secure: bool, max_age: u64) -> String {
    format!(
        "{PASS_COOKIE}={pass_hex}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{}",
        if secure { "; Secure" } else { "" }
    )
}

/// The challenge page. The script is a separate file so sites with a strict
/// Content Security Policy (`script-src 'self'`) still work.
pub fn challenge_page(token_hex: &str, wait_secs: u64) -> String {
    debug_assert!(token_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\"><title>One moment</title>\
<style>body{{font:16px/1.5 system-ui,sans-serif;color:#222;background:#f6f7f9;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}}main{{max-width:28rem;padding:2rem;background:#fff;border-radius:8px;box-shadow:0 1px 4px rgba(0,0,0,.08)}}</style>\
</head><body><main id=\"adios-challenge\" data-token=\"{token_hex}\" data-wait=\"{wait_secs}\">\
<h1>Checking your browser</h1>\
<p id=\"adios-msg\">This site is receiving many login attempts. You will continue in a few seconds.</p>\
<noscript><p>Please turn on JavaScript to continue.</p></noscript>\
</main><script src=\"/__adios/challenge.js\"></script></body></html>\n"
    )
}

pub const CHALLENGE_JS: &str = "(function(){\
var m=document.getElementById('adios-challenge');if(!m)return;\
var t=m.getAttribute('data-token'),w=parseInt(m.getAttribute('data-wait'),10)||3;\
setTimeout(function(){var x=new XMLHttpRequest();x.open('POST','/__adios/verify',true);\
x.setRequestHeader('Content-Type','application/x-www-form-urlencoded');\
x.onload=function(){if(x.status===204){location.reload();}else{document.getElementById('adios-msg').textContent='The check did not pass. Reload the page to try again.';}};\
x.send('token='+encodeURIComponent(t));},w*1000+250);})();\n";

/// Login URLs routed through the gate: WordPress (`wp-login.php`, `xmlrpc.php`),
/// Joomla administrator and Drupal. Subdirectory installs match too.
pub const LOGIN_LOCATION: &str =
    r"~ (?:^|/)(?:wp-login\.php|xmlrpc\.php|administrator/index\.php|user/login)$";

/// Server-block locations for the gate. `backend` is the `proxy_pass` block
/// that serves the site normally.
pub fn render_nginx_locations(gate_socket: &str, backend: &str) -> crate::Result<String> {
    let ok = gate_socket.starts_with('/')
        && gate_socket.len() <= 108
        && gate_socket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if !ok {
        return Err("invalid gate socket path".into());
    }
    // nginx refuses a path after the socket in named locations, so those
    // change the address first.
    let common = "proxy_set_header X-Adios-IP $remote_addr;\n        proxy_set_header X-Adios-Host $host;\n        proxy_set_header X-Adios-Proto $scheme;";
    Ok(format!(
        "    location = /__adios/challenge.js {{\n\
        proxy_pass http://unix:{gate_socket}:/challenge.js;\n\
    }}\n\
    location = /__adios/verify {{\n\
        {common}\n\
        proxy_pass http://unix:{gate_socket}:/verify;\n\
    }}\n\
    location = /__adios_gate {{\n\
        internal;\n\
        proxy_pass_request_body off;\n\
        proxy_set_header Content-Length \"\";\n\
        proxy_set_header Cookie $http_cookie;\n\
        proxy_set_header X-Adios-Login 1;\n\
        {common}\n\
        proxy_pass http://unix:{gate_socket}:/check;\n\
    }}\n\
    location @adios_challenge {{\n\
        proxy_method GET;\n\
        proxy_pass_request_body off;\n\
        proxy_set_header Content-Length \"\";\n\
        {common}\n\
        rewrite ^ /challenge break;\n\
        proxy_pass http://unix:{gate_socket};\n\
    }}\n\
    location @adios_denied {{\n\
        proxy_method GET;\n\
        proxy_pass_request_body off;\n\
        proxy_set_header Content-Length \"\";\n\
        proxy_set_header X-Adios-Verdict $adios_verdict;\n\
        proxy_set_header X-Adios-Retry $adios_retry;\n\
        {common}\n\
        rewrite ^ /denied break;\n\
        proxy_pass http://unix:{gate_socket};\n\
    }}\n\
    location {LOGIN_LOCATION} {{\n\
        auth_request /__adios_gate;\n\
        auth_request_set $adios_verdict $upstream_http_x_adios_verdict;\n\
        auth_request_set $adios_retry $upstream_http_retry_after;\n\
        error_page 401 = @adios_challenge;\n\
        error_page 403 = @adios_denied;\n\
        # If the guard is unreachable, serve the login normally.\n\
        error_page 500 502 503 504 = @adios_open;\n\
{backend}    }}\n\
    location @adios_open {{\n\
{backend}    }}\n"
    ))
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
        assert!(!g.has_pass("adios_pass=zz", ip("203.0.113.5"), "shop.example", 300));
        g.revoke(IpKey::of(ip("203.0.113.5")));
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
            &format!("adios_pass={p}"),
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
        let page = challenge_page("00ff", 3);
        assert!(page.contains("data-token=\"00ff\" data-wait=\"3\""));
        assert!(page.contains("src=\"/__adios/challenge.js\""));
        assert!(!page.contains("<script>"));
        assert_eq!(
            pass_cookie("ab", true, 3600),
            "adios_pass=ab; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax; Secure"
        );
        assert_eq!(
            cookie_value("x=1;  adios_pass=f00 ;y=2", PASS_COOKIE),
            Some("f00")
        );
        let n = render_nginx_locations(
            "/run/adios-guard/gate.sock",
            "        proxy_pass http://unix:/run/a.sock;\n",
        )
        .unwrap();
        assert!(n.contains("location ~ (?:^|/)(?:wp-login\\.php|xmlrpc\\.php|administrator/index\\.php|user/login)$ {"));
        assert!(n.contains("auth_request /__adios_gate;"));
        assert!(n.contains("        proxy_pass http://unix:/run/a.sock;\n    }\n"));
        assert!(n.contains("error_page 500 502 503 504 = @adios_open;"));
        assert!(n.contains(
            "location @adios_open {\n        proxy_pass http://unix:/run/a.sock;\n    }\n"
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
}
