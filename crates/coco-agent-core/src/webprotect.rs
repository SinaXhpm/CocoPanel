//! Per-domain web settings: folders behind a password (cPanel's Directory
//! Privacy), hotlink protection, blocked addresses (IP Blocker) and custom
//! error pages. Protection is rendered into the front web server, which an
//! account's own configuration cannot change; error pages go into the
//! account's web server, which serves the files.

use crate::validate::normalize_domain;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct DomainWebSettings {
    #[serde(default)]
    pub protected_dirs: Vec<ProtectedDir>,
    #[serde(default)]
    pub hotlink: Option<Hotlink>,
    #[serde(default)]
    pub deny_ips: Vec<String>,
    #[serde(default)]
    pub error_pages: Vec<ErrorPage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ProtectedDir {
    /// Path under the site, such as `/admin`; `/` protects the whole site.
    pub path: String,
    pub realm: String,
    pub users: Vec<DirUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct DirUser {
    pub name: String,
    /// A crypt hash (`$6$...` or `$apr1$...`). Left out, the user keeps the
    /// password it has. Never kept in the account record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Hotlink {
    /// File types other sites may not embed, such as `jpg`.
    pub extensions: Vec<String>,
    /// Other sites that may, such as `partner.example` or `*.cdn.example`.
    #[serde(default)]
    pub allowed_sites: Vec<String>,
    /// Requests without a referrer (typed or bookmarked) are allowed.
    #[serde(default = "yes")]
    pub allow_direct: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ErrorPage {
    pub code: u16,
    /// A file in the site, such as `/404.html`.
    pub path: String,
}

const ERROR_CODES: [u16; 8] = [400, 401, 403, 404, 500, 502, 503, 504];

/// A path under the site: `/`, or `/` followed by safe segments.
fn valid_site_path(p: &str) -> bool {
    if p == "/" {
        return true;
    }
    p.len() <= 200
        && p.starts_with('/')
        && !p.ends_with('/')
        && p[1..].split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}

fn valid_hash(h: &str) -> bool {
    (h.starts_with("$6$") || h.starts_with("$apr1$"))
        && h.len() <= 200
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./$=".contains(&b))
}

impl DomainWebSettings {
    pub fn is_empty(&self) -> bool {
        self == &DomainWebSettings::default()
    }

    pub fn validate(&self) -> Result<()> {
        if self.protected_dirs.len() > 20 {
            return Err("at most 20 protected folders per domain".into());
        }
        let mut paths = Vec::new();
        for d in &self.protected_dirs {
            if !valid_site_path(&d.path) {
                return Err(format!("{:?} is not a folder path such as /admin", d.path).into());
            }
            if paths.contains(&d.path) {
                return Err(format!("{} is protected twice", d.path).into());
            }
            paths.push(d.path.clone());
            if d.realm.is_empty()
                || d.realm.len() > 64
                || d.realm
                    .bytes()
                    .any(|b| !(0x20..0x7f).contains(&b) || b"\"\\{};$'".contains(&b))
            {
                return Err("the prompt is 1 to 64 plain characters".into());
            }
            if d.users.is_empty() || d.users.len() > 50 {
                return Err("a protected folder needs 1 to 50 users".into());
            }
            let mut names = Vec::new();
            for u in &d.users {
                let ok = (1..=32).contains(&u.name.len())
                    && u.name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
                if !ok || names.contains(&u.name) {
                    return Err(format!("{:?} is not a usable user name", u.name).into());
                }
                names.push(u.name.clone());
                if let Some(h) = &u.password_hash {
                    if !valid_hash(h) {
                        return Err("the password must be a SHA-512 or APR1 crypt hash".into());
                    }
                }
            }
        }
        if let Some(h) = &self.hotlink {
            if h.extensions.is_empty() || h.extensions.len() > 20 || h.allowed_sites.len() > 20 {
                return Err(
                    "hotlink protection needs 1 to 20 file types and at most 20 sites".into(),
                );
            }
            for e in &h.extensions {
                if !(1..=8).contains(&e.len())
                    || !e
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                {
                    return Err(format!("{e:?} is not a file type such as jpg").into());
                }
            }
            for s in &h.allowed_sites {
                normalize_domain(s.strip_prefix("*.").unwrap_or(s))?;
            }
        }
        if self.deny_ips.len() > 200 {
            return Err("at most 200 blocked addresses per domain".into());
        }
        for ip in &self.deny_ips {
            parse_net(ip)?;
        }
        if self.error_pages.len() > ERROR_CODES.len() {
            return Err("too many error pages".into());
        }
        let mut codes = Vec::new();
        for p in &self.error_pages {
            if !ERROR_CODES.contains(&p.code) || codes.contains(&p.code) {
                return Err(format!("{} is not an error page code this panel sets", p.code).into());
            }
            codes.push(p.code);
            if p.path == "/" || !valid_site_path(&p.path) {
                return Err(format!("{:?} is not a page such as /404.html", p.path).into());
            }
        }
        Ok(())
    }

    /// The settings as the account record keeps them: without passwords.
    pub fn without_secrets(&self) -> Self {
        let mut s = self.clone();
        for d in &mut s.protected_dirs {
            for u in &mut d.users {
                u.password_hash = None;
            }
        }
        s
    }
}

/// An address or network to block, as nginx writes it.
fn parse_net(raw: &str) -> Result<String> {
    let (ip, prefix) = match raw.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (raw, None),
    };
    let addr: IpAddr = ip
        .parse()
        .map_err(|_| format!("{raw:?} is not an address or network"))?;
    match prefix {
        None => Ok(addr.to_string()),
        Some(p) => {
            let bits: u8 = p.parse().map_err(|_| format!("{raw:?} has a bad prefix"))?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if bits == 0 || bits > max {
                return Err(format!("{raw:?} has a bad prefix").into());
            }
            Ok(format!("{addr}/{bits}"))
        }
    }
}

/// The password file of a domain's protected folder, named after its path:
/// `/admin` is `<domain>_admin.htpasswd`. Paths hold no `_`, so names never
/// collide, and a folder keeps its file when others are added or removed.
pub fn htpasswd_path(dir: &str, domain: &str, path: &str) -> String {
    format!("{dir}/{domain}{}.htpasswd", path.replace('/', "_"))
}

/// Reads an htpasswd file into names and hashes.
pub fn parse_htpasswd(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, h)| (n.to_string(), h.trim().to_string()))
        .collect()
}

pub fn render_htpasswd(users: &[(String, String)]) -> String {
    users.iter().map(|(n, h)| format!("{n}:{h}\n")).collect()
}

/// Front-server lines for a domain: server-level lines (blocked addresses,
/// a password on the whole site) and locations to put before the site's
/// own `location /`. `proxy` is the body that passes a request on.
pub fn render_front(
    s: &DomainWebSettings,
    domain: &str,
    htpasswd_dir: &str,
    proxy: &str,
) -> (String, String) {
    let mut server = String::new();
    for ip in &s.deny_ips {
        if let Ok(net) = parse_net(ip) {
            server.push_str(&format!("    deny {net};\n"));
        }
    }
    let mut locations = String::new();
    for d in &s.protected_dirs {
        let file = htpasswd_path(htpasswd_dir, domain, &d.path);
        let auth = format!(
            "auth_basic \"{}\";\n        auth_basic_user_file {file};\n",
            d.realm
        );
        if d.path == "/" {
            server.push_str(&format!("    {auth}"));
            continue;
        }
        for (kind, path) in [("^~", format!("{}/", d.path)), ("=", d.path.clone())] {
            locations.push_str(&format!(
                "    location {kind} {path} {{\n        {auth}{proxy}    }}\n"
            ));
        }
    }
    if let Some(h) = &s.hotlink {
        let mut referers = String::new();
        if h.allow_direct {
            referers.push_str("none ");
        }
        // `server_names` already holds the domain; nginx refuses it twice.
        let own = format!("*.{domain}");
        referers.push_str(&format!("blocked server_names {own}"));
        let mut seen = vec![domain.to_string(), own];
        for site in &h.allowed_sites {
            let site = site.to_ascii_lowercase();
            if !seen.contains(&site) {
                referers.push_str(&format!(" {site}"));
                seen.push(site);
            }
        }
        locations.push_str(&format!(
            "    location ~* \\.({exts})$ {{\n        valid_referers {referers};\n        if ($invalid_referer) {{ return 403; }}\n{proxy}    }}\n",
            exts = h.extensions.join("|"),
        ));
    }
    (server, locations)
}

/// `error_page` lines for the account's web server.
pub fn render_error_pages(s: &DomainWebSettings) -> String {
    s.error_pages
        .iter()
        .map(|p| format!("        error_page {} {};\n", p.code, p.path))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DomainWebSettings {
        DomainWebSettings {
            protected_dirs: vec![ProtectedDir {
                path: "/admin".into(),
                realm: "Staff only".into(),
                users: vec![DirUser {
                    name: "ana".into(),
                    // As the panel makes them (agentclient.HashPasswordSHA512).
                    password_hash: Some("$6$rounds=10000$abcdefgh$0123456789abcdefABCDEF./".into()),
                }],
            }],
            hotlink: Some(Hotlink {
                extensions: vec!["jpg".into(), "png".into()],
                allowed_sites: vec!["*.cdn.example".into()],
                allow_direct: true,
            }),
            deny_ips: vec!["198.51.100.7".into(), "2001:db8::/32".into()],
            error_pages: vec![ErrorPage {
                code: 404,
                path: "/missing.html".into(),
            }],
        }
    }

    #[test]
    fn renders_protection() {
        let s = sample();
        s.validate().unwrap();
        let (server, locations) = render_front(
            &s,
            "shop.example",
            "/etc/coco/htpasswd/alice",
            "        PROXY\n",
        );
        assert_eq!(server, "    deny 198.51.100.7;\n    deny 2001:db8::/32;\n");
        assert!(locations.contains("location ^~ /admin/ {\n        auth_basic \"Staff only\";\n        auth_basic_user_file /etc/coco/htpasswd/alice/shop.example_admin.htpasswd;\n        PROXY\n    }"));
        assert_eq!(
            htpasswd_path("/h", "shop.example", "/"),
            "/h/shop.example_.htpasswd"
        );
        assert_eq!(
            htpasswd_path("/h", "shop.example", "/a/b"),
            "/h/shop.example_a_b.htpasswd"
        );
        assert!(locations.contains("location = /admin {"));
        assert!(locations.contains("location ~* \\.(jpg|png)$ {\n        valid_referers none blocked server_names *.shop.example *.cdn.example;\n        if ($invalid_referer) { return 403; }\n        PROXY\n    }"));
        assert_eq!(
            render_error_pages(&s),
            "        error_page 404 /missing.html;\n"
        );
        // The domain itself is never listed twice: nginx refuses that.
        let mut twice = sample();
        twice.hotlink.as_mut().unwrap().allowed_sites = vec![
            "shop.example".into(),
            "*.shop.example".into(),
            "a.example".into(),
            "A.example".into(),
        ];
        let (_, loc) = render_front(&twice, "shop.example", "/h", "P\n");
        assert!(loc.contains("valid_referers none blocked server_names *.shop.example a.example;"));
        // A password on the whole site goes on the server.
        let mut whole = sample();
        whole.protected_dirs[0].path = "/".into();
        let (server, locations) = render_front(&whole, "shop.example", "/h", "P\n");
        assert!(server.contains("auth_basic \"Staff only\";") && !locations.contains("auth_basic"));
        // Passwords never reach the record.
        assert!(s.without_secrets().protected_dirs[0].users[0]
            .password_hash
            .is_none());
        assert_eq!(
            parse_htpasswd(&render_htpasswd(&[("ana".into(), "$6$x$y".into())]))["ana"],
            "$6$x$y"
        );
    }

    #[test]
    fn refuses_unsafe_settings() {
        let bad = [
            |s: &mut DomainWebSettings| s.protected_dirs[0].path = "/../etc".into(),
            |s: &mut DomainWebSettings| s.protected_dirs[0].path = "/a b".into(),
            |s: &mut DomainWebSettings| s.protected_dirs[0].path = "admin".into(),
            |s: &mut DomainWebSettings| s.protected_dirs[0].path = "/admin/".into(),
            |s: &mut DomainWebSettings| s.protected_dirs[0].realm = "x\"; include /etc".into(),
            |s: &mut DomainWebSettings| s.protected_dirs[0].users[0].name = "a:b".into(),
            |s: &mut DomainWebSettings| {
                s.protected_dirs[0].users[0].password_hash = Some("plaintext".into())
            },
            |s: &mut DomainWebSettings| s.protected_dirs[0].users.clear(),
            |s: &mut DomainWebSettings| s.deny_ips.push("10.0.0.0/33".into()),
            |s: &mut DomainWebSettings| s.deny_ips.push("not-an-ip".into()),
            |s: &mut DomainWebSettings| s.hotlink.as_mut().unwrap().extensions.push("j)pg".into()),
            |s: &mut DomainWebSettings| {
                s.hotlink
                    .as_mut()
                    .unwrap()
                    .allowed_sites
                    .push("evil site".into())
            },
            |s: &mut DomainWebSettings| s.error_pages[0].code = 200,
            |s: &mut DomainWebSettings| s.error_pages[0].path = "/".into(),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut s = sample();
            f(&mut s);
            assert!(s.validate().is_err(), "case {i}");
        }
    }
}
