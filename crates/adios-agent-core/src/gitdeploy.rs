//! Git deployment (cPanel's Git Version Control): clone and update
//! repositories in an account's home and put a branch's files into a
//! folder, run as the account's user. Only HTTPS and SSH remotes: git's
//! other transports can run commands (`ext::`) or read local paths.
//!
//! Git runs as the account's own user in its slice, so a repository's own
//! settings can do nothing the account could not do with its files anyway.

use crate::Result;
use serde::Serialize;

/// Checks a remote URL: `https://...`, `ssh://...` or `user@host:path`.
pub fn validate_remote(url: &str) -> Result<()> {
    let ok_chars = url.len() <= 500
        && !url.starts_with('-')
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"'`\\\\$;|&<>(){}".contains(&b));
    if !ok_chars {
        return Err("the repository address has characters git does not need".into());
    }
    if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("ssh://"))
    {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (user, host) = authority.rsplit_once('@').unwrap_or(("", authority));
        if user.contains(':') {
            // It would be kept in the repository's settings and the logs.
            return Err(
                "leave the password out of the address; use the ssh address and the deploy key"
                    .into(),
            );
        }
        if host.is_empty() || host.starts_with('-') || host.starts_with(':') || path.is_empty() {
            return Err("the repository address needs a host and a path".into());
        }
        return Ok(());
    }
    // scp-like: git@github.com:owner/repo.git
    if let Some((user_host, path)) = url.split_once(':') {
        let host = user_host.rsplit_once('@').map_or("", |(_, h)| h);
        if !host.is_empty()
            && !host.starts_with('-')
            && !user_host.contains('/')
            && !path.is_empty()
            && !path.starts_with('/')
            && !path.starts_with('-')
            && !path.contains("::")
        {
            return Ok(());
        }
    }
    Err("use an https://, ssh:// or git@host:path address".into())
}

/// Checks a branch name (git's own rules, simplified).
pub fn validate_branch(b: &str) -> Result<()> {
    let ok = !b.is_empty()
        && b.len() <= 200
        && !b.starts_with('-')
        && !b.starts_with('/')
        && !b.ends_with('/')
        && !b.ends_with(".lock")
        && !b.contains("..")
        && !b.contains("@{")
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c));
    if ok {
        Ok(())
    } else {
        Err("not a branch name such as main".into())
    }
}

/// Checks a folder under the home: relative, no `..`, no leading dash.
pub fn validate_home_path(p: &str) -> Result<()> {
    let ok = !p.is_empty()
        && p.len() <= 500
        && !p.starts_with('/')
        && !p.starts_with('-')
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
        && p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c));
    if ok {
        Ok(())
    } else {
        Err("a folder in your home, such as repos/site".into())
    }
}

/// `git -c` settings for every command, stronger than any in the
/// repository: HTTPS and SSH only (also after redirects and `insteadOf`),
/// no hooks, no helper programs.
pub const SAFE_CONFIG: &[&str] = &[
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.https.allow=always",
    "-c",
    "protocol.ssh.allow=always",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "protocol.fd.allow=never",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "protocol.http.allow=never",
    "-c",
    "protocol.git.allow=never",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "credential.helper=",
];

/// A repository's state, from `git status --porcelain=v2 --branch`.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct RepoStatus {
    /// The checked-out branch; empty when detached.
    pub branch: String,
    /// The current commit; empty before the first one.
    pub commit: String,
    pub upstream: String,
    /// Commits only here, and only upstream (as of the last fetch).
    pub ahead: u32,
    pub behind: u32,
    /// Files changed in the repository's folder, which block a pull.
    pub changed: u32,
}

pub fn parse_status(text: &str) -> RepoStatus {
    let mut st = RepoStatus::default();
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("# branch.") {
            let (key, value) = h.split_once(' ').unwrap_or((h, ""));
            match key {
                "oid" if value != "(initial)" => st.commit = value.to_string(),
                "head" if value != "(detached)" => st.branch = value.to_string(),
                "upstream" => st.upstream = value.to_string(),
                "ab" => {
                    let mut it = value.split(' ');
                    let n = |s: Option<&str>| {
                        s.and_then(|v| v.get(1..))
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0)
                    };
                    st.ahead = n(it.next());
                    st.behind = n(it.next());
                }
                _ => {}
            }
        } else if !line.is_empty() && !line.starts_with('#') {
            st.changed += 1;
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_remotes() {
        for ok in [
            "https://github.com/owner/repo.git",
            "https://user@gitlab.example/group/repo",
            "ssh://git@github.com/owner/repo.git",
            "ssh://git@git.example:2222/owner/repo.git",
            "git@github.com:owner/repo.git",
        ] {
            assert!(validate_remote(ok).is_ok(), "{ok}");
        }
        for bad in [
            "ext::sh -c touch% /tmp/x",
            "file:///home/bob/repo",
            "/home/bob/repo",
            "-uhttps://x/y",
            "https://github.com/x;rm -rf /",
            "git@github.com:/etc/passwd",
            "http://github.com/owner/repo",
            "https://",
            "fd::17",
            "https://user:secret@github.com/owner/repo",
            "ssh://-oProxyCommand=x/repo",
            "git@-oProxyCommand=x:repo",
            "git@github.com:-repo",
            "github.com:owner/repo",
        ] {
            assert!(validate_remote(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_branches_and_paths() {
        assert!(validate_branch("main").is_ok() && validate_branch("release/1.2").is_ok());
        for bad in ["", "-x", "a..b", "a@{1}", "x.lock", "a b", "/a"] {
            assert!(validate_branch(bad).is_err(), "{bad}");
        }
        assert!(
            validate_home_path("repos/site").is_ok() && validate_home_path("public_html").is_ok()
        );
        for bad in ["", "/etc", "../x", "a/../b", "-rf", "a//b", "a b"] {
            assert!(validate_home_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_status() {
        let st = parse_status(
            "# branch.oid 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             # branch.head main\n\
             # branch.upstream origin/main\n\
             # branch.ab +1 -3\n\
             1 .M N... 100644 100644 100644 abc abc index.php\n",
        );
        assert_eq!(
            st,
            RepoStatus {
                branch: "main".into(),
                commit: "4b825dc642cb6eb9a060e54bf8d69288fbee4904".into(),
                upstream: "origin/main".into(),
                ahead: 1,
                behind: 3,
                changed: 1,
            }
        );
        let empty = parse_status("# branch.oid (initial)\n# branch.head main\n");
        assert_eq!((empty.commit.as_str(), empty.branch.as_str()), ("", "main"));
        assert_eq!(
            parse_status("# branch.oid abc\n# branch.head (detached)\n").branch,
            ""
        );
    }
}
