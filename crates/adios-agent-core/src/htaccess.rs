use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtaccessPlan {
    pub server: String,
    pub php_try_files: String,
}

fn is_valid_index_token(token: &str) -> bool {
    if !(1..=128).contains(&token.len()) || token.eq_ignore_ascii_case("disabled") {
        return false;
    }
    let bytes = token.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
}

fn normalize_directives(source: &[u8]) -> Result<Vec<(usize, String)>> {
    if source.len() > 65536 {
        return Err(".htaccess exceeds the 64 KiB preview limit".into());
    }
    let text = std::str::from_utf8(source).map_err(|_| ".htaccess must be valid UTF-8")?;
    let mut entries = Vec::new();
    for (idx, raw_line) in text.split('\n').enumerate() {
        let number = idx + 1;
        let trimmed = raw_line
            .strip_suffix('\r')
            .unwrap_or(raw_line)
            .trim_matches([' ', '\t']);
        if trimmed.ends_with('\\') {
            return Err(format!("line {number}: continued lines need review").into());
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let collapsed = trimmed
            .split([' ', '\t'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        entries.push((number, collapsed));
    }
    Ok(entries)
}

fn consume_wordpress_block(
    first_number: usize,
    first_line: &str,
    entries: &[(usize, String)],
    cursor: &mut usize,
) -> Result<()> {
    let mut expected = vec![
        "RewriteEngine On",
        "RewriteBase /",
        r"RewriteRule ^index\.php$ - [L]",
        "RewriteCond %{REQUEST_FILENAME} !-f",
        "RewriteCond %{REQUEST_FILENAME} !-d",
        "RewriteRule . /index.php [L]",
    ];
    if first_line == "<IfModule mod_rewrite.c>" {
        expected.push("</IfModule>");
    } else {
        expected.remove(0);
    }
    let mut last_number = first_number;
    for rule in expected {
        let mut next_entry = entries.get(*cursor).map(|(n, l)| (*n, l.as_str()));
        if let Some((n, _)) = next_entry {
            *cursor += 1;
            last_number = n;
        } else {
            last_number += 1;
        }
        if rule == "RewriteBase /"
            && matches!(
                next_entry,
                Some((
                    _,
                    "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]"
                ))
            )
        {
            next_entry = entries.get(*cursor).map(|(n, l)| (*n, l.as_str()));
            if let Some((n, _)) = next_entry {
                *cursor += 1;
                last_number = n;
            } else {
                last_number += 1;
            }
        }
        if next_entry.map(|(_, l)| l) != Some(rule) {
            return Err(format!(
                "line {last_number}: unsupported or incomplete WordPress rewrite block; hold migration"
            )
            .into());
        }
    }
    Ok(())
}

/// The rules of Laravel's own `public/.htaccess`, as shipped with versions
/// 5.0 to 13, which put the same groups in different orders. The first one,
/// the front controller, is what a Laravel site cannot do without; those in
/// `LARAVEL_SLASHES` take a trailing slash off.
const LARAVEL_RULES: [&[&str]; 7] = [
    &[
        "RewriteCond %{REQUEST_FILENAME} !-d",
        "RewriteCond %{REQUEST_FILENAME} !-f",
        "RewriteRule ^ index.php [L]",
    ],
    // `/users/` becomes `/users` unless it is a folder.
    &[
        "RewriteCond %{REQUEST_FILENAME} !-d",
        "RewriteCond %{REQUEST_URI} (.+)/$",
        "RewriteRule ^ %1 [L,R=301]",
    ],
    // Laravel 13: a POST stays a POST.
    &[
        "RewriteCond %{REQUEST_FILENAME} !-d",
        "RewriteCond %{REQUEST_URI} (.+)/$",
        "RewriteRule ^ %1 [L,R=308,NE]",
    ],
    &[
        "RewriteCond %{REQUEST_FILENAME} !-d",
        "RewriteRule ^(.*)/$ /$1 [L,R=301]",
    ],
    &["RewriteRule ^(.*)/$ /$1 [L,R=301]"],
    // nginx passes these headers to PHP by itself.
    &[
        "RewriteCond %{HTTP:Authorization} .",
        "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]",
    ],
    &[
        "RewriteCond %{HTTP:x-xsrf-token} .",
        "RewriteRule .* - [E=HTTP_X_XSRF_TOKEN:%{HTTP:X-XSRF-Token}]",
    ],
];
const LARAVEL_SLASHES: std::ops::RangeInclusive<usize> = 1..=4;
const LARAVEL_SLASH_308: usize = 2;

/// What Laravel's block asks for besides its front controller.
struct LaravelBlock {
    listings_off: bool,
    /// The redirect that takes a trailing slash off, as nginx writes it.
    slash_redirect: Option<&'static str>,
}

/// Whether the block opened just before `rest` is Laravel's: WordPress's
/// starts with `RewriteBase`, or an Authorization rule without a condition.
fn starts_laravel_block(rest: &[(usize, String)]) -> bool {
    let line = |i: usize| rest.get(i).map_or("", |(_, l)| l.as_str());
    line(0) == "<IfModule mod_negotiation.c>"
        || (line(0) == "RewriteEngine On" && line(1).starts_with("RewriteCond "))
}

fn consume_laravel_block(
    first_number: usize,
    entries: &[(usize, String)],
    cursor: &mut usize,
) -> Result<LaravelBlock> {
    let line = |i: usize| entries.get(i).map(|(_, l)| l.as_str());
    let hold = |i: usize| -> Box<dyn std::error::Error + Send + Sync> {
        let number = entries
            .get(i)
            .or(entries.last())
            .map_or(first_number, |(n, _)| *n);
        format!("line {number}: unsupported or incomplete Laravel rewrite block; hold migration")
            .into()
    };
    let mut block = LaravelBlock {
        listings_off: false,
        slash_redirect: None,
    };
    if line(*cursor) == Some("<IfModule mod_negotiation.c>") {
        match line(*cursor + 1) {
            Some("Options -MultiViews") => {}
            Some("Options -MultiViews -Indexes") => block.listings_off = true,
            _ => return Err(hold(*cursor + 1)),
        }
        if line(*cursor + 2) != Some("</IfModule>") {
            return Err(hold(*cursor + 2));
        }
        *cursor += 3;
    }
    if line(*cursor) != Some("RewriteEngine On") {
        return Err(hold(*cursor));
    }
    *cursor += 1;
    let mut seen = [false; LARAVEL_RULES.len()];
    while line(*cursor) != Some("</IfModule>") {
        let group = LARAVEL_RULES
            .iter()
            .position(|rules| {
                rules
                    .iter()
                    .enumerate()
                    .all(|(i, rule)| line(*cursor + i) == Some(*rule))
            })
            .ok_or_else(|| hold(*cursor))?;
        let slashes = LARAVEL_SLASHES.contains(&group);
        if seen[group] || (slashes && block.slash_redirect.is_some()) {
            return Err(hold(*cursor));
        }
        seen[group] = true;
        if slashes {
            // `return` sends its text as it is, so the 308 takes the address
            // from the request, never decoded, and never one that starts with
            // `//` (a browser would leave the site).
            block.slash_redirect = Some(if group == LARAVEL_SLASH_308 {
                r"if ($request_uri ~ ^(/[^/?\x5c][^?]*)/(\?.*)?$) { return 308 $1$2; }"
            } else {
                "rewrite ^(.+)/$ $1 permanent;"
            });
        }
        *cursor += LARAVEL_RULES[group].len();
    }
    if !seen[0] {
        return Err(hold(*cursor));
    }
    *cursor += 1;
    Ok(block)
}

/// Translates a bounded root `.htaccess` into deterministic nginx server/PHP directives,
/// matching `lab/web_plan.py`'s `htaccess_plan` rules and rejecting unknown directives.
pub fn plan_htaccess(source: &[u8]) -> Result<HtaccessPlan> {
    let entries = normalize_directives(source)?;
    let mut indexes: Vec<String> = Vec::new();
    let mut listings_off = false;
    let mut wordpress = false;
    let mut laravel: Option<LaravelBlock> = None;

    let mut cursor = 0;
    while cursor < entries.len() {
        let (number, ref line) = entries[cursor];
        cursor += 1;
        let words: Vec<&str> = line.split(' ').collect();
        let name = words[0].to_ascii_lowercase();
        let args = &words[1..];
        if name == "options" && args == ["-Indexes"] {
            listings_off = true;
        } else if name == "directoryindex"
            && !args.is_empty()
            && args.iter().all(|arg| is_valid_index_token(arg))
        {
            indexes.extend(args.iter().map(|s| (*s).to_string()));
        } else if !wordpress
            && laravel.is_none()
            && line == "<IfModule mod_rewrite.c>"
            && starts_laravel_block(&entries[cursor..])
        {
            let block = consume_laravel_block(number, &entries, &mut cursor)?;
            listings_off |= block.listings_off;
            laravel = Some(block);
        } else if !wordpress
            && laravel.is_none()
            && (line == "<IfModule mod_rewrite.c>" || line == "RewriteEngine On")
        {
            consume_wordpress_block(number, line, &entries, &mut cursor)?;
            wordpress = true;
        } else {
            return Err(
                format!("line {number}: unsupported .htaccess rule; hold migration").into(),
            );
        }
    }

    let mut lines = Vec::new();
    if listings_off {
        lines.push("autoindex off;".to_string());
    }
    if (wordpress || laravel.is_some()) && indexes.is_empty() {
        indexes = vec!["index.php".to_string(), "index.html".to_string()];
    }
    if !indexes.is_empty() {
        lines.push(format!("index {};", indexes.join(" ")));
    }
    let mut php_try_files = "try_files $uri =404;".to_string();
    if wordpress {
        lines.extend([
            "fastcgi_pass_request_headers on;".to_string(),
            "location / { try_files $uri $uri/ @adios_wordpress; }".to_string(),
            "location @adios_wordpress {".to_string(),
            "    if (!-f $document_root/index.php) { return 404; }".to_string(),
            "    rewrite ^ /index.php last;".to_string(),
            "}".to_string(),
        ]);
        php_try_files = "try_files $uri @adios_wordpress;".to_string();
    }
    if let Some(block) = laravel {
        lines.extend([
            "fastcgi_pass_request_headers on;".to_string(),
            "location / { try_files $uri $uri/ @adios_laravel; }".to_string(),
            "location @adios_laravel {".to_string(),
            "    if (!-f $document_root/index.php) { return 404; }".to_string(),
        ]);
        if let Some(redirect) = block.slash_redirect {
            lines.push(format!("    {redirect}"));
        }
        lines.extend([
            "    rewrite ^ /index.php last;".to_string(),
            "}".to_string(),
        ]);
        php_try_files = "try_files $uri @adios_laravel;".to_string();
    }
    Ok(HtaccessPlan {
        server: lines.join("\n"),
        php_try_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDPRESS: &str = "RewriteEngine On\n\
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n\
RewriteBase /\n\
RewriteRule ^index\\.php$ - [L]\n\
RewriteCond %{REQUEST_FILENAME} !-f\n\
RewriteCond %{REQUEST_FILENAME} !-d\n\
RewriteRule . /index.php [L]\n";

    #[test]
    fn converts_wordpress_and_indexes() {
        let source = format!("Options -Indexes\n<IfModule mod_rewrite.c>\n{WORDPRESS}</IfModule>");
        let plan = plan_htaccess(source.as_bytes()).unwrap();
        assert!(plan.server.contains("autoindex off;"));
        assert!(plan.server.contains("index index.php index.html;"));
        assert!(plan.server.contains("location @adios_wordpress"));
        assert_eq!(plan.php_try_files, "try_files $uri @adios_wordpress;");
    }

    /// `public/.htaccess` of Laravel 11 and 12.
    const LARAVEL: &str = "<IfModule mod_rewrite.c>
    <IfModule mod_negotiation.c>
        Options -MultiViews -Indexes
    </IfModule>

    RewriteEngine On

    # Handle Authorization Header
    RewriteCond %{HTTP:Authorization} .
    RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]

    # Handle X-XSRF-Token Header
    RewriteCond %{HTTP:x-xsrf-token} .
    RewriteRule .* - [E=HTTP_X_XSRF_TOKEN:%{HTTP:X-XSRF-Token}]

    # Redirect Trailing Slashes If Not A Folder...
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_URI} (.+)/$
    RewriteRule ^ %1 [L,R=301]

    # Send Requests To Front Controller...
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
</IfModule>
";

    /// Laravel 5.3 (the Authorization rule last) and 5.0 (no conditions on
    /// trailing slashes).
    const LARAVEL_5_3: &str = "<IfModule mod_rewrite.c>
    <IfModule mod_negotiation.c>
        Options -MultiViews
    </IfModule>
    RewriteEngine On
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteRule ^(.*)/$ /$1 [L,R=301]
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
    RewriteCond %{HTTP:Authorization} .
    RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
</IfModule>
";

    #[test]
    fn converts_laravel_of_every_version() {
        let plan = plan_htaccess(LARAVEL.as_bytes()).unwrap();
        for line in [
            "autoindex off;",
            "index index.php index.html;",
            "location / { try_files $uri $uri/ @adios_laravel; }",
            "    rewrite ^(.+)/$ $1 permanent;",
            "    rewrite ^ /index.php last;",
        ] {
            assert!(plan.server.lines().any(|l| l == line), "{line}");
        }
        assert_eq!(plan.php_try_files, "try_files $uri @adios_laravel;");
        let old = plan_htaccess(LARAVEL_5_3.as_bytes()).unwrap();
        assert!(!old.server.contains("autoindex"));
        assert!(old.server.contains("rewrite ^(.+)/$ $1 permanent;"));
        let first = LARAVEL_5_3.replacen("    RewriteCond %{REQUEST_FILENAME} !-d\n", "", 1);
        assert_eq!(plan_htaccess(first.as_bytes()).unwrap(), old);
        // 13 keeps the request's method, the rest is the same.
        let newest = LARAVEL.replace("%1 [L,R=301]", "%1 [L,R=308,NE]");
        assert_eq!(
            plan_htaccess(newest.as_bytes()).unwrap().server,
            plan.server.replace(
                "rewrite ^(.+)/$ $1 permanent;",
                r"if ($request_uri ~ ^(/[^/?\x5c][^?]*)/(\?.*)?$) { return 308 $1$2; }"
            )
        );
        // Trailing slashes stay when the rule was taken out.
        let kept = LARAVEL.replace(
            "    RewriteCond %{REQUEST_URI} (.+)/$\n    RewriteRule ^ %1 [L,R=301]\n",
            "",
        );
        let kept = kept.replacen(
            "If Not A Folder...\n    RewriteCond %{REQUEST_FILENAME} !-d\n",
            "\n",
            1,
        );
        assert!(!plan_htaccess(kept.as_bytes())
            .unwrap()
            .server
            .contains("permanent"));
    }

    #[test]
    fn holds_changed_laravel_rules() {
        let front = "    RewriteRule ^ index.php [L]\n";
        for bad in [
            LARAVEL.replace(front, ""),
            LARAVEL.replace(front, "    RewriteRule ^ app.php [L]\n"),
            LARAVEL.replace("</IfModule>\n\n", "\n"),
            LARAVEL.replace("-MultiViews -Indexes", "+Indexes"),
            LARAVEL.replace(
                front,
                &format!("{front}    RewriteRule ^old$ /new [R=301]\n"),
            ),
            LARAVEL
                .trim_end()
                .trim_end_matches("</IfModule>")
                .to_string(),
            // Two rules for trailing slashes, and one with other flags.
            LARAVEL.replace(
                front,
                &format!("{front}    RewriteRule ^(.*)/$ /$1 [L,R=301]\n"),
            ),
            LARAVEL.replace("%1 [L,R=301]", "%1 [L,R=308]"),
            format!("{LARAVEL}Require valid-user\n"),
            format!("{LARAVEL}{LARAVEL}"),
        ] {
            let err = plan_htaccess(bad.as_bytes()).unwrap_err().to_string();
            assert!(err.starts_with("line "), "{err}");
        }
    }

    #[test]
    fn holds_unrecognized_directives() {
        for bad in [
            "Require valid-user",
            "DirectoryIndex disabled",
            "DirectoryIndex x;include",
            "RewriteEngine On",
        ] {
            assert!(plan_htaccess(bad.as_bytes()).is_err());
        }
    }
}
