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

/// Translates a bounded root `.htaccess` into deterministic nginx server/PHP directives,
/// matching `lab/web_plan.py`'s `htaccess_plan` rules and rejecting unknown directives.
pub fn plan_htaccess(source: &[u8]) -> Result<HtaccessPlan> {
    let entries = normalize_directives(source)?;
    let mut indexes: Vec<String> = Vec::new();
    let mut listings_off = false;
    let mut wordpress = false;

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
        } else if !wordpress && (line == "<IfModule mod_rewrite.c>" || line == "RewriteEngine On") {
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
    if wordpress && indexes.is_empty() {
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
