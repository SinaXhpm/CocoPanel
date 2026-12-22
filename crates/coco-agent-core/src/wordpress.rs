//! WordPress sites of an account, managed with WP-CLI: found in its sites'
//! folders, installed, updated and checked. Everything runs as the account's
//! user in its slice. WP-CLI loads the site's own code, so what it prints is
//! the account's word, never the server's.

use crate::appjobs::{shell, AppJob, JOB};
use crate::db::DbEngine;
use crate::protocol::DomainKind;
use crate::render::AccountPaths;
use crate::sitesettings::{www_name, Rewrite, SiteSettings, WwwMode};
use crate::state::{AccountRecord, DatabaseBinding};
use crate::validate::normalize_domain;
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The pinned release that `deploy/wordpress/wp-cli.sh` puts there.
pub const WP_CLI: &str = "/usr/local/lib/coco/wp-cli.phar";
/// The log of the account's last task, in its home.
pub const LOG: &str = ".coco-wordpress.log";
/// What an install must not show other users in its arguments: the database
/// password, then the title, name and address of the first login, one a line.
pub const INPUT: &str = ".coco-wordpress-in";

/// Every script starts with the PHP program and the site's folder. WP-CLI
/// reads settings from the folder it is started in and those above, so that
/// is the root folder. The language of its messages is not the site's.
const WP: &str = r#"php=$1 at=$2; shift 2
cd / || exit 1
set -f
more=
wp() { "$php" -d memory_limit=-1 $more /usr/local/lib/coco/wp-cli.phar --path="$at" --no-color "$@"; }
"#;

/// Prints `<has settings>\t<version>\t<folder>` for every WordPress in the
/// given folders and two levels below.
const FIND: &str = r#"for d; do
  for s in "$d" "$d"/*/ "$d"/*/*/; do
    s=${s%/}; v=$s/wp-includes/version.php
    if [ ! -f "$v" ] || [ ! -f "$s/wp-load.php" ]; then continue; fi
    c=no
    if [ -f "$s/wp-config.php" ] || [ -f "${s%/*}/wp-config.php" ]; then c=yes; fi
    printf '%s\t%s\t%s\n' "$c" "$(sed -n 's/^[$]wp_version *= *["'\'']\([0-9A-Za-z.-]*\).*/\1/p' "$v" | head -n 1)" "$s"
  done
done"#;

/// `$1`: [`SITE_PHP`]. The site's plugins and themes stay out of it, so a
/// broken one does not hide what is wrong.
const INFO: &str = r#"code=$1
if ! site=$(wp --skip-plugins --skip-themes eval "$code" 2>&1); then
  printf '== error\n%s\n' "$site"; exit 0
fi
printf '== site\n%s\n' "$site"
part() { printf '\n== %s\n' "$1"; shift; wp --skip-plugins --skip-themes "$@" --format=json 2> /dev/null; echo; }
part updates core check-update --fields=version,update_type
part plugins plugin list --fields=name,title,status,version,update,update_version,auto_update
part themes theme list --fields=name,title,status,version,update,update_version,auto_update"#;

const SITE_PHP: &str = r#"echo "\n" . wp_json_encode( array(
  'version' => $GLOBALS['wp_version'], 'url' => home_url(), 'title' => get_option( 'blogname' ),
  'locale' => get_locale(), 'multisite' => is_multisite(), 'debug' => defined( 'WP_DEBUG' ) && WP_DEBUG,
  'maintenance' => file_exists( ABSPATH . '.maintenance' ),
  'core_fixed' => defined( 'WP_AUTO_UPDATE_CORE' ) ? WP_AUTO_UPDATE_CORE : null,
  'core_minor' => get_site_option( 'auto_update_core_minor', 'enabled' ),
  'core_major' => get_site_option( 'auto_update_core_major', 'unset' ),
  'admins' => array_map( function ( $u ) { return array( 'id' => (int) $u->ID, 'login' => $u->user_login, 'email' => $u->user_email ); },
    get_users( array( 'role' => 'administrator', 'number' => 100 ) ) ),
) ) . "\n";"#;

/// `$1`: what to do. Commands show in the log, except those that are given
/// or print a secret. A step that fails does not keep the next from its
/// turn, but the task counts as failed.
const TASK: &str = r#"op=$1; shift
dir=$at bad=0
try() { echo "-- $*"; "$@" || bad=1; }
case $op in
install) # address, language, form of its pages' addresses, database, its user
  url=$1 locale=$2 pages=$3 db=$4 dbuser=$5 new=$HOME/.coco-wordpress-new
  { IFS= read -r password; IFS= read -r title; IFS= read -r user; IFS= read -r email; } < "$HOME/.coco-wordpress-in" || exit 1
  if_empty() {
    if ls -A -- "$dir" 2> /dev/null | grep -qvxE '\.well-known|cgi-bin'; then
      echo "There are files in the site's folder already. Move them away first, or choose another folder."
      exit 1
    fi
  }
  if_empty
  # Out of visitors' reach until it is done: whoever opens a WordPress that
  # is not set up yet can make it theirs.
  at=$new
  set -e
  # Without readline, PHP takes the answers below as they are, not as if
  # somebody typed them.
  more='-d disable_functions=readline'
  rm -rf -- "$new"
  mkdir -m 700 -- "$new"
  wp core download
  printf '%s\n' "$password" | wp config create --dbname="$db" --dbuser="$dbuser" --dbcharset=utf8mb4 --prompt=dbpass > /dev/null
  chmod 600 "$new/wp-config.php"
  echo "Setting up the site."
  # It prints the first password, which nobody needs: the panel makes one.
  printf '%s\n' "$title" "$user" "$email" |
    wp core install --url="$url" --prompt=title,admin_user,admin_email --skip-email > /dev/null
  wp rewrite structure "$pages"
  if [ "$locale" != en_US ] && ! wp language core install "$locale" --activate; then
    echo "The language $locale could not be installed, so the site is in English. Choose another in its settings."
  fi
  if_empty
  mkdir -p -- "$dir"
  find "$new" -mindepth 1 -maxdepth 1 -exec mv -t "$dir" -- {} +
  echo "WordPress is ready at $url" ;;
update) # WordPress itself: -, minor or latest; plugins and themes: -, all or names
  case $1 in
  minor) try wp core update --minor ;;
  latest) try wp core update ;;
  esac
  if [ "$1" != - ]; then try wp core update-db; fi
  for kind in plugin theme; do
    shift
    case $1 in
    -) ;;
    all) try wp $kind update --all ;;
    *) try wp $kind update $(printf %s "$1" | tr , ' ') ;;
    esac
  done
  try wp language core update
  try wp language plugin update --all
  try wp language theme update --all ;;
plugin | theme)
  verb=$1; shift
  case $op-$verb in
  plugin-deactivate)
    echo "-- wp plugin deactivate $*"
    if ! wp plugin deactivate "$@"; then
      echo "Once more, without running the site's plugins."
      wp --skip-plugins --skip-themes plugin deactivate "$@" || bad=1
    fi ;;
  plugin-delete) try wp plugin uninstall "$@" --deactivate ;;
  *) try wp $op "$verb" "$@" ;;
  esac ;;
maintenance)
  # WordPress ignores the file ten minutes after the time in it.
  if [ "$1" = on ]; then
    printf '<?php $upgrading = time();\n' > "$dir/.maintenance" || bad=1
    echo "Visitors see that the site is being worked on."
  else
    rm -f -- "$dir/.maintenance" || bad=1
    echo "Visitors see the site."
  fi ;;
auto-updates)
  if ! wp --skip-plugins --skip-themes eval "$1"; then bad=1; fi
  if wp config has WP_AUTO_UPDATE_CORE; then
    echo "wp-config.php sets WP_AUTO_UPDATE_CORE, which decides about updates of WordPress itself."
  fi ;;
verify)
  try wp core verify-checksums
  try wp --skip-plugins --skip-themes plugin verify-checksums --all
  echo "Themes, and plugins that are not from wordpress.org, have no checksums to compare with." ;;
address)
  new=$1
  for c in WP_HOME WP_SITEURL; do
    if wp config has $c; then
      echo "wp-config.php sets the address itself, in $c. Change or remove it there first."
      exit 1
    fi
  done
  old=$(wp --skip-plugins --skip-themes option get home) || exit 1
  case $old in
  "$new") echo "The site has this address already."; exit 0 ;;
  http://?* | https://?*) ;;
  *) echo "The site's address is not one that can be replaced: $old"; exit 1 ;;
  esac
  try wp --skip-plugins --skip-themes search-replace "$old" "$new" --all-tables-with-prefix --skip-columns=guid --report-changed-only
  try wp --skip-plugins --skip-themes cache flush
  try wp rewrite flush ;;
esac
exit $bad"#;

/// Whatever became of an install, its secrets and its half-made site go.
const TIDY: &str = r#"rm -rf -- "$1/.coco-wordpress-in" "$1/.coco-wordpress-new""#;

/// Which updates of WordPress itself install themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoCore {
    Off,
    /// 6.8.1 to 6.8.2: WordPress's own default.
    Minor,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreUpdate {
    Minor,
    Latest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verb {
    Install,
    Activate,
    Deactivate,
    Delete,
}

/// What an account's background job does to one site.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    tag = "Op",
    rename_all = "kebab-case",
    rename_all_fields = "PascalCase",
    deny_unknown_fields
)]
pub enum WpTask {
    Install {
        title: String,
        admin_user: String,
        admin_email: String,
        #[serde(default)]
        locale: Option<String>,
        /// A MariaDB database the account has, with its user.
        db_name: String,
        db_password: String,
    },
    /// `["*"]` updates all plugins or themes.
    Update {
        #[serde(default)]
        core: Option<CoreUpdate>,
        #[serde(default)]
        plugins: Vec<String>,
        #[serde(default)]
        themes: Vec<String>,
    },
    Plugins {
        verb: Verb,
        names: Vec<String>,
        /// Turn on what was installed.
        #[serde(default)]
        activate: bool,
    },
    Themes {
        verb: Verb,
        names: Vec<String>,
        #[serde(default)]
        activate: bool,
    },
    Maintenance {
        on: bool,
    },
    /// What is left out stays as it is.
    AutoUpdates {
        #[serde(default)]
        core: Option<AutoCore>,
        #[serde(default)]
        plugins: Option<bool>,
        #[serde(default)]
        themes: Option<bool>,
    },
    /// Compares WordPress and its plugins with what wordpress.org published.
    Verify {},
    /// Gives the site the address its domain has now, everywhere in its
    /// database: after it got a certificate, or moved.
    Address {},
}

/// A WordPress, or the place for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpSite {
    pub domain: String,
    /// The folder below the domain's, or "" for the domain itself.
    pub path: String,
    pub dir: String,
    pub php: String,
    pub url: String,
    /// Whether the web server gives the site what is no file.
    pub front: bool,
}

/// A folder below a site's: at most two names, which need no quoting in an
/// address.
fn is_site_path(p: &str) -> bool {
    p.is_empty()
        || p.split('/').count() <= 2
            && p.split('/').all(|s| {
                (1..=64).contains(&s.len())
                    && s.as_bytes()[0].is_ascii_alphanumeric()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
}

/// The name of a plugin or theme: its folder, and its address at
/// wordpress.org. Without `/` it is never a file or an address.
fn is_slug(s: &str) -> bool {
    (1..=120).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn check_names(names: &[String], from_wordpress_org: bool) -> Result<()> {
    if names.is_empty() || names.len() > 50 {
        return Err("name 1 to 50 plugins or themes".into());
    }
    for n in names {
        // WP-CLI takes a name such as x.zip for a file.
        if !is_slug(n) || from_wordpress_org && n.contains('.') {
            return Err(format!("{n:?} is not the name of a plugin or theme").into());
        }
    }
    Ok(())
}

fn is_locale(l: &str) -> bool {
    let mut parts = l.split('_');
    let word = |s: Option<&str>, min: usize, max: usize, upper: bool| {
        s.is_none_or(|s| {
            (min..=max).contains(&s.len())
                && s.bytes().all(|b| {
                    if upper {
                        b.is_ascii_uppercase()
                    } else {
                        b.is_ascii_lowercase() || b.is_ascii_digit()
                    }
                })
        })
    };
    !l.is_empty()
        && word(parts.next(), 2, 3, false)
        && word(parts.next(), 2, 2, true)
        && word(parts.next(), 2, 10, false)
        && parts.next().is_none()
}

/// One line of text, as a person writes it.
fn check_text(what: &str, s: &str, max: usize) -> Result<()> {
    if s.trim().is_empty() || s.chars().count() > max || s.chars().any(char::is_control) {
        return Err(format!("{what} is one line of 1 to {max} characters").into());
    }
    Ok(())
}

impl WpSite {
    pub fn of(
        paths: &AccountPaths,
        rec: &AccountRecord,
        domain: &str,
        path: &str,
    ) -> Result<WpSite> {
        let domain = normalize_domain(domain)?;
        let dom = rec
            .all_domains()
            .into_iter()
            .find(|d| d.domain == domain && d.kind != DomainKind::Redirect)
            .ok_or("the account has no site with this domain")?;
        if !is_site_path(path) {
            return Err("the folder is a name such as blog, or two such as shop/blog".into());
        }
        let php = dom
            .php_version
            .as_deref()
            .ok_or("turn PHP on for this domain first")?;
        let settings = SiteSettings::of(rec, &dom);
        let www = settings.www == WwwMode::Www;
        let host = www_name(rec, &dom)
            .filter(|_| www)
            .unwrap_or_else(|| domain.clone());
        let scheme = if dom.has_tls { "https" } else { "http" };
        let below = if path.is_empty() {
            String::new()
        } else {
            format!("/{path}")
        };
        Ok(WpSite {
            dir: format!("{}/{}{below}", paths.home_dir, dom.docroot_rel),
            php: paths.php_cli_path(php),
            url: format!("{scheme}://{host}{below}"),
            // Below a folder, the domain's own index.php gets it.
            front: path.is_empty() && settings.rewrite == Rewrite::Auto,
            path: path.to_string(),
            domain,
        })
    }

    fn script(&self, script: &str, args: &[&str]) -> Vec<String> {
        let all = [&[self.php.as_str(), self.dir.as_str()], args].concat();
        shell(&format!("{WP}{script}"), "coco-wordpress", &all)
    }

    /// Reads what the site is and has; see [`parse_info`].
    pub fn info_command(&self) -> Vec<String> {
        self.script(INFO, &[SITE_PHP])
    }

    /// Gives a user of the site a new password, which it prints.
    pub fn password_command(&self, user: u64) -> Vec<String> {
        let script =
            r#"wp --skip-plugins --skip-themes user reset-password "$1" --skip-email --porcelain"#;
        self.script(script, &[&user.to_string()])
    }

    /// The background job of a task, and what [`INPUT`] has to hold for it.
    pub fn task(
        &self,
        paths: &AccountPaths,
        rec: &AccountRecord,
        task: &WpTask,
    ) -> Result<(AppJob, Option<String>)> {
        let mut input = None;
        let mut args: Vec<String> = Vec::new();
        let mut max_secs = 1800;
        match task {
            WpTask::Install {
                title,
                admin_user,
                admin_email,
                locale,
                db_name,
                db_password,
            } => {
                check_text("the title", title, 200)?;
                // What WordPress itself allows in a name.
                if !(1..=60).contains(&admin_user.len())
                    || admin_user.trim() != admin_user
                    || !admin_user
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" _.-@".contains(&b))
                {
                    return Err("the login name is 1 to 60 letters, digits and _ . - @".into());
                }
                check_text("the email address", admin_email, 100)?;
                if admin_email.split('@').filter(|p| !p.is_empty()).count() != 2
                    || admin_email.contains(char::is_whitespace)
                {
                    return Err("this is not an email address".into());
                }
                let locale = locale.as_deref().unwrap_or("en_US");
                if !is_locale(locale) {
                    return Err("the language is a code such as en_US, de_DE or fa_IR".into());
                }
                if let Some(app) = rec.apps.iter().find(|a| self.is_behind(&a.domain, &a.path)) {
                    return Err(format!("the app {} answers this address", app.name).into());
                }
                let db = rec
                    .databases
                    .iter()
                    .find(|d| {
                        d.engine == DbEngine::MariaDb
                            && d.db_name == *db_name
                            && d.host == "localhost"
                    })
                    .ok_or("the account has no MariaDB database with this name")?;
                check_text("the database password", db_password, 128)?;
                input = Some(format!(
                    "{db_password}\n{}\n{admin_user}\n{admin_email}\n",
                    title.trim()
                ));
                let DatabaseBinding { db_user, .. } = db;
                let pages = if self.front {
                    "/%postname%/"
                } else {
                    "/index.php/%postname%/"
                };
                args.extend(
                    ["install", &self.url, locale, pages, db_name, db_user].map(String::from),
                );
            }
            WpTask::Update {
                core,
                plugins,
                themes,
            } => {
                if core.is_none() && plugins.is_empty() && themes.is_empty() {
                    return Err("say what to update".into());
                }
                args.push("update".into());
                args.push(
                    match core {
                        None => "-",
                        Some(CoreUpdate::Minor) => "minor",
                        Some(CoreUpdate::Latest) => "latest",
                    }
                    .into(),
                );
                for names in [plugins, themes] {
                    args.push(match names.as_slice() {
                        [] => "-".into(),
                        [all] if all == "*" => "all".into(),
                        names => {
                            check_names(names, false)?;
                            // `all` is a word of ours; no plugin has it alone.
                            names.join(",")
                        }
                    });
                }
            }
            WpTask::Plugins {
                verb,
                names,
                activate,
            }
            | WpTask::Themes {
                verb,
                names,
                activate,
            } => {
                let theme = matches!(task, WpTask::Themes { .. });
                check_names(names, *verb == Verb::Install)?;
                if theme && *verb == Verb::Deactivate {
                    return Err("activate another theme instead".into());
                }
                if theme && names.len() > 1 && (*verb == Verb::Activate || *activate) {
                    return Err("a site has one theme at a time".into());
                }
                let word = match verb {
                    Verb::Install => "install",
                    Verb::Activate => "activate",
                    Verb::Deactivate => "deactivate",
                    Verb::Delete => "delete",
                };
                args.push(if theme { "theme" } else { "plugin" }.into());
                args.push(word.into());
                args.extend(names.iter().cloned());
                if *activate && *verb == Verb::Install {
                    args.push("--activate".into());
                }
            }
            WpTask::Maintenance { on } => {
                args.extend(["maintenance", if *on { "on" } else { "off" }].map(String::from));
            }
            WpTask::AutoUpdates {
                core,
                plugins,
                themes,
            } => {
                let code = auto_update_php(*core, *plugins, *themes);
                if code.is_empty() {
                    return Err("say which updates to change".into());
                }
                args.extend(["auto-updates".to_string(), code]);
            }
            WpTask::Verify {} => args.push("verify".into()),
            WpTask::Address {} => {
                args.extend(["address", &self.url].map(String::from));
                max_secs = 3600; // a large database
            }
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut command = shell(JOB, "coco-job", &[&paths.home_dir, LOG]);
        command.extend(self.script(TASK, &args));
        let job = AppJob {
            command,
            env: environment(paths),
            max_secs,
            before: None,
            after: input
                .is_some()
                .then(|| shell(TIDY, "coco-tidy", &[&paths.home_dir])),
            podman: false,
        };
        Ok((job, input))
    }

    /// Whether an app at `path` of `domain` gets this site's visitors.
    fn is_behind(&self, domain: &str, path: &str) -> bool {
        let app = path.trim_matches('/');
        self.domain == domain
            && (app.is_empty()
                || self
                    .path
                    .strip_prefix(app)
                    .is_some_and(|r| r.is_empty() || r.starts_with('/')))
    }
}

/// The settings WordPress's own pages change. Plugins that come later are
/// not in its list, as there.
fn auto_update_php(core: Option<AutoCore>, plugins: Option<bool>, themes: Option<bool>) -> String {
    let mut php = String::new();
    if let Some(core) = core {
        for (name, on) in [
            ("minor", core != AutoCore::Off),
            ("major", core == AutoCore::All),
        ] {
            let value = if on { "enabled" } else { "disabled" };
            php.push_str(&format!(
                "update_site_option( 'auto_update_core_{name}', '{value}' ); echo \"WordPress, {name} versions: {value}\\n\"; "
            ));
        }
    }
    if plugins.is_some() {
        php.push_str("require_once ABSPATH . 'wp-admin/includes/plugin.php'; ");
    }
    for (what, list, on) in [
        ("plugins", "get_plugins()", plugins),
        ("themes", "wp_get_themes()", themes),
    ] {
        if let Some(on) = on {
            let value = if on {
                format!("array_map( 'strval', array_keys( {list} ) )")
            } else {
                "array()".to_string()
            };
            php.push_str(&format!(
                "update_site_option( 'auto_update_{what}', {value} ); echo \"{what}: {}\\n\"; ",
                if on { "enabled" } else { "disabled" }
            ));
        }
    }
    php
}

/// What WP-CLI needs around it. The account's own settings and packages for
/// WP-CLI stay out: they may send its commands to another server.
pub fn environment(paths: &AccountPaths) -> Vec<(String, String)> {
    [
        ("HOME", paths.home_dir.as_str()),
        ("LANG", "C.UTF-8"),
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("TMPDIR", &paths.tmp_dir),
        ("WP_CLI_CONFIG_PATH", "/nonexistent/config.yml"),
        ("WP_CLI_PACKAGES_DIR", "/nonexistent/"),
        ("WP_CLI_DISABLE_AUTO_CHECK_UPDATE", "1"),
        ("WP_CLI_AUTOCORRECT", "0"),
    ]
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .to_vec()
}

/// The folders of the account's sites, each with the domain it is told by:
/// the first that has it.
fn site_folders(paths: &AccountPaths, rec: &AccountRecord) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for d in rec.all_domains() {
        let dir = format!("{}/{}", paths.home_dir, d.docroot_rel);
        if d.kind != DomainKind::Redirect
            && !d.docroot_rel.is_empty()
            && !out.iter().any(|(have, _)| *have == dir)
        {
            out.push((dir, d.domain));
        }
    }
    out
}

/// Looks for WordPress in the account's sites; see [`parse_found`].
pub fn find_command(paths: &AccountPaths, rec: &AccountRecord) -> Vec<String> {
    let folders = site_folders(paths, rec);
    let dirs: Vec<&str> = folders.iter().map(|(dir, _)| dir.as_str()).collect();
    shell(FIND, "coco-find", &dirs)
}

/// The sites [`find_command`] printed. A site in the folder of a domain
/// belongs to that one, even if it is inside another domain's.
pub fn parse_found(paths: &AccountPaths, rec: &AccountRecord, out: &str) -> Vec<Value> {
    let folders = site_folders(paths, rec);
    let mut seen = Vec::new();
    let mut sites = Vec::new();
    for line in out.lines() {
        let mut f = line.splitn(3, '\t');
        let (Some(set_up), Some(version), Some(dir)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let place = folders
            .iter()
            .filter_map(|(root, domain)| {
                let below = dir.strip_prefix(root.as_str())?;
                let path = below.strip_prefix('/').unwrap_or(below);
                (below.is_empty() || below.starts_with('/')).then_some((root.len(), domain, path))
            })
            .max_by_key(|(len, ..)| *len);
        let Some((_, domain, path)) = place else {
            continue;
        };
        if !is_site_path(path) || seen.contains(&dir) || sites.len() == 100 {
            continue;
        }
        seen.push(dir);
        let url = WpSite::of(paths, rec, domain, path).map(|s| s.url);
        sites.push(json!({
            "domain": domain, "path": path, "version": cut(version, 40),
            "set_up": set_up == "yes", "address": url.unwrap_or_default(),
        }));
    }
    sites
}

fn cut(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The fields of `v` that are named, as short text.
fn texts(v: &Value, names: &[&str]) -> Value {
    let mut out = json!({});
    for n in names {
        out[n] = match &v[n] {
            Value::String(s) => json!(cut(s, 300)),
            Value::Number(x) => json!(x.to_string()),
            _ => json!(""),
        };
    }
    out
}

/// What [`WpSite::info_command`] printed, in a fixed form. The site's own
/// code could print anything, so only what is expected is taken over. A list
/// that is `null` could not be read.
pub fn parse_info(out: &str) -> Value {
    const PARTS: [&str; 5] = ["error", "site", "updates", "plugins", "themes"];
    let mut parts: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in out.lines() {
        let name = line.strip_prefix("== ").filter(|n| {
            PARTS.contains(n) && !parts.iter().any(|(have, _)| have == n) // the first counts
        });
        match (name, parts.last_mut()) {
            (Some(n), _) => parts.push((n, vec![])),
            (None, Some((_, lines))) => lines.push(line),
            (None, None) => {}
        }
    }
    let lines = |name: &str| parts.iter().find(|(n, _)| *n == name).map(|(_, l)| l);
    if let Some(error) = lines("error") {
        let said: Vec<&str> = error
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect();
        return json!({ "error": cut(&said.join(" "), 1000) });
    }
    // Warnings may come before the answer, which is the last line of its kind.
    let answer = |name: &str, list: bool| -> Option<Value> {
        lines(name)?.iter().rev().find_map(|l| {
            serde_json::from_str::<Value>(l).ok().filter(|v| {
                if list {
                    v.is_array()
                } else {
                    v.is_object()
                }
            })
        })
    };
    let Some(site) = answer("site", false) else {
        return json!({ "error": "the site did not answer" });
    };
    let list = |name: &str, fields: &[&str]| -> Value {
        answer(name, true).map_or(Value::Null, |v| {
            let items = v.as_array().into_iter().flatten().take(500);
            items.map(|x| texts(x, fields)).collect()
        })
    };
    let mut v = texts(&site, &["version", "url", "title", "locale"]);
    for flag in ["multisite", "debug", "maintenance"] {
        v[flag] = json!(site[flag] == json!(true));
    }
    // The constant in wp-config.php goes before the site's own settings.
    let on = |k: &str| site[k] == json!("enabled");
    v["auto_core"] = json!(match &site["core_fixed"] {
        Value::Bool(true) => "all",
        Value::Bool(false) => "off",
        Value::String(s) if s == "minor" => "minor",
        Value::String(_) => "all", // beta, rc, development and the like
        _ if on("core_major") => "all",
        _ if on("core_minor") => "minor",
        _ => "off",
    });
    let admins = site["admins"].as_array().into_iter().flatten();
    v["admins"] = admins
        .filter_map(|a| {
            let mut u = texts(a, &["login", "email"]);
            u["id"] = json!(a["id"].as_u64()?);
            Some(u)
        })
        .take(100)
        .collect();
    v["updates"] = list("updates", &["version", "update_type"]);
    let fields = [
        "name",
        "title",
        "status",
        "version",
        "update",
        "update_version",
        "auto_update",
    ];
    v["plugins"] = list("plugins", &fields);
    v["themes"] = list("themes", &fields);
    v
}

/// The password [`WpSite::password_command`] printed.
pub fn parse_password(out: &str) -> Result<String> {
    let last = out.lines().map(str::trim).rfind(|l| !l.is_empty());
    last.filter(|p| (12..=100).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_string)
        .ok_or_else(|| "the site did not make a password".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;
    use crate::policy::AgentPolicy;

    fn account() -> (AccountPaths, AccountRecord) {
        let mut policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        policy.system_php_version = None;
        let rec: AccountRecord = serde_json::from_value(json!({
            "account": "alice", "owner": "seller", "uid": 40000, "project": 100000,
            "domain": "alice.example", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": "8.4", "htaccess": null, "has_tls": true,
            "extra_domains": [
                {"domain": "shop.example", "kind": "addon", "docroot_rel": "public_html/shop", "php_version": "8.3",
                 "htaccess": null, "force_https": false, "has_tls": false, "redirect_target": null, "redirect_status": 301},
                {"domain": "files.example", "kind": "addon", "docroot_rel": "files", "php_version": null,
                 "htaccess": null, "force_https": false, "has_tls": false, "redirect_target": null, "redirect_status": 301},
                {"domain": "old.example", "kind": "redirect", "docroot_rel": "", "php_version": null,
                 "htaccess": null, "force_https": false, "has_tls": false,
                 "redirect_target": "https://alice.example/", "redirect_status": 301}
            ],
            "site_settings": {"alice.example": {"Www": "www"}},
            "databases": [{"engine": "mariadb", "db_name": "alice_wp", "db_user": "alice_wp", "host": "localhost"}],
            "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        (AccountPaths::for_account(&policy, &rec), rec)
    }

    fn install(title: &str, user: &str, email: &str, locale: Option<&str>) -> WpTask {
        WpTask::Install {
            title: title.into(),
            admin_user: user.into(),
            admin_email: email.into(),
            locale: locale.map(str::to_string),
            db_name: "alice_wp".into(),
            db_password: "Secret-123456789".into(),
        }
    }

    /// The arguments of a task after the PHP program and the folder.
    fn args(task: serde_json::Value) -> Result<Vec<String>> {
        let (paths, rec) = account();
        let site = WpSite::of(&paths, &rec, "alice.example", "").unwrap();
        let task: WpTask = serde_json::from_value(task)?;
        let (job, input) = site.task(&paths, &rec, &task)?;
        assert!(input.is_none() && job.after.is_none());
        assert_eq!(job.command[4..6], ["/home/alice", LOG]);
        assert_eq!(
            job.command[10..12],
            ["/usr/bin/php8.4", "/home/alice/public_html"]
        );
        Ok(job.command[12..].to_vec())
    }

    #[test]
    fn a_site_is_a_folder_of_one_of_the_accounts_domains() {
        let (paths, rec) = account();
        let of = |d: &str, p: &str| WpSite::of(&paths, &rec, d, p);
        let main = of("Alice.Example", "").unwrap();
        assert_eq!(
            (main.dir.as_str(), main.url.as_str()),
            ("/home/alice/public_html", "https://www.alice.example")
        );
        let blog = of("shop.example", "blog/2026").unwrap();
        assert_eq!(blog.php, "/usr/bin/php8.3");
        assert_eq!(
            (blog.dir.as_str(), blog.url.as_str()),
            (
                "/home/alice/public_html/shop/blog/2026",
                "http://shop.example/blog/2026"
            )
        );
        for (d, p) in [
            ("bob.example", ""),
            ("old.example", ""),
            ("files.example", ""), // no PHP
            ("alice.example", ".."),
            ("alice.example", "/etc"),
            ("alice.example", "a/../../b"),
            ("alice.example", "a//b"),
            ("alice.example", "a/b/c"),
            ("alice.example", ".git"),
            ("alice.example", "-rf"),
            ("alice.example", "a b"),
            ("alice.example", "a\nb"),
        ] {
            assert!(of(d, p).is_err(), "{d} {p:?}");
        }
    }

    #[test]
    fn an_install_keeps_its_secrets_out_of_the_arguments() {
        let (paths, mut rec) = account();
        let site = WpSite::of(&paths, &rec, "shop.example", "").unwrap();
        let task = install(
            " Tim's \"$HOME\" shop ",
            "tim",
            "tim@shop.example",
            Some("de_DE"),
        );
        let (job, input) = site.task(&paths, &rec, &task).unwrap();
        assert_eq!(
            input.unwrap(),
            "Secret-123456789\nTim's \"$HOME\" shop\ntim\ntim@shop.example\n"
        );
        let seen = format!("{:?} {:?}", job.command, job.env);
        assert!(!seen.contains("Secret-1") && !seen.contains("tim@"));
        assert_eq!(
            job.command[12..],
            [
                "install",
                "http://shop.example",
                "de_DE",
                "/%postname%/",
                "alice_wp",
                "alice_wp"
            ]
        );
        // Below a folder the web server asks the domain's own index.php, so
        // the pages of a site there go through its own by name.
        let below = WpSite::of(&paths, &rec, "shop.example", "blog").unwrap();
        let (below, _) = below.task(&paths, &rec, &task).unwrap();
        assert_eq!(below.command[15], "/index.php/%postname%/");
        // The file with them goes, however the job ends.
        let after = job.after.unwrap();
        assert!(after[2].contains(INPUT) && after[4] == "/home/alice");
        // The site is made out of reach, and only then moved.
        let script = &job.command[8];
        for arg in ["--title=", "--admin_user=", "--admin_email=", "--dbpass="] {
            assert!(!script.contains(arg), "{arg} shows in the process list");
        }
        let at = |s: &str| script.find(s).unwrap_or_else(|| panic!("{s}"));
        assert!(at("at=$new") < at("wp core download"));
        assert!(at("wp core install") < at("find \"$new\""));

        for (title, user, email, locale) in [
            ("", "tim", "tim@shop.example", None),
            ("a\nb", "tim", "tim@shop.example", None),
            ("Shop", "", "tim@shop.example", None),
            ("Shop", "tim\nx", "tim@shop.example", None),
            ("Shop", "tim;x", "tim@shop.example", None),
            ("Shop", " tim", "tim@shop.example", None),
            ("Shop", "tim", "tim", None),
            ("Shop", "tim", "tim@", None),
            ("Shop", "tim", "a b@shop.example", None),
            ("Shop", "tim", "tim@shop.example\nx", None),
            ("Shop", "tim", "tim@shop.example", Some("../x")),
            ("Shop", "tim", "tim@shop.example", Some("--version=1")),
            ("Shop", "tim", "tim@shop.example", Some("")),
        ] {
            let t = install(title, user, email, locale);
            assert!(site.task(&paths, &rec, &t).is_err(), "{t:?}");
        }
        for l in ["en_US", "fa_IR", "ary", "de_DE_formal", "pt_PT_ao90"] {
            let t = install("Shop", "tim", "tim@shop.example", Some(l));
            assert!(site.task(&paths, &rec, &t).is_ok(), "{l}");
        }

        // Somebody else's database, one that is not there, or an app.
        let mut other = install("Shop", "tim", "tim@shop.example", None);
        if let WpTask::Install { db_name, .. } = &mut other {
            *db_name = "bob_wp".into();
        }
        assert!(site.task(&paths, &rec, &other).is_err());
        rec.apps = vec![serde_json::from_value(json!({
            "Name": "shop", "Kind": "node", "Root": "apps/shop", "Startup": "", "Domain": "shop.example",
            "Path": "/blog", "Env": {}, "Enabled": true
        }))
        .unwrap()];
        let good = install("Shop", "tim", "tim@shop.example", None);
        assert!(site.task(&paths, &rec, &good).is_ok());
        for (path, free) in [("blog", false), ("blog/x", false), ("blogs", true)] {
            let site = WpSite::of(&paths, &rec, "shop.example", path).unwrap();
            assert_eq!(site.task(&paths, &rec, &good).is_ok(), free, "{path}");
        }
    }

    #[test]
    fn tasks_become_arguments() {
        for (task, want) in [
            (
                json!({"Op": "update", "Core": "minor", "Plugins": ["*"], "Themes": ["twentytwentyfive", "astra"]}),
                vec!["update", "minor", "all", "twentytwentyfive,astra"],
            ),
            (
                json!({"Op": "update", "Plugins": ["akismet"]}),
                vec!["update", "-", "akismet", "-"],
            ),
            (
                json!({"Op": "plugins", "Verb": "install", "Names": ["classic-editor", "akismet"], "Activate": true}),
                vec![
                    "plugin",
                    "install",
                    "classic-editor",
                    "akismet",
                    "--activate",
                ],
            ),
            (
                json!({"Op": "plugins", "Verb": "deactivate", "Names": ["WP_Old.Plugin"]}),
                vec!["plugin", "deactivate", "WP_Old.Plugin"],
            ),
            (
                json!({"Op": "themes", "Verb": "activate", "Names": ["astra"]}),
                vec!["theme", "activate", "astra"],
            ),
            (
                json!({"Op": "maintenance", "On": true}),
                vec!["maintenance", "on"],
            ),
            (json!({"Op": "verify"}), vec!["verify"]),
            (
                json!({"Op": "address"}),
                vec!["address", "https://www.alice.example"],
            ),
        ] {
            assert_eq!(args(task.clone()).unwrap(), want, "{task}");
        }
        for bad in [
            json!({"Op": "update"}),
            json!({"Op": "update", "Plugins": ["*", "akismet"]}),
            json!({"Op": "update", "Plugins": ["a,b"]}),
            json!({"Op": "update", "Core": "nightly"}),
            json!({"Op": "plugins", "Verb": "install", "Names": []}),
            json!({"Op": "plugins", "Verb": "install", "Names": ["https://x.example/a.zip"]}),
            json!({"Op": "plugins", "Verb": "install", "Names": ["evil.zip"]}),
            json!({"Op": "plugins", "Verb": "install", "Names": ["--require=/tmp/x.php"]}),
            json!({"Op": "plugins", "Verb": "install", "Names": ["a b"]}),
            json!({"Op": "plugins", "Verb": "eval", "Names": ["a"]}),
            json!({"Op": "themes", "Verb": "deactivate", "Names": ["astra"]}),
            json!({"Op": "themes", "Verb": "activate", "Names": ["astra", "kadence"]}),
            json!({"Op": "auto-updates"}),
            json!({"Op": "verify", "Path": "/"}),
            json!({"Op": "eval"}),
        ] {
            assert!(args(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn automatic_updates_are_the_sites_own_settings() {
        let a = args(json!({"Op": "auto-updates", "Core": "minor", "Plugins": true})).unwrap();
        assert_eq!(a[0], "auto-updates");
        for part in [
            "update_site_option( 'auto_update_core_minor', 'enabled' );",
            "update_site_option( 'auto_update_core_major', 'disabled' );",
            "update_site_option( 'auto_update_plugins', array_map( 'strval', array_keys( get_plugins() ) ) );",
        ] {
            assert!(a[1].contains(part), "{part}\n{}", a[1]);
        }
        assert!(!a[1].contains("auto_update_themes"));
        let off = auto_update_php(Some(AutoCore::Off), None, Some(false));
        assert!(off.contains("'auto_update_core_minor', 'disabled'"));
        assert!(off.contains("update_site_option( 'auto_update_themes', array() );"));
        assert!(!off.contains("plugin.php"));
    }

    #[test]
    fn finds_sites_in_the_folder_of_their_own_domain() {
        let (paths, rec) = account();
        let cmd = find_command(&paths, &rec);
        assert_eq!(
            cmd[4..],
            [
                "/home/alice/public_html",
                "/home/alice/public_html/shop",
                "/home/alice/files"
            ]
        );
        let out = "yes\t6.8.1\t/home/alice/public_html\n\
                   yes\t6.7\t/home/alice/public_html/shop\n\
                   no\t\t/home/alice/public_html/blog/new\n\
                   yes\t6.7\t/home/alice/public_html/shop\n\
                   yes\t6.8\t/home/alice/public_html/shop/de\n\
                   yes\t6.8\t/home/alice/public_html/a b\n\
                   yes\t6.8\t/home/alice/public_htmlx\n\
                   yes\t6.8\t/home/bob/public_html\n\
                   /home/alice/public_html\n";
        let sites = parse_found(&paths, &rec, out);
        assert_eq!(
            sites,
            vec![
                json!({"domain": "alice.example", "path": "", "version": "6.8.1", "set_up": true, "address": "https://www.alice.example"}),
                json!({"domain": "shop.example", "path": "", "version": "6.7", "set_up": true, "address": "http://shop.example"}),
                json!({"domain": "alice.example", "path": "blog/new", "version": "", "set_up": false, "address": "https://www.alice.example/blog/new"}),
                json!({"domain": "shop.example", "path": "de", "version": "6.8", "set_up": true, "address": "http://shop.example/de"}),
            ]
        );
    }

    #[test]
    fn takes_over_only_what_a_site_is_expected_to_say() {
        let site = r#"{"version":"6.8.1","url":"https:\/\/alice.example","title":"A \u0007 shop","locale":"de_DE","multisite":false,"debug":true,"maintenance":false,"core_fixed":null,"core_minor":"enabled","core_major":"unset","admins":[{"id":1,"login":"tim","email":"tim@alice.example","extra":"x"},{"id":"2"}],"evil":"x"}"#;
        let plugins = r#"[{"name":"akismet","title":"Akismet","status":"active","version":"5.3","update":"available","update_version":"5.4","auto_update":"off","file":"x"},{"name":7,"title":null}]"#;
        let out = format!(
            "== site\nDeprecated: something in x.php\n{site}\n\n== updates\n[]\n\n== plugins\n{plugins}\n\n== themes\n\n== site\n{{}}\n"
        );
        let v = parse_info(&out);
        assert_eq!(v["title"], "A  shop");
        assert_eq!(
            (&v["debug"], &v["multisite"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(v["auto_core"], "minor");
        assert_eq!(
            v["admins"],
            json!([{"id": 1, "login": "tim", "email": "tim@alice.example"}])
        );
        assert_eq!(v["updates"], json!([]));
        assert_eq!(v["themes"], Value::Null); // no answer is not "none"
        assert_eq!(v["plugins"][0]["update_version"], "5.4");
        assert!(v["plugins"][0].get("file").is_none() && v.get("evil").is_none());
        assert_eq!(v["plugins"][1]["name"], "7");
        for (fixed, minor, major, want) in [
            ("true", "disabled", "unset", "all"),
            ("false", "enabled", "enabled", "off"),
            ("\"minor\"", "enabled", "enabled", "minor"),
            ("null", "enabled", "enabled", "all"),
            ("null", "disabled", "disabled", "off"),
        ] {
            let s = format!(
                "== site\n{{\"core_fixed\":{fixed},\"core_minor\":\"{minor}\",\"core_major\":\"{major}\"}}\n"
            );
            assert_eq!(parse_info(&s)["auto_core"], want, "{s}");
        }

        let v = parse_info("== error\nError: Error establishing a database connection.\n\n");
        assert_eq!(
            v,
            json!({"error": "Error: Error establishing a database connection."})
        );
        for nothing in ["", "== site\nFatal error\n", "{}\n"] {
            assert!(parse_info(nothing)["error"].is_string());
        }
    }

    #[test]
    fn reads_a_new_password() {
        assert_eq!(
            parse_password("Warning: x\nN6hAau0fXZMN#rLCIirdEGOh\n\n").unwrap(),
            "N6hAau0fXZMN#rLCIirdEGOh"
        );
        for bad in ["", "\n", "Error: it did not work\n", "short\n"] {
            assert!(parse_password(bad).is_err(), "{bad:?}");
        }
        let (paths, rec) = account();
        let site = WpSite::of(&paths, &rec, "alice.example", "blog").unwrap();
        let cmd = site.password_command(7);
        assert_eq!(
            cmd[4..],
            ["/usr/bin/php8.4", "/home/alice/public_html/blog", "7"]
        );
    }
}
