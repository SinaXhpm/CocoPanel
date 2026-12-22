//! Background jobs of accounts' apps: "install", which fetches what a
//! project needs and builds it, and "run", one command of the app. They run
//! as the account's user in its slice, with less of a claim to the processor
//! and disk than its sites have.

use crate::apps::{part_container, AppKind, AppRole, AppSpec};
use crate::containers::{full_image_name, volume_paths, Container, Network};
use crate::policy::{AgentPolicy, PlanPolicy};
use crate::render::AccountPaths;
use crate::state::AccountRecord;
use crate::Result;

/// Logs of an app's jobs, in its folder.
pub const INSTALL_LOG: &str = ".coco-install.log";
pub const RUN_LOG: &str = ".coco-run.log";

/// A background job in an app's folder, run as the account's user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppJob {
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
    /// How long it may take.
    pub max_secs: u32,
    /// Run before it, and after it however it ended.
    pub before: Option<Vec<String>>,
    pub after: Option<Vec<String>>,
    /// It calls Podman, so its unit needs what
    /// [`crate::containers::podman_properties`] says.
    pub podman: bool,
}

/// Runs the command after `$2` in folder `$1`. What it prints goes to the
/// log `$2` there, ending with `== exit <status>`. A program that the system
/// ended because memory ran out says nothing itself, so this does.
pub(crate) const JOB: &str = r#"mkdir -p -- "$1" && cd -- "$1" || exit 1
log=$2; shift 2
"$@" > "$log" 2>&1 < /dev/null
s=$?
if [ $s -ne 0 ]; then
  group=$(sed -n 's/^0:://p' /proc/self/cgroup); group=${group%.service*}.service
  ended=$(sed -n 's/^oom_kill //p' "/sys/fs/cgroup$group/memory.events" 2> /dev/null)
  if [ "${ended:-0}" -gt 0 ]; then
    echo "The memory of this plan ran out, so the system ended a program of this job." >> "$log"
  fi
fi
echo "== exit $s" >> "$log"; exit $s"#;

/// A project's own build steps replace the usual ones.
const OWN_STEPS: &str = r#"if [ -f coco-build.sh ]; then exec /bin/sh ./coco-build.sh; fi
"#;

/// The packages of a Node.js project, with the package manager it was made
/// with, then its "build" script. `$1`: `static` when only the files the
/// build makes are wanted.
const NODE_STEPS: &str = r#"set -e
if [ ! -f package.json ]; then
  if [ "$1" != static ]; then
    echo "There is no package.json in this folder. Upload the project first."
    exit 1
  fi
else
  field() { node -p "const p = require('./package.json'); String($1 || '')"; }
  with=$(field p.packageManager); with=${with%%+*}
  if [ -z "$with" ]; then
    if [ -f pnpm-lock.yaml ]; then
      case $(sed -n "s/^lockfileVersion: *'\{0,1\}\([0-9]*\).*/\1/p" pnpm-lock.yaml | head -n 1) in
        5) with=pnpm@7 ;; 6) with=pnpm@8 ;; *) with=pnpm@10 ;;
      esac
    elif [ -f yarn.lock ]; then
      if grep -q '^__metadata:' yarn.lock; then with=yarn@4; else with=yarn@1; fi
    elif [ -f bun.lock ] || [ -f bun.lockb ]; then
      with=bun@1
    else
      # Debian's npm 9 gives up on projects that the npm of its Node.js takes.
      case $(npm --version) in [1-9].*) with=npm@10 ;; esac
    fi
  fi
  # Without the registry, the server's own has to do.
  case "$with" in npm@*) npx --yes --fetch-retries=0 "$with" --version > /dev/null 2>&1 || with= ;; esac
  build=$(field '(p.scripts || {}).build')
  echo "Node.js $(node --version), ${with:-npm}"
  # A build needs the development packages, and so may what it made.
  locked() { if [ -f "$1" ]; then echo "$2"; fi; }
  case "$with" in
    pnpm@*)
      pm() { npx --yes "$with" "$@"; }
      pm install $(locked pnpm-lock.yaml --frozen-lockfile) ${build:+--prod=false} ;;
    yarn@[01] | yarn@[01].*)
      pm() { npx --yes "$with" "$@"; }
      pm install --non-interactive $(locked yarn.lock --frozen-lockfile) ${build:+--production=false} ;;
    yarn@*)
      cli=@yarnpkg/cli-dist@${with#yarn@}
      pm() { npx --yes --package "$cli" yarn "$@"; }
      pm install $(locked yarn.lock --immutable) ;;
    bun@*)
      pm() { npx --yes "$with" "$@"; }
      pm install $(locked bun.lock --frozen-lockfile) ;;
    *)
      pm() { if [ -n "$with" ]; then npx --yes "$with" "$@"; else npm "$@"; fi; }
      if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then how=ci; else how=install; fi
      if [ -n "$build" ]; then pm $how --include=dev; else pm $how --omit=dev; fi ;;
  esac
  if [ -n "$build" ]; then NODE_ENV=production pm run build; fi
fi
"#;

/// Next.js with `output: "standalone"` leaves these two beside its server.
const NODE_STANDALONE: &str = r#"server=$(find .next/standalone -name node_modules -prune -o -name server.js -print 2> /dev/null | head -n 1)
if [ -n "$server" ]; then
  at=${server%/*}
  if [ -d .next/static ]; then mkdir -p "$at/.next"; cp -R .next/static "$at/.next/"; fi
  if [ -d public ]; then cp -R public "$at/"; fi
fi
"#;

/// Puts the files a build made where the web server looks for them, all at
/// once: until then visitors get the last version. `$2`: the folder the
/// build makes, or nothing to find it.
const STATIC_STEPS: &str = r#"out=$2
if [ -z "$out" ]; then
  for d in dist/*/browser dist build out .output/public docs/.vitepress/dist .vitepress/dist _site public .; do
    if [ -f "$d/index.html" ]; then out=$d; break; fi
  done
fi
if [ -z "$out" ] || [ ! -f "$out/index.html" ]; then
  echo "There is no ${out:+$out/}index.html. Name the folder the build makes, such as dist."
  exit 1
fi
if [ "$out" = . ]; then
  new=.
else
  new=.coco-site-$(date +%s)
  rm -rf "$new"; cp -R "$out" "$new"
fi
ln -sfn "$new" .coco-link; mv -T .coco-link .coco-site
for old in .coco-site-*; do
  if [ "$old" != "$new" ] && [ -d "$old" ]; then rm -rf "$old"; fi
done
echo "The site is served from $out."
"#;

/// Starts a Node.js project the way it was built. `$1`: the address to
/// listen on, `$2`: a script of `package.json`, or nothing.
pub const NODE_START: &str = r#"start() { echo "Starting: $*"; exec "$@"; }
script() { node -p "String((require('./package.json').scripts || {})['$1'] || '')" 2> /dev/null; }
run_script() { export PATH="$PWD/node_modules/.bin:$PATH"; start /bin/sh -c "$(script "$1")"; }
if [ -n "$2" ]; then
  if [ -n "$(script "$2")" ]; then run_script "$2"; fi
  echo "package.json has no script named $2."
  exit 78
fi
own=$(script start)
# A server of the project's own comes first.
case "$own" in "node "* | *" node "*) run_script start ;; esac
# Next.js
server=$(find .next/standalone -name node_modules -prune -o -name server.js -print 2> /dev/null | head -n 1)
if [ -n "$server" ]; then export HOSTNAME="$1"; start node "$server"; fi
if [ -f .next/BUILD_ID ]; then start node node_modules/next/dist/bin/next start -H "$1" -p "$PORT"; fi
# Nuxt, Nitro, TanStack Start and SolidStart; Analog, whose "start" is Vite's
# development server; SvelteKit; Astro
for f in .output/server/index.mjs dist/analog/server/index.mjs; do
  if [ -f "$f" ]; then start node "$f"; fi
done
if [ -f build/index.js ] && [ -f build/handler.js ]; then start node build/index.js; fi
if [ -f dist/server/entry.mjs ]; then start node dist/server/entry.mjs; fi
# React Router and Remix
for s in react-router-serve remix-serve; do
  if [ -f build/server/index.js ] && [ -e node_modules/.bin/$s ]; then start node_modules/.bin/$s build/server/index.js; fi
done
# Angular; NestJS
for f in dist/*/server/server.mjs dist/main.js dist/src/main.js; do
  if [ -f "$f" ]; then start node "$f"; fi
done
# "start" often means a development server, which is not for visitors.
case "$own" in
  # Next.js with a build folder of another name; without one it only fails.
  "next "*) if ls ./*/BUILD_ID > /dev/null 2>&1; then run_script start; fi ;;
  "" | *dev* | *serve* | *watch* | *nodemon* | vite* | astro* | nest\ * | react-scripts\ * | docusaurus\ *) ;;
  *) run_script start ;;
esac
for f in server.js index.js app.js; do
  if [ -f "$f" ]; then start node "$f"; fi
done
echo "Nothing to start yet: run install, or name a startup file or script."
exit 78"#;

/// Builds work in the folder a project runs from. `$2` `keep`: sets a copy
/// of what runs now aside. `settle`: puts it back when the job failed, was
/// cut off or ran out of memory, and drops it otherwise.
const NODE_SAFETY: &str = r#"cd -- "$1" 2> /dev/null || exit 0
old=.coco-before
parts="node_modules .next .output dist build out"
put_back() {
  for d in $parts; do
    [ -d "$old/$d" ] || continue
    if [ "$d" = .next ] && [ -d .next/cache ]; then mv .next/cache "$old/.next/cache"; fi
    rm -rf "$d" && mv "$old/$d" "$d"
  done
  rm -rf "$old"
}
case "$2" in
keep)
  # The last install was cut off by a restart of the server.
  if [ -d "$old" ]; then put_back; fi
  rm -rf "$old.new"; mkdir "$old.new" || exit 0
  for d in $parts; do
    if [ ! -d "$d" ] || [ -L "$d" ]; then continue; fi
    case "$d" in
      # Package managers replace files and do not write into them, so
      # links to them will do.
      node_modules) cp -al "$d" "$old.new/" || exit 0 ;;
      .next)
        mkdir "$old.new/$d"
        for f in "$d"/* "$d"/.[!.]*; do
          case "$f" in */cache | */dev) continue ;; esac
          if [ -e "$f" ]; then cp -a "$f" "$old.new/$d/" || exit 0; fi
        done ;;
      *) cp -a "$d" "$old.new/" || exit 0 ;;
    esac
  done
  mv "$old.new" "$old" ;;
settle)
  rm -rf "$old.new"
  # "success" alone is also what systemd calls a job that it was told to stop.
  if [ "$SERVICE_RESULT$EXIT_STATUS" = success0 ]; then rm -rf "$old"; elif [ -d "$old" ]; then put_back; fi ;;
esac"#;

/// An environment that another Python made does not work with this one.
const PYTHON_STEPS: &str = r#"set -e
says='import sys; print(sys.base_prefix, sys.version_info[:2])'
if [ "$(.venv/bin/python -c "$says" 2> /dev/null)" != "$(python3 -c "$says")" ]; then
  rm -rf .venv
  python3 -m venv --system-site-packages .venv
fi
if [ -f requirements.txt ]; then .venv/bin/pip install -r requirements.txt; fi
.venv/bin/python -c 'import gunicorn' 2> /dev/null || .venv/bin/pip install gunicorn"#;

/// The arguments are the app's programs, its workers' included. A rustup
/// toolchain in the account's home wins over the server's (see `PATH` in
/// [`job`]).
const RUST_STEPS: &str = r#"if [ ! -f Cargo.toml ]; then
  for p in "$@"; do
    case "$p" in
      */*) chmod u+x -- "$p" && echo "No Cargo.toml here: $p runs as uploaded." || exit 1 ;;
      *) echo "There is no Cargo.toml in this folder to build $p. Upload the project, or name the path of a program built elsewhere, such as bin/$p."; exit 1 ;;
    esac
  done
  exit 0
fi
if ! command -v cargo > /dev/null; then
  echo "Rust is not installed on this server. Upload a program built elsewhere and use its path."
  exit 127
fi
cargo --version
locked=
if [ -f Cargo.lock ]; then locked=--locked; fi
bins=
for p in "$@"; do
  case "$p" in
    */*) bins=; break ;; # somewhere under target: build everything
    *) bins="$bins --bin $p" ;;
  esac
done
exec cargo build --release $locked $bins"#;

/// `$1`: the PHP version, `$2`: the site's address, `$3`: `migrate` to run
/// migrations. An existing `.env` keeps its settings; one made here is set
/// up for production, because debug pages show secrets to visitors.
const LARAVEL_STEPS: &str = r#"set -e
php=/usr/bin/php$1
composer() { "$php" /usr/bin/composer --no-interaction --no-progress "$@"; }
artisan() { "$php" artisan --no-interaction "$@"; }
if [ ! -x /usr/bin/composer ]; then echo "Composer is not installed on this server."; exit 127; fi
fresh= new=
if [ ! -f .env ]; then fresh=1; fi
if [ ! -f artisan ]; then
  if ls -A | grep -qv '^\.coco-'; then
    echo "This folder has files but no Laravel project: there is no artisan file."
    exit 1
  fi
  echo "The folder is empty: making a new Laravel project."
  new=1
  composer create-project --no-dev --prefer-dist laravel/laravel .coco-new
  find .coco-new -mindepth 1 -maxdepth 1 -exec mv -t . -- {} +
  rmdir .coco-new
else
  composer install --no-dev --prefer-dist --optimize-autoloader
fi
if [ -n "$fresh" ]; then
  if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env; fi
  if [ -f .env ]; then
    sed -i -e 's/^APP_ENV=.*/APP_ENV=production/' -e 's/^APP_DEBUG=.*/APP_DEBUG=false/' -e "s|^APP_URL=.*|APP_URL=$2|" .env
    chmod 600 .env
  fi
fi
if [ -f .env ] && ! grep -q '^APP_KEY=.' .env; then artisan key:generate --force; fi
if [ -d public ] && [ ! -e public/storage ] && [ ! -L public/storage ]; then artisan storage:link || true; fi
if [ -f package.json ] && command -v npm > /dev/null &&
  node -e 'process.exit((require("./package.json").scripts || {}).build ? 0 : 1)'; then
  npm=npm # or a newer one, as for Node.js projects
  case $(npm --version) in
    [1-9].*) if npx --yes --fetch-retries=0 npm@10 --version > /dev/null 2>&1; then npm="npx --yes npm@10"; fi ;;
  esac
  if [ -f package-lock.json ]; then $npm ci; else $npm install; fi
  $npm run build
fi
if [ "$4" = octane ]; then
  frankenphp=/usr/local/lib/coco/frankenphp
  if [ ! -x $frankenphp ]; then echo "Laravel Octane needs FrankenPHP, which is not on this server."; exit 1; fi
  if [ ! -d vendor/laravel/octane ]; then
    if [ -z "$new" ]; then
      echo "This project does not have Laravel Octane: add it with \"composer require laravel/octane\", or turn octane off."
      exit 1
    fi
    composer require --update-no-dev laravel/octane
  fi
  # Its PHP is not the one of the steps above.
  if ! $frankenphp php-cli artisan --version; then
    echo "The project does not start with the PHP of FrankenPHP. The version that is running stays."
    exit 1
  fi
fi
if [ "$3" = migrate ]; then artisan migrate --force; fi
if ! artisan optimize; then
  echo "Settings or routes could not be cached, so the site runs without those caches."
  artisan optimize:clear || true
fi"#;

/// Gets the images of a container app. `$1`: its own, `$2`: `build` to make
/// it from the folder's Dockerfile, `$3`: how many MiB the account's images
/// may take; then the name and image of each service. A project's own steps
/// find the name to give the image in `IMAGE`. A service whose image is new
/// is ended, and systemd starts it again with that; the others run on, so a
/// new version of the app does not restart its database.
///
/// Images share layers, so none may be deleted while another is fetched:
/// whoever fetches shares the lock, and whoever deletes has it alone. With
/// `MISSING` set, only what is not here is fetched or built.
const CONTAINER_STEPS: &str = r#"export IMAGE=$1; how=$2 most=$3; shift 3
podman=/usr/bin/podman
exec 9> "$XDG_RUNTIME_DIR/images.lock"
tidy() { if flock --nonblock 9; then $podman image prune --force > /dev/null; fi; }
here() { [ -n "$MISSING" ] && $podman image exists "$1" && echo "$1 is here already."; }
tidy; flock --shared 9
used=$($podman unshare du -smx "$HOME/.local/share/containers" 2> /dev/null | cut -f 1)
if [ "${used:-0}" -ge "$most" ]; then
  echo "The images of this account take $used MiB already, and its plan allows $most. Delete an app you do not need."
  exit 1
fi
if here "$IMAGE"; then
  :
elif [ "$how" != build ]; then
  $podman pull "$IMAGE" || exit
elif [ -f coco-build.sh ]; then
  # Of the account, so it runs in the account's namespace (`TenantUsers`).
  $podman unshare /usr/bin/env "PATH=$HOME/.cargo/bin:$HOME/.local/bin:$PATH" /bin/sh ./coco-build.sh || exit
else
  file=
  for f in Containerfile Dockerfile; do
    if [ -z "$file" ] && [ -f $f ]; then file=$f; fi
  done
  if [ -z "$file" ]; then
    echo "This folder has no Dockerfile, and the app names no image."
    exit 1
  fi
  $podman build --pull=newer --file "$file" --tag "$IMAGE" . || exit
fi
while [ $# -gt 1 ]; do
  if here "$2"; then shift 2; continue; fi
  $podman pull "$2" || exit
  new=$($podman image inspect --format '{{.Id}}' "$2")
  runs=$($podman container inspect --format '{{.Image}}' "$1" 2> /dev/null)
  if [ -n "$runs" ] && [ "$runs" != "$new" ]; then $podman rm --force --time=10 "$1"; fi
  shift 2
done
tidy
$podman images"#;

/// Gets the image of a Node.js or Python version (`$1`), then runs the rest.
/// Without the registry, one that is here already will do; with `MISSING`
/// set, it is not even asked.
const VERSION_IMAGE: &str = r#"image=$1; shift
exec 9> "$XDG_RUNTIME_DIR/images.lock"; flock --shared 9
if [ -n "$MISSING" ] && /usr/bin/podman image exists "$image"; then
  echo "$image is here already."
elif ! /usr/bin/podman pull --quiet "$image" > /dev/null; then
  if ! /usr/bin/podman image exists "$image"; then
    echo "The image $image is not here and could not be fetched: check the version, and whether the registry answers."
    exit 1
  fi
  echo "The registry does not answer; the image that is here will do."
fi
exec 9>&-
exec "$@""#;

/// Programs side by side in a build: one for each GiB and CPU the plan
/// gives, or it would run out of the account's memory.
fn build_jobs(plan: &PlanPolicy) -> u32 {
    (plan.memory_max_mib / 1024)
        .min(plan.cpu_quota_percent.div_ceil(100))
        .max(1)
}

/// What builds of Node.js projects are told: to keep to the plan (Next.js
/// starts one worker fewer than `CIRCLE_NODE_TOTAL`, or one for each CPU of
/// the whole server), and to send no usage data.
fn node_env(plan: &PlanPolicy) -> Vec<(String, String)> {
    [
        ("CIRCLE_NODE_TOTAL", (build_jobs(plan) + 1).to_string()),
        ("DO_NOT_TRACK", "1".into()),
        ("NEXT_TELEMETRY_DISABLED", "1".into()),
        ("NUXT_TELEMETRY_DISABLED", "1".into()),
        ("ASTRO_TELEMETRY_DISABLED", "1".into()),
        ("npm_config_audit", "false".into()),
        ("npm_config_fund", "false".into()),
        ("npm_config_update_notifier", "false".into()),
    ]
    .map(|(k, v)| (k.to_string(), v))
    .to_vec()
}

pub(crate) fn shell(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut cmd: Vec<String> = ["/bin/sh", "-c", script, name].map(String::from).to_vec();
    cmd.extend(args.iter().map(|a| a.to_string()));
    cmd
}

fn job(paths: &AccountPaths, app: &AppSpec, log: &str, cmd: Vec<String>, max_secs: u32) -> AppJob {
    let home = &paths.home_dir;
    let dir = format!("{home}/{}", app.root);
    let mut command = shell(JOB, "coco-job", &[&dir, log]);
    command.extend(cmd);
    // What Podman needs around it runs outside a namespace of the account
    // (`TenantUsers`), so there no program from its home may stand in for
    // one of the system's.
    let own = if app.uses_podman() {
        String::new()
    } else {
        format!("{home}/.cargo/bin:{home}/.local/bin:")
    };
    let env = [
        ("HOME", home.clone()),
        ("LANG", "C.UTF-8".into()),
        ("PATH", format!("{own}/usr/local/bin:/usr/bin:/bin")),
        // Temporary files count against the account's disk quota.
        ("TMPDIR", paths.tmp_dir.clone()),
    ];
    AppJob {
        command,
        env: env.map(|(k, v)| (k.to_string(), v)).to_vec(),
        max_secs,
        before: None,
        after: None,
        podman: app.uses_podman(),
    }
}

/// Everything a job's container needs to know about the account and plan.
#[derive(Clone, Copy)]
pub struct JobContext<'a> {
    pub policy: &'a AgentPolicy,
    pub plan: &'a PlanPolicy,
    pub paths: &'a AccountPaths,
    pub rec: &'a AccountRecord,
}

impl JobContext<'_> {
    /// A container for one command of a job.
    fn container(&self, app: &AppSpec, image: &str, name: &str) -> Result<Container> {
        let web = AppRole::Web;
        let mut c = part_container(
            self.policy,
            self.plan,
            self.paths,
            self.rec,
            app,
            &web,
            image,
        )?;
        // No part of an app has a name like this.
        c.name = format!("{}__{name}", app.name);
        if let Network::Own { .. } = c.network {
            c.network = Network::Own {
                publish: None,
                names: vec![],
            };
        }
        c.env.retain(|(k, _)| !["HOST", "HOSTNAME"].contains(&&**k));
        Ok(c)
    }
}

/// What "install" runs: the app's dependencies and its build.
pub fn install_job(ctx: JobContext, app: &AppSpec) -> Result<AppJob> {
    let JobContext {
        plan, paths, rec, ..
    } = ctx;
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let (steps, args, max_secs): (String, Vec<String>, u32) = match app.kind {
        AppKind::Node => (format!("{NODE_STEPS}{NODE_STANDALONE}"), vec![], 1800),
        AppKind::Static => (
            format!("{NODE_STEPS}{STATIC_STEPS}"),
            vec!["static".into(), app.startup.clone()],
            1800,
        ),
        AppKind::Python => (PYTHON_STEPS.into(), vec![], 900),
        AppKind::Rust => {
            let mut programs = vec![app.startup.clone()];
            for p in app.workers.iter().filter_map(|w| w.run.first()) {
                if !programs.contains(p) {
                    programs.push(p.clone());
                }
            }
            (RUST_STEPS.into(), programs, 3600)
        }
        AppKind::Laravel => {
            let https = rec
                .all_domains()
                .iter()
                .any(|d| d.domain == app.domain && d.has_tls);
            let args = vec![
                app.php_version(rec).unwrap_or_default(),
                format!("{}://{}", if https { "https" } else { "http" }, app.domain),
                if app.migrate { "migrate" } else { "" }.to_string(),
                if app.octane { "octane" } else { "" }.to_string(),
            ];
            (LARAVEL_STEPS.into(), args, 1800)
        }
        AppKind::Container => {
            let own = app.image_name()?.ok_or("the app has no image")?;
            let mut args = vec![
                own,
                if app.image.is_some() { "pull" } else { "build" }.into(),
                plan.max_container_storage_mib.to_string(),
            ];
            for (index, s) in app.services.iter().enumerate() {
                args.push(app.container_name(&AppRole::Service { index }));
                args.push(full_image_name(&s.image)?);
            }
            (CONTAINER_STEPS.into(), args, 1800)
        }
    };
    // A site of plain files keeps its last version by itself, whatever the
    // project's own steps are.
    let own = match app.kind {
        AppKind::Container | AppKind::Static => "",
        _ => OWN_STEPS,
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = shell(&format!("{own}{steps}"), "coco-install", &args);
    let mut env = match app.kind {
        AppKind::Node | AppKind::Static => node_env(plan),
        _ => vec![],
    };
    if let Some(v) = app.php_version(rec) {
        env.push(("PHP".into(), format!("/usr/bin/php{v}")));
    }
    if app.kind == AppKind::Rust {
        env.push(("CARGO_BUILD_JOBS".into(), build_jobs(plan).to_string()));
    }
    if let (Some(image), true) = (app.image_name()?, app.version.is_some()) {
        let mut c = ctx.container(app, &image, "install")?;
        // A build may have the whole plan; the running app has its limits.
        c.limits.memory_mib = plan.memory_max_mib;
        c.limits.cpu_percent = plan.cpu_quota_percent;
        c.limits.processes = plan.tasks_max;
        // Packages that were fetched once are kept for the next time.
        for cache in [".npm", ".cache"] {
            let at = format!("{}/{cache}", paths.home_dir);
            c.volumes.push((at.clone(), at, false));
        }
        c.env.retain(|(k, _)| !["PORT", "NODE_ENV"].contains(&&**k));
        c.env.push(("LANG".into(), "C.UTF-8".into()));
        c.env.append(&mut env);
        c.command = cmd;
        cmd = shell(VERSION_IMAGE, "coco-version", &[&image]);
        cmd.extend(c.command_line(false));
    }
    let mut j = job(paths, app, INSTALL_LOG, cmd, max_secs);
    j.env.append(&mut env);
    if app.kind == AppKind::Node {
        j.before = Some(shell(NODE_SAFETY, "coco-keep", &[&dir, "keep"]));
        j.after = Some(shell(NODE_SAFETY, "coco-settle", &[&dir, "settle"]));
    }
    Ok(j)
}

/// What "images" runs: the images of an app that runs in containers, when
/// they are not on this server. A backup holds none, so a restore on another
/// server needs this. Unlike "install", it builds nothing again but an image
/// of the app's own Dockerfile, so the app runs what it ran before.
pub fn images_job(ctx: JobContext, app: &AppSpec) -> Result<AppJob> {
    let runs_one = matches!(
        app.kind,
        AppKind::Container | AppKind::Node | AppKind::Python
    );
    let image = app
        .image_name()?
        .filter(|_| runs_one)
        .ok_or("this app runs in no container")?;
    let mut j = if app.kind == AppKind::Container {
        install_job(ctx, app)?
    } else {
        let cmd = shell(VERSION_IMAGE, "coco-version", &[&image, "true"]);
        job(ctx.paths, app, INSTALL_LOG, cmd, 1800)
    };
    j.env.push(("MISSING".into(), "1".into()));
    Ok(j)
}

/// One command of the app (see [`AppSpec::command`]), for at most an hour.
/// In a container it gets one of its own, with the app's image, folders,
/// variables and limits, in the network of its services.
pub fn run_job(ctx: JobContext, app: &AppSpec, run: &[String]) -> Result<AppJob> {
    app.check_run(run)?;
    let dir = format!("{}/{}", ctx.paths.home_dir, app.root);
    let php = app.php_version(ctx.rec).unwrap_or_default();
    let mut cmd = app.command(&dir, &php, run);
    if let Some(image) = app.image_name()? {
        let mut c = ctx.container(app, &image, "run")?;
        c.command = cmd;
        // The command is what the owner wrote, not an argument of the
        // image's own entry point.
        if app.kind == AppKind::Container {
            c.entrypoint = c.command.drain(..1).collect();
        }
        cmd = c.command_line(false);
    }
    Ok(job(ctx.paths, app, RUN_LOG, cmd, 3600))
}

/// Makes the files in a container app's folders the account's own again.
/// Programs in containers may have users of their own, whose files the
/// account can neither change nor delete otherwise. A container that runs
/// as such a user gets its folders back when it starts again.
pub fn ownership_job(ctx: JobContext, app: &AppSpec) -> Result<AppJob> {
    if app.kind != AppKind::Container {
        return Err("the files of this app are the account's own already".into());
    }
    let dir = format!("{}/{}", ctx.paths.home_dir, app.root);
    let mut folders = vec![dir.clone()];
    for v in app
        .services
        .iter()
        .map(|s| &s.volumes)
        .chain([&app.volumes])
    {
        for (from, _, read_only) in volume_paths(v, &ctx.paths.home_dir, &dir) {
            if !read_only && !folders.contains(&from) && !from.starts_with(&format!("{dir}/")) {
                folders.push(from);
            }
        }
    }
    let mut cmd: Vec<String> = ["/usr/bin/podman", "unshare", "chown", "-hR", "0:0", "--"]
        .map(String::from)
        .to_vec();
    cmd.extend(folders);
    Ok(job(ctx.paths, app, RUN_LOG, cmd, 3600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::tests::{app, laravel_app, policy, record, rust_app, worker};
    use crate::apps::STATIC_SITE;

    fn install(p: &AgentPolicy, rec: &AccountRecord, app: &AppSpec) -> AppJob {
        let paths = AccountPaths::for_account(p, rec);
        let ctx = JobContext {
            policy: p,
            plan: &p.plans["starter"],
            paths: &paths,
            rec,
        };
        install_job(ctx, app).unwrap()
    }

    fn run(p: &AgentPolicy, rec: &AccountRecord, app: &AppSpec, r: &[&str]) -> Result<AppJob> {
        let paths = AccountPaths::for_account(p, rec);
        let ctx = JobContext {
            policy: p,
            plan: &p.plans["starter"],
            paths: &paths,
            rec,
        };
        let r: Vec<String> = r.iter().map(|s| s.to_string()).collect();
        run_job(ctx, app, &r)
    }

    #[test]
    fn jobs_run_in_the_app_folder_within_the_plan() {
        let p = policy();
        let rec = record(Some("8.4"), vec![rust_app(), laravel_app(), app()]);
        let rust = install(&p, &rec, &rec.apps[0]);
        assert_eq!(
            rust.command[3..6],
            ["coco-job", "/home/alice/apps/api", ".coco-install.log"]
        );
        assert_eq!(rust.command.last().unwrap(), "shop-api");
        assert!(!rust.podman && rust.before.is_none());
        // A worker's own program is built too, each one once.
        let with_workers = AppSpec {
            workers: vec![
                worker("jobs", &["shop-jobs", "--all"], 1),
                worker("more", &["shop-api", "work"], 1),
            ],
            ..rust_app()
        };
        let cmd = install(&p, &rec, &with_workers).command;
        assert_eq!(
            cmd[cmd.len() - 3..],
            ["coco-install", "shop-api", "shop-jobs"]
        );
        let has = |j: &AppJob, k: &str, v: &str| j.env.contains(&(k.into(), v.into()));
        assert!(has(&rust, "CARGO_BUILD_JOBS", "1") && has(&rust, "TMPDIR", "/home/alice/tmp"));
        assert!(rust
            .env
            .iter()
            .any(|(k, v)| k == "PATH" && v.starts_with("/home/alice/.cargo/bin:")));
        let mut big = p.plans["starter"].clone();
        (big.memory_max_mib, big.cpu_quota_percent) = (8192, 350);
        assert_eq!(build_jobs(&big), 4);

        let laravel = install(&p, &rec, &rec.apps[1]);
        // Migrations change data: only when the app asks for them.
        assert_eq!(
            laravel.command[laravel.command.len() - 4..],
            ["8.4", "http://alice.example.test", "", ""]
        );
        assert!(has(&laravel, "PHP", "/usr/bin/php8.4"));
        let with_all = AppSpec {
            migrate: true,
            octane: true,
            ..laravel_app()
        };
        let cmd = install(&p, &rec, &with_all).command;
        assert_eq!(cmd[cmd.len() - 2..], ["migrate", "octane"]);
        assert!(LARAVEL_STEPS.contains(&format!("frankenphp={}\n", crate::octane::FRANKENPHP)));
        for a in &rec.apps {
            let j = install(&p, &rec, a);
            assert!(j.command.iter().any(|c| c.contains("./coco-build.sh")));
        }

        let cmd = |a: &AppSpec, r: &[&str]| run(&p, &rec, a, r).map(|j| j.command[6..].to_vec());
        assert_eq!(
            cmd(&rec.apps[1], &["down", "--retry=60"]).unwrap(),
            [
                "/usr/bin/php8.4",
                "/home/alice/apps/site/artisan",
                "down",
                "--retry=60"
            ]
        );
        assert_eq!(
            cmd(&rec.apps[2], &["build:css", "-w"]).unwrap(),
            ["/usr/bin/npm", "run", "build:css", "--", "-w"]
        );
        let py = AppSpec {
            kind: AppKind::Python,
            startup: "app:app".into(),
            ..app()
        };
        assert_eq!(
            cmd(&py, &["manage.py", "migrate"]).unwrap()[3..],
            ["coco-python", "python3", "manage.py", "migrate"]
        );
        assert!(cmd(&rec.apps[0], &["../../bin/sh"]).is_err());
    }

    #[test]
    fn a_node_build_keeps_to_the_plan_and_can_be_taken_back() {
        let p = policy();
        let rec = record(None, vec![app()]);
        let j = install(&p, &rec, &rec.apps[0]);
        for (k, v) in [
            // One worker for a plan of 512 MiB, however many CPUs there are.
            ("CIRCLE_NODE_TOTAL", "2"),
            ("NEXT_TELEMETRY_DISABLED", "1"),
        ] {
            assert!(j.env.contains(&(k.into(), v.into())), "{k}");
        }
        let (before, after) = (j.before.unwrap(), j.after.unwrap());
        assert_eq!(before[4..], ["/home/alice/apps/shop", "keep"]);
        assert_eq!(after[4..], ["/home/alice/apps/shop", "settle"]);
    }

    #[test]
    fn a_version_of_its_own_runs_in_its_image() {
        let p = policy();
        let next = AppSpec {
            startup: String::new(),
            version: Some("24".into()),
            ..app()
        };
        let rec = record(None, vec![next]);
        let j = install(&p, &rec, &rec.apps[0]);
        assert!(j.podman);
        let c = j.command[6..].join("\u{1}").replace('\u{1}', " ");
        for want in [
            "coco-version docker.io/library/node:24-slim /bin/sh",
            "/home/alice/apps/shop /home/alice/apps/shop rw /home/alice/.npm /home/alice/.npm rw",
            "--name=shop__install",
            "--memory=512m",
            "--env-file=/etc/coco/apps/alice-shop.env",
            "--env=HOME=/home/alice",
            "--env=CIRCLE_NODE_TOTAL=2",
            "--workdir=/home/alice/apps/shop",
        ] {
            assert!(c.contains(want), "{want}\n{c}");
        }
        for never in [
            "--publish",
            "--detach",
            "NODE_ENV=production --",
            "--env=PORT",
        ] {
            assert!(!c.contains(never), "{never}");
        }
        let j = run(&p, &rec, &rec.apps[0], &["worker.js", "--once"]).unwrap();
        let c = j.command.join(" ");
        assert!(
            c.ends_with(
                "docker.io/library/node:24-slim node /home/alice/apps/shop/worker.js --once"
            ),
            "{c}"
        );
        assert!(c.contains("--env=NODE_ENV=production") && c.contains("--name=shop__run"));
    }

    #[test]
    fn container_apps_pull_or_build() {
        let p = policy();
        let built = AppSpec {
            kind: AppKind::Container,
            startup: String::new(),
            port: Some(3000),
            ..app()
        };
        let pulled = AppSpec {
            name: "blog".into(),
            path: "/blog".into(),
            image: Some("ghost:5".into()),
            services: serde_json::from_str(r#"[{"Name":"db","Image":"mysql:8.4"}]"#).unwrap(),
            ..built.clone()
        };
        let rec = record(None, vec![built, pulled]);
        let tail = |i: usize| {
            let c = install(&p, &rec, &rec.apps[i]).command;
            let at = c.iter().position(|a| a == "coco-install").unwrap();
            c[at + 1..].to_vec()
        };
        assert_eq!(tail(0), ["localhost/coco/shop:latest", "build", "2048"]);
        // Around Podman nothing of the account runs: its folders of programs
        // are left out, and its own build steps are in its namespace.
        let build = install(&p, &rec, &rec.apps[0]);
        let path = |j: &AppJob| j.env.iter().find(|(k, _)| k == "PATH").unwrap().1.clone();
        assert_eq!(path(&build), "/usr/local/bin:/usr/bin:/bin");
        let script = build.command.iter().find(|c| c.contains("coco-build.sh"));
        let runs = script.unwrap().lines().filter(|l| l.contains("/bin/sh "));
        assert!(runs
            .map(str::trim)
            .all(|l| l.starts_with("$podman unshare /usr/bin/env \"PATH=$HOME/.cargo/bin:")));
        assert_eq!(
            tail(1),
            [
                "docker.io/library/ghost:5",
                "pull",
                "2048",
                "blog_db",
                "docker.io/library/mysql:8.4"
            ]
        );
        // A command runs instead of the image's own, beside the services.
        let c = run(&p, &rec, &rec.apps[1], &["mysql", "-hdb"])
            .unwrap()
            .command
            .join(" ");
        assert!(
            c.ends_with("--entrypoint=[\"mysql\"] docker.io/library/ghost:5 -hdb"),
            "{c}"
        );
        assert!(c.contains("--network=container:blog_network"));

        // After a restore elsewhere: what is missing, the same way.
        let paths = AccountPaths::for_account(&p, &rec);
        let ctx = JobContext {
            policy: &p,
            plan: &p.plans["starter"],
            paths: &paths,
            rec: &rec,
        };
        let images = images_job(ctx, &rec.apps[1]).unwrap();
        assert_eq!(images.command, install(&p, &rec, &rec.apps[1]).command);
        assert!(images.env.contains(&("MISSING".into(), "1".into())));
        let node = AppSpec {
            version: Some("24".into()),
            ..app()
        };
        let j = images_job(ctx, &node).unwrap();
        assert!(j.before.is_none() && j.podman);
        assert_eq!(
            j.command[j.command.len() - 2..],
            ["docker.io/library/node:24-slim", "true"]
        );
        for no in [
            app(),
            AppSpec {
                kind: AppKind::Static,
                ..node
            },
        ] {
            assert!(images_job(ctx, &no).is_err());
        }
    }

    #[test]
    fn safety_copies_work_on_a_systemd_command_line() {
        let script = ["/bin/sh".to_string(), "x=${1%/*}\n\"$x\" \\".into()];
        assert_eq!(
            crate::apps::run_command("-", &script),
            r#"-:/bin/sh "x=${1%/*}\n\"$x\" \\""#
        );
        assert_eq!(
            crate::apps::unit_command(&script),
            r#"/bin/sh "x=$${1%%/*}\n\"$$x\" \\""#
        );
        let p = policy();
        let built = AppSpec {
            kind: AppKind::Container,
            startup: String::new(),
            port: Some(3000),
            volumes: serde_json::from_str(
                r#"[{"From":"data","To":"/a"},{"From":"~/up","To":"/b"},{"From":"~/ro","To":"/c","ReadOnly":true}]"#,
            )
            .unwrap(),
            ..app()
        };
        let rec = record(None, vec![built]);
        let paths = AccountPaths::for_account(&p, &rec);
        let ctx = JobContext {
            policy: &p,
            plan: &p.plans["starter"],
            paths: &paths,
            rec: &rec,
        };
        let j = ownership_job(ctx, &rec.apps[0]).unwrap();
        assert_eq!(
            j.command[6..].join(" "),
            "/usr/bin/podman unshare chown -hR 0:0 -- /home/alice/apps/shop /home/alice/up"
        );
        assert!(ownership_job(ctx, &app()).is_err());
    }

    #[test]
    fn static_sites_publish_what_their_build_made() {
        let p = policy();
        let site = AppSpec {
            kind: AppKind::Static,
            startup: "dist".into(),
            env: Default::default(),
            ..app()
        };
        let rec = record(None, vec![site]);
        let j = install(&p, &rec, &rec.apps[0]);
        assert_eq!(
            j.command[j.command.len() - 3..],
            ["coco-install", "static", "dist"]
        );
        assert!(j.before.is_none() && !j.podman);
        assert!(j.command.iter().any(|c| c.contains(STATIC_SITE)));
    }

    /// What NODE_START starts in each framework's build. It needs a shell
    /// and Node.js, which read package.json.
    #[cfg(unix)]
    #[test]
    fn finds_what_each_framework_built() {
        use std::process::Command;
        if Command::new("node").arg("--version").output().is_err() {
            eprintln!("skipped: no Node.js");
            return;
        }
        let vite = r#"{"scripts":{"start":"vite","preview":"node dist/analog/server/index.mjs"}}"#;
        let own = r#"{"scripts":{"start":"node server/main.js"}}"#;
        let cases: &[(&str, &[(&str, &str)], &str)] = &[
            (
                "next",
                &[
                    (".next/BUILD_ID", "1"),
                    ("node_modules/next/dist/bin/next", ""),
                ],
                "node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000",
            ),
            (
                "nitro",
                &[(".output/server/index.mjs", "")],
                "node .output/server/index.mjs",
            ),
            (
                "analog",
                &[("dist/analog/server/index.mjs", ""), ("package.json", vite)],
                "node dist/analog/server/index.mjs",
            ),
            (
                "sveltekit",
                &[("build/index.js", ""), ("build/handler.js", "")],
                "node build/index.js",
            ),
            (
                "astro",
                &[("dist/server/entry.mjs", "")],
                "node dist/server/entry.mjs",
            ),
            (
                "remix",
                &[
                    ("build/server/index.js", ""),
                    ("node_modules/.bin/remix-serve", ""),
                ],
                "node_modules/.bin/remix-serve build/server/index.js",
            ),
            (
                "angular",
                &[("dist/shop/server/server.mjs", "")],
                "node dist/shop/server/server.mjs",
            ),
            (
                "own",
                &[("package.json", own)],
                "/bin/sh -c node server/main.js",
            ),
            ("vite", &[("package.json", vite)], ""),
        ];
        let base = std::env::temp_dir().join(format!("coco-node-start-{}", std::process::id()));
        for (name, files, want) in cases {
            let dir = base.join(name);
            for (rel, text) in *files {
                let path = dir.join(rel);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, text).unwrap();
            }
            let out = Command::new("/bin/sh")
                .args(["-c", NODE_START, "coco-node", "127.0.0.1", ""])
                .current_dir(&dir)
                .env("PORT", "3000")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            let started = said
                .lines()
                .find_map(|l| l.strip_prefix("Starting: "))
                .unwrap_or("");
            assert_eq!(started, *want, "{name}: {said}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
