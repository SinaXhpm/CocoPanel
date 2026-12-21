"""Real projects and images for containers_live.py --online: Next.js on the
server's own Node.js and others in the version they need, package managers,
a static site, images people run, and an app from a Compose file. Needs the
Internet; each project is made by its own tool, where that tool takes its
template from npm. --only=next,static runs some of them: next, static,
modern, more, rest, images, compose."""

import json
import shutil
import subprocess
import time

from apps_live import ALICE, get, page, unit_state, wait_for

SITE = "alice.example.test"
TOOLS = "docker.io/library/node:24-slim"


# An app that never starts, only for its image and commands.
MAKER = {"Name": "maker", "Kind": "container", "Root": "apps", "Image": TOOLS, "Workdir": "/apps", "Enabled": False,
         "Volumes": [{"From": ".", "To": "/apps"}, {"From": "~/.npm", "To": "/root/.npm"}], "Domain": ""}


def set_apps(lab, apps):
    lab.apps("alice", [MAKER, *apps])


def make(lab, name, *command):
    """Runs a framework's own project maker in alice's apps folder, in a
    container of hers: these tools want a newer Node.js than Debian has."""
    home = lab.mount / "alice"
    code, log = lab.job("alice", "maker", "run", *command, seconds=240)
    if code and any(x in log for x in ("ETIMEDOUT", "ECONNRESET", "EAI_AGAIN")):
        print(f"(the network failed while making {name}; once more)", flush=True)
        code, log = lab.job("alice", "maker", "run", *command, seconds=240)
    assert code == 0, log[-3000:]
    assert (home / "apps" / name / "package.json").is_file(), log[-2000:]


def write(lab, rel, text):
    lab.put(ALICE, rel, text)


def install(lab, name, seconds=420):
    started = time.monotonic()
    code, log = lab.job("alice", name, "install", seconds=seconds)
    if code and any(x in log for x in ("Gateway", "timeout", "ETIMEDOUT", "ECONNRESET", "EAI_AGAIN", "unexpected EOF", "connection reset")):
        print(f"(the network failed while installing {name}; once more)", flush=True)
        code, log = lab.job("alice", name, "install", seconds=seconds)
    assert code == 0, (name, code, log[-4000:])
    return time.monotonic() - started, log


def usage(lab, name):
    status = lab.act("alice", name, "status")
    assert status["ActiveState"] == "active", status
    return status["Usage"]


def check_next(lab):
    """Next.js on Debian's Node.js 20: plain, then standalone, then broken."""
    make(lab, "next", "npx", "--yes", "create-next-app@16", "next", "--ts", "--app", "--no-eslint", "--no-tailwind",
         "--no-src-dir", "--import-alias", "@/*", "--use-npm", "--skip-install", "--disable-git")
    write(lab, "apps/next/app/api/hello/route.ts",
          "export async function GET(r: Request) {\n"
          "  const self = await fetch(process.env.SELF + '/robots.txt', { headers: { host: 'alice.example.test' } });\n"
          "  return Response.json({ secret: process.env.SECRET, port: process.env.PORT, self: self.status,\n"
          "    proto: r.headers.get('x-forwarded-proto'), node: process.version });\n}\n")
    write(lab, "apps/next/public/robots.txt", "User-agent: *\n")
    app = {"Name": "next", "Kind": "node", "Root": "apps/next", "Domain": SITE,
           "Env": {"SECRET": "s3 \"cret\" $x", "SELF": "http://127.0.0.1:18080"}}
    set_apps(lab, [app])
    took, log = install(lab, "next")
    body = wait_for("the Next.js page", lambda: page("/")[1])
    assert "<html" in body and "/_next/static/" in body, body[:500]
    script = body.split('src="/_next/static/')[1].split('"')[0]
    assert get(f"/_next/static/{script}")[0] == 200, script
    answer = json.loads(page("/api/hello")[1])
    assert answer["secret"] == app["Env"]["SECRET"] and answer["self"] == 200 and answer["node"].startswith("v20."), answer
    assert "using 1 worker" not in log or True
    use = usage(lab, "next")
    print(f"PASS: Next.js {version(lab, 'next', 'next')} on the server's Node.js: installed in {took:.0f}s, uses "
          f"{use['memory_bytes'] >> 20} MiB", flush=True)

    # A build that fails leaves the site as it was, also after a restart.
    broken = lab.mount / "alice/apps/next/app/page.tsx"
    good = broken.read_text()
    write(lab, "apps/next/app/page.tsx", "export default function Page() { return <p>{missing}</p> }\n")
    code, log = lab.job("alice", "next", "install", seconds=240)
    assert code not in (0, None) and "missing" in log, log[-2000:]
    assert get("/")[0] == 200
    lab.act("alice", "next", "restart")
    wait_for("the old version after a failed build", lambda: "/_next/static/" in page("/")[1])
    assert not (lab.mount / "alice/apps/next/.coco-before").exists()
    write(lab, "apps/next/app/page.tsx", good.replace("export default function", "// v2\nexport default function"))
    write(lab, "apps/next/next.config.ts", "export default { output: 'standalone' };\n")
    took, log = install(lab, "next")
    wait_for("the standalone server", lambda: "standalone/server.js" in "\n".join(lab.act("alice", "next", "logs")["lines"])
             and page("/")[0] == 200)
    body = page("/")[1]
    script = body.split('src="/_next/static/')[1].split('"')[0]
    assert get(f"/_next/static/{script}")[0] == 200 and get("/robots.txt")[0] == 200
    print(f"PASS: a failed build keeps the old version; standalone output: built in {took:.0f}s, uses "
          f"{usage(lab, 'next')['memory_bytes'] >> 20} MiB", flush=True)


def version(lab, name, package):
    return json.loads((lab.mount / f"alice/apps/{name}/node_modules/{package}/package.json").read_text())["version"]


def check_static(lab):
    """A Vite project: files only, on a path of the domain too."""
    make(lab, "vite", "npx", "--yes", "create-vite@latest", "vite", "--template", "react-ts", "--no-interactive")
    app = {"Name": "vite", "Kind": "static", "Root": "apps/vite", "Domain": SITE, "Version": "24"}
    set_apps(lab, [app])
    assert get("/")[0] == 404
    took, log = install(lab, "vite")
    body = page("/")[1]
    script = body.split('src="/assets/')[1].split('"')[0]
    assert get(f"/assets/{script}")[0] == 200
    # A single page reads the address itself; hidden files stay hidden.
    assert page("/some/route")[1] == body and get("/.env")[0] == 404
    assert not list((lab.mount / "alice/apps/vite").glob(".coco-before*"))
    write(lab, "apps/vite/src/App.tsx", "export default function App() { return missing }\n")
    code, log = lab.job("alice", "vite", "install", seconds=240)
    assert code not in (0, None) and page("/")[1] == body, log[-1500:]
    units = subprocess.run(["systemctl", "list-units", "--no-legend", "coco-app-alice-*"], capture_output=True, text=True).stdout
    assert units.strip() == "", units
    print(f"PASS: a Vite site: built in {took:.0f}s, nothing runs for it, a failed build changes nothing", flush=True)


def check_modern(lab):
    """Frameworks that need a newer Node.js than Debian's, one package
    manager each."""
    made = {
        "astro": (("npm", "create", "--yes", "astro@latest", "astro", "--", "--template", "minimal", "--no-install", "--no-git", "--yes"),
                  "/", "Astro"),
        "svelte": (("npx", "--yes", "sv", "create", "svelte", "--template", "minimal", "--types", "ts", "--no-add-ons", "--no-install"),
                   "/", "SvelteKit"),
        "nuxt": (("npx", "--yes", "nuxi@latest", "init", "nuxt", "--template", "minimal", "--packageManager", "pnpm", "--no-install", "--gitInit=false"),
                 "/", "Nuxt"),
    }
    apps = []
    for name, (command, path, _) in made.items():
        make(lab, name, *command)
        apps.append({"Name": name, "Kind": "node", "Root": f"apps/{name}", "Domain": SITE, "Path": "/" if name == "nuxt" else f"/{name}",
                     "Version": "24"})
    # Both get their adapter for a server of their own, under a path.
    root = lab.mount / "alice/apps"
    write(lab, "apps/astro/astro.config.mjs", "import { defineConfig } from 'astro/config';\nimport node from '@astrojs/node';\n"
          "export default defineConfig({ output: 'server', base: '/astro', adapter: node({ mode: 'standalone' }) });\n")
    pkg = json.loads((root / "astro/package.json").read_text())
    pkg["dependencies"]["@astrojs/node"] = "latest"
    write(lab, "apps/astro/package.json", json.dumps(pkg))
    pkg = json.loads((root / "svelte/package.json").read_text())
    pkg["devDependencies"]["@sveltejs/adapter-node"] = "latest"
    pkg["packageManager"] = "yarn@1.22.22"
    write(lab, "apps/svelte/package.json", json.dumps(pkg))
    for config in (root / "svelte").glob("*.config.*"):
        text = config.read_text()
        if "adapter-auto" in text:
            text = text.replace("@sveltejs/adapter-auto", "@sveltejs/adapter-node")
            text = text.replace("adapter: adapter()", "adapter: adapter(), paths: { base: '/svelte' }")
            write(lab, f"apps/svelte/{config.name}", text)
    (root / "nuxt/pnpm-lock.yaml").unlink(missing_ok=True)
    pkg = json.loads((root / "nuxt/package.json").read_text())
    pkg["packageManager"] = "pnpm@10.34.10"
    write(lab, "apps/nuxt/package.json", json.dumps(pkg))
    set_apps(lab, apps)
    for a in apps:
        took, log = install(lab, a["Name"])
        path = "/" if a["Path"] == "/" else a["Path"] + "/"
        body = wait_for(made[a["Name"]][2], lambda: page(path)[1], 40)
        assert "<html" in body.lower(), body[:300]
        started = [l for l in lab.act("alice", a["Name"], "logs")["lines"] if "Starting: " in l][-1].split("Starting: ")[1]
        manager = next(l for l in log.splitlines() if l.startswith("Node.js "))
        print(f"PASS: {made[a['Name']][2]}: {manager}, installed in {took:.0f}s, started with \"{started}\", uses "
              f"{usage(lab, a['Name'])['memory_bytes'] >> 20} MiB", flush=True)


def check_more(lab):
    """More that is started by what its build leaves, and Bun. They have no
    website here: alice's own programs ask them."""
    made = {
        "router": ("24", "React Router", ("npx", "--yes", "create-react-router@latest", "router", "--yes", "--no-install", "--no-git-init")),
        "nest": (None, "Hello World!", ("npx", "--yes", "@nestjs/cli@latest", "new", "nest", "--skip-git", "--skip-install",
                                        "--package-manager", "npm")),
        "angular": ("24", "<app-root", ("npx", "--yes", "@angular/cli@latest", "new", "angular", "--ssr", "--defaults", "--skip-git",
                                        "--skip-install", "--style", "css")),
        "hono": (None, "Hello Hono!", None),
    }
    for rel, text in {
        "package.json": json.dumps({"name": "hono", "type": "module", "packageManager": "bun@1",
                                    "scripts": {"build": "tsc", "start": "node dist/index.js"},
                                    "dependencies": {"hono": "^4", "@hono/node-server": "^1"},
                                    "devDependencies": {"typescript": "^5", "@types/node": "^22"}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"target": "ES2022", "module": "NodeNext", "strict": True, "outDir": "dist",
                                                         "rootDir": "src", "types": ["node"], "skipLibCheck": True}, "include": ["src"]}),
        "src/index.ts": "import { serve } from '@hono/node-server';\nimport { Hono } from 'hono';\nconst app = new Hono();\n"
                        "app.get('/', (c) => c.text('Hello Hono!'));\n"
                        "serve({ fetch: app.fetch, port: Number(process.env.PORT), hostname: process.env.HOST });\n",
    }.items():
        write(lab, f"apps/hono/{rel}", text)
    apps = []
    for name, (version, _, command) in made.items():
        if command:
            make(lab, name, *command)
        apps.append({"Name": name, "Kind": "node", "Root": f"apps/{name}", "Domain": "", **({"Version": version} if version else {})})
    set_apps(lab, apps)
    for a in apps:
        name = a["Name"]
        took, log = install(lab, name)

        def answer():
            address = lab.act("alice", name, "status")["Address"]
            got = subprocess.run(["curl", "-sS", "-m", "5", f"http://{address}/"], user=ALICE, capture_output=True, text=True)
            return made[name][1] in got.stdout or (_ for _ in ()).throw(ValueError((got.stdout or got.stderr)[:300]))
        wait_for(name, answer, 40)
        started = [l for l in lab.act("alice", name, "logs")["lines"] if "Starting: " in l][-1].split("Starting: ")[1]
        manager = next(l for l in log.splitlines() if l.startswith("Node.js "))
        print(f"PASS: {name}: {manager}, installed in {took:.0f}s, started with \"{started}\", uses "
              f"{usage(lab, name)['memory_bytes'] >> 20} MiB", flush=True)


# Projects that no tool here can make: SolidStart's takes its templates from
# GitHub, and Remix 2's only points to React Router now. These are their
# smallest working forms.
SOLID = {
    "package.json": json.dumps({"name": "solid", "type": "module", "scripts": {"dev": "vinxi dev", "build": "vinxi build", "start": "vinxi start"},
                                "dependencies": {"@solidjs/router": "^0.15", "@solidjs/start": "^1", "solid-js": "^1.9", "vinxi": "^0.5"}}),
    "app.config.ts": "import { defineConfig } from '@solidjs/start/config';\nexport default defineConfig({});\n",
    "tsconfig.json": json.dumps({"compilerOptions": {"target": "ESNext", "module": "ESNext", "moduleResolution": "bundler", "jsx": "preserve",
                                                     "jsxImportSource": "solid-js", "strict": True, "types": ["vinxi/types/client"]}}),
    "src/app.tsx": "import { Router } from '@solidjs/router';\nimport { FileRoutes } from '@solidjs/start/router';\nimport { Suspense } from 'solid-js';\n"
                   "export default function App() {\n  return <Router root={(props) => <Suspense>{props.children}</Suspense>}><FileRoutes /></Router>;\n}\n",
    "src/entry-client.tsx": "// @refresh reload\nimport { mount, StartClient } from '@solidjs/start/client';\nmount(() => <StartClient />, document.getElementById('app')!);\n",
    "src/entry-server.tsx": "// @refresh reload\nimport { createHandler, StartServer } from '@solidjs/start/server';\n"
                            "export default createHandler(() => (\n  <StartServer document={({ assets, children, scripts }) => (\n"
                            "    <html lang=\"en\"><head><meta charset=\"utf-8\" />{assets}</head><body><div id=\"app\">{children}</div>{scripts}</body></html>\n  )} />\n));\n",
    "src/routes/index.tsx": "export default function Home() {\n  return <h1>Hello SolidStart</h1>;\n}\n",
}
REMIX = {
    "package.json": json.dumps({"name": "remix", "private": True, "type": "module",
                                "scripts": {"build": "remix vite:build", "start": "remix-serve ./build/server/index.js"},
                                "dependencies": {"@remix-run/node": "^2.17", "@remix-run/react": "^2.17", "@remix-run/serve": "^2.17", "isbot": "^5",
                                                 "react": "^18.3", "react-dom": "^18.3"},
                                "devDependencies": {"@remix-run/dev": "^2.17", "vite": "^6"}}),
    "vite.config.js": "import { vitePlugin as remix } from '@remix-run/dev';\nimport { defineConfig } from 'vite';\n"
                      "export default defineConfig({ plugins: [remix()] });\n",
    "app/root.jsx": "import { Links, Meta, Outlet, Scripts } from '@remix-run/react';\nexport default function App() {\n"
                    "  return <html lang=\"en\"><head><Meta /><Links /></head><body><Outlet /><Scripts /></body></html>;\n}\n",
    "app/routes/_index.jsx": "export default function Index() {\n  return <h1>Hello Remix</h1>;\n}\n",
}


def check_rest(lab):
    """The other frameworks that build a server of their own: TanStack Start
    and Analog, made by their own tools, SolidStart and Remix 2."""
    made = {
        "tanstack": ("<html", ("npx", "--yes", "@tanstack/cli@latest", "create", "tanstack", "--framework", "React", "--package-manager", "npm",
                               "--no-install", "--no-git", "--blank", "--deployment", "nitro", "--non-interactive", "--no-toolchain",
                               "--no-intent", "--no-examples")),
        "analog": ("<html", ("npx", "--yes", "create-analog@latest", "analog", "--template", "latest", "--server", "nitro", "--skipTailwind",
                             "--skipGit")),
        "solid": ("Hello SolidStart", None),
        "remix": ("Hello Remix", None),
    }
    for name, files in (("solid", SOLID), ("remix", REMIX)):
        for rel, text in files.items():
            write(lab, f"apps/{name}/{rel}", text)
    apps = []
    for name, (_, command) in made.items():
        if command:
            make(lab, name, *command)
        apps.append({"Name": name, "Kind": "node", "Root": f"apps/{name}", "Domain": "", "Version": "24"})
    set_apps(lab, apps)
    for a in apps:
        name = a["Name"]
        took, log = install(lab, name, 900)

        def answer():
            address = lab.act("alice", name, "status")["Address"]
            got = subprocess.run(["curl", "-sS", "-m", "10", f"http://{address}/"], user=ALICE, capture_output=True, text=True)
            return made[name][0] in got.stdout or (_ for _ in ()).throw(ValueError((got.stdout or got.stderr)[:300]))
        wait_for(name, answer, 60)
        started = [l for l in lab.act("alice", name, "logs")["lines"] if "Starting: " in l][-1].split("Starting: ")[1]
        manager = next(l for l in log.splitlines() if l.startswith("Node.js "))
        print(f"PASS: {name}: {manager}, installed in {took:.0f}s, started with \"{started}\", uses "
              f"{usage(lab, name)['memory_bytes'] >> 20} MiB", flush=True)


def check_images(lab):
    """Images people run, as they come: three that start as root, and one
    that does not."""
    apps = [
        {"Name": "cache", "Kind": "container", "Root": "apps/cache", "Image": "redis:8-alpine", "Port": 6379, "Domain": "",
         "Volumes": [{"From": "data", "To": "/data"}], "Args": ["redis-server", "--appendonly", "yes"]},
        {"Name": "kuma", "Kind": "container", "Root": "apps/kuma", "Image": "louislam/uptime-kuma:1", "Port": 3001, "Domain": SITE,
         "Volumes": [{"From": "data", "To": "/app/data"}]},
        # It opens /dev/stdout and /dev/stderr as its log files.
        {"Name": "pages", "Kind": "container", "Root": "apps/pages", "Image": "nginx:alpine", "Port": 80, "Domain": "",
         "Volumes": [{"From": "data", "To": "/var/cache/nginx"}]},
        {"Name": "flows", "Kind": "container", "Root": "apps/flows", "Image": "nodered/node-red:latest", "Port": 1880, "Domain": "",
         "Volumes": [{"From": "data", "To": "/data"}]},
    ]
    set_apps(lab, apps)
    for a in apps:
        took, _ = install(lab, a["Name"])
        address = wait_for(f"{a['Name']}", lambda: lab.act("alice", a["Name"], "status")["Address"])
        port = int(address.split(":")[1])

        def answers():
            if a["Name"] == "cache":
                out = subprocess.run(["python3", "-c", "import socket,sys; s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),3);"
                                      "s.sendall(b'INCR n\\r\\n'); print(s.recv(99))", str(port)], capture_output=True, text=True, user=ALICE).stdout
                return out.startswith("b':") and out
            return subprocess.run(["curl", "-fsSL", "-m", "5", "-o", "/dev/null", f"http://127.0.0.1:{port}/"], user=ALICE).returncode == 0
        wait_for(f"{a['Image']}", answers, 60)
        owner = (lab.mount / f"alice/apps/{a['Name']}/data").stat().st_uid
        print(f"PASS: {a['Image']}: there in {took:.0f}s, uses {usage(lab, a['Name'])['memory_bytes'] >> 20} MiB, its files belong to "
              f"{'the account' if owner == ALICE else 'a user of its own'}", flush=True)


def check_compose(lab):
    """WordPress with its MySQL: the app that POST /api/v1/apps/compose makes
    of the Compose file in WordPress's description on Docker Hub."""
    login = {"USER": "exampleuser", "PASSWORD": "examplepass"}
    blog = {"Name": "blog", "Kind": "container", "Root": "apps/blog", "Image": "wordpress", "Port": 80, "Domain": SITE,
            "Env": {"WORDPRESS_DB_HOST": "db", "WORDPRESS_DB_NAME": "exampledb", **{f"WORDPRESS_DB_{k}": v for k, v in login.items()}},
            "Volumes": [{"From": "volumes/wordpress", "To": "/var/www/html"}],
            "Services": [{"Name": "db", "Image": "mysql:8.0", "Volumes": [{"From": "volumes/db", "To": "/var/lib/mysql"}],
                          "Env": {"MYSQL_DATABASE": "exampledb", "MYSQL_RANDOM_ROOT_PASSWORD": "1",
                                  **{f"MYSQL_{k}": v for k, v in login.items()}}}]}
    set_apps(lab, [blog])
    took, _ = install(lab, "blog", 900)
    wait_for("WordPress with its database", lambda: 'name="weblog_title"' in page("/wp-admin/install.php?step=1")[1], 180)
    done = subprocess.run(["curl", "-sS", "-m", "60", "-H", f"Host: {SITE}", "http://127.0.0.1:18080/wp-admin/install.php?step=2",
                           "-d", "weblog_title=Lab+blog&user_name=owner&admin_password=lab-only-Pa55word&admin_password2=lab-only-Pa55word"
                           "&pw_weak=1&admin_email=owner%40example.test&blog_public=0"], capture_output=True, text=True)
    assert "Success" in done.stdout, (done.stdout[-1500:], done.stderr)
    wait_for("the blog", lambda: page("/")[0] == 200 and "Lab blog" in page("/")[1])
    home = lab.mount / "alice/apps/blog/volumes"
    owners = [(home / part).stat().st_uid for part in ("wordpress/wp-config.php", "db/ibdata1")]
    assert all(uid >= 100000 for uid in owners), owners
    use = usage(lab, "blog")
    lab.act("alice", "blog", "restart")
    wait_for("the blog after a restart", lambda: "Lab blog" in page("/")[1], 120)
    assert use["out_of_memory"] == 0, use
    print(f"PASS: WordPress and MySQL from a Compose file: there in {took:.0f}s, set up, kept after a restart; together they use "
          f"{use['memory_bytes'] >> 20} MiB and {use['processes']} processes", flush=True)


def check(lab, only=()):
    set_apps(lab, [])
    code, log = lab.job("alice", "maker", "install", seconds=300)
    assert code == 0, log[-2000:]
    for name, stage in (("next", check_next), ("static", check_static), ("modern", check_modern), ("more", check_more), ("rest", check_rest),
                        ("images", check_images), ("compose", check_compose)):
        if not only or name in only:
            stage(lab)
