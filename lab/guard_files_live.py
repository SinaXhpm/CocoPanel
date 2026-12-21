"""Live check of coco-guard scan-tree and file-action on a throwaway tree.

Usage: python3 guard_files_live.py PATH_TO_COCO_GUARD
"""
import json, os, subprocess, sys, tempfile

BIN = sys.argv[1]
E, B, P = "ev" + "al", "base" + "64_decode", "$_PO" + "ST"
H = tempfile.mkdtemp(prefix="coco-home-")
ok = []

def check(name, cond, detail=""):
    ok.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" ({detail})"))

def run(*args):
    r = subprocess.run([BIN, *args], capture_output=True, text=True)
    return r.returncode, (json.loads(r.stdout) if r.stdout.strip().startswith("{") else r.stdout), r.stderr

os.makedirs(f"{H}/public_html/wp-content/uploads/2026")
os.makedirs(f"{H}/mail/cur")
os.makedirs(f"{H}/outside")
open(f"{H}/public_html/index.php", "w").write("<?php\necho 'home';\n")
open(f"{H}/public_html/shell.php", "w").write(f"<?php @{E}({B}({P}['x']));")
original = "<?php\n// plugin\necho 'hello';\n"
open(f"{H}/public_html/plugin.php", "w").write(f"<?php @{E}({B}('ZWNobyAxOw==')); ?>\n" + original)
open(f"{H}/public_html/wp-content/uploads/2026/x.php", "w").write("<?php echo 1;")
open(f"{H}/mail/cur/msg.php", "w").write(f"<?php {E}({P}['m']);")  # mail is skipped
open(f"{H}/outside/target.php", "w").write(f"<?php {E}({P}['o']);")
for folder in (".local/share/containers/storage", "apps/x/containers"):  # a container's image, and its files
    os.makedirs(f"{H}/{folder}")
    open(f"{H}/{folder}/shell.php", "w").write(f"<?php {E}({P}['c']);")
os.symlink(f"{H}/outside/target.php", f"{H}/public_html/link.php")
os.symlink(f"{H}/outside", f"{H}/public_html/linkdir")
os.symlink("/etc/passwd", f"{H}/public_html/passwd.php")

code, rep, err = run("scan-tree", H, "--threads", "2")
paths = {f["path"]: f for f in rep["flagged"]}
check("scan finds the shell", paths.get("public_html/shell.php", {}).get("verdict") == "malicious", rep)
check("scan suggests cleaning the injected plugin", paths.get("public_html/plugin.php", {}).get("suggested") == "clean", rep)
check("PHP in uploads is suspicious", paths.get("public_html/wp-content/uploads/2026/x.php", {}).get("verdict") == "suspicious", rep)
check("symlinks are not followed", not any("link" in p or "passwd" in p for p in paths), list(paths))
check("mail directory is skipped", not any(p.startswith("mail/") for p in paths), list(paths))
check("images of containers are skipped, their files are not", "apps/x/containers/shell.php" in paths
      and not any(p.startswith(".local/") for p in paths), list(paths))
check("clean file not flagged", "public_html/index.php" not in paths)
check("outside/ (real dir in home) is scanned", "outside/target.php" in paths, list(paths))

code, out, err = run("file-action", "clean", H, "public_html/plugin.php")
check("clean rewrites the injected file", out.get("action") == "cleaned", (out, err))
check("cleaned content is the original", open(f"{H}/public_html/plugin.php").read() == original)
qid_clean = out.get("quarantine_id")

code, out, err = run("file-action", "quarantine", H, "public_html/shell.php")
check("quarantine moves the shell", out.get("action") == "quarantined" and not os.path.exists(f"{H}/public_html/shell.php"), (out, err))
qid = out.get("quarantine_id")
qfile = f"{H}/.coco-quarantine/{qid}.q"
check("quarantined copy has no permissions", oct(os.stat(qfile).st_mode & 0o777) == "0o0")

code, out, err = run("file-action", "quarantine", H, "public_html/link.php")
check("quarantine refuses a symlink", code != 0 and os.path.islink(f"{H}/public_html/link.php"), (code, out, err))
code, out, err = run("file-action", "quarantine", H, "public_html/linkdir/target.php")
check("quarantine refuses a path through a symlinked directory", code != 0 and os.path.exists(f"{H}/outside/target.php"), (code, err))
code, out, err = run("file-action", "quarantine", H, "../etc/passwd")
check("quarantine refuses ..", code != 0, (code, err))

code, out, err = run("file-action", "list", H)
check("list shows both entries", len(out.get("entries", [])) == 2, out)

code, out, err = run("file-action", "restore", H, qid)
check("restore puts the shell back", out.get("action") == "restored" and os.path.exists(f"{H}/public_html/shell.php"), (out, err))
check("restored mode is original", oct(os.stat(f"{H}/public_html/shell.php").st_mode & 0o777) != "0o0")
code, out, err = run("file-action", "restore", H, qid_clean)
check("restore of a cleaned file brings back the original", out.get("action") == "restored" and E in open(f"{H}/public_html/plugin.php").read(), (out, err))
code, out, err = run("file-action", "clean", H, "public_html/index.php")
check("clean leaves a clean file alone", out.get("action") == "none", out)

subprocess.run(["rm", "-rf", H])
print(f"{sum(ok)}/{len(ok)} checks passed")
sys.exit(0 if all(ok) else 1)
