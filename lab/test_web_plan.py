import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from web_plan import convert, htaccess_plan, inventory, pool_settings


WORDPRESS = rb"""RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
"""


LARAVEL = rb"""<IfModule mod_rewrite.c>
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
"""


class PreviewTests(unittest.TestCase):
    def test_laravel(self):
        plan = htaccess_plan(LARAVEL)
        for line in ("autoindex off;", "index index.php index.html;",
                     "location / { try_files $uri $uri/ @adios_laravel; }",
                     "    rewrite ^(.+)/$ $1 permanent;", "    rewrite ^ /index.php last;"):
            self.assertIn(line, plan.server.splitlines())
        self.assertEqual(plan.php_try_files, "try_files $uri @adios_laravel;")
        newest = htaccess_plan(LARAVEL.replace(b"%1 [L,R=301]", b"%1 [L,R=308,NE]"))
        self.assertEqual(newest.server, plan.server.replace(
            "rewrite ^(.+)/$ $1 permanent;",
            r"if ($request_uri ~ ^(/[^/?\x5c][^?]*)/(\?.*)?$) { return 308 $1$2; }"))

    def test_holds_changed_laravel_rules(self):
        front = b"    RewriteRule ^ index.php [L]\n"
        for source in (LARAVEL.replace(front, b""),
                       LARAVEL.replace(front, b"    RewriteRule ^ app.php [L]\n"),
                       LARAVEL.replace(b"-MultiViews -Indexes", b"+Indexes"),
                       LARAVEL.replace(front, front + b"    RewriteRule ^old$ /new [R=301]\n"),
                       LARAVEL.replace(front, front + rb"    RewriteRule ^(.*)/$ /$1 [L,R=301]" + b"\n"),
                       LARAVEL.replace(b"%1 [L,R=301]", b"%1 [L,R=308]"),
                       LARAVEL.rstrip().removesuffix(b"</IfModule>"),
                       LARAVEL + b"Require valid-user\n", LARAVEL + LARAVEL):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "line [0-9]+"):
                htaccess_plan(source)

    def test_wordpress_contexts(self):
        source = b"Options -Indexes\n<IfModule mod_rewrite.c>\n" + WORDPRESS + b"</IfModule>"
        plan = htaccess_plan(source.replace(b"RewriteBase /", b"# comment\r\nRewriteBase\t/"))
        self.assertIn("index index.php index.html;", plan.server)
        self.assertIn("autoindex off;", plan.server)
        self.assertIn("fastcgi_pass_request_headers on;", plan.server)
        self.assertIn("try_files $uri $uri/ @adios_wordpress;", plan.server)
        self.assertIn("if (!-f $document_root/index.php) { return 404; }", plan.server)
        self.assertIn("rewrite ^ /index.php last;", plan.server)
        self.assertEqual(plan.php_try_files, "try_files $uri @adios_wordpress;")

    def test_unwrapped_legacy_wordpress(self):
        rules = [line for line in WORDPRESS.splitlines() if b"HTTP_AUTHORIZATION" not in line]
        plan = htaccess_plan(b"DirectoryIndex home.html index.php\n" + b"\n".join(rules))
        self.assertIn("index home.html index.php;", plan.server)
        self.assertNotIn("index index.php index.html;", plan.server)
        self.assertEqual(htaccess_plan(b"").php_try_files, "try_files $uri =404;")

    def test_holds_unrecognized_rewrites(self):
        for source in (WORDPRESS + WORDPRESS, WORDPRESS.replace(b"!-f", b"-f"),
                       WORDPRESS.replace(b"RewriteBase /", b"RewriteBase /blog/"),
                       WORDPRESS.replace(b"RewriteRule . /index.php [L]", b""),
                       WORDPRESS.replace(b"%{HTTP:Authorization}", b"%{HTTP:Other}"),
                       WORDPRESS + b"Require valid-user",
                       b"<IfModule mod_rewrite.c>\n" + WORDPRESS,
                       b"<IfModule mod_rewrite.c>\n" + WORDPRESS + b"</Directory>",
                       b"<IfModule mod_headers.c>\n" + WORDPRESS + b"</IfModule>"):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "line [0-9]+"):
                htaccess_plan(source)

    def test_index_order_and_listing(self):
        source = b"# site\r\nOptions -Indexes\nDirectoryIndex home.html\nDirectoryIndex index.php"
        self.assertEqual(convert(source), "autoindex off;\nindex home.html index.php;")

    def test_hold_entire_file(self):
        for rule in (b"Require valid-user", b"RewriteEngine On", b"DirectoryIndex disabled",
                     b"DirectoryIndex x;include", b"# comment\\\nOptions -Indexes",
                     b"DirectoryIndex /internal", b"#" * 65537):
            with self.subTest(rule=rule[:32]), self.assertRaises(ValueError):
                convert(b"DirectoryIndex index.html\n" + rule)

    def test_pool_sizing(self):
        self.assertIn("pm.max_children = 3", pool_settings(512, 96, 128, 10))
        self.assertIn("pm.max_children = 2", pool_settings(512, 96, 128, 2))
        for inputs in [(128, 64, 100, 8), (512, 32, 0, 8), (512, 32, 128, 0)]:
            with self.assertRaises(ValueError):
                pool_settings(*inputs)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux descriptor-based inventory")
class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "site"
        self.root.mkdir()

    def test_root_supported_and_unsupported(self):
        control = self.root / ".htaccess"
        control.write_bytes(WORDPRESS)
        (self.root / "page.html").touch()
        report = inventory(self.root)
        self.assertEqual(report, {"scan_complete": True, "requires_review": False,
                                  "entries_scanned": 2, "files": [".htaccess"], "findings": []})
        control.write_bytes(b"Options -Indexes\nRequire valid-user")
        report = inventory(self.root)
        self.assertTrue(report["requires_review"])
        self.assertTrue(report["scan_complete"])
        self.assertIn("line 2", report["findings"][0]["reason"])

    def test_nested_and_special_entries(self):
        directory = self.root / "blog"
        directory.mkdir()
        (directory / ".htaccess").touch()
        os.mkfifo(self.root / ".htaccess")
        report = inventory(self.root)
        self.assertFalse(report["scan_complete"])
        self.assertEqual(report["files"], [".htaccess", "blog/.htaccess"])
        self.assertEqual([x["path"] for x in report["findings"]], report["files"])

    def test_never_follows_links_even_in_root_path(self):
        outside = self.root.parent / "outside"
        outside.mkdir()
        (outside / ".htaccess").touch()
        (self.root / "alias").symlink_to(outside, target_is_directory=True)
        (self.root / ".htaccess").symlink_to(outside / ".htaccess")
        report = inventory(self.root)
        self.assertFalse(report["scan_complete"])
        self.assertEqual(report["files"], [".htaccess"])
        self.assertEqual([x["path"] for x in report["findings"]], [".htaccess", "alias"])
        (outside / "child").mkdir()
        self.assertFalse(inventory(self.root / "alias" / "child")["scan_complete"])

    def test_holds_unreadable_directory_and_file(self):
        if os.geteuid() == 0:
            self.skipTest("root bypasses Unix read permissions")
        denied = self.root / "private"
        denied.mkdir()
        denied.chmod(0)
        self.addCleanup(denied.chmod, 0o700)
        control = self.root / ".htaccess"
        control.touch(mode=0)
        report = inventory(self.root)
        self.assertFalse(report["scan_complete"])
        self.assertEqual([x["path"] for x in report["findings"]], [".htaccess", "private"])

    def test_holds_when_bounds_are_reached(self):
        (self.root / "a").touch()
        (self.root / "b").touch()
        with patch("web_plan.INVENTORY_ENTRIES", 1):
            report = inventory(self.root)
        self.assertEqual(report["entries_scanned"], 1)
        self.assertFalse(report["scan_complete"])
        self.assertTrue(report["requires_review"])
        (self.root / "dir").mkdir()
        with patch("web_plan.INVENTORY_DEPTH", 0):
            report = inventory(self.root)
        self.assertEqual(report["findings"], [{"path": "dir", "reason": "directory depth limit reached"}])

    def test_replaced_control_cannot_redirect_open(self):
        control = self.root / ".htaccess"
        control.touch()
        foreign = self.root.parent / "other"
        foreign.write_bytes(b"Require valid-user")
        real_access = os.access

        def substitute(path, mode, **kwargs):
            control.unlink()
            control.symlink_to(foreign)
            return real_access(path, mode, **kwargs)

        with patch("web_plan.os.access", side_effect=substitute):
            report = inventory(self.root)
        self.assertFalse(report["scan_complete"])
        self.assertTrue(any("changed" in x["reason"] for x in report["findings"]))
        self.assertFalse(any("unsupported" in x["reason"] for x in report["findings"]))
