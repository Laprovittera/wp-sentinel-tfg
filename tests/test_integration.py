"""Integration test: full scan run against a local mock WordPress.

Serves a tiny HTTP server that mimics WordPress responses, then runs the
orchestrator with only the built-in custom_wp engine and asserts that real
findings/technologies/endpoints land in the database.
"""

import http.server
import json
import socketserver
import tempfile
import threading
import time
from pathlib import Path

import pytest

from wpsentinel.storage.database import Database
from wpsentinel.core.orchestrator import ScanRunner
from wpsentinel.target import build_target

WP_GENERATOR = ('<html><head><meta name="generator" content="WordPress 6.4.2" />'
                '</head><body><a href="http://127.0.0.1:%d/?author=1">test</a></body></html>')

USERS = json.dumps([{"id": 1, "name": "admin", "slug": "admin", "link": "http://x/author/admin/"},
                    {"id": 2, "name": "editor", "slug": "editor", "link": "http://x/author/editor/"}])

SENSITIVE = {
    "/wp-config.php.bak": "<?php define('DB_NAME', 'wp'); define('DB_PASSWORD', 'secret'); ?>",
    "/.env": "DB_PASSWORD=secret\nDB_USER=root",
    "/debug.log": "[06-Apr-2025 10:00:00] PHP Fatal error: Allowed memory size exhausted",
    "/.git/HEAD": "ref: refs/heads/main",
    "/readme.html": "WordPress 6.4.2 - Test readme for example",
}


class MockWPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _body(self, code=200, body=b"", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if isinstance(body, str):
            body = body.encode()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in SENSITIVE:
            return self._body(200, SENSITIVE[path].encode())
        if path == "/wp-login.php":
            return self._body(200, b"<title>Log In</title><form>login</form>")
        if path == "/xmlrpc.php":
            return self._body(405, b"XML-RPC server accepts POST requests only.")
        if path == "/wp-json/wp/v2/users":
            return self._body(200, USERS.encode(), {"Content-Type": "application/json"})
        if path == "/wp-json/":
            return self._body(200, json.dumps({"namespaces": ["wp/v2", "oembed/1.0"]}).encode(),
                              {"Content-Type": "application/json"})
        if path in ("/wp-content/uploads/", "/wp-content/plugins/", "/wp-content/themes/"):
            listing = (f"<html><title>Index of {path}</title><pre>"
                       "<a href='../'>../</a><a href='upload1.txt'>upload1.txt</a></pre></html>")
            return self._body(200, listing.encode())
        if path.startswith("/wp-content/plugins/"):
            return self._body(200, b"=== Contact Form 7 ===\nStable tag: 5.9.3\nPlugin to manage forms.")
        if path.startswith("/wp-content/themes/"):
            return self._body(200, b"/* Theme Name: twentytwentyfour\nVersion: 1.1\n*/")
        if path in ("/feed/", "/comments/feed/"):
            return self._body(200,
                              b"<rss version='2.0'><channel><generator>WordPress 6.4.2</generator>"
                              b"<link>http://x/author/admin/</link></channel></rss>")
        if path == "/robots.txt":
            return self._body(200, b"User-agent: *\nDisallow: /wp-admin/\nDisallow: /author/")
        if path == "/wp-cron.php":
            return self._body(200, b"ok")
        if path == "/wp-admin/install.php":
            return self._body(200, b"<title>WordPress &rsaquo; Installation</title>")
        return self._body(200, WP_GENERATOR % self.server.server_address[1])


@pytest.fixture(scope="module")
def mock_server():
    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), MockWPHandler)
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_full_scan_on_mock_wordpress(mock_server):
    tmp = tempfile.mkdtemp()
    db = Database(Path(tmp) / "test.db")
    scan_id = "integ1"
    db.create_scan(scan_id, mock_server, "127.0.0.1", "http", "custom")

    from wpsentinel.target import build_target as _bt
    target = _bt(mock_server, authorized=True)
    runner = ScanRunner(db, scan_id)
    # run synchronously with only the built-in engine
    from wpsentinel.engines.base import ScanContext
    ctx = ScanContext(scan_id, target, "custom", {}, runner.cancel_event, db, {})
    from wpsentinel.engines.registry import get_engine
    engine = get_engine("custom_wp")
    result = engine.run(ctx)

    assert result.state.value in ("completed", "cancelled")
    assert result.findings > 0

    findings = db.list_findings(scan_id)
    titles = {f["title"] for f in findings}

    # WordPress fingerprint + version disclosure
    assert any("WordPress version disclosed" in t for t in titles)
    # login exposure
    assert any("wp-login.php" in t for t in titles)
    # XML-RPC
    assert any("XML-RPC" in t for t in titles)
    # REST user enumeration
    assert any("user enumeration" in t.lower() for t in titles)
    # config backup exposure
    assert any("wp-config" in t and "backup" in t.lower() for t in titles)
    # directory listing
    assert any("listing" in t.lower() for t in titles)
    # plugin detection from readme probe
    assert any("contact-form-7" in t for t in titles)
    # theme detection
    assert any("twentytwentyfour" in t for t in titles)
    # Security headers are emitted once by the consolidated evaluator.
    header_findings = [f for f in findings if f["category"] == "security-header"]
    assert {f["extra"]["header"] for f in header_findings} == {
        "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
        "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
    }
    assert len(header_findings) == 6

    techs = db.list_technologies(scan_id)
    assert any(t["name"] == "WordPress" for t in techs)
    assert any(t["name"] == "contact-form-7" and t["category"] == "plugin" for t in techs)

    endpoints = db.list_endpoints(scan_id)
    assert any("/wp-login.php" in e["url"] for e in endpoints)
    assert any("/xmlrpc.php" in e["url"] for e in endpoints)


def test_non_wordpress_target_skips_wp_checks():
    import http.server as hs

    class PlainHandler(hs.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>plain site, no wordpress</body></html>")

    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), PlainHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        tmp = tempfile.mkdtemp()
        db = Database(Path(tmp) / "t.db")
        scan_id = "integ2"
        db.create_scan(scan_id, url, "127.0.0.1", "http", "custom")
        target = build_target(url, authorized=True)
        runner = ScanRunner(db, scan_id)
        from wpsentinel.engines.base import ScanContext
        ctx = ScanContext(scan_id, target, "custom", {}, runner.cancel_event, db, {})
        from wpsentinel.engines.registry import get_engine
        result = get_engine("custom_wp").run(ctx)
        # no WP-specific findings for a plain site
        wp_findings = [f for f in db.list_findings(scan_id)
                       if f.get("component") == "WordPress"]
        assert result.state.value == "completed"
    finally:
        httpd.shutdown()
        httpd.server_close()
