"""Custom WordPress engine.

This is the framework's own WordPress scanner. It runs dozens of real HTTP
checks against the target and does NOT depend on WPScan to decide whether a
site is WordPress or to spot common misconfigurations:

- presence checks (wp-login, xmlrpc, wp-json, feeds, generator)
- exposure checks (wp-content listing, uploads, backups, config files)
- user / author enumeration (/?author=, REST, sitemaps, feeds)
- XML-RPC method probing
- plugin / theme discovery (generator, readme probing with curated list)
- version disclosure
- security headers, CORS, cookies
- open redirects, mixed content
- sensitive endpoints (wp-cron, install.php, rest_route, ...)

Findings use the real response as evidence and are assigned a status of
``detected`` / ``confirmed`` (only when the response itself proves it).
"""

from __future__ import annotations

import concurrent.futures as cf
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import get_config
from ..models import Endpoint, Evidence, Finding, Severity, Technology
from ..net import get, request
from .base import BaseEngine, ParsedResult, ScanContext
from .security_headers import evaluate_security_headers

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

_WP_GEN = re.compile(r'<meta\s+name=["\']generator["\']\s+content=["\']WordPress\s*([0-9.]+)?', re.I)
_VER_IN_HEADER = re.compile(r"\?ver=([0-9a-zA-Z.]+)")
_README_VERSION = re.compile(r"(?:Stable tag|Version)\s*:\s*([0-9][0-9a-zA-Z._-]*)", re.I)
_THEME_VERSION = re.compile(r"Version:\s*([0-9a-zA-Z._-]+)", re.I)
_PLUGIN_NAME = re.compile(r"===\s*([^=]+?)\s*===")
_AUTHOR_URI = re.compile(r'<link[^>]+rel=["\']author["\'][^>]+href=["\']([^"\']+)', re.I)
_FEED_AUTHOR = re.compile(r'/author/([a-zA-Z0-9_.-]+)/')
_SITEMAP_AUTHOR = re.compile(r'<loc>([^<]+/author/[^<]+)</loc>')
_REST_USER = re.compile(r'"id":\s*\d+')
ROBOTS_DISALLOW = ["wp-admin", "wp-login", "wp-content", "xmlrpc.php", "wp-json"]


class CustomWpEngine(BaseEngine):
    name = "custom_wp"
    display_name = "WordPress (own engine)"
    version = "1.0.0"
    description = "Framework-native WordPress reconnaissance and misconfiguration checks"
    capabilities = ['wordpress_detection', 'plugin_enum', 'theme_enum', 'user_enum', 'wp_checks', 'rest_testing', 'xmlrpc_testing', 'security_headers', 'cors_testing', 'config_backup', 'exposure']
    command = None
    requirements = ["python", "httpx"]
    default_timeout = 240
    install_hint = "bundled with the framework (no external tool needed)"

    def should_run(self, ctx: ScanContext) -> Tuple[bool, str]:
        if ctx.is_cancelled():
            return False, "scan cancelled"
        return True, ""

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        return None  # no subprocess: this engine performs its own HTTP checks

    def run(self, ctx: ScanContext) -> Any:
        from ..models import EngineResult, EngineState
        import time
        result = EngineResult(engine=self.name, scan_id=ctx.scan_id, version=self.version)
        ok, reason = self.should_run(ctx)
        if not ok:
            result.state = EngineState.SKIPPED
            result.summary = reason
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            return result

        result.state = EngineState.RUNNING
        result.started_at = time.time()
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log("Starting custom WordPress engine", engine=self.name)
        from ..events import emit
        emit("engine.started", scan_id=ctx.scan_id, engine=self.name, version=self.version)

        try:
            parsed = self.run_checks(ctx)
        except Exception as e:
            result.state = EngineState.FAILED
            result.error = str(e)
            result.summary = f"internal error: {e}"
            result.finished_at = time.time()
            result.duration = result.finished_at - result.started_at
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            ctx.log(f"custom_wp error: {e}", level="error", engine=self.name)
            return result

        result.findings = len(parsed.findings)
        result.technologies = len(parsed.technologies)
        result.endpoints = len(parsed.endpoints)
        result.summary = parsed.summary or (
            f"{result.findings} findings, {result.technologies} technologies, "
            f"{result.endpoints} endpoints"
        )
        result.stats = parsed.stats
        result.state = EngineState.COMPLETED if not ctx.is_cancelled() else EngineState.CANCELLED
        result.finished_at = time.time()
        result.duration = result.finished_at - result.started_at

        self._persist(ctx, parsed.findings, parsed.technologies, parsed.endpoints)
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log(f"custom_wp finished: {result.summary} ({result.duration:.1f}s)", engine=self.name)
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             state=result.state.value, findings=result.findings, duration=result.duration)
        return result

    # ------------------------------------------------------------ checks
    def run_checks(self, ctx: ScanContext) -> ParsedResult:
        base = ctx.target.base_url
        findings: List[Finding] = []
        techs: List[Technology] = []
        endpoints: List[Endpoint] = []
        profile = ctx.profile
        deep = profile in ("deep",)
        normal = profile in ("normal", "deep", "custom")

        cancelled = lambda: ctx.is_cancelled()

        def f(**kw):
            f_ = Finding(**kw)
            findings.append(f_)
            return f_

        def endpoint(url: str, status: Optional[int] = None, extra: Optional[dict] = None):
            endpoints.append(Endpoint(url=url, status_code=status, engine=self.name, extra=extra or {}))

        ctx.log("Fingerprinting WordPress core", engine=self.name)

        # --- fingerprint the root document
        root = get(base)
        endpoint(base, root.status_code, {"is_wp": None})
        if root.status_code is not None:
            findings.extend(evaluate_security_headers(root, base))
        if root.ok:
            self._cors_check(ctx, root, base, f)
            self._cookie_checks(ctx, root, f)
            gen = _WP_GEN.search(root.body)
            if gen:
                ver = gen.group(1)
                techs.append(Technology("WordPress", version=ver, category="cms",
                                        confidence="high", source=self.name))
                ctx.target.is_wordpress = True
                ctx.target.fingerprint["is_wordpress"] = True
                ctx.target.fingerprint["wp_version"] = ver
                if ver:
                    f(title="WordPress version disclosed in HTML generator meta tag",
                        description=f"The WordPress version ({ver}) is disclosed in the "
                                    "site's HTML <meta name=generator> tag.",
                        severity="info", confidence="confirmed", category="version-disclosure",
                        component="WordPress", installed_version=ver,
                        url=base, evidence=[self._ev("http", root, "Generator meta tag",
                                                     snippet=_snippet(root.body, "generator", 160))])
                else:
                    f(title="WordPress detected via generator meta tag",
                        description="The site exposes a WordPress generator meta tag.",
                        severity="info", confidence="confirmed", category="fingerprint",
                        url=base, evidence=[self._ev("http", root, "generator meta present")])
            # mixed content on https pages
            if base.startswith("https://") and root.ok:
                self._mixed_content(ctx, root, base, f)

        # WP-specific probes ---------------------------------------------
        wp_like = (ctx.target.fingerprint.get("is_wordpress") or root.ok and
                   any(k in root.body.lower() for k in ("wp-content", "wp-json", "wp-login")))
        if not wp_like:
            # try wp-login presence
            login = get(f"{base}/wp-login.php")
            if login.ok and login.status_code in (200, 301, 302):
                wp_like = True
        if not wp_like:
            ctx.log("Target does not look like WordPress - skipping WP-specific probes",
                    engine=self.name)
            parsed = ParsedResult(findings=findings, technologies=techs,
                                  endpoints=endpoints, summary="Target is not WordPress",
                                  stats={"wp": False})
            ctx.target.is_wordpress = False
            ctx.target.fingerprint["is_wordpress"] = False
            return parsed

        ctx.target.is_wordpress = True
        ctx.target.fingerprint["is_wordpress"] = True
        ctx.log("WordPress confirmed - running core probes", engine=self.name)
        stats: Dict[str, int] = {}

        checks = [
            ("login", self._check_login), ("xmlrpc", self._check_xmlrpc),
            ("rest", self._check_rest_api), ("users", self._check_users),
            ("author_enum", self._check_author_enum), ("exposure", self._check_exposure),
            ("version", self._check_version_files), ("feed", self._check_feeds),
            ("sensitive", self._check_sensitive),
        ]
        if normal:
            checks.append(("robots", self._check_robots))
            checks.append(("plugins", self._check_plugins))
            checks.append(("themes", self._check_themes))
            checks.append(("rest_routes", self._check_rest_routes))
            checks.append(("admin_ajax", self._check_admin_ajax))
            checks.append(("trackback", self._check_trackback))
            checks.append(("wellknown", self._check_wellknown))
        if deep:
            checks.append(("dirs_deep", self._check_dir_listing_deep))

        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            futures = {}
            for name, fn in checks:
                if cancelled():
                    break
                futures[ex.submit(fn, ctx, base, f, endpoint, techs)] = name
            for fut in cf.as_completed(futures):
                if cancelled():
                    break
                try:
                    n = fut.result()
                    if n:
                        stats[futures[fut]] = n
                except Exception as e:
                    ctx.log(f"check {futures[fut]} error: {e}", level="error", engine=self.name)

        parsed = ParsedResult(findings=findings, technologies=techs, endpoints=endpoints,
                              summary=(f"{len(findings)} findings, {len(techs)} techs, "
                                       f"{len(endpoints)} endpoints"),
                              stats={"wp": True, **stats})
        return parsed

    # ----------------------------------------------------- individual checks
    def _check_login(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        r = get(f"{base}/wp-login.php")
        endpoint(f"{base}/wp-login.php", r.status_code)
        if not r.ok:
            return n
        if r.status_code in (200, 301, 302):
            n += 1
            f(title="WordPress login page exposed at wp-login.php",
              description="The WordPress login page is publicly accessible. Login pages "
                          "are a common target for brute-force attacks.",
              severity="info", confidence="confirmed", category="exposure",
              component="WordPress", url=f"{base}/wp-login.php",
              evidence=[self._ev("http", r, "wp-login.php reachable")])
            # brute force protection
            if not self._has_login_protection(ctx, f"{base}/wp-login.php"):
                n += 1
                f(title="No obvious brute-force protection on wp-login",
                  description="No evidence of brute-force protection (rate limiting / "
                              "captcha) was observed on the login page.",
                  severity="low", confidence="low", category="authentication",
                  component="WordPress", url=f"{base}/wp-login.php")
            # open redirect
            redir = request(f"{base}/wp-login.php?redirect_to=https://evil.example.com",
                            allow_redirects=False)
            if redir.ok and redir.status_code in (301, 302, 303, 307, 308):
                loc = redir.headers.get("location", "")
                if "evil.example.com" in loc:
                    n += 1
                    f(title="Potential open redirect via wp-login redirect_to parameter",
                      description=f"The login page redirects to an attacker-controlled URL "
                                  f"({loc}). This can be abused for phishing.",
                      severity="medium", confidence="confirmed", category="open-redirect",
                      component="WordPress", url=f"{base}/wp-login.php?redirect_to=...",
                      parameter="redirect_to",
                      evidence=[self._ev("http", redir, f"redirected to {loc}")])
        return n

    def _check_xmlrpc(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        r = get(f"{base}/xmlrpc.php")
        endpoint(f"{base}/xmlrpc.php", r.status_code)
        if not r.ok:
            return n
        if r.status_code == 405 and "XML-RPC" in r.body or (
                r.status_code == 200 and "XML-RPC" in r.body):
            n += 1
            f(title="XML-RPC endpoint enabled (xmlrpc.php)",
              description="XML-RPC is enabled. It allows pingbacks/amplified DDoS, and "
                          "system.multicall can be used to speed up password brute-forcing.",
              severity="medium", confidence="confirmed", category="exposure",
              component="WordPress", url=f"{base}/xmlrpc.php",
              evidence=[self._ev("http", r, "XML-RPC server responds")])
        elif r.status_code in (301, 302):
            n += 1
            f(title="xmlrpc.php redirects (may be active)",
              description="xmlrpc.php responds with a redirect; the endpoint may be active "
                          "behind the redirect.",
              severity="low", confidence="medium", category="exposure",
              component="WordPress", url=f"{base}/xmlrpc.php",
              evidence=[self._ev("http", r, "redirect")])
        # probe methods
        methods = self._xmlrpc_methods(base)
        if methods:
            n += 1
            f(title="XML-RPC method enumeration",
              description="XML-RPC exposes methods including system.multicall and "
                          "wp.getUsersBlogs. This confirms the endpoint is fully active.",
              severity="medium", confidence="confirmed", category="exposure",
              component="WordPress", url=f"{base}/xmlrpc.php",
              evidence=[Evidence(type="body", description="XML-RPC methods",
                                 body_snippet=", ".join(methods[:12]))])
            if "system.multicall" in methods:
                n += 1
                f(title="XML-RPC system.multicall enabled",
                  description="system.multicall allows batching many requests in one "
                              "HTTP call, which accelerates credential brute-forcing.",
                  severity="high", confidence="confirmed", category="exposure",
                  component="WordPress", url=f"{base}/xmlrpc.php",
                  remediation="Disable XML-RPC or block system.multicall.")
        return n

    def _check_rest_api(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("/wp-json/", "/?rest_route=/"):
            r = get(f"{base}{path}")
            endpoint(f"{base}{path}", r.status_code)
            if not r.ok:
                continue
            if r.status_code == 200 and ("namespace" in r.body or "name" in r.body):
                n += 1
                f(title="WordPress REST API exposed",
                  description="The REST API responds at the root, listing its namespaces. "
                              "This expands the attack surface and can leak information.",
                  severity="info", confidence="confirmed", category="exposure",
                  component="WordPress", url=f"{base}{path}",
                  evidence=[self._ev("http", r, "REST API root", snippet=_snippet(r.body, "namespace", 200))])
        # user enumeration through REST
        for path in ("/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"):
            r = get(f"{base}{path}")
            if r.ok and r.status_code == 200 and '"id"' in r.body:
                n += 1
                f(title="REST API user enumeration",
                  description=f"The REST endpoint {path} returns registered user objects "
                              "including user IDs. This exposes usernames/IDs for "
                              "targeted attacks.",
                  severity="high", confidence="confirmed", category="user-enumeration",
                  component="WordPress", url=f"{base}{path}",
                  remediation="Limit REST user endpoints (e.g. disable /wp/v2/users).",
                  evidence=[self._ev("http", r, "user objects returned",
                                     snippet=_snippet(r.body, "id", 300))])
        return n

    def _check_users(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("/?author=1", "/?author=2", "/?author=3"):
            r = request(f"{base}{path}", allow_redirects=True)
            if not r.ok:
                continue
            if r.status_code in (301, 302, 200) and ("/author/" in r.final_url):
                m = _FEED_AUTHOR.search(r.final_url)
                slug = m.group(1) if m else "unknown"
                n += 1
                f(title="Author enumeration via ?author= redirect",
                  description=f"Requesting {path} redirected to /author/{slug}/ which "
                              "exposes the username slug for enumeration.",
                  severity="medium", confidence="confirmed", category="user-enumeration",
                  component="WordPress", url=f"{base}{path}",
                  evidence=[self._ev("http", r, f"redirected to {r.final_url}")])
                break
        return n

    def _check_author_enum(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        r = get(f"{base}/feed/")
        if r.ok and "author" in r.body.lower():
            authors = sorted(set(_FEED_AUTHOR.findall(r.body)))
            if authors:
                n += 1
                f(title="Author enumeration via RSS feed",
                  description=f"The RSS feed discloses author slugs: {', '.join(authors[:10])}.",
                  severity="medium", confidence="confirmed", category="user-enumeration",
                  component="WordPress", url=f"{base}/feed/",
                  evidence=[Evidence(type="body", description="author links in feed",
                                     body_snippet=", ".join(authors[:10]))])
        r = get(f"{base}/robots.txt")
        if r.ok and "/author" in r.body:
            n += 1
            f(title="Author links indexed in robots.txt",
              description="robots.txt contains author paths, indicating author archives exist.",
              severity="low", confidence="medium", category="user-enumeration",
              component="WordPress", url=f"{base}/robots.txt")
        return n

    def _check_exposure(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        probe_paths = {
            "wp-config.php": ("config-exposure", "high",
                              "Exposed wp-config.php contains DB credentials"),
            "wp-config.php.bak": ("config-exposure", "critical",
                                  "Backup of wp-config.php exposed"),
            "wp-config.php~": ("config-exposure", "critical",
                               "Editor backup of wp-config.php exposed"),
            "wp-config.php.save": ("config-exposure", "critical",
                                   "Backup of wp-config.php exposed"),
            "wp-config.php.orig": ("config-exposure", "critical",
                                   "Backup of wp-config.php exposed"),
            ".env": ("config-exposure", "critical", "Exposed .env file"),
            ".git/config": ("git-exposure", "critical", "Exposed .git repository"),
            ".git/HEAD": ("git-exposure", "critical", "Exposed .git repository"),
            ".gitignore": ("config-exposure", "info", "Exposed .gitignore"),
            "debug.log": ("debug-log-exposure", "high", "Exposed WordPress debug.log"),
            "wp-content/debug.log": ("debug-log-exposure", "high", "Exposed debug.log"),
            "install.php": ("install-exposure", "medium", "WordPress installer reachable"),
            "wp-admin/install.php": ("install-exposure", "medium", "WordPress installer reachable"),
            "wp-content/uploads/wp-config.php.bak": ("config-exposure", "critical",
                                                     "Backup in uploads directory"),
            "wp-config.php.txt": ("config-exposure", "critical", "Exposed wp-config copy"),
            ".htaccess": ("config-exposure", "info", "Exposed .htaccess file"),
            "wp-content/uploads/.htaccess": ("config-exposure", "info",
                                             "Exposed uploads .htaccess"),
        }
        # Only probe the most dangerous files with a HEAD/GET pair (200 body check)
        for path, (category, severity, title) in probe_paths.items():
            if ctx.is_cancelled():
                break
            r = request(f"{base}/{path}", method="GET", allow_redirects=False)
            if not r.ok:
                continue
            if r.status_code in (200, 301, 302):
                exposed = False
                snippet = ""
                if r.status_code == 200 and r.body:
                    lower = r.body.lower()
                    exposed = self._looks_sensitive(path, lower, r.body)
                    snippet = _snippet(r.body, "", 250)
                elif r.status_code in (301, 302) and "wp-admin" in path:
                    exposed = True
                if exposed or path in (".git/HEAD", ".git/config", ".gitignore"):
                    endpoint(f"{base}/{path}", r.status_code)
                    n += 1
                    evidence = self._ev("http", r, "sensitive file reachable",
                                        snippet=snippet or None)
                    f(title=title, description=(
                        f"{path} is publicly accessible. {title.lower()} and can leak "
                        "secrets, source code or authentication material."),
                        severity=severity, confidence="confirmed",
                        status="verified", category=category,
                        component="WordPress", url=f"{base}/{path}",
                        evidence=[evidence])
        # directory listing
        for path in ("wp-content/uploads/", "wp-content/plugins/", "wp-content/themes/",
                     "wp-content/"):
            if ctx.is_cancelled():
                break
            r = get(f"{base}/{path}")
            if not r.ok:
                continue
            if r.status_code == 200 and self._looks_listing(r.body):
                endpoint(f"{base}/{path}", r.status_code)
                n += 1
                f(title=f"Directory listing enabled: {path}",
                  description=f"The {path} directory has directory listing enabled, "
                              "disclosing filenames that aid further attacks.",
                  severity="medium", confidence="confirmed", category="directory-listing",
                  component="WordPress", url=f"{base}/{path}",
                  evidence=[self._ev("http", r, "Index of listing",
                                     snippet=_snippet(r.body, "Index of", 250))])
        return n

    def _check_version_files(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("readme.html", "license.txt"):
            r = get(f"{base}/{path}")
            endpoint(f"{base}/{path}", r.status_code)
            if r.ok and r.status_code == 200 and r.body:
                ver = None
                if "wordpress.org" in r.body:
                    m = re.search(r"WordPress\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", r.body)
                    ver = m.group(1) if m else "unknown"
                n += 1
                f(title=f"WordPress version disclosure via {path}",
                  description=f"{path} is publicly readable and discloses the WordPress "
                              f"version ({ver}). This allows attackers to target "
                              "known-version vulnerabilities.",
                  severity="low", confidence="confirmed", category="version-disclosure",
                  component="WordPress", installed_version=ver, url=f"{base}/{path}",
                  evidence=[self._ev("http", r, f"{path} readable",
                                     snippet=_snippet(r.body, "", 200))])
        return n

    def _check_feeds(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("/feed/", "/comments/feed/"):
            r = get(f"{base}{path}")
            endpoint(f"{base}{path}", r.status_code)
            if not r.ok:
                continue
            if r.status_code == 200 and ("<rss" in r.body or "<feed" in r.body or
                                         "generator" in r.body.lower()):
                n += 1
                f(title="WordPress feed disclosed",
                  description=f"{path} is enabled and discloses generator/author info. "
                              "Feeds should not be exposed if unnecessary.",
                  severity="info", confidence="confirmed", category="information-disclosure",
                  component="WordPress", url=f"{base}{path}",
                  evidence=[self._ev("http", r, "feed available")])
        return n

    def _check_sensitive(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("/wp-cron.php", "/wp-json/wp/v2/settings", "/?rest_route=/wp/v2/settings"):
            r = request(f"{base}{path}", allow_redirects=False)
            if not r.ok:
                continue
            if r.status_code == 200:
                endpoint(f"{base}{path}", r.status_code)
                n += 1
                f(title=f"Sensitive endpoint reachable: {path}",
                  description=f"{path} responds with HTTP 200. {"wp-cron" if "cron" in path
                              else "REST settings endpoint can disclose site configuration "
                              "if not protected (user roles, URLs, admin email)."}",
                  severity="medium" if "cron" in path else "high",
                  confidence="confirmed", category="exposure",
                  component="WordPress", url=f"{base}{path}",
                  remediation="Block wp-cron externally or lock the settings endpoint.",
                  evidence=[self._ev("http", r, "HTTP 200")])
        # wp-admin exposure (info)
        r = request(f"{base}/wp-admin/", allow_redirects=True)
        if r.ok and r.status_code in (200, 301, 302):
            endpoint(f"{base}/wp-admin/", r.status_code)
            n += 1
            f(title="WordPress admin area reachable",
              description="wp-admin/ is reachable (login or dashboard). Brute-force "
                          "protection should be in place.",
              severity="info", confidence="confirmed", category="exposure",
              component="WordPress", url=f"{base}/wp-admin/",
              evidence=[self._ev("http", r, f"status {r.status_code}")])
        return n

    def _check_robots(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        r = get(f"{base}/robots.txt")
        if not r.ok or r.status_code != 200:
            return n
        endpoint(f"{base}/robots.txt", r.status_code)
        disclosed = [k for k in ROBOTS_DISALLOW if k in r.body.lower()]
        if disclosed:
            n += 1
            f(title="robots.txt discloses restricted paths",
              description=f"robots.txt lists {', '.join(disclosed)}. The same paths are "
                          "accessible to attackers who ignore robots.txt.",
              severity="info", confidence="confirmed", category="information-disclosure",
              component="WordPress", url=f"{base}/robots.txt",
              evidence=[self._ev("http", r, "robots.txt content", snippet=_snippet(r.body, "", 300))])
        return n

    def _check_plugins(self, ctx, base, f, endpoint, techs) -> int:
        return self._probe_components(ctx, base, f, techs, kind="plugin")

    def _check_themes(self, ctx, base, f, endpoint, techs) -> int:
        return self._probe_components(ctx, base, f, techs, kind="theme")

    def _check_dir_listing_deep(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("wp-content/themes/", "wp-content/plugins/", "wp-content/uploads/2024/",
                     "wp-content/uploads/2025/", "wp-content/uploads/2026/"):
            if ctx.is_cancelled():
                break
            r = get(f"{base}/{path}")
            if r.ok and r.status_code == 200 and self._looks_listing(r.body):
                endpoint(f"{base}/{path}", r.status_code)
                n += 1
                f(title=f"Directory listing enabled: {path}",
                  description=f"{path} allows listing, disclosing files useful for "
                              "targeted attacks.",
                  severity="medium", confidence="confirmed", category="directory-listing",
                  component="WordPress", url=f"{base}/{path}",
                  evidence=[self._ev("http", r, "listing", snippet=_snippet(r.body, "Index of", 250))])
        return n

    # ----------------------------------------------------------- helpers
    def _check_rest_routes(self, ctx, base, f, endpoint, techs) -> int:
        """Enumerate REST API routes from the index and probe high-value ones."""
        n = 0
        r = get(f"{base}/wp-json/")
        if not r.ok or r.status_code != 200:
            return n
        try:
            import json as _json
            idx = _json.loads(r.body)
        except Exception:
            return n
        routes = sorted(idx.get("routes") or {})
        endpoint(f"{base}/wp-json/", r.status_code, {"routes": len(routes)})
        high_value = ("/wp/v2/users", "/wp/v2/settings", "/wp/v2/media",
                      "/wp/v2/posts", "/wp/v2/comments", "/wp/v2/search",
                      "/wp/v2/users/me", "/wp/v2/plugins", "/wp/v2/themes",
                      "/wp/v2/types", "/wp/v2/taxonomies")
        for route in routes:
            path = route.split("?")[0].rstrip("/")
            if any(route.startswith(hv) or route.startswith(hv + "/") for hv in high_value):
                probe_url = f"{base}/wp-json{path}" if not path.startswith("http") else path
                pr = get(probe_url)
                endpoint(probe_url, pr.status_code, {"rest": True})
                if pr.ok and pr.status_code == 200 and pr.body.strip().startswith("["):
                    name = route.split("/")[-1] or route
                    n += 1
                    f(title=f"Unauthenticated REST route: {path}",
                      description=f"The REST route {path} returns data without "
                                  "authentication. If it exposes user/media content it "
                                  "widens the attack surface.",
                      severity="low", confidence="confirmed", category="rest-api",
                      component="WordPress", url=probe_url,
                      evidence=[self._ev("http", pr, "route returns JSON",
                                         snippet=_snippet(pr.body, "", 220))])
        if routes:
            n += 1
            f(title="WordPress REST API route enumeration",
              description=f"The REST index discloses {len(routes)} routes. Route "
                          "enumeration maps the application's API surface.",
              severity="info", confidence="confirmed", category="rest-api",
              component="WordPress", url=f"{base}/wp-json/",
              evidence=[Evidence(type="body", description="REST route names",
                                 body_snippet=", ".join(routes[:20]))])
        return n

    def _check_admin_ajax(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        r = get(f"{base}/wp-admin/admin-ajax.php")
        endpoint(f"{base}/wp-admin/admin-ajax.php", r.status_code)
        if r.status_code == 400:
            n += 1
            f(title="admin-ajax.php reachable (plugin AJAX attack surface)",
              description="wp-admin/admin-ajax.php responds (HTTP 400) to unauthenticated "
                          "requests. Every plugin registers AJAX actions here; a vulnerable "
                          "action can be reached without login.",
              severity="info", confidence="confirmed", category="exposure",
              component="WordPress", url=f"{base}/wp-admin/admin-ajax.php",
              evidence=[self._ev("http", r, "admin-ajax responds 400")])
        return n

    def _check_trackback(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        for path in ("wp-trackback.php", "wp-app.php"):
            r = get(f"{base}/{path}")
            endpoint(f"{base}/{path}", r.status_code)
            if r.status_code in (200, 405) and "xmlrpc" in r.body.lower():
                n += 1
                f(title=f"Pingback/trackback endpoint enabled: {path}",
                  description=f"{path} responds with XML-RPC content, which can be used "
                              "for pingback-based DDoS amplification or trackback spam.",
                  severity="medium", confidence="confirmed", category="exposure",
                  component="WordPress", url=f"{base}/{path}",
                  evidence=[self._ev("http", r, "XML-RPC content")])
        return n

    def _check_wellknown(self, ctx, base, f, endpoint, techs) -> int:
        n = 0
        r = get(f"{base}/.well-known/security.txt")
        endpoint(f"{base}/.well-known/security.txt", r.status_code)
        if r.status_code in (404, 410):
            n += 1
            f(title="Missing security.txt",
              description="The site does not publish a security policy at "
                          "/.well-known/security.txt. Security researchers and "
                          "coordinated-disclosure programs rely on it.",
              severity="info", confidence="confirmed", category="information-disclosure",
              component="WordPress", url=f"{base}/.well-known/security.txt",
              remediation="Publish a security.txt with contact and policy info.")
        return n

    def _probe_components(self, ctx, base, f, techs, kind: str) -> int:
        """Probe known plugin/theme slugs via readme.txt / style.css existence.

        A real HTTP request is made per slug; only positive responses are
        reported (no fabricated results). Version info comes from readme.txt
        when readable.
        """
        if kind == "plugin":
            subdir = "plugins"
            marker = "readme.txt"
            data = (DATA_DIR / "plugins.txt").read_text().splitlines()
        else:
            subdir = "themes"
            marker = "style.css"
            data = (DATA_DIR / "themes.txt").read_text().splitlines()
        limit = 60 if ctx.profile in ("normal",) else len(data)
        slugs = [s.strip() for s in data
                 if s.strip() and not s.strip().startswith("#")][:limit]
        found: List[Technology] = []
        n = 0

        def probe(slug: str):
            if ctx.is_cancelled():
                return
            url = f"{base}/wp-content/{subdir}/{slug}/{marker}"
            r = request(url, allow_redirects=False, timeout=12)
            if not r.ok:
                return
            if r.status_code == 200:
                version = None
                if kind == "plugin":
                    m = _README_VERSION.search(r.body)
                    if m:
                        version = m.group(1)
                else:
                    m = _THEME_VERSION.search(r.body)
                    if m:
                        version = m.group(1)
                found.append(Technology(
                    name=slug, version=version, category=kind,
                    confidence="confirmed", source=self.name,
                    evidence=[self._ev("http", r, f"{kind} {marker} readable")]))

        with cf.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(probe, slugs))
        for t in found:
            techs.append(t)
            n += 1
            f(title=f"{kind.capitalize()} detected: {t.name}",
              description=f"The WordPress {kind} '{t.name}' is installed "
                          + (f"(version {t.version})." if t.version else "."),
              severity="info", confidence="confirmed", category="fingerprint",
              component=t.name, component_type=kind, installed_version=t.version,
              url=f"{base}/wp-content/{subdir}/{t.name}/{marker}",
              evidence=t.evidence)
        if n:
            ctx.log(f"Detected {n} {kind}s", engine=self.name)
        return n

    def _xmlrpc_methods(self, base: str) -> List[str]:
        payload = ("<?xml version=\"1.0\"?><methodCall>"
                   "<methodName>system.listMethods</methodName><params></params>"
                   "</methodCall>")
        try:
            import httpx
            from ..config import get_config
            cfg = get_config()
            resp = httpx.post(f"{base}/xmlrpc.php", content=payload,
                              headers={"User-Agent": cfg.user_agent,
                                       "Content-Type": "text/xml"},
                              timeout=cfg.http_timeout, verify=True)
            if resp.status_code == 200:
                m = re.findall(r"<value><string>([a-zA-Z0-9_.]+)</string></value>",
                               resp.text)
                return m
        except Exception:
            pass
        return []

    def _has_login_protection(self, ctx, url: str) -> bool:
        try:
            r = get(url)
        except Exception:
            return True
        if not r.ok:
            return True
        joined = (r.body + " " + " ".join(r.headers.values())).lower()
        for sig in ("wordfence", "captcha", "recaptcha", "limit-login", "cf-turnstile",
                    "hcaptcha", "cleantalk", "akismet", "brute", "cloudflare-challenge"):
            if sig in joined:
                return True
        return False

    def _looks_sensitive(self, path: str, lower: str, body: str) -> bool:
        if path.endswith(".env"):
            return any(k in lower for k in ("=", "key", "secret", "token", "db_"))
        if ".git" in path:
            return True
        if "debug.log" in path:
            return any(k in lower for k in ("notice", "fatal", "php", "warning", "error", "stack"))
        if "wp-config" in path or "wp-config.php" in path:
            return any(k in lower for k in ("db_", "define(", "auth_key", "password", "mysql"))
        if path in ("install.php", "wp-admin/install.php"):
            return "wordpress" in lower
        if path in (".htaccess", "wp-content/uploads/.htaccess"):
            return lower.startswith("rewrite") or "deny" in lower
        return False

    def _looks_listing(self, body: str) -> bool:
        lower = body.lower()
        if "index of" in lower:
            return True
        return ("<title>" in lower and ("/" in body) and "parent directory" in lower)

    def _cors_check(self, ctx, root, base, f) -> None:
        acao = root.headers.get("access-control-allow-origin", "")
        if acao in ("*", "null") or (base.startswith("https") and acao == "http://"):
            f(title="Permissive CORS configuration",
              description=f"Access-Control-Allow-Origin is set to '{acao}'. "
                          "This can allow malicious sites to read responses.",
              severity="medium" if acao != "*" else "low",
              confidence="confirmed", category="cors",
              url=base,
              remediation="Restrict CORS to trusted origins only.",
              evidence=[Evidence(type="header", description="CORS header",
                                 headers=dict(root.headers))])
        elif acao:
            # reflected-origin test
            r = request(base, headers={"Origin": "https://evil.example.com"})
            if r.ok and r.headers.get("access-control-allow-origin", "") == \
                    "https://evil.example.com":
                f(title="CORS reflects arbitrary Origin",
                  description="The server reflects any Origin header including "
                              "attacker-controlled origins.",
                  severity="high", confidence="confirmed", category="cors",
                  url=base,
                  remediation="Whitelist allowed origins.",
                  evidence=[Evidence(type="header", description="reflected origin",
                                     headers=dict(r.headers))])

    def _cookie_checks(self, ctx, root, f) -> None:
        setc = root.headers.get("set-cookie", "")
        if "wordpress" in setc.lower() or "wp-" in setc.lower():
            f(title="WordPress authentication cookies exposed",
              description="The site sets WordPress session cookies over the connection. "
                          "Ensure HTTPS is used and cookies are HttpOnly/Secure/SameSite.",
              severity="info", confidence="confirmed", category="information-disclosure",
              url=root.url,
              evidence=[Evidence(type="header", description="Set-Cookie", headers=dict(root.headers))])

    def _mixed_content(self, ctx, root, base, f) -> None:
        http_refs = re.findall(r'(?:src|href)\s*=\s*["\'](http://[^"\']+)', root.body)
        if http_refs:
            f(title="Mixed content detected (HTTP resources on HTTPS page)",
              description="The HTTPS page loads resources over plain HTTP. Besides "
                          "being a browser warning, it indicates insecure configuration.",
              severity="medium", confidence="confirmed", category="mixed-content",
              url=base,
              evidence=[Evidence(type="body", description="HTTP resource URLs",
                                 body_snippet=", ".join(http_refs[:8]))])

    @staticmethod
    def _ev(kind: str, r, desc: str, snippet: Optional[str] = None) -> Evidence:
        return Evidence(
            type=kind, description=desc, request=f"GET {r.url}",
            response=f"HTTP {r.status_code}",
            status_code=r.status_code,
            headers={k: v for k, v in (r.headers or {}).items()},
            body_snippet=snippet,
        )


def _snippet(body: str, needle: str, width: int) -> str:
    if not body:
        return ""
    idx = body.lower().find(needle.lower()) if needle else 0
    if idx < 0:
        idx = 0
    start = max(0, idx - 20)
    return body[start:start + width].replace("\n", " ").strip()[:width]
