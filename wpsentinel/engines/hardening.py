"""WordPress Hardening Audit engine.

A structured, CIS-benchmark-style security audit of a WordPress site. Each
check has an id (WS-xx), a requirement, a PASS/FAIL/WARN outcome backed by a
real HTTP probe and a remediation recommendation.

This complements (and partly overlaps) ``custom_wp``: the hardening audit
presents the results as a *numbered control matrix* that is easy to report
and to track over time, which is exactly what a compliance/security
assessment needs for a thesis.

Only runs when the target has been fingerprinted as WordPress. Failing
controls are emitted as findings; a summary finding carries the full
matrix in its evidence.
"""

from __future__ import annotations

import concurrent.futures as cf
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from ..models import Confidence, Endpoint, Evidence, Finding, Severity
from ..net import get, request
from .base import BaseEngine, ParsedResult, ScanContext


FAILURE_FINDING_TITLES = {
    "WS-01": "wp-config.php content is exposed",
    "WS-02": "Sensitive configuration, debug, or backup files are exposed",
    "WS-03": "WordPress user enumeration is possible",
    "WS-04": "XML-RPC is enabled and accessible",
    "WS-05": "Directory listing is enabled",
    "WS-06": "Brute-force protection was not observed on wp-login.php",
    "WS-08": "WordPress version information is exposed",
    "WS-09": "REST API exposes users without authentication",
    "WS-10": "HTTPS is not enforced",
    "WS-11": "wp-cron.php is externally reachable",
    "WS-12": "No security contact is published at security.txt",
}

WARNING_FINDING_SUBJECTS = {
    "WS-01": "whether wp-config.php content is exposed",
    "WS-02": "whether sensitive files are exposed",
    "WS-03": "whether WordPress user enumeration is possible",
    "WS-04": "whether XML-RPC is active",
    "WS-05": "whether directory listing is enabled",
    "WS-06": "whether brute-force protection is present on wp-login.php",
    "WS-08": "whether WordPress version information is exposed",
    "WS-09": "whether the REST API exposes users without authentication",
    "WS-10": "whether HTTPS is enforced",
    "WS-11": "whether wp-cron.php is externally reachable",
    "WS-12": "whether a security contact is published at security.txt",
}


class HardeningEngine(BaseEngine):
    name = "hardening"
    display_name = "WordPress Hardening Audit"
    version = "1.0.0"
    description = "Structured CIS-style hardening audit of a WordPress site (numbered controls)"
    capabilities = ['hardening_audit', 'wp_checks', 'security_headers', 'config_backup',
                    'user_enum', 'exposure']
    command = None
    requirements = ["python", "httpx"]
    default_timeout = 180
    install_hint = "bundled with the framework (no external tool needed)"

    def should_run(self, ctx: ScanContext) -> Tuple[bool, str]:
        if ctx.is_cancelled():
            return False, "scan cancelled"
        if not ctx.target.fingerprint.get("is_wordpress") and not ctx.target.is_wordpress:
            if self._detect_wordpress(ctx):
                return True, ""
            return False, "target is not WordPress - hardening audit skipped"
        return True, ""

    def _detect_wordpress(self, ctx: ScanContext) -> bool:
        """Lightweight WP detection used when the fingerprint has not been
        computed yet (hardening may run in parallel with custom_wp, which is
        the engine that normally sets the flag)."""
        base = ctx.target.base_url.rstrip("/")
        try:
            root = request(f"{base}/", timeout=15, allow_redirects=True)
        except Exception:
            return False
        body = (root.body or "").lower()
        wp_like = root.ok and any(
            k in body for k in ("wp-content", "wp-json", "wp-login", "xmlrpc",
                                'name="generator" content="wordpress'))
        if not wp_like:
            try:
                login = request(f"{base}/wp-login.php", timeout=15,
                                allow_redirects=True)
                wp_like = login.ok and login.status_code in (200, 301, 302)
            except Exception:
                pass
        if wp_like:
            ctx.target.is_wordpress = True
            ctx.target.fingerprint["is_wordpress"] = True
        return wp_like

    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        return None

    def run(self, ctx: ScanContext) -> Any:
        from ..models import EngineResult, EngineState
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
        ctx.log("Starting WordPress hardening audit", engine=self.name)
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
            ctx.log(f"hardening error: {e}", level="error", engine=self.name)
            return result

        result.findings = len(parsed.findings)
        result.summary = parsed.summary
        result.stats = parsed.stats
        result.state = EngineState.COMPLETED if not ctx.is_cancelled() else EngineState.CANCELLED
        result.finished_at = time.time()
        result.duration = result.finished_at - result.started_at
        self._persist(ctx, parsed.findings, parsed.technologies, parsed.endpoints)
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log(f"hardening finished: {parsed.summary} ({result.duration:.1f}s)",
                engine=self.name)
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             state=result.state.value, findings=result.findings, duration=result.duration)
        return result

    # ------------------------------------------------------------ checks
    def run_checks(self, ctx: ScanContext) -> ParsedResult:
        base = ctx.target.base_url
        findings: List[Finding] = []
        endpoints: List[Endpoint] = []
        results: List[Dict[str, Any]] = []

        def f(**kw):
            findings.append(Finding(**kw))
            return findings[-1]

        def endpoint(url, status=None, extra=None):
            endpoints.append(Endpoint(url=url, status_code=status,
                                      engine=self.name, extra=extra or {}))

        def record(check_id: str, name: str, outcome: str, severity: str,
                   category: str, remediation: str, url: str,
                   evidence: Optional[List[Evidence]] = None,
                   extra: Optional[Dict[str, Any]] = None) -> None:
            row = {"id": check_id, "name": name, "outcome": outcome,
                   "severity": severity, "url": url}
            results.append(row)
            if outcome == "FAIL":
                detected = FAILURE_FINDING_TITLES.get(
                    check_id, "A hardening issue was detected")
                f(title=f"[{check_id}] {detected}",
                  description=(f"Hardening control {check_id} failed; detected: "
                               f"{detected}. "
                               f"{extra.get('detail') if extra else ''}"),
                  severity=severity, confidence=Confidence.CONFIRMED,
                  status="detected", category=category,
                  component="WordPress", url=url,
                  remediation=remediation,
                  evidence=evidence or [])
            elif outcome == "WARN":
                subject = WARNING_FINDING_SUBJECTS.get(check_id, "this control")
                f(title=f"[{check_id}] Could not verify {subject}",
                  description=(f"Hardening control {check_id} could not be verified. "
                               f"{extra.get('detail') if extra else ''}"),
                  severity="low", confidence=Confidence.MEDIUM,
                  status="detected", category=category,
                  component="WordPress", url=url,
                  remediation=remediation,
                  evidence=evidence or [])

        checks = [
            ("WS-01", "wp-config.php is not directly accessible",
             lambda: self._wpconfig(ctx, base, endpoint)),
            ("WS-02", "No debug log or backup files exposed",
             lambda: self._sensitive_files(ctx, base, endpoint)),
            ("WS-03", "User enumeration is disabled",
             lambda: self._user_enum(ctx, base)),
            ("WS-04", "XML-RPC is disabled",
             lambda: self._xmlrpc(ctx, base)),
            ("WS-05", "Directory listing is disabled",
             lambda: self._listing(ctx, base)),
            ("WS-06", "Login page has brute-force protection",
             lambda: self._login_protection(ctx, base)),
            ("WS-08", "WordPress version is not disclosed",
             lambda: self._version_disclosure(ctx, base)),
            ("WS-09", "REST API does not expose users",
             lambda: self._rest_users(ctx, base)),
            ("WS-10", "HTTPS is enforced",
             lambda: self._https(ctx, base)),
            ("WS-11", "wp-cron is not externally reachable",
             lambda: self._cron(ctx, base)),
            ("WS-12", "Security contact published (security.txt)",
             lambda: self._securitytxt(ctx, base)),
        ]

        def run_one(item):
            check_id, name, fn = item
            if ctx.is_cancelled():
                return None
            try:
                row = fn()
            except Exception as e:
                row = {"outcome": "WARN", "severity": "info",
                       "detail": f"could not verify: {e}"}
            row["id"] = check_id
            row["name"] = name
            row["url"] = base
            return row

        with cf.ThreadPoolExecutor(max_workers=5) as ex:
            for row in ex.map(run_one, checks):
                if row is None:
                    continue
                record(row.pop("id"), row.pop("name"), row.pop("outcome"),
                       row.pop("severity"), row.get("category", "hardening"),
                       row.pop("remediation", ""), row.pop("url", base),
                       evidence=row.get("evidence"), extra=row)

        passed = sum(1 for r in results if r["outcome"] == "PASS")
        failed = sum(1 for r in results if r["outcome"] == "FAIL")
        warned = sum(1 for r in results if r["outcome"] == "WARN")
        matrix = "\n".join(
            f"{r['outcome']:4s} {r['id']}  {r['name']}" for r in results)

        f(title=f"WordPress Hardening Audit: {passed}/{len(results)} controls passed",
          description=(f"The hardening audit completed {len(results)} controls: "
                       f"{passed} passed, {failed} failed, {warned} with warnings. "
                       "Review each failed control in the report."),
          severity="info", confidence=Confidence.CONFIRMED, status="detected",
          category="hardening", component="WordPress", url=base,
          evidence=[Evidence(type="audit", description="control matrix",
                             body_snippet=matrix[:3000])])

        summary = (f"Hardening audit: {passed}/{len(results)} passed, "
                   f"{failed} failed, {warned} warnings")
        stats = {"checks": len(results), "passed": passed, "failed": failed,
                 "warned": warned,
                 "matrix": {r["id"]: r["outcome"] for r in results}}
        return ParsedResult(findings=findings, endpoints=endpoints,
                            summary=summary, stats=stats)

    # ------------------------------------------------ individual controls
    def _wpconfig(self, ctx, base, endpoint) -> dict:
        r = request(f"{base}/wp-config.php", allow_redirects=False)
        endpoint(f"{base}/wp-config.php", r.status_code)
        if not r.ok or r.status_code in (301, 302):
            if r.status_code in (301, 302):
                return self._res("PASS", "info",
                                 f"wp-config.php redirects (HTTP {r.status_code})",
                                 evidence=[self._ev(r)])
            return self._res("PASS", "info", "wp-config.php not served",
                             evidence=[self._ev(r)])
        if r.status_code == 200 and r.body:
            lower = r.body.lower()
            if any(k in lower for k in ("db_", "define(", "auth_key", "mysql")):
                return self._res("FAIL", "critical", "wp-config.php content exposed",
                                 category="config-exposure",
                                 remediation="Block access to wp-config.php (deny in .htaccess).",
                                 evidence=[self._ev(r, snippet=lower[:200])])
        return self._res("PASS", "info", "wp-config.php returns no credentials",
                         evidence=[self._ev(r)])

    def _sensitive_files(self, ctx, base, endpoint) -> dict:
        paths = {"wp-config.php.bak": "critical", "wp-config.php~": "critical",
                 "wp-config.php.save": "critical", "wp-config.php.orig": "critical",
                 ".env": "critical", ".git/HEAD": "critical",
                 "debug.log": "high", "wp-content/debug.log": "high",
                 "error_log": "high"}
        exposed = []
        for path, sev in paths.items():
            if ctx.is_cancelled():
                break
            r = request(f"{base}/{path}", allow_redirects=False)
            if r.status_code == 200 and r.body:
                exposed.append(path)
                endpoint(f"{base}/{path}", r.status_code)
        if exposed:
            return self._res("FAIL", "critical", f"exposed files: {', '.join(exposed)}",
                             category="config-exposure",
                             remediation="Remove or block the exposed files.",
                             detail=f"publicly readable: {', '.join(exposed)}")
        return self._res("PASS", "info", "no sensitive files exposed")

    def _user_enum(self, ctx, base) -> dict:
        detail = []
        for path in ("/?author=1", "/?author=2"):
            r = request(f"{base}{path}", allow_redirects=True)
            if r.ok and "/author/" in r.final_url:
                detail.append(f"{path} -> {r.final_url}")
                break
        r = get(f"{base}/wp-json/wp/v2/users")
        if r.ok and r.status_code == 200 and '"id"' in r.body:
            detail.append("/wp-json/wp/v2/users returns user objects")
        if detail:
            return self._res("FAIL", "high", "; ".join(detail),
                             category="user-enumeration",
                             remediation="Disable author archives and block the REST users endpoint.",
                             detail="; ".join(detail))
        return self._res("PASS", "info", "no user enumeration vector found")

    def _xmlrpc(self, ctx, base) -> dict:
        r = get(f"{base}/xmlrpc.php")
        if r.status_code == 200 and "XML-RPC" in r.body:
            return self._res("FAIL", "medium",
                             "XML-RPC enabled (pingbacks, multicall brute-force)",
                             category="exposure",
                             remediation="Disable XML-RPC or block system.multicall.",
                             detail="xmlrpc.php responds with XML-RPC content",
                             evidence=[self._ev(r, snippet="XML-RPC server accepts POST requests")])
        if r.status_code in (301, 302):
            return self._res("WARN", "info", "xmlrpc.php redirects - may be active",
                             detail="xmlrpc.php responds with a redirect")
        return self._res("PASS", "info", "XML-RPC not responding",
                         evidence=[self._ev(r)])

    def _listing(self, ctx, base) -> dict:
        for path in ("wp-content/uploads/", "wp-content/"):
            r = get(f"{base}/{path}")
            if r.status_code == 200 and "index of" in r.body.lower():
                return self._res("FAIL", "medium",
                                 f"directory listing enabled at {path}",
                                 category="directory-listing",
                                 remediation="Disable directory indexes for web dirs.",
                                 detail=f"{path} allows listing",
                                 evidence=[self._ev(r, snippet="Index of")])
        return self._res("PASS", "info", "no directory listing detected")

    def _login_protection(self, ctx, base) -> dict:
        r = get(f"{base}/wp-login.php")
        if not r.ok:
            return self._res("PASS", "info", "wp-login.php not reachable",
                             evidence=[self._ev(r)])
        joined = (r.body + " " + " ".join(r.headers.values())).lower()
        for sig in ("wordfence", "captcha", "recaptcha", "limit-login",
                    "cf-turnstile", "hcaptcha", "cleantalk", "cloudflare-challenge",
                    "x-wpscan", "loginizer"):
            if sig in joined:
                return self._res("PASS", "info",
                                 f"protection detected ({sig})",
                                 evidence=[self._ev(r, snippet="")])
        return self._res("FAIL", "medium",
                         "no rate limiting / captcha observed on wp-login.php",
                         category="authentication",
                         remediation="Add brute-force protection (rate limiting, captcha, 2FA).",
                         detail="no protection signature in the login page response",
                         evidence=[self._ev(r, snippet="")])

    def _version_disclosure(self, ctx, base) -> dict:
        detail = []
        r = get(base)
        m = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']WordPress\s*([0-9.]+)?', r.body, re.I)
        if m:
            detail.append(f"generator meta discloses version {m.group(1) or '?'}")
        r2 = get(f"{base}/readme.html")
        if r2.status_code == 200 and "wordpress" in r2.body.lower():
            detail.append("readme.html is public")
        if detail:
            return self._res("FAIL", "low", "; ".join(detail),
                             category="version-disclosure",
                             remediation="Hide the generator tag and remove readme.html.",
                             detail="; ".join(detail))
        return self._res("PASS", "info", "no version disclosure found")

    def _rest_users(self, ctx, base) -> dict:
        r = get(f"{base}/wp-json/wp/v2/users")
        if r.ok and r.status_code == 200 and '"id"' in r.body:
            return self._res("FAIL", "high",
                             "REST /wp/v2/users returns user objects unauthenticated",
                             category="user-enumeration",
                             remediation="Restrict or disable the REST users endpoint.",
                             detail="unauthenticated access to user objects",
                             evidence=[self._ev(r, snippet='"id"')])
        return self._res("PASS", "info", "REST users endpoint not exposing data",
                         evidence=[self._ev(r)])

    def _https(self, ctx, base) -> dict:
        detail = []
        if not base.startswith("https://"):
            detail.append("site is not served over HTTPS")
        r = get(base)
        if not base.startswith("https://"):
            http_probe = request(base.replace("https://", "http://"), allow_redirects=False)
            if not (http_probe.status_code in (301, 302)
                    and "https" in str(http_probe.headers.get("location", "")).lower()):
                detail.append("HTTP does not redirect to HTTPS")
        if not detail:
            return self._res("PASS", "info", "HTTPS enforced",
                             evidence=[self._ev(r, snippet="")])
        return self._res("WARN", "info", "; ".join(detail),
                         category="tls",
                         remediation="Enforce HTTPS and redirect HTTP to HTTPS.",
                         detail="; ".join(detail),
                         evidence=[self._ev(r, snippet="")])

    def _cron(self, ctx, base) -> dict:
        r = request(f"{base}/wp-cron.php", allow_redirects=False)
        if r.status_code == 200:
            return self._res("FAIL", "medium",
                             "wp-cron.php responds with HTTP 200 (externally triggerable)",
                             category="exposure",
                             remediation="Disable wp-cron and use a real cron job; block wp-cron.php externally.",
                             detail="wp-cron.php reachable with HTTP 200",
                             evidence=[self._ev(r, snippet="")])
        return self._res("PASS", "info", "wp-cron.php not externally triggerable",
                         evidence=[self._ev(r)])

    def _securitytxt(self, ctx, base) -> dict:
        r = get(f"{base}/.well-known/security.txt")
        if r.status_code == 200 and ("contact" in r.body.lower() or "policy" in r.body.lower()):
            return self._res("PASS", "info", "security.txt published",
                             evidence=[self._ev(r, snippet="")])
        return self._res("FAIL", "info",
                         "no security contact published at /.well-known/security.txt",
                         category="information-disclosure",
                         remediation="Publish a security.txt with contact and policy info.",
                         detail="/.well-known/security.txt does not list a contact",
                         evidence=[self._ev(r)])

    # ----------------------------------------------------------- helpers
    @staticmethod
    def _res(outcome, severity, name, category="hardening",
             remediation="", detail="", evidence=None) -> dict:
        return {"outcome": outcome, "severity": severity, "name": name,
                "category": category, "remediation": remediation,
                "detail": detail, "evidence": evidence or []}

    @staticmethod
    def _ev(r, snippet=None) -> Evidence:
        return Evidence(type="http", description=f"HTTP {r.status_code}",
                        request=f"GET {r.url}", response=f"HTTP {r.status_code}",
                        status_code=r.status_code,
                        headers={k: v for k, v in (r.headers or {}).items()},
                        body_snippet=snippet)
