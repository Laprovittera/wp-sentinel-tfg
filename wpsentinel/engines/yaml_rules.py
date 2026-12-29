"""Extensible YAML rule engine.

Lets the operator (and the default rules pack) define simple HTTP checks in
YAML without writing code. Each rule probes one or more paths and raises a
finding when the observed response matches the rule conditions. Rules are
evidence-based by default: a bare status match only fires when the rule has no
``body_contains`` markers, and default rules carry content markers so they stay
honest.

Rules are loaded from ``wpsentinel/data/rules/*.yaml`` plus any additional
directory configured through ``RULES_DIR`` (later files win by rule id).
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import get_config
from ..models import Confidence, Endpoint, Evidence, Finding, Severity, Technology
from ..net import HttpResult, request
from .base import BaseEngine, ParsedResult, ScanContext

DEFAULT_STATUS = [200, 201, 202, 204, 301, 302]


class YamlRulesEngine(BaseEngine):
    name: str = "yaml_rules"
    version: str = "1.0.0"
    display_name: str = "YAML Rules"
    description: str = "Executes user-defined HTTP rules defined in YAML files"
    capabilities: List[str] = ["content_discovery", "exposure", "config_backup",
                               "file_disclosure"]
    command: Optional[str] = None
    default_timeout: int = 120
    supported_profiles: List[str] = ["quick", "normal", "deep", "custom"]

    def __init__(self) -> None:
        super().__init__()
        self._rules: Optional[List[dict]] = None

    # ----------------------------------------------------------- rules
    def rules_dir(self) -> List[Path]:
        cfg = get_config()
        dirs = [Path(__file__).resolve().parent.parent / "data" / "rules"]
        if cfg.rules_dir:
            dirs.append(cfg.rules_dir)
        return dirs

    def load_rules(self) -> List[dict]:
        if self._rules is not None:
            return self._rules
        import yaml
        rules: Dict[str, dict] = {}
        for d in self.rules_dir():
            if not d.is_dir():
                continue
            for path in sorted(d.glob("*.yaml")) + sorted(d.glob("*.yml")):
                try:
                    data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
                except Exception:
                    continue
                items = data if isinstance(data, list) else [data]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    rid = str(item.get("id") or "").strip()
                    if not rid or item.get("enabled") is False:
                        continue
                    rules[rid] = item
        self._rules = sorted(rules.values(), key=lambda r: r.get("id", ""))
        return self._rules

    def version_string(self) -> Optional[str]:
        return self.version

    # ------------------------------------------------------------ run
    def should_run(self, ctx) -> tuple:
        return True, ""

    def build_command(self, ctx) -> Optional[List[str]]:
        return None

    def run(self, ctx) -> Any:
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
        ctx.log("Running YAML rule engine", engine=self.name)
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
            ctx.log(f"yaml_rules error: {e}", level="error", engine=self.name)
            return result

        result.findings = len(parsed.findings)
        result.summary = parsed.summary
        result.stats = parsed.stats
        result.state = EngineState.COMPLETED if not ctx.is_cancelled() else EngineState.CANCELLED
        result.finished_at = time.time()
        result.duration = result.finished_at - result.started_at
        self._persist(ctx, parsed.findings, parsed.technologies, parsed.endpoints)
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log(f"yaml_rules finished: {parsed.summary} ({result.duration:.1f}s)",
                engine=self.name)
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             version=self.version, findings=result.findings, duration=result.duration)
        return result

    def _persist(self, ctx, findings, technologies, endpoints) -> None:
        for f in findings:
            ctx.db.add_finding(ctx.scan_id, f.to_dict())
        for t in technologies:
            ctx.db.add_technology(ctx.scan_id, t.to_dict())
        for e in endpoints:
            ctx.db.add_endpoint(ctx.scan_id, e.to_dict())

    # --------------------------------------------------------- checks
    def run_checks(self, ctx) -> ParsedResult:
        base = ctx.target.base_url.rstrip("/")
        rules = self.load_rules()
        findings: List[Finding] = []
        checks = 0
        matches = 0
        for rule in rules:
            if ctx.is_cancelled():
                break
            paths = rule.get("paths") or []
            method = str(rule.get("method") or "GET").upper()
            statuses = [int(s) for s in (rule.get("status") or []) if str(s).isdigit()]
            body_contains = [str(s).lower() for s in (rule.get("body_contains") or [])]
            body_not = [str(s).lower() for s in (rule.get("body_not_contains") or [])]
            for path in paths:
                if ctx.is_cancelled():
                    break
                path = str(path).strip()
                if not path.startswith("/"):
                    path = "/" + path
                checks += 1
                try:
                    res = request(f"{base}{path}", method=method, timeout=15,
                                  allow_redirects=True)
                except Exception as e:
                    ctx.log(f"[{rule['id']}] {path}: request failed: {e}",
                            level="warn", engine=self.name)
                    continue
                if res.status_code is None:
                    continue
                matched, reason = self._match(res, statuses, body_contains, body_not)
                if not matched:
                    continue
                matches += 1
                snippet = (res.body or "")[:400]
                findings.append(Finding(
                    title=f"[{rule['id']}] {rule.get('title', path)}",
                    description=rule.get("description") or reason,
                    severity=self._severity(rule),
                    confidence=Confidence.MEDIUM,
                    status="detected",
                    category=str(rule.get("category") or "exposure"),
                    url=f"{base}{path}",
                    method=method,
                    component=rule.get("component"),
                    remediation=rule.get("remediation"),
                    references=list(rule.get("references") or []),
                    evidence=[Evidence(
                        type="http",
                        description=f"HTTP {res.status_code} {reason}",
                        request=f"{method} {base}{path}",
                        response=f"HTTP {res.status_code}",
                        status_code=res.status_code,
                        headers=dict(res.headers),
                        body_snippet=snippet,
                    )],
                ))
        stats = {
            "rules_loaded": len(rules),
            "checks": checks,
            "matches": matches,
        }
        summary = (f"yaml_rules: {len(rules)} rule(s), {checks} check(s), "
                   f"{matches} match(es)")
        return ParsedResult(findings=findings, summary=summary, stats=stats)

    @staticmethod
    def _match(res: HttpResult, statuses: List[int],
               body_contains: List[str], body_not: List[str]) -> tuple:
        code = res.status_code
        if statuses and code not in statuses:
            return False, f"status {code} not in {statuses}"
        if not statuses and code not in DEFAULT_STATUS:
            return False, f"status {code} not expected"
        body_low = (res.body or "").lower()
        contains = [str(m).lower() for m in body_contains]
        nots = [str(m).lower() for m in body_not]
        if body_contains and not any(m in body_low for m in contains):
            return False, "no content marker matched"
        if body_not and all(m in body_low for m in nots):
            return False, "content exclusion matched"
        return True, "rule conditions matched"

    @staticmethod
    def _severity(rule: dict):
        sev = str(rule.get("severity") or "medium").lower()
        if sev in ("critical", "high", "medium", "low", "info"):
            return Severity(sev)
        return Severity.MEDIUM
