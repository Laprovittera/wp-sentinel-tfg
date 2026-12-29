"""Wappalyzer engine - technology detection via python-Wappalyzer.

Uses the python-Wappalyzer library to identify CMS, frameworks, JavaScript
libraries, web servers, analytics tools, and more from HTTP responses.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ..models import Confidence, Endpoint, Evidence, Finding, Severity, Technology
from .base import BaseEngine, ParsedResult, ScanContext


class WappalyzerEngine(BaseEngine):
    name: str = "wappalyzer"
    version: str = "0.3.1"
    display_name: str = "Wappalyzer"
    description: str = "Technology detection using the Wappalyzer fingerprint database"
    capabilities: List[str] = ["technology_detection", "fingerprint", "cms_detection"]
    command: Optional[str] = None
    requirements: List[str] = ["python", "Wappalyzer"]
    default_timeout: int = 120
    install_hint: str = "pip install python-Wappalyzer"
    supported_profiles: List[str] = ["quick", "normal", "deep", "custom"]

    def should_run(self, ctx: ScanContext) -> tuple:
        try:
            from Wappalyzer import Wappalyzer  # noqa: F401
            return True, ""
        except ImportError:
            return False, "python-Wappalyzer not installed"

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
        ctx.log("Starting Wappalyzer technology detection", engine=self.name)
        from ..events import emit
        emit("engine.started", scan_id=ctx.scan_id, engine=self.name, version=self.version)

        try:
            parsed = self._run_wappalyzer(ctx)
        except Exception as e:
            result.state = EngineState.FAILED
            result.error = str(e)
            result.summary = f"wappalyzer error: {e}"
            result.finished_at = time.time()
            result.duration = result.finished_at - result.started_at
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            ctx.log(f"wappalyzer error: {e}", level="error", engine=self.name)
            return result

        result.findings = len(parsed.findings)
        result.technologies = len(parsed.technologies)
        result.summary = parsed.summary
        result.stats = parsed.stats
        result.state = EngineState.COMPLETED if not ctx.is_cancelled() else EngineState.CANCELLED
        result.finished_at = time.time()
        result.duration = result.finished_at - result.started_at
        self._persist(ctx, parsed.findings, parsed.technologies, parsed.endpoints)
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log(
            f"{self.name} finished: {result.state.value} "
            f"({result.technologies} technologies) in {result.duration:.1f}s",
            engine=self.name,
        )
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             version=self.version, findings=result.findings, duration=result.duration)
        return result

    def _run_wappalyzer(self, ctx: ScanContext) -> ParsedResult:
        from Wappalyzer import Wappalyzer, WebPage

        base = ctx.target.base_url.rstrip("/")

        ctx.log(f"Fetching {base} for technology analysis", engine=self.name)
        webpage = WebPage.new_from_url(base, verify=False, timeout=20)

        wappalyzer = Wappalyzer.latest()
        technologies = wappalyzer.analyze_with_versions_and_categories(webpage)

        techs: List[Technology] = []
        findings: List[Finding] = []
        stats: Dict[str, Any] = {"technologies_found": len(technologies)}

        for tech_name, tech_data in technologies.items():
            if isinstance(tech_data, dict):
                versions = tech_data.get("versions", [])
                categories = tech_data.get("categories", [])
                ver = versions[0] if versions else None
                cats = [str(c) for c in categories] if categories else ["unknown"]
            else:
                ver = None
                cats = ["unknown"]

            cat_str = cats[0] if cats else "unknown"
            confidence = "high" if ver else "medium"
            techs.append(Technology(
                tech_name, version=ver, category=cat_str,
                confidence=confidence, source="wappalyzer",
            ))

        known_wp = any(t.name.lower() in ("wordpress", "wp") for t in techs)
        if known_wp and not ctx.target.is_wordpress:
            ctx.target.is_wordpress = True
            ctx.target.fingerprint["is_wordpress"] = True

        summary = f"wappalyzer: {len(techs)} technologies detected"
        stats["categories"] = list(set(
            t.category for t in techs if t.category != "unknown"
        ))

        return ParsedResult(
            findings=findings, technologies=techs, endpoints=[],
            summary=summary, stats=stats,
        )
