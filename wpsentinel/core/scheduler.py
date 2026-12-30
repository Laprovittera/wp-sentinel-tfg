"""Scheduler.

The scheduler runs the pipeline plan in a DISCOVERY -> ANALYZE -> DECIDE ->
EXECUTE loop:

- DISCOVERY: recon stages fingerprint the target (WordPress? HTTPS? WAF?).
- ANALYZE: capability coverage is evaluated against the capability matrix.
- DECIDE: overlapping capabilities are deduplicated (e.g. Wapiti already
  crawls and tests SQLi/XSS, so Katana/dalfox/sqlmap are dropped on non-deep
  profiles when Wapiti is installed) and unneeded engines are pruned before
  anything expensive runs.
- EXECUTE: engines within a stage may run in parallel up to
  ``MAX_CONCURRENCY``; stages are sequential so dependencies hold (e.g.
  WPScan only runs after the target is fingerprinted as WordPress).

Every engine still decides internally whether to actually run (installed?
relevant profile? WordPress? HTTPS? parameters present?) - the scheduler
never forces a tool.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional

from ..config import get_config
from ..events import emit
from ..models import EngineResult, EngineState
from .intel import run_component_intel
from .pipeline import build_plan
from ..engines.base import ScanContext
from ..engines.registry import get_engine


def plan_engine_names(plan: Any) -> List[List[str]]:
    """Serialize the scheduler plan as engine-name lists for events/DB/UI."""
    out: List[List[str]] = []
    for stage in plan or []:
        names: List[str] = []
        items = stage if isinstance(stage, (list, tuple)) else [stage]
        for item in items:
            name = item.get("engine") if isinstance(item, dict) else item
            if name:
                names.append(str(name))
        out.append(names)
    return out


class Scheduler:
    def __init__(self, ctx: ScanContext, profile: str,
                 selected: Optional[List[str]] = None,
                 excluded: Optional[List[str]] = None,
                 progress_cb: Optional[Callable[[float], None]] = None):
        self.ctx = ctx
        self.profile = profile
        self.selected = selected
        self.excluded = excluded
        self.progress_cb = progress_cb
        self.plan = build_plan(profile, selected, excluded)
        self.decisions: List[Dict[str, str]] = []
        self._optimize_plan()
        self.total_steps = max(1, sum(len(stage) for stage in self.plan))
        self.completed_steps = 0

    # --------------------------------------------------- smart decisions
    def _optimize_plan(self) -> None:
        """Deduplicate overlapping capabilities unless the profile is DEEP."""
        if self.profile in ("deep", "custom") or not self.plan:
            return
        plan_flat = [i["engine"] for stage in self.plan for i in stage]
        try:
            wapiti_installed = get_engine("wapiti").is_installed()
        except Exception:
            wapiti_installed = False
        try:
            ffuf_installed = get_engine("ffuf").is_installed()
        except Exception:
            ffuf_installed = False
        if not wapiti_installed and not (ffuf_installed and "wfuzz" in plan_flat):
            return
        # Wapiti covers: crawling, sqli, xss, params_testing, file_disclosure,
        # command_execution, xxe, ldapi, ssrf, content_discovery, upload_testing.
        redundant: Dict[str, str] = {}
        if wapiti_installed:
            redundant.update({
                "katana": "crawling/content discovery already covered by wapiti",
                "dalfox": "XSS testing already covered by wapiti",
                "sqlmap": "SQL injection testing already covered by wapiti",
            })
        if ffuf_installed:
            redundant["wfuzz"] = "content fuzzing already covered by ffuf"
        drop = set()
        for name, reason in redundant.items():
            if name in plan_flat:
                drop.add(name)
                self.decisions.append({"engine": name, "decision": "skip",
                                       "reason": reason})
        if not drop:
            return
        new_plan = []
        for stage in self.plan:
            kept = [i for i in stage if i["engine"] not in drop]
            if kept:
                new_plan.append(kept)
        self.plan = new_plan

    def _skip_unauthorized_engine(self, name: str) -> EngineResult:
        """Persist and publish a skip instead of submitting an active engine."""
        result = EngineResult(engine=name, scan_id=self.ctx.scan_id)
        result.state = EngineState.SKIPPED
        result.summary = "authorization not confirmed; active engine skipped"
        result.finished_at = time.time()
        self.ctx.db.upsert_engine_result(self.ctx.scan_id, result)
        self.ctx.log(result.summary, engine=name)
        emit("engine.skipped", scan_id=self.ctx.scan_id, engine=name,
             reason=result.summary)
        return result

    def run(self) -> Dict[str, Any]:
        ctx = self.ctx
        cfg = get_config()
        authorized = (ctx.scan_config or {}).get("authorized") is True
        results: Dict[str, Any] = {}
        plan_names = plan_engine_names(self.plan)
        ctx.db.update_scan(ctx.scan_id, engine_plan=plan_names)
        emit("scan.state", scan_id=ctx.scan_id, state="planning", plan=plan_names,
             decisions=self.decisions)
        for d in self.decisions:
            ctx.log(f"[scheduler] {d['engine']}: {d['decision']} - {d['reason']}",
                    engine="scheduler")
        self._progress_emit(0, "planning")

        for stage_index, stage in enumerate(self.plan):
            if ctx.is_cancelled():
                break
            concurrent = min(len(stage), max(1, cfg.max_concurrency))
            names = ", ".join(i["engine"] for i in stage)
            ctx.log(f"Stage {stage_index + 1}/{len(self.plan)}: {names}",
                    engine="scheduler")
            with ThreadPoolExecutor(max_workers=concurrent) as ex:
                futures = {}
                for item in stage:
                    if ctx.is_cancelled():
                        break
                    name = item["engine"]
                    if name == "intel":
                        # Component intelligence uses OSINT providers only; it
                        # does not send requests to the target.
                        futures[ex.submit(self._run_intel)] = "intel"
                    else:
                        try:
                            engine = get_engine(name)
                        except KeyError:
                            ctx.log(f"unknown engine {name}", level="error",
                                    engine="scheduler")
                            continue
                        # Enforce this centrally before run(), including engines
                        # that override BaseEngine.run(). Unknown/new engines
                        # require authorization unless explicitly marked passive.
                        if not authorized and getattr(engine, "requires_authorization", True):
                            results[name] = self._skip_unauthorized_engine(name)
                            self.completed_steps += 1
                            self._progress(len(self.plan))
                            continue
                        futures[ex.submit(engine.run, ctx)] = name
                for fut in as_completed(futures):
                    name = futures[fut]
                    try:
                        r = fut.result()
                        results[name] = r
                    except Exception as e:
                        ctx.log(f"{name} crashed: {e}", level="error", engine="scheduler")
                        results[name] = {"engine": name, "state": "failed", "error": str(e)}
                    self.completed_steps += 1
                    self._progress(len(self.plan))
            emit("scan.state", scan_id=ctx.scan_id, state="stage_done",
                 stage=stage_index + 1)

        if ctx.is_cancelled():
            ctx.db.update_scan(ctx.scan_id, status="cancelled")
            emit("scan.cancelled", scan_id=ctx.scan_id)
        return results

    def _run_intel(self) -> Dict[str, Any]:
        ctx = self.ctx
        if not ctx.target.fingerprint.get("is_wordpress"):
            ctx.log("Skipping vulnerability intelligence (target not WordPress)",
                    engine="intel")
            return {"skipped": True, "reason": "not wordpress"}
        from ..models import EngineResult, EngineState
        result = EngineResult(engine="intel", scan_id=ctx.scan_id)
        result.state = EngineState.RUNNING
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        try:
            stats = run_component_intel(ctx)
        except Exception as e:
            result.state = EngineState.FAILED
            result.error = str(e)
            result.summary = f"intel failed: {e}"
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            return {"skipped": True, "error": str(e)}
        result.state = EngineState.COMPLETED
        result.summary = f"intel: {stats.get('vulns', 0)} vuln(s) mapped to {stats.get('components', 0)} component(s)"
        result.stats = stats
        result.findings = stats.get("vulns", 0)
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        return stats

    def _progress_emit(self, progress: float, note: str = "") -> None:
        if self.progress_cb:
            self.progress_cb(progress)
        emit("progress.updated", scan_id=self.ctx.scan_id, progress=round(progress, 3),
             completed=self.completed_steps, total=self.total_steps, note=note)

    def _progress(self, total_stages: int) -> None:
        base = self.completed_steps / self.total_steps
        progress = min(0.99, base)
        self._progress_emit(progress)
